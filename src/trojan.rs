use crate::endings::{mark, Stage};
use crate::{
    config::{Config, NetKind, RouteContext, Rule, TrojanConfig},
    fallback::Prefixed,
    inbound::{self, Target},
    outbound::{self, Stream},
};
use sha2::{Digest, Sha224};
use std::{
    fs::File,
    io::{self, BufReader, Cursor, Read},
    path::Path,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{rustls, LazyConfigAcceptor};
use zeroize::Zeroizing;

pub struct Server {
    tag: String,
    tls: TlsAcceptor,
    digest: crate::users::List<Zeroizing<[u8; 56]>>,
    fallback: Option<Target>,
    fallback_h2: Option<Target>,
    fallback_pp: u8,
    transport: Option<crate::ws::InboundTransport>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn pem_bytes(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    const LIMIT: u64 = 256 * 1024;
    let mut out = Zeroizing::new(Vec::new());
    BufReader::new(File::open(path)?)
        .take(LIMIT + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > LIMIT {
        return Err(invalid("Trojan PEM exceeds limit"));
    }
    Ok(out)
}

fn password_digest(password: &[u8]) -> Zeroizing<[u8; 56]> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new([0u8; 56]);
    for (p, b) in out
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(Sha224::digest(password))
    {
        p[0] = HEX[(b >> 4) as usize];
        p[1] = HEX[(b & 15) as usize];
    }
    out
}
// rustls ranks P-384 above X25519 even when the client prefers X25519.
// Avoid a HelloRetryRequest for clients that normally send their first group's share.
#[derive(Clone)]
pub(crate) struct TlsAcceptor {
    full: Arc<rustls::ServerConfig>,
    fast: Arc<rustls::ServerConfig>,
}

impl TlsAcceptor {
    fn new(full: rustls::ServerConfig) -> io::Result<Self> {
        let mut provider = full.crypto_provider().as_ref().clone();
        provider
            .kx_groups
            .retain(|g| g.name() != rustls::NamedGroup::secp384r1);
        let mut fast = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid("cannot construct TLS configuration"))?
            .with_no_client_auth()
            .with_cert_resolver(full.cert_resolver.clone());
        fast.alpn_protocols.clone_from(&full.alpn_protocols);
        fast.session_storage = full.session_storage.clone();
        fast.ticketer = full.ticketer.clone();
        Ok(Self {
            full: Arc::new(full),
            fast: Arc::new(fast),
        })
    }

    pub(crate) async fn accept<S>(
        &self,
        stream: S,
    ) -> io::Result<tokio_rustls::server::TlsStream<S>>
    where
        S: AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
        let preferred = start.client_hello().named_groups().and_then(|groups| {
            groups
                .iter()
                .find(|g| {
                    self.full
                        .crypto_provider()
                        .kx_groups
                        .iter()
                        .any(|kx| kx.name() == **g)
                })
                .copied()
        });
        let cfg = match preferred {
            Some(rustls::NamedGroup::X25519 | rustls::NamedGroup::secp256r1) => &self.fast,
            _ => &self.full,
        };
        start.into_stream(cfg.clone()).await
    }
}

pub(crate) fn make_tls(certificate: &Path, private_key: &Path) -> io::Result<TlsAcceptor> {
    make_tls_alpn(certificate, private_key, &[])
}
pub(crate) fn make_tls_alpn(
    certificate: &Path,
    private_key: &Path,
    alpn: &[String],
) -> io::Result<TlsAcceptor> {
    let mut cfg = make_tls_config(certificate, private_key)?;
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    TlsAcceptor::new(cfg)
}
pub(crate) fn make_tls_config(
    certificate: &Path,
    private_key: &Path,
) -> io::Result<rustls::ServerConfig> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    make_tls_with(certificate, private_key, provider)
}
pub(crate) fn make_quic_tls_config(
    certificate: &Path,
    private_key: &Path,
) -> io::Result<rustls::ServerConfig> {
    make_tls_with(
        certificate,
        private_key,
        rustls::crypto::aws_lc_rs::default_provider(),
    )
}
fn make_tls_with(
    certificate: &Path,
    private_key: &Path,
    provider: rustls::crypto::CryptoProvider,
) -> io::Result<rustls::ServerConfig> {
    let cert_bytes = pem_bytes(certificate)?;
    let key_bytes = pem_bytes(private_key)?;
    let certs =
        rustls_pemfile::certs(&mut Cursor::new(&cert_bytes[..])).collect::<io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(&key_bytes[..]))?
        .ok_or_else(|| invalid("missing Trojan TLS private key"))?;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid("cannot construct Trojan TLS configuration"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| invalid("invalid or mismatched Trojan TLS certificate and key"))?;
    Ok(tls)
}

impl Server {
    pub fn new(users: &mut crate::users::Builder<'_>, opts: &TrojanConfig) -> io::Result<Self> {
        if opts.listen.port() == 0 {
            return Err(invalid("Trojan requires a nonzero listen port"));
        }
        let fallback = crate::fallback::parse(&opts.fallback)?;
        let fallback_h2 = crate::fallback::parse(&opts.fallback_h2)?;
        let transport = opts
            .transport
            .as_ref()
            .map(crate::ws::InboundTransport::from_transport)
            .transpose()?;
        if transport.is_some() && (fallback.is_some() || fallback_h2.is_some()) {
            return Err(invalid("Trojan fallback cannot be combined with transport"));
        }
        let digest = users.build(
            format!("trojan@{}", opts.listen),
            &opts.users,
            [
                (&opts.password_env, opts.password.as_deref()),
                ("", None),
                ("", None),
            ],
            [true, false, false],
            |user| Ok(password_digest(user.password()?.as_bytes())),
            |v| &v[..],
        )?;
        let default_h2_alpn = ["h2".to_owned(), "http/1.1".to_owned()];
        let alpn = if opts.alpn.is_empty() && transport.as_ref().is_some_and(|t| t.is_h2()) {
            &default_h2_alpn[..]
        } else {
            &opts.alpn[..]
        };
        Ok(Self {
            tag: opts.tag.clone().unwrap_or_else(|| "trojan".to_owned()),
            tls: make_tls_alpn(&opts.certificate, &opts.private_key, alpn)?,
            digest,
            fallback,
            fallback_h2,
            fallback_pp: opts.fallback_proxy_protocol,
            transport,
        })
    }

    pub async fn serve(
        self: &Arc<Self>,
        socket: TcpStream,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        socket.set_nodelay(true)?;
        let peer = socket.peer_addr().ok();
        let local = socket.local_addr().ok();
        let hs = Duration::from_secs(conf.handshake_timeout_seconds);
        if let Some(fb) = &self.fallback {
            let mut lead = [0u8; 1];
            if timeout(hs, socket.peek(&mut lead)).await?? == 1 && lead[0] != 22 {
                mark(Stage::Fallback);
                return crate::fallback::forward_with(
                    socket,
                    fb,
                    &conf,
                    peer,
                    local,
                    self.fallback_pp,
                )
                .await;
            }
        }
        mark(Stage::Tls);
        let (tls_stream, is_h2_alpn) = timeout(hs, async {
            let tls_stream = self.tls.accept(socket).await?;
            let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            Ok::<_, io::Error>((tls_stream, is_h2))
        })
        .await??;
        let base: Stream = Box::new(tls_stream);
        match &self.transport {
            None => {
                self.serve_session(base, peer, local, is_h2_alpn, &conf, &rules)
                    .await
            }
            Some(crate::ws::InboundTransport::Single(ws)) => {
                mark(Stage::Transport);
                let s = timeout(hs, crate::ws::accept(base, ws)).await??;
                self.serve_session(s, peer, local, is_h2_alpn, &conf, &rules)
                    .await
            }
            Some(crate::ws::InboundTransport::Multi { tls, mode }) => {
                let s = if let Some(inner_tls) = tls {
                    Box::new(timeout(hs, inner_tls.accept(base)).await??)
                } else {
                    base
                };
                mark(Stage::Transport);
                crate::h2::serve_transport(
                    s,
                    mode.clone(),
                    Duration::from_secs(conf.handshake_timeout_seconds),
                    Duration::from_secs(conf.idle_timeout_seconds),
                    |inner| {
                        let me = self.clone();
                        let conf = conf.clone();
                        let rules = rules.clone();
                        async move {
                            crate::stats::TROJAN
                                .stream
                                .observe(
                                    Stage::Auth,
                                    me.serve_session(inner, peer, local, is_h2_alpn, &conf, &rules),
                                )
                                .await
                        }
                    },
                )
                .await
            }
        }
    }

    async fn serve_session(
        &self,
        mut stream: Stream,
        peer: Option<std::net::SocketAddr>,
        local: Option<std::net::SocketAddr>,
        is_h2_alpn: bool,
        conf: &Arc<Config>,
        rules: &Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        let hs = Duration::from_secs(conf.handshake_timeout_seconds);
        mark(Stage::Auth);
        let fb_target = if is_h2_alpn {
            self.fallback_h2.as_ref().or(self.fallback.as_ref())
        } else {
            self.fallback.as_ref()
        };
        let (command, lease) = if let Some(fb) = fb_target {
            let mut captured = Vec::new();
            let req = timeout(
                hs,
                read_request_capturing(&mut stream, &self.digest, &mut captured),
            )
            .await;
            match req.map_err(io::Error::from).and_then(|v| v) {
                Ok(res) => res,
                Err(e) => {
                    if !captured.is_empty() {
                        mark(Stage::Fallback);
                        return crate::fallback::forward_with(
                            Prefixed::new(stream, captured),
                            fb,
                            conf,
                            peer,
                            local,
                            self.fallback_pp,
                        )
                        .await;
                    }
                    return Err(e);
                }
            }
        } else {
            timeout(hs, read_request(&mut stream, &self.digest)).await??
        };
        let mut target = match command {
            Command::Connect(target) => target,
            Command::Associate => {
                mark(Stage::Udp);
                return crate::trojan_udp::relay(stream, conf, rules, &lease.0, Some(&self.tag))
                    .await;
            }
        };
        if crate::mux::is_mux_target(&target.host) {
            mark(Stage::Mux);
            return crate::mux::serve(
                &crate::stats::TROJAN.mux_stream,
                stream,
                conf.clone(),
                rules.clone(),
                lease.0.clone(),
                self.tag.clone(),
            )
            .await;
        }
        let (stream, sniffed) = if conf.sniff {
            let (s, extra) =
                crate::sniff::sniff_stream(&mut stream, &[], Duration::from_millis(120)).await;
            let wrapped: Stream = if extra.is_empty() {
                stream
            } else {
                Box::new(Prefixed::new(stream, extra))
            };
            (wrapped, s)
        } else {
            (stream, crate::sniff::Sniffed::default())
        };
        if target.host.parse::<std::net::IpAddr>().is_ok() {
            if let Some(domain) = sniffed.domain {
                target.host = domain;
            }
        }
        let ctx = RouteContext {
            port: target.port,
            network: Some(NetKind::Tcp),
            inbound: Some(&self.tag),
            user: Some(lease.0.name()),
            protocol: sniffed.protocol,
        };
        mark(Stage::Dial);
        let connection = timeout(
            Duration::from_secs(conf.connect_timeout_seconds),
            outbound::connect_for(&target, conf, rules, &ctx),
        )
        .await?
        .map_err(crate::outbound::dial_error)?;
        mark(Stage::Relay);
        crate::transfer_sized(
            stream,
            lease.0.meter(connection.stream),
            Duration::from_secs(conf.idle_timeout_seconds),
            conf.relay_buffer_bytes,
        )
        .await
    }
}

enum Command {
    Connect(Target),
    Associate,
}

async fn read_request_capturing<R: AsyncRead + Unpin>(
    stream: &mut R,
    digest: &crate::users::List<Zeroizing<[u8; 56]>>,
    captured: &mut Vec<u8>,
) -> io::Result<(Command, crate::users::Lease)> {
    let mut proof = Zeroizing::new([0u8; 56]);
    let mut read = 0;
    while read < 56 {
        let n = stream.read(&mut proof[read..]).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        captured.extend_from_slice(&proof[read..read + n]);
        read += n;
        // Short non-Trojan requests like "GET / HTTP/1.1\r\n" end early with CRLF.
        if captured.windows(2).any(|w| w == b"\r\n") && read < 56 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let lease = crate::users::authenticate(digest, &proof[..])?;
    let mut header = [0; 4];
    let mut hread = 0;
    while hread < 4 {
        let n = stream.read(&mut header[hread..]).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        captured.extend_from_slice(&header[hread..hread + n]);
        hread += n;
    }
    if header[..2] != *b"\r\n" || !matches!(header[2], 1 | 3) {
        return Err(invalid("unsupported Trojan request"));
    }
    let mut pre_target = crate::fallback::Prefixed::new(
        RecordingReader {
            inner: stream,
            log: captured,
        },
        Vec::new(),
    );
    let target = inbound::read_target(&mut pre_target, header[3], header[2] == 3).await?;
    let mut delimiter = [0; 2];
    pre_target.read_exact(&mut delimiter).await?;
    if delimiter != *b"\r\n" {
        return Err(invalid("invalid Trojan request delimiter"));
    }
    Ok((
        if header[2] == 1 {
            Command::Connect(target)
        } else {
            Command::Associate
        },
        lease,
    ))
}

struct RecordingReader<'a, R> {
    inner: &'a mut R,
    log: &'a mut Vec<u8>,
}

impl<R: AsyncRead + Unpin> AsyncRead for RecordingReader<'_, R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &res {
            let added = &buf.filled()[before..];
            self.log.extend_from_slice(added);
        }
        res
    }
}

async fn read_request<R: AsyncRead + Unpin>(
    stream: &mut R,
    digest: &crate::users::List<Zeroizing<[u8; 56]>>,
) -> io::Result<(Command, crate::users::Lease)> {
    let mut proof = Zeroizing::new([0u8; 56]);
    stream.read_exact(&mut proof[..]).await?;
    let lease = crate::users::authenticate(digest, &proof[..])?;
    // Spec: password digest, CRLF, command, SOCKS-style address/port, CRLF.
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[..2] != *b"\r\n" || !matches!(header[2], 1 | 3) {
        return Err(invalid("unsupported Trojan request"));
    }
    let target = inbound::read_target(stream, header[3], header[2] == 3).await?;
    let mut delimiter = [0; 2];
    stream.read_exact(&mut delimiter).await?;
    if delimiter != *b"\r\n" {
        return Err(invalid("invalid Trojan request delimiter"));
    }
    Ok((
        if header[2] == 1 {
            Command::Connect(target)
        } else {
            Command::Associate
        },
        lease,
    ))
}

#[cfg(test)]
pub(crate) async fn fuzz_parse(data: &[u8]) {
    let list = crate::users::List::new();
    let mut cur = std::io::Cursor::new(data);
    let _ = read_request(&mut cur, &list).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn verifies_auth_and_preserves_payload() {
        assert_eq!(
            &password_digest(b"abc")[..],
            b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        let digest = password_digest(b"test authentication password");
        let mut frame = [
            digest.as_slice(),
            b"\r\n\x01\x01\x7f\x00\x00\x01\x01\xbb\r\n",
            b"early",
        ]
        .concat();
        let keys = vec![(digest.clone(), crate::users::Account::test())];
        let mut slice = frame.as_slice();
        let (Command::Connect(t), _) = read_request(&mut slice, &keys).await.unwrap() else {
            panic!("expected TCP command")
        };
        assert_eq!((t.host.as_str(), t.port), ("127.0.0.1", 443));
        assert_eq!(slice, b"early");
        frame[0] ^= 1;
        assert_eq!(
            read_request(&mut frame.as_slice(), &keys)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        frame[0] ^= 1;
        frame[58] = 3;
        assert!(matches!(
            read_request(&mut frame.as_slice(), &keys).await.unwrap(),
            (Command::Associate, _)
        ));
        let zero_header = [digest.as_slice(), b"\r\n\x03\x01\0\0\0\0\0\0\r\n"].concat();
        assert!(matches!(
            read_request(&mut zero_header.as_slice(), &keys)
                .await
                .unwrap(),
            (Command::Associate, _)
        ));
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group::*};
    use tokio_rustls::TlsConnector;

    #[tokio::test]
    async fn client_group_preference_p384_fallback_and_alpn() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::new(server).unwrap();
        for (groups, version) in [
            (vec![X25519, SECP384R1, SECP256R1], &rustls::version::TLS13),
            (vec![SECP256R1, SECP384R1], &rustls::version::TLS13),
            (vec![SECP384R1], &rustls::version::TLS13),
            (vec![SECP384R1, X25519], &rustls::version::TLS12),
        ] {
            let expected = groups[0].name();
            let mut provider = default_provider();
            provider.kx_groups = groups;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der.clone()).unwrap();
            let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            client.alpn_protocols = vec![b"h2".to_vec()];
            let connector = TlsConnector::from(Arc::new(client));
            let (a, b) = tokio::io::duplex(32768);
            let (server, _client) = tokio::try_join!(
                acceptor.accept(a),
                connector.connect("localhost".try_into().unwrap(), b)
            )
            .unwrap();
            let conn = server.get_ref().1;
            assert_eq!(
                conn.negotiated_key_exchange_group().unwrap().name(),
                expected
            );
            assert_eq!(conn.alpn_protocol(), Some(&b"h2"[..]));
        }
    }
}
