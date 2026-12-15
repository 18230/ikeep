//! Shared fallback stream prefix wrapper, transparent TCP forwarding with PROXY protocol, and TLS client helper.
use crate::{
    config::Config,
    inbound::{authority, Target},
};
use std::{
    fs::File,
    io::{self, BufReader},
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    rustls::{
        self,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
        DigitallySignedStruct, Error as RustlsError, SignatureScheme,
    },
    TlsConnector,
};

#[derive(Debug)]
struct InsecureVerifier;
impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

pub(crate) fn system_root_store() -> io::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let mut candidates = vec![
        "/etc/ssl/cert.pem".to_owned(),
        "/etc/ssl/certs/ca-certificates.crt".to_owned(),
        "/etc/pki/tls/certs/ca-bundle.crt".to_owned(),
        "/etc/ssl/ca-bundle.pem".to_owned(),
    ];
    if let Ok(custom) = std::env::var("SSL_CERT_FILE") {
        if !custom.is_empty() {
            candidates.insert(0, custom);
        }
    }
    for path in candidates {
        if let Ok(file) = File::open(Path::new(&path)) {
            let mut reader = BufReader::new(file);
            for cert in rustls_pemfile::certs(&mut reader).flatten() {
                let _ = roots.add(cert);
            }
            if !roots.is_empty() {
                break;
            }
        }
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no system CA certificates found for outbound TLS",
        ));
    }
    Ok(roots)
}

pub(crate) fn tls_connector(insecure: bool, alpn: &[&[u8]]) -> io::Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| io::Error::other("TLS protocol setup failed"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let roots = system_root_store()?;
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| io::Error::other("TLS protocol setup failed"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    }
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub struct Prefixed<S> {
    pub inner: S,
    pub prefix: Vec<u8>,
    pub offset: usize,
}

impl<S> Prefixed<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let n = (this.prefix.len() - this.offset).min(buf.remaining());
            buf.put_slice(&this.prefix[this.offset..this.offset + n]);
            this.offset += n;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub fn parse(opt: &Option<String>) -> io::Result<Option<Target>> {
    opt.as_deref().map(authority).transpose()
}

pub fn encode_proxy_protocol_v1(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    match (peer.ip().to_canonical(), local.ip().to_canonical()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => format!(
            "PROXY TCP4 {src} {dst} {} {}\r\n",
            peer.port(),
            local.port()
        )
        .into_bytes(),
        (src, dst) => {
            let src6 = match src {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let dst6 = match dst {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            format!(
                "PROXY TCP6 {src6} {dst6} {} {}\r\n",
                peer.port(),
                local.port()
            )
            .into_bytes()
        }
    }
}

pub fn encode_proxy_protocol_v2(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    const SIG: [u8; 12] = *b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&SIG);
    out.push(0x21); // v2 + PROXY command
    match (peer.ip().to_canonical(), local.ip().to_canonical()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
            out.extend_from_slice(&peer.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
        }
        (src, dst) => {
            let src6 = match src {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let dst6 = match dst {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&src6.octets());
            out.extend_from_slice(&dst6.octets());
            out.extend_from_slice(&peer.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
        }
    }
    out
}

pub(crate) async fn connect_upstream_with_pp(
    target: &Target,
    connect_timeout: Duration,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    proxy_protocol: u8,
) -> io::Result<TcpStream> {
    let mut upstream = timeout(connect_timeout, async {
        let addrs = tokio::net::lookup_host((target.host.as_str(), target.port)).await?;
        for addr in addrs.take(8) {
            if let Ok(s) = TcpStream::connect(addr).await {
                crate::congestion::apply_tcp(&s);
                s.set_nodelay(true)?;
                return Ok::<_, io::Error>(s);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "fallback target unreachable",
        ))
    })
    .await??;
    if proxy_protocol != 0 {
        if let Some(src) = peer {
            let dst = local
                .or_else(|| upstream.peer_addr().ok())
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], target.port)));
            let hdr = match proxy_protocol {
                1 => encode_proxy_protocol_v1(src, dst),
                2 => encode_proxy_protocol_v2(src, dst),
                _ => Vec::new(),
            };
            if !hdr.is_empty() {
                timeout(connect_timeout, upstream.write_all(&hdr))
                    .await?
                    .map_err(crate::endings::upstream)?;
            }
        }
    }
    Ok(upstream)
}

pub async fn forward_with<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    client: S,
    target: &Target,
    conf: &Config,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    proxy_protocol: u8,
) -> io::Result<()> {
    let dial = Duration::from_secs(conf.connect_timeout_seconds);
    let upstream = connect_upstream_with_pp(target, dial, peer, local, proxy_protocol).await?;
    crate::transfer_sized(
        client,
        Box::new(upstream),
        Duration::from_secs(conf.idle_timeout_seconds),
        conf.relay_buffer_bytes,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_proxy_protocol_v1_and_v2() {
        let src: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        let dst: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let v1 = encode_proxy_protocol_v1(src, dst);
        assert_eq!(v1, b"PROXY TCP4 203.0.113.5 127.0.0.1 54321 8080\r\n");

        let v2 = encode_proxy_protocol_v2(src, dst);
        assert_eq!(v2.len(), 16 + 12);
        assert_eq!(&v2[12..16], &[0x21, 0x11, 0x00, 12]);
        assert_eq!(&v2[16..20], &[203, 0, 113, 5]);
        assert_eq!(
            &v2[24..28],
            &54321u16
                .to_be_bytes()
                .into_iter()
                .chain(8080u16.to_be_bytes())
                .collect::<Vec<_>>()[..]
        );
    }
}
