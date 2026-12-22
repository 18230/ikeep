//! VLESS over REALITY TLS 1.3, with handshake fallback and xtls-rprx-vision.
use crate::{
    config::{Config, NetKind, RealityConfig, RouteContext, Rule},
    endings::Stage,
    fallback::Prefixed,
    inbound::{valid_host, Target},
    outbound::connect_for,
    xudp::Encoding,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::{HashSet, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::rustls;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MAX_HELLO: usize = 65536;
const MAX_UDP: usize = 65507;
const MAX_LAG: u64 = 120;
const MAX_REPLAY: usize = 32768;
pub(crate) fn trace(e: impl std::fmt::Display) {
    if std::env::var_os("IKEEP_REALITY_DIAGNOSTICS").is_some() {
        eprintln!("ikeep REALITY: {e}");
    }
}
fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn auth_error() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn env(name: &str) -> io::Result<Zeroizing<String>> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(bad("invalid REALITY credential environment name"));
    }
    std::env::var(name)
        .map(Zeroizing::new)
        .map_err(|_| bad("missing REALITY credential"))
}
fn short(s: &str) -> io::Result<[u8; 8]> {
    if s.len() > 16 || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("REALITY requires an even-length hex short ID"));
    }
    let mut bytes = [0u8; 8];
    for (i, v) in bytes.iter_mut().enumerate().take(s.len() / 2) {
        *v = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| bad("invalid REALITY short ID"))?;
    }
    Ok(bytes)
}
#[derive(Default)]
struct Replay {
    entries: HashSet<[u8; 32]>,
    expiry: VecDeque<(Instant, [u8; 32])>,
}
impl Replay {
    fn insert(&mut self, mark: [u8; 32], max_lag: u64) -> bool {
        let at = Instant::now();
        let ttl = Duration::from_secs(max_lag.saturating_mul(2).saturating_add(1));
        while self
            .expiry
            .front()
            .is_some_and(|(t, _)| at.duration_since(*t) >= ttl)
        {
            if let Some((_, old)) = self.expiry.pop_front() {
                self.entries.remove(&old);
            }
        }
        if self.entries.capacity() > 4096 && self.entries.len() * 4 < self.entries.capacity() {
            self.entries.shrink_to_fit();
            self.expiry.shrink_to_fit();
        }
        if self.entries.len() >= MAX_REPLAY || !self.entries.insert(mark) {
            crate::stats::TABLE_REALITY_REPLAY.store(self.entries.len(), Relaxed);
            return false;
        }
        self.expiry.push_back((at, mark));
        crate::stats::TABLE_REALITY_REPLAY.store(self.entries.len(), Relaxed);
        true
    }
}

#[derive(Clone)]
struct DestShape {
    suite: rustls::SupportedCipherSuite,
    kx_group: Option<rustls::NamedGroup>,
    cert: Vec<u8>,
    alpn: Option<Vec<u8>>,
    has_ccs: bool,
    hs_records: Vec<usize>,
    ticket_records: Vec<usize>,
}

#[derive(Default)]
struct LiveFlight {
    suite: Option<u16>,
    kx_group: Option<u16>,
    has_ccs: bool,
    hs_records: Vec<usize>,
}

pub struct Server {
    associations: crate::xudp::Associations,
    tag: String,
    names: Vec<String>,
    uid: crate::users::List<Credential>,
    x25519: StaticSecret,
    shorts: Vec<[u8; 8]>,
    max_lag: u64,
    fallback: Option<Target>,
    fallback_pp: u8,
    transport: Option<crate::ws::InboundTransport>,
    rcgen_key: rcgen::KeyPair,
    cert: Vec<u8>,
    public: Vec<u8>,
    ed25519_pkcs8: Zeroizing<Vec<u8>>,
    shape: Arc<tokio::sync::RwLock<Option<DestShape>>>,
    replay: Arc<Mutex<Replay>>,
}
enum AuthResult {
    Reality {
        socket: TcpStream,
        raw_ch: Vec<u8>,
        legacy_session_id: Vec<u8>,
        client_suites: Vec<u16>,
        client_shares: Vec<(u16, Vec<u8>)>,
        client_alpn: Vec<Vec<u8>>,
        cert_der: Vec<u8>,
        preferred_suite: Option<u16>,
        preferred_group: Option<u16>,
        preferred_alpn: Option<Vec<u8>>,
        has_ccs: bool,
        hs_record_lens: Vec<usize>,
        ticket_lens: Vec<usize>,
    },
    Fallback {
        client: Prefixed<TcpStream>,
        upstream: Option<TcpStream>,
    },
}
impl Server {
    pub fn new(users: &mut crate::users::Builder<'_>, conf: &RealityConfig) -> io::Result<Self> {
        if conf.listen.port() == 0 {
            return Err(bad("REALITY requires nonzero listen port"));
        }
        let mut names = Vec::new();
        for raw_name in std::iter::once(conf.server_name.as_str())
            .chain(conf.server_names.iter().map(String::as_str))
            .filter(|s| !s.is_empty())
        {
            let name = raw_name.to_ascii_lowercase();
            if !valid_host(&name) || name.parse::<std::net::IpAddr>().is_ok() {
                return Err(bad("REALITY server name must be DNS format"));
            }
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if names.is_empty() {
            return Err(bad("REALITY requires at least one server-name"));
        }
        let mut shorts = Vec::new();
        for raw_sid in conf
            .short_id
            .iter()
            .map(String::as_str)
            .chain(conf.short_ids.iter().map(String::as_str))
        {
            let sid = short(raw_sid)?;
            if !shorts.contains(&sid) {
                shorts.push(sid);
            }
        }
        if shorts.is_empty() {
            return Err(bad("REALITY requires short-id or short-ids"));
        }
        let max_lag = conf.max_time_difference_seconds.unwrap_or(MAX_LAG);
        if !(1..=3600).contains(&max_lag) {
            return Err(bad("REALITY max-time-difference-seconds out of range"));
        }
        let fallback = crate::fallback::parse(&conf.fallback)?;
        let uid = users.build(
            format!("reality@{}", conf.listen),
            &conf.users,
            [
                ("", None),
                (&conf.uuid_env, conf.uuid.as_deref()),
                ("", None),
            ],
            [false, true, false],
            |user| {
                let flow = user.flow.or(conf.flow);
                if flow == Some(Flow::Vision) && conf.transport.is_some() {
                    return Err(bad("xtls-rprx-vision requires direct TCP transport"));
                }
                Ok(Credential {
                    uuid: user.uuid()?,
                    flow,
                })
            },
            |v| &v.uuid[..],
        )?;
        let secret = match (
            !conf.private_key_env.is_empty(),
            conf.private_key.as_deref(),
        ) {
            (true, Some(_)) => {
                return Err(bad(
                    "choose either private-key-env or inline private-key, not both",
                ))
            }
            (false, Some(k)) => Zeroizing::new(k.to_owned()),
            (true, None) => env(&conf.private_key_env)?,
            (false, None) => return Err(bad("missing REALITY private key")),
        };
        if secret.len() != 43 {
            return Err(bad("REALITY private key must be base64url for 32 bytes"));
        }
        let mut storage = Zeroizing::new([0u8; 32]);
        let size = URL_SAFE_NO_PAD
            .decode_slice(secret.as_bytes(), &mut storage[..])
            .map_err(|_| bad("invalid REALITY private key"))?;
        if size != 32 || bool::from(storage[..].ct_eq(&[0; 32])) {
            return Err(bad("invalid REALITY private key bytes"));
        }
        let transport = conf
            .transport
            .as_ref()
            .map(crate::ws::InboundTransport::from_transport)
            .transpose()?;
        let x25519 = StaticSecret::from(*storage);
        let params = rcgen::CertificateParams::new(names.clone())
            .map_err(|_| bad("cannot configure REALITY certificate"))?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|_| bad("unable to generate REALITY signing key"))?;
        let cert = params
            .self_signed(&key)
            .map_err(|_| bad("unable to construct REALITY certificate"))?
            .der()
            .to_vec();
        let public = key.public_key_raw().to_vec();
        let signing = Zeroizing::new(key.serialize_der());
        ring::signature::Ed25519KeyPair::from_pkcs8(&signing)
            .map_err(|_| bad("REALITY Ed25519 signing key unavailable"))?;
        Ok(Self {
            associations: Default::default(),
            tag: conf.tag.clone().unwrap_or_else(|| "reality".to_owned()),
            names,
            uid,
            x25519,
            shorts,
            max_lag,
            fallback,
            fallback_pp: conf.fallback_proxy_protocol,
            transport,
            rcgen_key: key,
            cert,
            public,
            ed25519_pkcs8: signing,
            shape: Arc::new(tokio::sync::RwLock::new(None)),
            replay: Arc::new(Mutex::new(Replay::default())),
        })
    }

    pub async fn run_shape_refresher(self: Arc<Self>) -> io::Result<()> {
        let mut backoff_secs = 5u64;
        loop {
            if let Some(next_shape) = self.probe_once().await {
                *self.shape.write().await = Some(next_shape);
                backoff_secs = 5;
                tokio::time::sleep(Duration::from_secs(3 * 3600)).await;
            } else {
                // Skip infinite retries on plain loopback HTTP fallback test fixtures without port 443.
                let is_local_non443 = self.fallback.as_ref().is_some_and(|fb| {
                    (fb.host == "localhost"
                        || fb
                            .host
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback()))
                        && fb.port != 443
                });
                if is_local_non443 {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    continue;
                }
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 3).min(300);
            }
        }
    }

    async fn probe_once(&self) -> Option<DestShape> {
        let target = if let Some(fb) = &self.fallback {
            (fb.host.clone(), fb.port)
        } else {
            (self.names[0].clone(), 443)
        };
        let is_local = target.0 == "localhost"
            || target
                .0
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if is_local && target.1 != 443 && self.fallback.is_some() {
            return None;
        }
        self.probe_target(&target.0, target.1).await
    }

    async fn probe_target(&self, probe_host: &str, probe_port: u16) -> Option<DestShape> {
        let target = (probe_host.to_owned(), probe_port);
        // Build Chrome TLS 1.3-aligned probe provider (X25519MLKEM768 + X25519 + SECP256R1).
        let mut probe_provider = rustls::crypto::aws_lc_rs::default_provider();
        probe_provider.cipher_suites.retain(|s| {
            matches!(
                s.suite(),
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                    | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )
        });
        probe_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        ];
        #[derive(Debug)]
        struct TicketCounterStore(Arc<std::sync::atomic::AtomicUsize>);
        impl rustls::client::ClientSessionStore for TicketCounterStore {
            fn set_kx_hint(
                &self,
                _: rustls::pki_types::ServerName<'static>,
                _: rustls::NamedGroup,
            ) {
            }
            fn kx_hint(&self, _: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
                None
            }
            fn set_tls12_session(
                &self,
                _: rustls::pki_types::ServerName<'static>,
                _: rustls::client::Tls12ClientSessionValue,
            ) {
            }
            fn tls12_session(
                &self,
                _: &rustls::pki_types::ServerName<'_>,
            ) -> Option<rustls::client::Tls12ClientSessionValue> {
                None
            }
            fn remove_tls12_session(&self, _: &rustls::pki_types::ServerName<'static>) {}
            fn insert_tls13_ticket(
                &self,
                _: rustls::pki_types::ServerName<'static>,
                _: rustls::client::Tls13ClientSessionValue,
            ) {
                self.0.fetch_add(1, Relaxed);
            }
            fn take_tls13_ticket(
                &self,
                _: &rustls::pki_types::ServerName<'_>,
            ) -> Option<rustls::client::Tls13ClientSessionValue> {
                None
            }
        }
        #[derive(Debug)]
        struct ProbeNoVerify;
        impl rustls::client::danger::ServerCertVerifier for ProbeNoVerify {
            fn verify_server_cert(
                &self,
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &[rustls::pki_types::CertificateDer<'_>],
                _: &rustls::pki_types::ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![
                    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                    rustls::SignatureScheme::RSA_PSS_SHA256,
                    rustls::SignatureScheme::RSA_PKCS1_SHA256,
                    rustls::SignatureScheme::ED25519,
                ]
            }
        }
        let ticket_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(probe_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ProbeNoVerify))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        client_cfg.resumption =
            rustls::client::Resumption::store(Arc::new(TicketCounterStore(ticket_counter.clone())));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let sni = rustls::pki_types::ServerName::try_from(self.names[0].clone()).ok()?;

        let app_records = Arc::new(Mutex::new(Vec::<usize>::new()));
        let rec_clone = app_records.clone();
        let ticket_records = Arc::new(Mutex::new(Vec::<usize>::new()));
        let ticket_rec_clone = ticket_records.clone();
        let has_ccs = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let has_ccs_clone = has_ccs.clone();
        let hs_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hs_done_clone = hs_done.clone();

        struct RecordSpyStream {
            inner: TcpStream,
            records: Arc<Mutex<Vec<usize>>>,
            ticket_records: Arc<Mutex<Vec<usize>>>,
            has_ccs: Arc<std::sync::atomic::AtomicBool>,
            hs_done: Arc<std::sync::atomic::AtomicBool>,
            hdr: [u8; 5],
            hdr_pos: usize,
            rem: usize,
            cur_type: u8,
            cur_len: usize,
        }
        impl tokio::io::AsyncRead for RecordSpyStream {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let this = &mut *self;
                let before = buf.filled().len();
                let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
                if let std::task::Poll::Ready(Ok(())) = &res {
                    let newly_read = &buf.filled()[before..];
                    let mut i = 0;
                    while i < newly_read.len() {
                        if this.rem > 0 {
                            let take = (newly_read.len() - i).min(this.rem);
                            this.rem -= take;
                            i += take;
                            if this.rem == 0 && this.cur_type == 0x17 {
                                let target = if !this.hs_done.load(Relaxed) {
                                    &this.records
                                } else {
                                    &this.ticket_records
                                };
                                if let Ok(mut g) = target.lock() {
                                    if g.len() < 32 {
                                        g.push(this.cur_len);
                                    }
                                }
                            }
                        } else {
                            let take = (5 - this.hdr_pos).min(newly_read.len() - i);
                            this.hdr[this.hdr_pos..this.hdr_pos + take]
                                .copy_from_slice(&newly_read[i..i + take]);
                            this.hdr_pos += take;
                            i += take;
                            if this.hdr_pos == 5 {
                                this.cur_type = this.hdr[0];
                                this.cur_len =
                                    u16::from_be_bytes([this.hdr[3], this.hdr[4]]) as usize;
                                this.rem = this.cur_len;
                                this.hdr_pos = 0;
                                if this.cur_type == 0x14 {
                                    this.has_ccs.store(true, Relaxed);
                                }
                                if this.rem == 0 && this.cur_type == 0x17 {
                                    let target = if !this.hs_done.load(Relaxed) {
                                        &this.records
                                    } else {
                                        &this.ticket_records
                                    };
                                    if let Ok(mut g) = target.lock() {
                                        if g.len() < 32 {
                                            g.push(0);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                res
            }
        }
        impl tokio::io::AsyncWrite for RecordSpyStream {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<io::Result<usize>> {
                std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let mut stream = timeout(Duration::from_millis(1200), async {
            let addrs = tokio::net::lookup_host((target.0.as_str(), target.1)).await?;
            for addr in addrs.take(4) {
                if let Ok(tcp) = TcpStream::connect(addr).await {
                    let spy = RecordSpyStream {
                        inner: tcp,
                        records: rec_clone.clone(),
                        ticket_records: ticket_rec_clone.clone(),
                        has_ccs: has_ccs_clone.clone(),
                        hs_done: hs_done_clone.clone(),
                        hdr: [0u8; 5],
                        hdr_pos: 0,
                        rem: 0,
                        cur_type: 0,
                        cur_len: 0,
                    };
                    if let Ok(tls) = connector.connect(sni.clone(), spy).await {
                        return Ok::<_, io::Error>(tls);
                    }
                }
            }
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        })
        .await
        .ok()?
        .ok()?;
        hs_done.store(true, Relaxed);

        // Drain post-handshake NewSessionTicket messages for up to 200ms so we capture exact ticket count and lengths.
        let mut drain_buf = [0u8; 64];
        let _ = timeout(Duration::from_millis(200), stream.read(&mut drain_buf)).await;
        let tickets = ticket_counter.load(Relaxed).min(4);
        let mut ticket_rec_lens = ticket_records.lock().map(|g| g.clone()).unwrap_or_default();
        if ticket_rec_lens.len() < tickets {
            ticket_rec_lens.resize(tickets, 98);
        } else {
            ticket_rec_lens.truncate(tickets);
        }

        let (_, conn) = stream.get_ref();
        let suite = conn.negotiated_cipher_suite()?;
        let kx_group = conn.negotiated_key_exchange_group().map(|g| g.name());
        let alpn = conn.alpn_protocol().map(|a| a.to_vec());
        let target_cert_len: usize = conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.as_ref().len()).sum())
            .unwrap_or(0);
        let rec_lens = app_records.lock().map(|g| g.clone()).unwrap_or_default();
        let target_app_total: usize = rec_lens.iter().sum();

        let target_total = target_app_total.max(target_cert_len);
        let cert = if target_total > self.cert.len() + 64 {
            let pad = (target_total - self.cert.len() - 48).min(6144);
            let mut params = rcgen::CertificateParams::new(self.names.clone()).ok()?;
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 55555, 1],
                    vec![0u8; pad],
                ));
            params
                .self_signed(&self.rcgen_key)
                .ok()
                .map(|c| c.der().to_vec())
                .unwrap_or_else(|| self.cert.clone())
        } else {
            self.cert.clone()
        };

        Some(DestShape {
            suite,
            kx_group,
            cert,
            alpn,
            has_ccs: has_ccs.load(Relaxed),
            hs_records: rec_lens,
            ticket_records: ticket_rec_lens,
        })
    }
    async fn authorize(
        &self,
        mut socket: TcpStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        dial_timeout: Duration,
    ) -> io::Result<AuthResult> {
        let mut dial_task = self.fallback.clone().map(|target| {
            let pp = self.fallback_pp;
            tokio::spawn(async move {
                crate::fallback::connect_upstream_with_pp(&target, dial_timeout, peer, local, pp)
                    .await
            })
        });

        let mut wire = Vec::new();
        let mut raw = match hello_bytes(&mut socket, &mut wire).await {
            Ok(value) => value,
            Err(error) => {
                if self.fallback.is_some() && !wire.is_empty() {
                    trace("non-ClientHello traffic routed to REALITY fallback");
                    let upstream = resolve_fallback_dial(dial_task.take()).await;
                    return Ok(AuthResult::Fallback {
                        client: Prefixed::new(socket, wire),
                        upstream,
                    });
                }
                return Err(error);
            }
        };
        let raw_ch = raw.clone();
        let parsed = match parse_hello(&raw) {
            Ok(value) => value,
            Err(error) => {
                if self.fallback.is_some() {
                    let upstream = resolve_fallback_dial(dial_task.take()).await;
                    return Ok(AuthResult::Fallback {
                        client: Prefixed::new(socket, wire),
                        upstream,
                    });
                }
                return Err(error);
            }
        };
        trace(format_args!(
            "ClientHello parsed with {} suitable key shares",
            parsed.shares.len()
        ));
        if !self
            .names
            .iter()
            .any(|name| parsed.name.eq_ignore_ascii_case(name))
        {
            if self.fallback.is_some() {
                trace("ClientHello SNI mismatch routed to REALITY fallback");
                let upstream = resolve_fallback_dial(dial_task.take()).await;
                return Ok(AuthResult::Fallback {
                    client: Prefixed::new(socket, wire),
                    upstream,
                });
            }
            return Err(auth_error());
        }
        let session = Zeroizing::new(<[u8; 32]>::try_from(&raw[39..71]).map_err(|_| auth_error())?);
        raw[39..71].fill(0);
        for share in &parsed.shares {
            let shared = self.x25519.diffie_hellman(&PublicKey::from(*share));
            if bool::from(shared.as_bytes().ct_eq(&[0; 32])) {
                continue;
            }
            let prk =
                hkdf::Salt::new(hkdf::HKDF_SHA256, &parsed.random[..20]).extract(shared.as_bytes());
            let info = [b"REALITY".as_slice()];
            let key_material = prk
                .expand(&info, hkdf::HKDF_SHA256)
                .map_err(|_| auth_error())?;
            let mut key = Zeroizing::new([0u8; 32]);
            key_material.fill(&mut key[..]).map_err(|_| auth_error())?;
            let aead =
                LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &*key).map_err(|_| auth_error())?);
            let mut nonce = [0; 12];
            nonce.copy_from_slice(&parsed.random[20..]);
            let mut plain = Zeroizing::new(*session);
            let Ok(payload) = aead.open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&raw),
                &mut plain[..],
            ) else {
                continue;
            };
            trace("ClientHello authenticated under X25519");
            if payload.len() != 16
                || payload[3] != 0
                || !self
                    .shorts
                    .iter()
                    .any(|s| bool::from(payload[8..].ct_eq(s)))
            {
                trace("REALITY short ID or proof shape denied");
                continue;
            }
            let stamp = u64::from(u32::from_be_bytes(
                payload[4..8].try_into().map_err(|_| auth_error())?,
            ));
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| auth_error())?
                .as_secs();
            if stamp.abs_diff(now) > self.max_lag {
                trace("REALITY proof timestamp denied");
                continue;
            }
            if !self
                .replay
                .lock()
                .map_err(|_| auth_error())?
                .insert(parsed.random, self.max_lag)
            {
                if self.fallback.is_some() {
                    let upstream = resolve_fallback_dial(dial_task.take()).await;
                    return Ok(AuthResult::Fallback {
                        client: Prefixed::new(socket, wire),
                        upstream,
                    });
                }
                return Err(auth_error());
            }

            // Per-connection live MirrorConn: forward real incoming ClientHello to target and capture live ServerHello + record lengths.
            let live = if let Some(handle) = dial_task.take() {
                if let Ok(Ok(Ok(upstream))) = timeout(Duration::from_millis(450), handle).await {
                    probe_live_server_flight(upstream, &wire).await
                } else {
                    None
                }
            } else {
                None
            };

            let shape = self.shape.try_read().ok().and_then(|g| g.clone());
            let hs_record_lens = live
                .as_ref()
                .filter(|l| !l.hs_records.is_empty())
                .map(|l| l.hs_records.clone())
                .or_else(|| {
                    shape
                        .as_ref()
                        .filter(|s| !s.hs_records.is_empty())
                        .map(|s| s.hs_records.clone())
                })
                .unwrap_or_default();
            let preferred_suite = live
                .as_ref()
                .and_then(|l| l.suite)
                .or_else(|| shape.as_ref().map(|s| u16::from(s.suite.suite())));
            let preferred_group = live
                .as_ref()
                .and_then(|l| l.kx_group)
                .or_else(|| shape.as_ref().and_then(|s| s.kx_group.map(u16::from)));
            let has_ccs = live
                .as_ref()
                .map_or_else(|| shape.as_ref().is_none_or(|s| s.has_ccs), |l| l.has_ccs);
            let preferred_alpn = shape.as_ref().and_then(|s| s.alpn.clone());
            let ticket_lens = shape
                .as_ref()
                .map(|s| s.ticket_records.clone())
                .unwrap_or_default();

            let base_cert = if !hs_record_lens.is_empty() {
                &self.cert
            } else {
                shape.as_ref().map_or(&self.cert, |s| &s.cert)
            };
            let cert_der = self.sign_reality_cert(&*key, base_cert)?;

            trace("REALITY certificate proof built");
            return Ok(AuthResult::Reality {
                socket,
                raw_ch,
                legacy_session_id: session.to_vec(),
                client_suites: parsed.suites,
                client_shares: parsed.raw_shares,
                client_alpn: parsed.alpn,
                cert_der,
                preferred_suite,
                preferred_group,
                preferred_alpn,
                has_ccs,
                hs_record_lens,
                ticket_lens,
            });
        }
        if self.fallback.is_some() {
            trace("ClientHello authentication mismatch routed to REALITY fallback");
            let upstream = resolve_fallback_dial(dial_task.take()).await;
            return Ok(AuthResult::Fallback {
                client: Prefixed::new(socket, wire),
                upstream,
            });
        }
        Err(auth_error())
    }

    fn sign_reality_cert(&self, key: &[u8], base_cert: &[u8]) -> io::Result<Vec<u8>> {
        let sign = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, key), &self.public);
        let mut cert = base_cert.to_vec();
        let i = cert
            .len()
            .checked_sub(64)
            .ok_or_else(|| bad("REALITY certificate signature missing"))?;
        if i < 3 || cert[i - 3..i] != [0x03, 0x41, 0x00] {
            return Err(bad("unexpected REALITY certificate signature format"));
        }
        cert[i..].copy_from_slice(sign.as_ref());
        Ok(cert)
    }

    pub async fn serve(
        self: &Arc<Self>,
        socket: TcpStream,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        let mut stage = Stage::Setup;
        let result = self.serve_inner(socket, conf, rules, &mut stage).await;
        crate::stats::REALITY.connection.record(stage, &result);
        result
    }

    async fn serve_inner(
        self: &Arc<Self>,
        socket: TcpStream,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
        stage: &mut Stage,
    ) -> io::Result<()> {
        socket.set_nodelay(true)?;
        let peer = socket.peer_addr().ok();
        let local = socket.local_addr().ok();
        let h = Duration::from_secs(conf.handshake_timeout_seconds);
        let dial = Duration::from_secs(conf.connect_timeout_seconds);
        *stage = Stage::Hello;
        let auth = timeout(h, self.authorize(socket, peer, local, dial)).await??;
        let tls_stream = match auth {
            AuthResult::Fallback { client, upstream } => {
                *stage = Stage::Fallback;
                if let Some(up) = upstream {
                    return crate::transfer_sized(
                        client,
                        Box::new(up),
                        Duration::from_secs(conf.idle_timeout_seconds),
                        conf.relay_buffer_bytes,
                    )
                    .await;
                }
                let target = self
                    .fallback
                    .as_ref()
                    .ok_or_else(|| bad("missing fallback target"))?;
                return crate::fallback::forward_with(
                    client,
                    target,
                    &conf,
                    peer,
                    local,
                    self.fallback_pp,
                )
                .await;
            }
            AuthResult::Reality {
                socket,
                raw_ch,
                legacy_session_id,
                client_suites,
                client_shares,
                client_alpn,
                cert_der,
                preferred_suite,
                preferred_group,
                preferred_alpn,
                has_ccs,
                hs_record_lens,
                ticket_lens,
            } => {
                *stage = Stage::Tls;
                timeout(
                    h,
                    crate::reality_tls13::accept(
                        socket,
                        crate::reality_tls13::AcceptParams {
                            raw_client_hello: &raw_ch,
                            legacy_session_id: &legacy_session_id,
                            client_suites: &client_suites,
                            client_shares: &client_shares,
                            client_alpn: &client_alpn,
                            cert_der: &cert_der,
                            ed25519_pkcs8: &self.ed25519_pkcs8,
                            preferred_suite,
                            preferred_group,
                            preferred_alpn: preferred_alpn.as_deref(),
                            has_ccs,
                            hs_record_lens: &hs_record_lens,
                            ticket_lens: &ticket_lens,
                        },
                    ),
                )
                .await??
            }
        };
        trace("REALITY TLS handshake complete");
        *stage = Stage::Transport;
        match &self.transport {
            None => {
                self.serve_vless_direct(tls_stream, &conf, &rules, stage)
                    .await
            }
            Some(crate::ws::InboundTransport::Single(ws)) => {
                let inner = timeout(h, crate::ws::accept(Box::new(tls_stream), ws)).await??;
                self.serve_vless(inner, &conf, &rules, stage).await
            }
            Some(crate::ws::InboundTransport::Multi { mode, .. }) => {
                crate::h2::serve_transport(
                    Box::new(tls_stream),
                    mode.clone(),
                    Duration::from_secs(conf.handshake_timeout_seconds),
                    Duration::from_secs(conf.idle_timeout_seconds),
                    |inner| {
                        let me = self.clone();
                        let conf = conf.clone();
                        let rules = rules.clone();
                        async move {
                            let mut stream_stage = Stage::Request;
                            let result = me
                                .serve_vless(inner, &conf, &rules, &mut stream_stage)
                                .await;
                            crate::stats::REALITY.stream.record(stream_stage, &result);
                            result
                        }
                    },
                )
                .await
            }
        }
    }

    async fn serve_vless_direct(
        &self,
        mut stream: crate::reality_tls13::Tls13Stream<TcpStream>,
        conf: &Arc<Config>,
        rules: &Arc<Vec<Rule>>,
        stage: &mut Stage,
    ) -> io::Result<()> {
        let h = Duration::from_secs(conf.handshake_timeout_seconds);
        *stage = Stage::Request;
        let request = timeout(h, vless_request(&mut stream, &self.uid)).await??;
        trace("VLESS authenticated request parsed");
        if request.flow == Flow::Vision {
            let dial = Duration::from_secs(conf.connect_timeout_seconds);
            let idle = Duration::from_secs(conf.idle_timeout_seconds);
            let target = match &request.destination {
                Destination::Tcp(t) => t,
                Destination::Udp(_) => return Err(bad("invalid Vision UDP request")),
                Destination::Packets(encoding) => {
                    *stage = Stage::Reply;
                    packet_reply(&mut stream, dial).await?;
                    *stage = encoding.stage();
                    // Reuse Vision framing, with payload accounting only at the datagram layer.
                    let size = crate::tuning::buffer(0).min(16384);
                    let _budget = crate::tuning::reserve(size * 2)
                        .ok_or_else(|| io::Error::other("Vision packet budget exhausted"))?;
                    let (framed, packets) = tokio::io::duplex(size);
                    let framing = relay_vision(stream, Box::new(framed), &request.user_uuid, idle);
                    let relay = self.associations.relay(
                        packets,
                        *encoding,
                        conf,
                        rules,
                        &request.lease.0,
                        &self.tag,
                    );
                    return tokio::select! { r=Box::pin(framing)=>r, r=Box::pin(relay)=>r };
                }
            };
            let ctx = RouteContext {
                port: target.port,
                network: Some(NetKind::Tcp),
                inbound: Some(&self.tag),
                user: Some(request.lease.0.name()),
                protocol: None,
            };
            *stage = Stage::Dial;
            let out = timeout(dial, connect_for(target, conf, rules, &ctx))
                .await?
                .map_err(crate::outbound::dial_error)?;
            *stage = Stage::Reply;
            timeout(dial, async {
                stream.write_all(&[0, 0]).await?;
                stream.flush().await
            })
            .await??;
            let metered = request.lease.0.meter(out.stream);
            *stage = Stage::Vision;
            return relay_vision(stream, metered, &request.user_uuid, idle).await;
        }
        self.dispatch_vless_request(stream, request, conf, rules, stage)
            .await
    }

    async fn serve_vless<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut stream: S,
        conf: &Arc<Config>,
        rules: &Arc<Vec<Rule>>,
        stage: &mut Stage,
    ) -> io::Result<()> {
        let h = Duration::from_secs(conf.handshake_timeout_seconds);
        *stage = Stage::Request;
        let request = timeout(h, vless_request(&mut stream, &self.uid)).await??;
        trace("VLESS authenticated request parsed");
        if request.flow == Flow::Vision {
            return Err(bad("xtls-rprx-vision requires direct TCP transport"));
        }
        self.dispatch_vless_request(stream, request, conf, rules, stage)
            .await
    }

    async fn dispatch_vless_request<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut stream: S,
        request: VlessRequest,
        conf: &Arc<Config>,
        rules: &Arc<Vec<Rule>>,
        stage: &mut Stage,
    ) -> io::Result<()> {
        let dial = Duration::from_secs(conf.connect_timeout_seconds);
        let idle = Duration::from_secs(conf.idle_timeout_seconds);
        let target = match &request.destination {
            Destination::Packets(encoding) => {
                *stage = Stage::Reply;
                packet_reply(&mut stream, dial).await?;
                *stage = encoding.stage();
                return Box::pin(self.associations.relay(
                    stream,
                    *encoding,
                    conf,
                    rules,
                    &request.lease.0,
                    &self.tag,
                ))
                .await;
            }
            Destination::Udp(target) => {
                let ctx = RouteContext {
                    port: target.port,
                    network: Some(NetKind::Udp),
                    inbound: Some(&self.tag),
                    user: Some(request.lease.0.name()),
                    protocol: None,
                };
                *stage = Stage::Dial;
                let udp = timeout(
                    dial,
                    crate::vmess::connect_udp_ctx(target, conf, rules, &ctx),
                )
                .await??;
                *stage = Stage::Reply;
                timeout(dial, async {
                    stream.write_all(&[0, 0]).await?;
                    stream.flush().await
                })
                .await??;
                *stage = Stage::Udp;
                return relay_udp(stream, udp, &request.lease.0, idle).await;
            }
            Destination::Tcp(target) => target,
        };
        if crate::mux::is_mux_target(&target.host) {
            *stage = Stage::Reply;
            timeout(dial, async {
                stream.write_all(&[0, 0]).await?;
                stream.flush().await
            })
            .await??;
            *stage = Stage::Mux;
            crate::mux::serve(
                &crate::stats::REALITY.mux_stream,
                Box::new(stream),
                conf.clone(),
                rules.clone(),
                request.lease.0.clone(),
                self.tag.clone(),
            )
            .await
        } else {
            let ctx = RouteContext {
                port: target.port,
                network: Some(NetKind::Tcp),
                inbound: Some(&self.tag),
                user: Some(request.lease.0.name()),
                protocol: None,
            };
            *stage = Stage::Dial;
            let out = timeout(dial, connect_for(target, conf, rules, &ctx))
                .await?
                .map_err(crate::outbound::dial_error)?;
            *stage = Stage::Reply;
            timeout(dial, async {
                stream.write_all(&[0, 0]).await?;
                stream.flush().await
            })
            .await??;
            let metered = request.lease.0.meter(out.stream);
            *stage = Stage::Relay;
            crate::transfer_sized(stream, metered, idle, conf.relay_buffer_bytes).await
        }
    }
}
async fn packet_reply(s: &mut (impl AsyncWrite + Unpin), dial: Duration) -> io::Result<()> {
    timeout(dial, async {
        s.write_all(&[0, 0]).await?;
        s.flush().await
    })
    .await?
}
async fn hello_bytes(socket: &mut TcpStream, wire: &mut Vec<u8>) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    loop {
        let mut record = [0; 5];
        let mut read = 0;
        while read < 5 {
            let n = socket.read(&mut record[read..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            wire.extend_from_slice(&record[read..read + n]);
            read += n;
        }
        if record[0] != 22 || record[1] != 3 {
            return Err(bad("expected a TLS handshake record"));
        }
        let size = u16::from_be_bytes([record[3], record[4]]) as usize;
        if size == 0 || size > 16384 || wire.len() + size > MAX_HELLO {
            return Err(bad("TLS ClientHello exceeds limit"));
        }
        let begin = wire.len();
        wire.resize(begin + size, 0);
        socket.read_exact(&mut wire[begin..]).await?;
        raw.extend_from_slice(&wire[begin..]);
        if raw.len() < 4 {
            continue;
        }
        if raw[0] != 1 {
            return Err(bad("expected TLS ClientHello"));
        }
        let n = 4 + usize::from(raw[1]) * 65536 + usize::from(raw[2]) * 256 + usize::from(raw[3]);
        if n > MAX_HELLO {
            return Err(bad("TLS ClientHello too long"));
        }
        if raw.len() >= n {
            raw.truncate(n);
            return Ok(raw);
        }
    }
}
fn take<'a>(cursor: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if cursor.len() < n {
        return Err(bad("truncated TLS ClientHello field"));
    }
    let (x, rest) = cursor.split_at(n);
    *cursor = rest;
    Ok(x)
}
fn uint(cursor: &mut &[u8]) -> io::Result<usize> {
    let n = take(cursor, 2)?;
    Ok(usize::from(u16::from_be_bytes([n[0], n[1]])))
}
pub(crate) struct Hello {
    random: [u8; 32],
    name: String,
    shares: Vec<[u8; 32]>,
    pub(crate) suites: Vec<u16>,
    pub(crate) raw_shares: Vec<(u16, Vec<u8>)>,
    pub(crate) alpn: Vec<Vec<u8>>,
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

async fn resolve_fallback_dial(
    handle: Option<tokio::task::JoinHandle<io::Result<TcpStream>>>,
) -> Option<TcpStream> {
    handle?.await.ok()?.ok()
}

async fn probe_live_server_flight(mut upstream: TcpStream, wire: &[u8]) -> Option<LiveFlight> {
    timeout(Duration::from_millis(400), upstream.write_all(wire))
        .await
        .ok()?
        .ok()?;
    let deadline = Instant::now() + Duration::from_millis(550);
    let mut hdr = [0u8; 5];
    timeout(Duration::from_millis(450), upstream.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    if hdr[0] != 0x16 || hdr[1] != 0x03 {
        return None;
    }
    let sh_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(40..=16_384).contains(&sh_len) {
        return None;
    }
    let mut sh_buf = vec![0u8; sh_len];
    timeout(Duration::from_millis(450), upstream.read_exact(&mut sh_buf))
        .await
        .ok()?
        .ok()?;
    if sh_buf[0] != 0x02 || bool::from(sh_buf[6..38].ct_eq(&HRR_RANDOM)) {
        return None;
    }
    let sid_len = usize::from(sh_buf[38]);
    let cs_off = 39 + sid_len;
    if cs_off + 5 > sh_buf.len() {
        return None;
    }
    let suite = u16::from_be_bytes([sh_buf[cs_off], sh_buf[cs_off + 1]]);
    let ext_len = u16::from_be_bytes([sh_buf[cs_off + 3], sh_buf[cs_off + 4]]) as usize;
    let ext_end = cs_off + 5 + ext_len;
    if ext_end > sh_buf.len() {
        return None;
    }
    let mut tls13 = false;
    let mut kx_group = None;
    let mut ext = &sh_buf[cs_off + 5..ext_end];
    while ext.len() >= 4 {
        let kind = u16::from_be_bytes([ext[0], ext[1]]);
        let len = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        if ext.len() < 4 + len {
            break;
        }
        let body = &ext[4..4 + len];
        if kind == 0x002b && len == 2 && body == [0x03, 0x04] {
            tls13 = true;
        } else if kind == 0x0033 && len >= 2 {
            kx_group = Some(u16::from_be_bytes([body[0], body[1]]));
        }
        ext = &ext[4 + len..];
    }
    if !tls13 {
        return None;
    }

    let mut flight = LiveFlight {
        suite: Some(suite),
        kx_group,
        has_ccs: false,
        hs_records: Vec::new(),
    };
    let mut hs_sum = 0usize;
    let mut drain = Vec::new();
    while flight.hs_records.len() < 32 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        let gap = if flight.hs_records.is_empty() || hs_sum < 320 {
            rem.min(Duration::from_millis(200))
        } else {
            rem.min(Duration::from_millis(25))
        };
        if !matches!(timeout(gap, upstream.read_exact(&mut hdr)).await, Ok(Ok(_))) {
            break;
        }
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if hdr[0] == 0x14 && rec_len <= 8 {
            drain.resize(rec_len, 0);
            if !matches!(
                timeout(rem, upstream.read_exact(&mut drain)).await,
                Ok(Ok(_))
            ) {
                break;
            }
            flight.has_ccs = true;
        } else if hdr[0] == 0x17 && rec_len <= 16_640 {
            drain.resize(rec_len, 0);
            if !matches!(
                timeout(rem, upstream.read_exact(&mut drain)).await,
                Ok(Ok(_))
            ) {
                break;
            }
            flight.hs_records.push(rec_len);
            hs_sum += rec_len;
        } else {
            break;
        }
    }
    Some(flight)
}

#[cfg(test)]
pub(crate) async fn fuzz_vless(data: &[u8]) {
    let _ = parse_hello(data);
    let _ = parse_flow_addons(data);
    let empty_list = crate::users::List::new();
    let mut cursor = std::io::Cursor::new(data);
    let _ = vless_request(&mut cursor, &empty_list).await;
}

pub(crate) fn parse_hello(raw: &[u8]) -> io::Result<Hello> {
    if raw.len() < 74 || raw[38] != 32 {
        return Err(bad("missing REALITY ClientHello authentication"));
    }
    let random = raw[6..38].try_into().map_err(|_| auth_error())?;
    let mut body = &raw[71..];
    let n = uint(&mut body)?;
    let mut cs_bytes = take(&mut body, n)?;
    let mut suites = Vec::with_capacity(16);
    while cs_bytes.len() >= 2 && suites.len() < 64 {
        let s = take(&mut cs_bytes, 2)?;
        suites.push(u16::from_be_bytes([s[0], s[1]]));
    }
    let n = usize::from(take(&mut body, 1)?[0]);
    take(&mut body, n)?;
    let n = uint(&mut body)?;
    let mut extensions = take(&mut body, n)?;
    if !body.is_empty() {
        return Err(bad("invalid TLS extension length"));
    }
    let mut name = None;
    let mut shares = Vec::with_capacity(2);
    let mut raw_shares = Vec::with_capacity(4);
    let mut alpn = Vec::new();
    while !extensions.is_empty() {
        let kind = uint(&mut extensions)?;
        let n = uint(&mut extensions)?;
        let mut part = take(&mut extensions, n)?;
        if kind == 0 {
            if name.is_some() {
                return Err(bad("duplicate TLS server name extension"));
            }
            let n = uint(&mut part)?;
            let mut sn = take(&mut part, n)?;
            while !sn.is_empty() {
                let kind = take(&mut sn, 1)?[0];
                let n = uint(&mut sn)?;
                let label = take(&mut sn, n)?;
                if kind == 0 {
                    if name.is_some() {
                        return Err(bad("duplicate TLS server name"));
                    }
                    name = Some(
                        std::str::from_utf8(label)
                            .map_err(|_| auth_error())?
                            .to_string(),
                    );
                }
            }
        } else if kind == 16 {
            let n = uint(&mut part)?;
            let mut list = take(&mut part, n)?;
            while !list.is_empty() && alpn.len() < 8 {
                let len = usize::from(take(&mut list, 1)?[0]);
                let proto = take(&mut list, len)?;
                if !proto.is_empty() {
                    alpn.push(proto.to_vec());
                }
            }
        } else if kind == 51 {
            let n = uint(&mut part)?;
            let mut entries = take(&mut part, n)?;
            while !entries.is_empty() {
                let group = uint(&mut entries)?;
                trace(format_args!("ClientHello key share group {group:#x}"));
                let n = uint(&mut entries)?;
                let share = take(&mut entries, n)?;
                if raw_shares.len() < 8 && share.len() <= 4096 {
                    raw_shares.push((group as u16, share.to_vec()));
                }
                if shares.len() < 4
                    && ((group == 0x1d && n == 32) || (group == 0x11ec && n == 1216))
                {
                    shares.push(share[n - 32..].try_into().map_err(|_| auth_error())?);
                }
            }
        }
    }
    if shares.is_empty() {
        return Err(bad("REALITY needs an X25519 key share"));
    }
    Ok(Hello {
        random,
        name: name.ok_or_else(auth_error)?,
        shares,
        suites,
        raw_shares,
        alpn,
    })
}
// Flow belongs to a listener credential, not the shared account counters.
struct Credential {
    uuid: Zeroizing<[u8; 16]>,
    flow: Option<Flow>,
}
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub(crate) enum Flow {
    #[serde(rename = "none", alias = "")]
    None,
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}
enum Destination {
    Tcp(Target),
    Udp(Target),
    Packets(Encoding),
}
struct VlessRequest {
    destination: Destination,
    flow: Flow,
    user_uuid: [u8; 16],
    lease: crate::users::Lease,
}
fn read_varint(cursor: &mut &[u8]) -> io::Result<u64> {
    let mut out = 0u64;
    for shift in (0..64).step_by(7) {
        let b = take(cursor, 1)?[0];
        out |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    Err(bad("VLESS addon varint overflow"))
}
fn parse_flow_addons(mut addons: &[u8]) -> io::Result<Flow> {
    let mut flow = Flow::None;
    while !addons.is_empty() {
        let tag = read_varint(&mut addons)?;
        let field = tag >> 3;
        let wire_type = tag & 7;
        match wire_type {
            0 => {
                read_varint(&mut addons)?;
            }
            2 => {
                let len = usize::try_from(read_varint(&mut addons)?)
                    .map_err(|_| bad("VLESS addon length overflow"))?;
                let data = take(&mut addons, len)?;
                if field == 1 {
                    let s = std::str::from_utf8(data).map_err(|_| bad("invalid VLESS flow"))?;
                    match s {
                        "" => {}
                        "xtls-rprx-vision" => flow = Flow::Vision,
                        _ => return Err(bad("unsupported VLESS flow")),
                    }
                }
            }
            _ => return Err(bad("unsupported VLESS addon wire type")),
        }
    }
    Ok(flow)
}
async fn vless_request<R: AsyncRead + Unpin>(
    r: &mut R,
    uid: &crate::users::List<Credential>,
) -> io::Result<VlessRequest> {
    let mut auth = Zeroizing::new([0; 17]);
    r.read_exact(&mut auth[..]).await?;
    let (credential, account) = uid
        .iter()
        .find(|(key, _)| bool::from(key.uuid[..].ct_eq(&auth[1..])))
        .ok_or_else(auth_error)?;
    if auth[0] != 0 {
        return Err(auth_error());
    }
    let user_uuid: [u8; 16] = auth[1..17].try_into().map_err(|_| auth_error())?;
    let addons_len = r.read_u8().await? as usize;
    let flow = if addons_len == 0 {
        Flow::None
    } else {
        let mut addons = vec![0u8; addons_len];
        r.read_exact(&mut addons).await?;
        parse_flow_addons(&addons)?
    };
    if credential.flow.is_some_and(|required| required != flow) {
        return Err(account.reject());
    }
    let lease = account.enter()?;
    let udp = match r.read_u8().await? {
        1 => false,
        2 => true,
        // Command 3 has no VLESS address. The first Mux.Cool frame follows immediately.
        3 => {
            return Ok(VlessRequest {
                destination: Destination::Packets(Encoding::Xudp),
                flow,
                user_uuid,
                lease,
            })
        }
        _ => return Err(bad("unsupported VLESS command")),
    };
    let port = r.read_u16().await?;
    if port == 0 {
        return Err(bad("invalid VLESS target port"));
    }
    let host = match r.read_u8().await? {
        1 => std::net::Ipv4Addr::from(r.read_u32().await?).to_string(),
        2 => {
            let n = r.read_u8().await? as usize;
            let mut bytes = [0; 255];
            r.read_exact(&mut bytes[..n]).await?;
            let host = std::str::from_utf8(&bytes[..n]).map_err(|_| auth_error())?;
            if !valid_host(host) {
                return Err(bad("invalid VLESS destination hostname"));
            }
            host.to_string()
        }
        3 => std::net::Ipv6Addr::from(r.read_u128().await?).to_string(),
        _ => return Err(bad("unsupported VLESS address type")),
    };
    let destination = if !udp {
        Destination::Tcp(Target { host, port })
    } else if host.eq_ignore_ascii_case("sp.packet-addr.v2fly.arpa") {
        Destination::Packets(Encoding::PacketAddr)
    } else if flow == Flow::Vision {
        return Err(bad("VLESS vision flow requires TCP or packet encoding"));
    } else {
        Destination::Udp(Target { host, port })
    };
    Ok(VlessRequest {
        destination,
        flow,
        user_uuid,
        lease,
    })
}
const VISION_CONTINUE: u8 = 0;
const VISION_END: u8 = 1;
const VISION_DIRECT: u8 = 2;

trait MaybeRawTcp {
    #[cfg(target_os = "linux")]
    fn raw_tcp(&self) -> Option<&TcpStream> {
        None
    }
}
impl MaybeRawTcp for tokio::net::tcp::ReadHalf<'_> {
    #[cfg(target_os = "linux")]
    fn raw_tcp(&self) -> Option<&TcpStream> {
        Some(self.as_ref())
    }
}
impl MaybeRawTcp for tokio::net::tcp::WriteHalf<'_> {
    #[cfg(target_os = "linux")]
    fn raw_tcp(&self) -> Option<&TcpStream> {
        Some(self.as_ref())
    }
}
impl MaybeRawTcp for tokio::io::ReadHalf<crate::outbound::Stream> {}
impl MaybeRawTcp for tokio::io::WriteHalf<crate::outbound::Stream> {}

async fn relay_vision(
    tls_stream: crate::reality_tls13::Tls13Stream<TcpStream>,
    #[allow(unused_mut)] mut upstream: crate::outbound::Stream,
    user_uuid: &[u8; 16],
    idle: Duration,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Some((tcp, traffic)) = crate::api::RawTraffic::borrow(&mut upstream) {
            let (ur, uw) = tcp.split();
            return tokio::select! {
                biased;
                _=traffic.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
                r=relay_vision_io(tls_stream,ur,uw,Some(&traffic),user_uuid,idle)=>r,
            };
        }
    }
    let (ur, uw) = tokio::io::split(upstream);
    relay_vision_io(tls_stream, ur, uw, None, user_uuid, idle).await
}

async fn relay_vision_io<UR, UW>(
    tls_stream: crate::reality_tls13::Tls13Stream<TcpStream>,
    mut ur: UR,
    mut uw: UW,
    account: Option<&crate::api::RawTraffic>,
    user_uuid: &[u8; 16],
    idle: Duration,
) -> io::Result<()>
where
    UR: AsyncRead + Unpin + MaybeRawTcp,
    UW: AsyncWrite + Unpin + MaybeRawTcp,
{
    let (mut cr, mut cw) = tls_stream.into_split_direct();
    let clock = Instant::now();
    let activity = AtomicU64::new(0);
    let mark = || {
        activity.fetch_max(clock.elapsed().as_millis() as u64, Relaxed);
    };
    let upload_direct = Arc::new(AtomicBool::new(false));
    let upload_direct_dl = upload_direct.clone();
    let up_account = account.as_ref();
    let dl_account = account.as_ref();

    let upload = async {
        let mut first = true;
        let mut direct = false;
        let mut buf = Vec::new();
        while !direct {
            if first {
                let mut lead = [0u8; 16];
                let n = cr
                    .read(&mut lead[..1])
                    .await
                    .map_err(crate::endings::client)?;
                if n == 0 {
                    return uw.shutdown().await.map_err(crate::endings::upstream);
                }
                cr.read_exact(&mut lead[1..])
                    .await
                    .map_err(crate::endings::client)?;
                if !bool::from(lead.ct_eq(user_uuid)) {
                    return Err(auth_error());
                }
                first = false;
            }
            let mut hdr = [0u8; 5];
            let n = cr
                .read(&mut hdr[..1])
                .await
                .map_err(crate::endings::client)?;
            if n == 0 {
                return uw.shutdown().await.map_err(crate::endings::upstream);
            }
            cr.read_exact(&mut hdr[1..])
                .await
                .map_err(crate::endings::client)?;
            let cmd = hdr[0];
            let content_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            let padding_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if content_len > 0 {
                buf.resize(content_len, 0);
                cr.read_exact(&mut buf)
                    .await
                    .map_err(crate::endings::client)?;
                if let Some(acc) = up_account {
                    acc.check()?;
                    acc.record(true, buf.len());
                }
                uw.write_all(&buf).await.map_err(crate::endings::upstream)?;
                mark();
            }
            if padding_len > 0 {
                buf.resize(padding_len, 0);
                cr.read_exact(&mut buf)
                    .await
                    .map_err(crate::endings::client)?;
            }
            match cmd {
                VISION_CONTINUE => {}
                VISION_END => direct = true,
                VISION_DIRECT => {
                    direct = true;
                    cr.enable_direct();
                    upload_direct.store(true, std::sync::atomic::Ordering::Release);
                }
                _ => return Err(bad("unknown VLESS vision command")),
            }
        }
        drop(buf);
        let mut raw = vec![0u8; 32 * 1024];
        loop {
            #[cfg(target_os = "linux")]
            if let (Some(c_tcp), Some(u_tcp)) = (cr.drained_tcp(), uw.raw_tcp()) {
                if let Ok(pipe) = crate::splice::Pipe::new() {
                    crate::splice::one_way_with_pipe(
                        pipe,
                        crate::endings::Side::Client,
                        c_tcp,
                        u_tcp,
                        |n| {
                            mark();
                            if let Some(acc) = up_account {
                                acc.check()?;
                                acc.record(true, n);
                            }
                            Ok(())
                        },
                    )
                    .await?;
                    return uw.shutdown().await.map_err(crate::endings::upstream);
                }
            }
            let n = cr.read(&mut raw).await.map_err(crate::endings::client)?;
            if n == 0 {
                break;
            }
            if let Some(acc) = up_account {
                acc.check()?;
                acc.record(true, n);
            }
            uw.write_all(&raw[..n])
                .await
                .map_err(crate::endings::upstream)?;
            mark();
        }
        uw.shutdown().await.map_err(crate::endings::upstream)
    };

    let download = async {
        let rng = SystemRandom::new();
        let mut first = true;
        let mut direct = false;
        let mut is_tls = None;
        let mut raw = vec![0u8; 32 * 1024];
        let mut wire = Vec::with_capacity(8192);
        loop {
            #[cfg(target_os = "linux")]
            if direct {
                if let (Some(u_tcp), Some(c_tcp)) = (ur.raw_tcp(), cw.drained_tcp()) {
                    if let Ok(pipe) = crate::splice::Pipe::new() {
                        crate::splice::one_way_with_pipe(
                            pipe,
                            crate::endings::Side::Upstream,
                            u_tcp,
                            c_tcp,
                            |n| {
                                mark();
                                if let Some(acc) = dl_account {
                                    acc.check()?;
                                    acc.record(false, n);
                                }
                                Ok(())
                            },
                        )
                        .await?;
                        return cw.shutdown().await.map_err(crate::endings::client);
                    }
                }
            }
            let max_read = if direct { raw.len() } else { 8192 - 21 };
            let n = ur
                .read(&mut raw[..max_read])
                .await
                .map_err(crate::endings::upstream)?;
            if n == 0 {
                break;
            }
            if let Some(acc) = dl_account {
                acc.check()?;
                acc.record(false, n);
            }
            if direct {
                cw.write_all(&raw[..n])
                    .await
                    .map_err(crate::endings::client)?;
                mark();
                continue;
            }
            if is_tls.is_none() {
                is_tls = Some(
                    n >= 3 && raw[0] == 0x16 && raw[1] == 0x03 && matches!(raw[2], 0x00..=0x04),
                );
            }
            let mut direct_raw_tls = false;
            let cmd = if is_tls == Some(false) {
                direct = true;
                VISION_END
            } else if upload_direct_dl.load(std::sync::atomic::Ordering::Acquire) {
                direct = true;
                direct_raw_tls = true;
                VISION_DIRECT
            } else {
                VISION_CONTINUE
            };
            let mut pad_byte = [0u8; 1];
            let _ = rng.fill(&mut pad_byte);
            let pad_len = if n < 900 {
                (900 - n).min(255)
            } else {
                usize::from(pad_byte[0] % 64)
            };
            wire.clear();
            if first {
                wire.extend_from_slice(user_uuid);
                first = false;
            }
            wire.push(cmd);
            wire.extend_from_slice(&(n as u16).to_be_bytes());
            wire.extend_from_slice(&(pad_len as u16).to_be_bytes());
            wire.extend_from_slice(&raw[..n]);
            let start = wire.len();
            wire.resize(start + pad_len, 0);
            if pad_len > 0 {
                let _ = rng.fill(&mut wire[start..]);
            }
            cw.write_all(&wire).await.map_err(crate::endings::client)?;
            cw.flush().await.map_err(crate::endings::client)?;
            if direct_raw_tls {
                cw.enable_direct();
                wire.clear();
                wire.shrink_to(0);
            }
            mark();
        }
        cw.shutdown().await.map_err(crate::endings::client)
    };

    let deadline = async {
        loop {
            let quiet = Duration::from_millis(
                (clock.elapsed().as_millis() as u64).saturating_sub(activity.load(Relaxed)),
            );
            if quiet >= idle {
                break;
            }
            sleep(idle - quiet).await;
        }
    };
    tokio::select! {
        r = async { tokio::try_join!(upload, download) } => r.map(|_| ()),
        _ = deadline => Err(crate::stats::idle_expiry()),
    }
}
async fn relay_udp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    udp: crate::outbound::OutboundUdp,
    account: &crate::users::Account,
    idle: Duration,
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let clock = Instant::now();
    let activity = AtomicU64::new(0);
    let mark = || {
        activity.fetch_max(clock.elapsed().as_millis() as u64, Relaxed);
    };
    let send = async {
        let mut data = Vec::new();
        loop {
            let mut l = [0; 2];
            if read
                .read(&mut l[..1])
                .await
                .map_err(crate::endings::client)?
                == 0
            {
                return Ok::<_, io::Error>(());
            }
            read.read_exact(&mut l[1..])
                .await
                .map_err(crate::endings::client)?;
            let n = u16::from_be_bytes(l) as usize;
            if n > MAX_UDP {
                return Err(bad("VLESS UDP input too large"));
            }
            data.resize(n, 0);
            read.read_exact(&mut data)
                .await
                .map_err(crate::endings::client)?;
            crate::stats::REALITY
                .send_connected_out(&udp, &data)
                .await?;
            account.upload(n);
            mark();
        }
    };
    let recv = async {
        let mut data = vec![0; MAX_UDP + 1];
        loop {
            let n = udp
                .recv(&mut data)
                .await
                .map_err(crate::endings::upstream)?;
            if n > MAX_UDP {
                crate::stats::inc(&crate::stats::REALITY.send);
                continue;
            }
            account.download(n);
            write
                .write_u16(n as u16)
                .await
                .map_err(crate::endings::client)?;
            write
                .write_all(&data[..n])
                .await
                .map_err(crate::endings::client)?;
            write.flush().await.map_err(crate::endings::client)?;
            mark();
        }
    };
    let deadline = async {
        loop {
            let quiet = Duration::from_millis(
                (clock.elapsed().as_millis() as u64).saturating_sub(activity.load(Relaxed)),
            );
            if quiet >= idle {
                break;
            }
            sleep(idle - quiet).await;
        }
    };
    tokio::select! {r=send=>r,r=recv=>r,_=deadline=>Err(crate::stats::idle_expiry())}
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    #[tokio::test]
    async fn vless_rejects_wrong_uuid_and_accepts_ipv6() {
        let mut h = vec![0];
        h.extend_from_slice(&[5; 16]);
        h.extend_from_slice(&[0, 1, 0, 80, 3]);
        h.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        assert!(vless_request(
            &mut h.as_slice(),
            &vec![(
                Credential {
                    uuid: Zeroizing::new([6; 16]),
                    flow: None
                },
                crate::users::Account::test()
            )]
        )
        .await
        .is_err());
        let req = vless_request(
            &mut h.as_slice(),
            &vec![(
                Credential {
                    uuid: Zeroizing::new([5; 16]),
                    flow: None,
                },
                crate::users::Account::test(),
            )],
        )
        .await
        .unwrap();
        assert!(matches!(req.destination, Destination::Tcp(ref t) if t.host=="::1" && t.port==80));
        assert!(req.flow == Flow::None);

        // Vision addon protobuf: field 1 (0x0a), len 16 (0x10), "xtls-rprx-vision"
        let mut hv = vec![0];
        hv.extend_from_slice(&[5; 16]);
        hv.push(18);
        hv.extend_from_slice(&[0x0a, 0x10]);
        hv.extend_from_slice(b"xtls-rprx-vision");
        hv.extend_from_slice(&[1, 0, 80, 1, 127, 0, 0, 1]);
        for (packet, required) in [(&h, Flow::Vision), (&hv, Flow::None)] {
            let keys = vec![(
                Credential {
                    uuid: Zeroizing::new([5; 16]),
                    flow: Some(required),
                },
                crate::users::Account::test(),
            )];
            assert!(vless_request(&mut packet.as_slice(), &keys).await.is_err());
            let usage = keys[0].1.snapshot();
            assert_eq!((usage.active, usage.total, usage.rejected), (0, 0, 1));
        }
        let vreq = vless_request(
            &mut hv.as_slice(),
            &vec![(
                Credential {
                    uuid: Zeroizing::new([5; 16]),
                    flow: None,
                },
                crate::users::Account::test(),
            )],
        )
        .await
        .unwrap();
        assert!(vreq.flow == Flow::Vision);
        assert!(
            matches!(vreq.destination, Destination::Tcp(ref t) if t.host=="127.0.0.1" && t.port==80)
        );
    }
    #[test]
    fn short_id_is_validated_and_padded() {
        assert_eq!(short("12a0").unwrap(), [0x12, 0xa0, 0, 0, 0, 0, 0, 0]);
        assert!(short("123").is_err());
        assert!(short("💥").is_err());
    }
    #[test]
    fn hello_parses_alpn_and_mirrors_preference() {
        let mut ext = Vec::new();
        // SNI extension (0): "example.com"
        ext.extend_from_slice(&0u16.to_be_bytes());
        let name = b"example.com";
        let sni_item_len = 1 + 2 + name.len();
        let sni_ext_len = 2 + sni_item_len;
        ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(sni_item_len as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        // ALPN extension (16): ["http/1.1", "h2"]
        ext.extend_from_slice(&16u16.to_be_bytes());
        let alpn_list_len = (1 + 8) + (1 + 2);
        ext.extend_from_slice(&((2 + alpn_list_len) as u16).to_be_bytes());
        ext.extend_from_slice(&(alpn_list_len as u16).to_be_bytes());
        ext.push(8);
        ext.extend_from_slice(b"http/1.1");
        ext.push(2);
        ext.extend_from_slice(b"h2");
        // KeyShare extension (51): x25519 (0x001d)
        ext.extend_from_slice(&51u16.to_be_bytes());
        let ks_entry_len = 2 + 2 + 32;
        ext.extend_from_slice(&((2 + ks_entry_len) as u16).to_be_bytes());
        ext.extend_from_slice(&(ks_entry_len as u16).to_be_bytes());
        ext.extend_from_slice(&0x001du16.to_be_bytes());
        ext.extend_from_slice(&32u16.to_be_bytes());
        ext.extend_from_slice(&[9u8; 32]);

        let mut raw = vec![1, 0, 0, 0, 3, 3];
        raw.extend_from_slice(&[7u8; 32]); // random (6..38)
        raw.push(32); // session id len = 32
        raw.extend_from_slice(&[8u8; 32]); // session id (39..71)
        raw.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        raw.extend_from_slice(&[0x13, 0x01]);
        raw.push(1); // compression len
        raw.push(0);
        raw.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        raw.extend_from_slice(&ext);

        let parsed = parse_hello(&raw).unwrap();
        assert_eq!(parsed.name, "example.com");
        assert_eq!(parsed.alpn, vec![b"http/1.1".to_vec(), b"h2".to_vec()]);
        assert_eq!(
            crate::reality_tls13::select_alpn(&parsed.alpn, None),
            Some(b"h2".as_slice())
        );
        assert_eq!(
            crate::reality_tls13::select_alpn(&[b"custom".to_vec()], None),
            Some(b"custom".as_slice())
        );
        assert!(crate::reality_tls13::select_alpn(&[], None).is_none());

        let mut replay = Replay::default();
        assert!(replay.insert([1u8; 32], 60));
        assert!(!replay.insert([1u8; 32], 60));
    }

    #[tokio::test]
    async fn relay_udp_supports_9k_payloads_above_4k() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; MAX_UDP];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.connect(echo_addr).await.unwrap();
        let (mut client_stream, srv_stream) = tokio::io::duplex(256 * 1024);
        let acc = crate::users::Account::test();
        let acc_c = acc.clone();
        let task = tokio::spawn(async move {
            relay_udp(
                srv_stream,
                crate::outbound::OutboundUdp::Direct(client_udp),
                &acc_c,
                Duration::from_secs(5),
            )
            .await
        });

        // Exercise fragmented TCP framing & loopback UDP up to OS datagram cap (9000B on macOS, 65507B on Linux).
        #[cfg(target_os = "linux")]
        let sizes: &[usize] = &[4096, 9000, 32768, MAX_UDP];
        #[cfg(not(target_os = "linux"))]
        let sizes: &[usize] = &[4096, 6144, 9000];
        for &size in sizes {
            let payload: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let frame = (size as u16).to_be_bytes();
            client_stream.write_all(&frame[..1]).await.unwrap();
            client_stream.write_all(&frame[1..]).await.unwrap();
            let mid = size / 2;
            client_stream.write_all(&payload[..mid]).await.unwrap();
            client_stream.write_all(&payload[mid..]).await.unwrap();
            let mut len_b = [0u8; 2];
            client_stream.read_exact(&mut len_b).await.unwrap();
            let got_len = u16::from_be_bytes(len_b) as usize;
            assert_eq!(got_len, size);
            let mut back = vec![0u8; got_len];
            client_stream.read_exact(&mut back).await.unwrap();
            assert_eq!(back, payload);
        }
        drop(client_stream);
        let _ = task.await;
    }

    #[tokio::test]
    async fn parser_fuzz_resistance() {
        let mut seed = 0x517c_c1b7_2722_0a95u64;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        let empty_list = crate::users::List::new();
        for iter in 0..1500usize {
            let len = (iter * 19) % 512;
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let _ = parse_hello(&buf);
            let mut cursor = std::io::Cursor::new(&buf);
            let _ = vless_request(&mut cursor, &empty_list).await;
        }
    }

    #[tokio::test]
    async fn probe_target_and_live_mirror_conn_exact_records() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let priv_bytes = [7u8; 32];
        let priv_secret = StaticSecret::from(priv_bytes);
        let server_pub = PublicKey::from(&priv_secret);

        // 1. Mock fallback listener that:
        //    - if incoming starts with TLS ClientHello (0x16), responds with exact ServerHello + CCS + 0x17 records [52, 380, 120, 62]
        //    - if incoming starts with HTTP ("GET "), replies HTTP 200 "pong"
        //    - tracks total accept count to prove single-dial fallback splice
        let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_accepts = Arc::new(AtomicU64::new(0));
        let fb_accepts_c = fb_accepts.clone();
        let target_lens = vec![52usize, 380, 120, 62];
        let target_lens_c = target_lens.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = fb_listener.accept().await else {
                    break;
                };
                fb_accepts_c.fetch_add(1, Relaxed);
                let lens = target_lens_c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    if n >= 3 && buf[0] == 0x16 && buf[1] == 0x03 {
                        // Minimal syntactically valid TLS 1.3 ServerHello (0x1301 + key_share 0x001d)
                        let mut sh = vec![0x03, 0x03];
                        sh.extend_from_slice(&[0xaa; 32]); // random
                        sh.push(32); // sid_len
                        sh.extend_from_slice(&buf[44..76]); // echo sid
                        sh.extend_from_slice(&[0x13, 0x01, 0x00]); // TLS_AES_128_GCM_SHA256 + comp=0
                        let mut ext = Vec::new();
                        ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // TLS 1.3
                        ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
                        ext.extend_from_slice(&[0x55; 32]);
                        sh.extend_from_slice(&(ext.len() as u16).to_be_bytes());
                        sh.extend_from_slice(&ext);

                        let mut out = vec![0x16, 0x03, 0x03];
                        let sh_msg_len = 4 + sh.len();
                        out.extend_from_slice(&(sh_msg_len as u16).to_be_bytes());
                        out.push(0x02);
                        out.push(0);
                        out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                        out.extend_from_slice(&sh);
                        // CCS
                        out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                        // Custom target encrypted 0x17 record sequence
                        for len in lens {
                            out.extend_from_slice(&[0x17, 0x03, 0x03]);
                            out.extend_from_slice(&(len as u16).to_be_bytes());
                            out.extend(std::iter::repeat_n(0x42u8, len));
                        }
                        let _ = s.write_all(&out).await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    } else if buf[..n].starts_with(b"GET ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                            .await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let cfg = RealityConfig {
            flow: None,
            tag: None,
            users: None,
            listen: "127.0.0.1:443".parse().unwrap(),
            uuid_env: String::new(),
            uuid: Some("11111111-2222-4333-8444-555555555555".into()),
            private_key_env: String::new(),
            private_key: Some(URL_SAFE_NO_PAD.encode(priv_bytes)),
            server_name: "localhost".into(),
            server_names: Vec::new(),
            short_id: Some("01020304".into()),
            short_ids: Vec::new(),
            max_time_difference_seconds: None,
            fallback: Some(format!("127.0.0.1:{}", fb_addr.port())),
            fallback_proxy_protocol: 0,
            allow_no_fallback: false,
            transport: None,
        };
        let old = crate::users::Registry::default();
        let mut ub = crate::users::Builder {
            old: &old,
            next: Default::default(),
        };
        let srv = Arc::new(Server::new(&mut ub, &cfg).unwrap());
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_c = srv.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = srv_listener.accept().await else {
                    break;
                };
                let sc = srv_c.clone();
                tokio::spawn(async move {
                    let conf = Arc::new(Config::default());
                    let rules = Arc::new(Vec::new());
                    let _ = sc.serve(s, conf, rules).await;
                });
            }
        });

        // 2. Test unauthenticated HTTP probe -> spliced once via single live fallback connection
        let mut http_client = TcpStream::connect(srv_addr).await.unwrap();
        http_client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut http_resp = [0u8; 64];
        let mut n = 0;
        while n < 42 {
            let r = http_client.read(&mut http_resp[n..]).await.unwrap();
            if r == 0 {
                break;
            }
            n += r;
        }
        assert!(std::str::from_utf8(&http_resp[..n])
            .unwrap()
            .ends_with("pong"));
        assert_eq!(fb_accepts.load(Relaxed), 1);

        // 3. Test authenticated REALITY ClientHello -> MirrorConn observes [52, 380, 120, 62] live and mirrors exact 0x17 lengths!
        let c_secret = StaticSecret::from([0x21u8; 32]);
        let c_pub = PublicKey::from(&c_secret);
        let shared = c_secret.diffie_hellman(&server_pub);
        let random = [0x33u8; 32];
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut proof_plain = [0u8; 16];
        proof_plain[4..8].copy_from_slice(&ts.to_be_bytes());
        proof_plain[8..12].copy_from_slice(&[1, 2, 3, 4]);

        let mut ext = Vec::new();
        // SNI "localhost"
        ext.extend_from_slice(&[0x00, 0x00, 0x00, 14, 0x00, 12, 0x00, 0x00, 9]);
        ext.extend_from_slice(b"localhost");
        // supported_versions TLS 1.3
        ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        // key_share X25519
        ext.extend_from_slice(&[0x00, 0x33, 0x00, 38, 0x00, 36, 0x00, 0x1d, 0x00, 0x20]);
        ext.extend_from_slice(c_pub.as_bytes());

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&random);
        ch_body.push(32);
        ch_body.extend_from_slice(&[0u8; 32]); // zeroed session_id for AAD
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        ch_body.extend_from_slice(&[0x01, 0x00]);
        ch_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&ext);

        let mut ch_raw = Vec::new();
        ch_raw.push(0x01);
        ch_raw.push(0);
        ch_raw.extend_from_slice(&(ch_body.len() as u16).to_be_bytes());
        ch_raw.extend_from_slice(&ch_body);

        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]).extract(shared.as_bytes());
        let reality_info = [b"REALITY".as_slice()];
        let okm = prk.expand(&reality_info, hkdf::HKDF_SHA256).unwrap();
        let mut aead_key = [0u8; 32];
        okm.fill(&mut aead_key).unwrap();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&random[20..]);
        let sealing = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &aead_key).unwrap());
        let mut sid = proof_plain.to_vec();
        sealing
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&ch_raw),
                &mut sid,
            )
            .unwrap();
        ch_raw[39..71].copy_from_slice(&sid);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(ch_raw.len() as u16).to_be_bytes());
        record.extend_from_slice(&ch_raw);

        let mut auth_client = TcpStream::connect(srv_addr).await.unwrap();
        auth_client.write_all(&record).await.unwrap();
        auth_client.flush().await.unwrap();

        // Parse ServerHello + optional CCS + exact 0x17 encrypted record lengths sent by REALITY server!
        let mut hdr = [0u8; 5];
        auth_client.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x16);
        let sh_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut sh_sink = vec![0u8; sh_len];
        auth_client.read_exact(&mut sh_sink).await.unwrap();

        let mut seen_ccs = false;
        let mut seen_hs_lens = Vec::new();
        for _ in 0..8 {
            auth_client.read_exact(&mut hdr).await.unwrap();
            let l = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut b = vec![0u8; l];
            auth_client.read_exact(&mut b).await.unwrap();
            if hdr[0] == 0x14 {
                seen_ccs = true;
            } else if hdr[0] == 0x17 {
                seen_hs_lens.push(l);
                if seen_hs_lens.len() == target_lens.len() {
                    break;
                }
            }
        }
        assert!(seen_ccs);
        assert_eq!(seen_hs_lens, target_lens);
        assert_eq!(fb_accepts.load(Relaxed), 2);
        drop(auth_client);

        // 4. End-to-end background probe_target against a live rustls TLS 1.3 loopback site sending 2 tickets + split cert
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream_listener.local_addr().unwrap();
        let mut up_params = rcgen::CertificateParams::new(["localhost".to_owned()]).unwrap();
        up_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55555, 2],
                vec![0xab; 2400],
            ));
        let up_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let up_cert = up_params.self_signed(&up_key).unwrap().der().to_vec();
        let up_sk = rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(up_key.serialize_der()),
            ))
            .unwrap();
        let up_ck = rustls::sign::CertifiedKey::new(
            vec![rustls::pki_types::CertificateDer::from(up_cert)],
            up_sk,
        );
        let mut up_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(up_ck)));
        up_cfg.alpn_protocols = vec![b"h2".to_vec()];
        up_cfg.max_fragment_size = Some(900);
        up_cfg.send_tls13_tickets = 2;
        let up_acc = tokio_rustls::TlsAcceptor::from(Arc::new(up_cfg));
        tokio::spawn(async move {
            if let Ok((s, _)) = upstream_listener.accept().await {
                if let Ok(mut tls_s) = up_acc.accept(s).await {
                    let _ = tls_s.flush().await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        });
        let probed = srv.probe_target("127.0.0.1", up_addr.port()).await.unwrap();
        assert_eq!(probed.alpn, Some(b"h2".to_vec()));
        assert_eq!(probed.kx_group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert!(probed.hs_records.len() >= 2);
        assert_eq!(probed.ticket_records.len(), 2);
        assert!(probed.cert.len() > srv.cert.len());
    }
}
