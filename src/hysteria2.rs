//! Hysteria 2 over QUIC and HTTP/3 authentication, with optional Salamander obfuscation and masquerade.
#[path = "hysteria2_cc.rs"]
mod cc;
#[path = "hysteria2_udp.rs"]
pub(crate) mod udp;
use crate::endings::{mark, Stage};
use crate::{
    config::{Config, Hysteria2Config, Hysteria2MasqueradeConfig, NetKind, RouteContext, Rule},
    inbound::{authority, Target},
    outbound::connect_for,
    trojan::make_quic_tls_config,
};
use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode};
use quinn::{crypto::rustls::QuicServerConfig, Connection, Endpoint, ServerConfig};
use sha2::{Digest, Sha256};
use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

const TCP_REQUEST: u64 = 0x401;
const MAX_ADDRESS: usize = 512;
const MAX_PADDING: usize = 4096;

fn bad(str: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, str)
}
fn net_error<T: std::fmt::Display>(e: T) -> io::Error {
    io::Error::other(e.to_string())
}

fn diagnostic() -> bool {
    static ACTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ACTIVE.get_or_init(|| std::env::var_os("IKEEP_HY2_DIAGNOSTICS").is_some())
}
fn trace(msg: impl std::fmt::Display) {
    if diagnostic() {
        eprintln!("ikeep Hysteria2: {msg}");
    }
}
type Proofs = crate::users::List<Zeroizing<[u8; 32]>>;
pub struct Server {
    tag: String,
    pub quic: ServerConfig,
    pub obfs_key: Option<Zeroizing<Vec<u8>>>,
    proof: Arc<Proofs>,
    policy: Arc<cc::Policy>,
    masquerade: Option<Hysteria2MasqueradeConfig>,
    down_mbps: Option<u64>,
}
impl Server {
    pub fn new(
        users: &mut crate::users::Builder<'_>,
        opts: &Hysteria2Config,
        idle_seconds: u64,
    ) -> io::Result<Self> {
        if opts.listen.port() == 0 {
            return Err(bad("Hysteria2 needs a nonzero listen port"));
        }
        let obfs_key = if let Some(obfs) = &opts.obfs {
            if obfs.kind != "salamander" {
                return Err(bad("unsupported Hysteria2 obfs type"));
            }
            let secret = match (!obfs.password_env.is_empty(), obfs.password.as_deref()) {
                (true, Some(_)) => {
                    return Err(bad(
                        "choose either obfs password-env or inline password, not both",
                    ))
                }
                (false, Some(p)) => Zeroizing::new(p.as_bytes().to_vec()),
                (true, None) => {
                    let s = crate::users::secret(&obfs.password_env)?;
                    Zeroizing::new(s.as_bytes().to_vec())
                }
                (false, None) => return Err(bad("missing Hysteria2 obfs password")),
            };
            if secret.is_empty() || secret.len() > 256 {
                return Err(bad("Hysteria2 obfs password must be 1–256 bytes"));
            }
            Some(secret)
        } else {
            None
        };
        if let Some(m) = &opts.masquerade {
            if !(100..=599).contains(&m.status) {
                return Err(bad("Hysteria2 masquerade status out of range"));
            }
            if let Some(url) = &m.proxy {
                parse_masq_proxy(url)?;
            }
        }
        let policy = cc::Policy::new(opts, idle_seconds)?;
        let proof = Arc::new(users.build(
            format!("hysteria2@{}", opts.listen),
            &opts.users,
            [
                (&opts.password_env, opts.password.as_deref()),
                ("", None),
                ("", None),
            ],
            [true, false, false],
            |user| {
                let p = user.password()?;
                if http::HeaderValue::from_str(&p).is_err() {
                    return Err(bad("invalid Hysteria2 header value"));
                }
                Ok(Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
                    p.as_bytes(),
                ))))
            },
            |v| &v[..],
        )?);
        let mut tls = make_quic_tls_config(&opts.certificate, &opts.private_key)?;
        tls.alpn_protocols = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let crypto = QuicServerConfig::try_from(tls).map_err(net_error)?;
        let mut config = ServerConfig::with_crypto(Arc::new(crypto));
        policy.configure(&mut config)?;
        Ok(Self {
            tag: opts.tag.clone().unwrap_or_else(|| "hysteria2".to_owned()),
            quic: config,
            obfs_key,
            proof,
            policy: Arc::new(policy),
            masquerade: opts.masquerade.clone(),
            down_mbps: opts.down_mbps,
        })
    }
    pub async fn run(
        self,
        endpoint: Endpoint,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
        limit: crate::runtime::Limit,
    ) -> io::Result<()> {
        let tcp_slots = Arc::new(Semaphore::new(conf.max_connections.min(1024)));
        let udp_slots = Arc::new(Semaphore::new(conf.max_connections.min(1024)));

        let masq = Arc::new(self.masquerade);
        let tag = Arc::new(self.tag);
        let down_mbps = self.down_mbps;

        loop {
            tokio::select! {
                incoming=endpoint.accept()=>{
                    let Some(incoming) = incoming else {
                        break;
                    };
                    trace("QUIC incoming");
                    let Ok((permit, pre_auth)) = limit.acquire_ip(incoming.remote_address().ip()) else {
                        crate::stats::inc(&crate::stats::HY.capacity);
                        incoming.refuse();
                        continue;
                    };
                    let (conf, rules, proof, tcp_slots, udp_slots, masq, tag) = (
                        conf.clone(),
                        rules.clone(),
                        self.proof.clone(),
                        tcp_slots.clone(),
                        udp_slots.clone(),
                        masq.clone(),
                        tag.clone(),
                    );
                    let (connecting, negotiation) = match self.policy.accept(&self.quic, incoming) {
                        Ok(pair) => pair,
                        Err(err) => {trace(err); continue;}
                    };
                    tokio::spawn(crate::runtime::scope_pre_auth(pre_auth, async move {
                        let _task = crate::stats::CounterGuard::enter(&crate::stats::ACTIVE_TASKS);
                        let _permit = permit;
                        let _ = crate::stats::HY
                            .connection
                            .observe(Stage::Quic, async move {
                                let h = Duration::from_secs(conf.handshake_timeout_seconds);
                                let conn = timeout(h, connecting).await?.map_err(net_error)?;
                                trace("QUIC established");
                                let Some(_quic_lease) =
                                    crate::quic_socket::QuicConnLease::try_enter(conn.clone(), down_mbps)
                                else {
                                    crate::stats::inc(&crate::stats::HY.capacity);
                                    conn.close(0u32.into(), b"memory budget exhausted");
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                };
                                mark(Stage::Auth);
                                serve(
                                    conn,
                                    &proof,
                                    &negotiation,
                                    masq.as_ref().as_ref(),
                                    &tag,
                                    conf,
                                    rules,
                                    tcp_slots,
                                    udp_slots,
                                )
                                .await
                            })
                            .await
                            .inspect_err(|e| trace(e));
                    }));
                }
            }
        }
        Ok(())
    }
}
fn parse_masq_proxy(url: &str) -> io::Result<(bool, Target)> {
    let uri = url.parse::<http::Uri>().map_err(net_error)?;
    let (is_https, default_port) = match uri.scheme_str() {
        Some("http") => (false, 80),
        Some("https") => (true, 443),
        _ => {
            return Err(bad(
                "Hysteria2 masquerade proxy must start with http:// or https://",
            ))
        }
    };
    let host_port = uri
        .authority()
        .ok_or_else(|| bad("missing upstream host"))?
        .as_str();
    let has_port = if host_port.starts_with('[') {
        host_port.contains("]:")
    } else {
        host_port.contains(':')
    };
    let target = if has_port {
        authority(host_port)?
    } else {
        authority(&format!("{host_port}:{default_port}"))?
    };
    Ok((is_https, target))
}

fn mime_type(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("txt" | "log") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

async fn file_masquerade<T: h3::quic::BidiStream<Bytes>>(
    req: &Request<()>,
    stream: &mut h3::server::RequestStream<T, Bytes>,
    root: &std::path::Path,
) -> io::Result<()> {
    let req_path = req.uri().path().to_owned();
    let root_dir = root.to_path_buf();
    let is_head = *req.method() == Method::HEAD;
    enum FileResp {
        Forbidden,
        NotFound,
        Ok { mime: &'static str, data: Vec<u8> },
    }
    let loaded = tokio::task::spawn_blocking(move || -> io::Result<FileResp> {
        let mut rel = std::path::PathBuf::new();
        for seg in req_path.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." || seg.contains('\\') || seg.contains('\0') {
                return Ok(FileResp::Forbidden);
            }
            rel.push(seg);
        }
        let mut path = root_dir.join(&rel);
        if std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            path.push("index.html");
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            return Ok(FileResp::NotFound);
        };
        if !meta.is_file() || meta.len() > 8 * 1024 * 1024 {
            return Ok(FileResp::NotFound);
        }
        let mime = mime_type(&path);
        let data = if is_head {
            Vec::new()
        } else {
            std::fs::read(&path)?
        };
        Ok(FileResp::Ok { mime, data })
    })
    .await
    .map_err(|_| bad("masquerade file task failed"))??;

    match loaded {
        FileResp::Forbidden => {
            let resp = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(())
                .map_err(net_error)?;
            stream.send_response(resp).await.map_err(net_error)?;
        }
        FileResp::NotFound => {
            let resp = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("content-type", "text/plain; charset=utf-8")
                .body(())
                .map_err(net_error)?;
            stream.send_response(resp).await.map_err(net_error)?;
            let _ = stream.send_data(Bytes::from_static(b"Not Found")).await;
        }
        FileResp::Ok { mime, data } => {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", mime)
                .header("content-length", data.len().to_string())
                .body(())
                .map_err(net_error)?;
            stream.send_response(resp).await.map_err(net_error)?;
            for chunk in data.chunks(32768) {
                stream
                    .send_data(Bytes::copy_from_slice(chunk))
                    .await
                    .map_err(net_error)?;
            }
        }
    }
    Ok(())
}

const MAX_REQUEST: usize = 1024 * 1024;

fn strip_hop_headers(headers: &mut http::HeaderMap) {
    // Connection can nominate extra fields that must not cross the HTTP hop.
    let nominated: Vec<_> = headers.get_all("connection").iter().cloned().collect();
    headers.remove("connection");
    for value in nominated {
        if let Ok(names) = value.to_str() {
            for name in names.split(',') {
                headers.remove(name.trim());
            }
        }
    }
    for key in [
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
    ] {
        headers.remove(key);
    }
}

fn upstream_request(
    req: &Request<()>,
    base: &http::Uri,
    rewrite: bool,
    body: Bytes,
) -> io::Result<Request<http_body_util::Full<Bytes>>> {
    let dest = base
        .authority()
        .ok_or_else(|| bad("missing upstream host"))?;
    let host = if rewrite {
        dest.as_str()
    } else {
        req.uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()))
            .unwrap_or(dest.as_str())
    };
    let mut path = format!(
        "{}/{}",
        base.path().strip_suffix('/').unwrap_or(base.path()),
        req.uri()
            .path()
            .strip_prefix('/')
            .unwrap_or(req.uri().path())
    );
    for q in [base.query(), req.uri().query()].into_iter().flatten() {
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str(q);
    }
    let mut out = Request::builder()
        .method(req.method())
        .uri(path)
        .body(http_body_util::Full::new(body))
        .map_err(net_error)?;
    let headers = out.headers_mut();
    *headers = req.headers().clone();
    strip_hop_headers(headers);
    for k in [
        "content-length",
        "expect",
        "hysteria-auth",
        "hysteria-cc-rx",
        "hysteria-padding",
    ] {
        headers.remove(k);
    }
    headers.insert("host", host.parse().map_err(net_error)?);
    headers.insert("connection", http::HeaderValue::from_static("close"));
    Ok(out)
}

async fn proxy_masquerade<T: h3::quic::BidiStream<Bytes>>(
    req: &Request<()>,
    stream: &mut h3::server::RequestStream<T, Bytes>,
    proxy_url: &str,
    rewrite_host: bool,
    insecure: bool,
    started: &mut bool,
) -> io::Result<()> {
    use http_body_util::BodyExt;
    if req.method() == Method::CONNECT {
        return Err(bad("unsupported HTTP method"));
    }
    let base = proxy_url.parse::<http::Uri>().map_err(net_error)?;
    let (is_https, target) = parse_masq_proxy(proxy_url)?;
    let declared = req
        .headers()
        .get("content-length")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|n| *n <= MAX_REQUEST)
                .ok_or_else(|| bad("invalid request length"))
        })
        .transpose()?;
    let mut body = Vec::new();
    let mut budget = None;
    while let Some(mut chunk) = stream.recv_data().await.map_err(net_error)? {
        let limit = declared.unwrap_or(MAX_REQUEST);
        if chunk.remaining() > limit - body.len() {
            return Err(bad("request body too large"));
        }
        if budget.is_none() && chunk.has_remaining() {
            budget = Some(
                crate::tuning::reserve(limit)
                    .ok_or_else(|| bad("request memory budget exhausted"))?,
            );
            if declared.is_some() {
                body.reserve_exact(limit);
            }
        }
        while chunk.has_remaining() {
            let data = chunk.chunk();
            let n = data.len();
            body.extend_from_slice(data);
            chunk.advance(n);
        }
    }
    if declared.is_some_and(|n| n != body.len()) {
        return Err(bad("incomplete request body"));
    }
    let request = upstream_request(req, &base, rewrite_host, Bytes::from(body))?;
    let tcp = timeout(Duration::from_secs(5), async {
        let addrs = tokio::net::lookup_host((target.host.as_str(), target.port)).await?;
        for addr in addrs.take(8) {
            if let Ok(s) = TcpStream::connect(addr).await {
                crate::congestion::apply_tcp(&s);
                let _ = s.set_nodelay(true);
                return Ok::<_, io::Error>(s);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "masquerade upstream unreachable",
        ))
    })
    .await??;

    let upstream: crate::outbound::Stream = if is_https {
        let sni = tokio_rustls::rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|_| bad("invalid HTTPS masquerade SNI host"))?;
        let tls = crate::fallback::tls_connector(insecure, &[b"http/1.1"])?;
        Box::new(
            timeout(Duration::from_secs(5), tls.connect(sni, tcp))
                .await?
                .map_err(net_error)?,
        )
    } else {
        Box::new(tcp)
    };

    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(16384)
        .handshake(hyper_util::rt::TokioIo::new(upstream))
        .await
        .map_err(net_error)?;
    let exchange = async {
        let response = sender.send_request(request).await.map_err(net_error)?;
        let (mut parts, mut body) = response.into_parts();
        strip_hop_headers(&mut parts.headers);
        parts.version = http::Version::HTTP_3;
        *started = true;
        stream
            .send_response(Response::from_parts(parts, ()))
            .await
            .map_err(net_error)?;
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(net_error)?.into_data() {
                stream.send_data(data).await.map_err(net_error)?;
            }
        }
        Ok(())
    };
    // Drive both halves in the same task. Cancelling authentication drops
    // the upstream socket, body buffers and budget together.
    tokio::pin!(exchange);
    tokio::select! {
        result=&mut exchange => result,
        _=connection => exchange.await,
    }
}

type H3 = h3::server::Connection<h3_quinn::Connection, Bytes>;
async fn auth(
    conn: Connection,
    proof: &Proofs,
    negotiation: &cc::Negotiation,
    masq: Option<&Hysteria2MasqueradeConfig>,
) -> io::Result<(H3, crate::users::Lease)> {
    let mut h3 = h3::server::builder()
        .max_field_section_size(16384)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(net_error)?;
    trace("HTTP/3 ready");
    for _ in 0..8 {
        let Some(resolver) = h3.accept().await.map_err(net_error)? else {
            break;
        };
        let (req, mut stream) = resolver.resolve_request().await.map_err(net_error)?;
        trace("HTTP/3 request parsed");
        let secret = req
            .headers()
            .get("hysteria-auth")
            .map(|h| Zeroizing::new(<[u8; 32]>::from(Sha256::digest(h.as_bytes()))));
        let request_ok = req.method() == Method::POST
            && req.uri().path() == "/auth"
            && req
                .uri()
                .authority()
                .is_some_and(|a| a.host().eq_ignore_ascii_case("hysteria"));
        let lease = secret
            .filter(|_| request_ok)
            .and_then(|v| crate::users::authenticate(proof, &v[..]).ok());
        if let Some(lease) = lease {
            let cc_rx = negotiation.authenticated(req.headers())?;
            let response = Response::builder()
                .status(233)
                .header(
                    "hysteria-udp",
                    if conn.max_datagram_size().is_some() {
                        "true"
                    } else {
                        "false"
                    },
                )
                .header("hysteria-cc-rx", cc_rx)
                .body(())
                .map_err(net_error)?;
            stream.send_response(response).await.map_err(net_error)?;
            stream.finish().await.map_err(net_error)?;
            trace("HTTP/3 authentication accepted");
            return Ok((h3, lease));
        }
        trace("HTTP/3 authentication denied or masquerade request");
        if let Some(m) = masq {
            if let Some(dir) = &m.file {
                if file_masquerade(&req, &mut stream, dir).await.is_ok() {
                    let _ = stream.finish().await;
                    continue;
                }
            }
            if let Some(proxy_url) = &m.proxy {
                let mut started = false;
                // A stalled upstream may never wake the request after the
                // downstream disconnects. Drop it immediately on QUIC close.
                let result = tokio::select! {
                    _ = conn.closed() => return Err(io::ErrorKind::ConnectionAborted.into()),
                    result = Box::pin(proxy_masquerade(
                        &req, &mut stream, proxy_url, m.rewrite_host, m.insecure, &mut started,
                    )) => result,
                };
                match result {
                    Ok(()) => {
                        stream.finish().await.map_err(net_error)?;
                        continue;
                    }
                    Err(err) if started => {
                        trace(err);
                        stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                        continue;
                    }
                    Err(err) => trace(err),
                }
            }
            let mut builder = Response::builder().status(m.status);
            for (k, v) in &m.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let response = builder.body(()).map_err(net_error)?;
            stream.send_response(response).await.map_err(net_error)?;
            if let Some(body) = &m.body {
                stream
                    .send_data(Bytes::copy_from_slice(body.as_bytes()))
                    .await
                    .map_err(net_error)?;
            }
            stream.finish().await.map_err(net_error)?;
            continue;
        }
        let response = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("server", "nginx")
            .header("content-type", "text/html; charset=utf-8")
            .body(())
            .map_err(net_error)?;
        stream.send_response(response).await.map_err(net_error)?;
        let _ = stream
            .send_data(Bytes::from_static(
                b"<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>",
            ))
            .await;
        stream.finish().await.map_err(net_error)?;
        tokio::time::sleep(Duration::from_millis(120)).await;
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Err(io::ErrorKind::PermissionDenied.into())
}
#[allow(clippy::too_many_arguments)]
async fn serve(
    conn: Connection,
    proof: &Proofs,
    negotiation: &cc::Negotiation,
    masq: Option<&Hysteria2MasqueradeConfig>,
    tag: &str,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    tcp_slots: Arc<Semaphore>,
    udp_slots: Arc<Semaphore>,
) -> io::Result<()> {
    let (_http3, lease) = timeout(
        Duration::from_secs(conf.handshake_timeout_seconds),
        auth(conn.clone(), proof, negotiation, masq),
    )
    .await??;
    mark(Stage::Session);
    let udp = udp::run(
        conn.clone(),
        conf.clone(),
        rules.clone(),
        udp_slots,
        lease.0.clone(),
        tag.to_owned(),
        negotiation.udp_idle(),
    );
    let tcp = async {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                io=conn.accept_bi()=>{
                    let (mut send,recv)=io.map_err(net_error)?;
                    if let Ok(permit)=tcp_slots.clone().try_acquire_owned(){
                        let conf=conf.clone();let rules=rules.clone();let tag=tag.to_owned();
                        let account = lease.0.clone();
                        streams.spawn(async move {
                            let result = crate::stats::HY
                                .stream
                                .observe_quic_stream(open(
                                    tokio::io::join(recv, send),
                                    &conf,
                                    &rules,
                                    &tag,
                                    permit,
                                    account,
                                ))
                                .await;
                            if result.as_ref().is_err_and(|e| !crate::stats::is_idle(e)) {
                                crate::stats::inc(&crate::stats::HY.errors);
                            }
                        });
                    } else {crate::stats::inc(&crate::stats::HY.capacity);let _=send.reset(0u32.into());}
                }
                _=streams.join_next(), if !streams.is_empty()=>{}
            }
        }
    };
    let result = tokio::select! {r=udp=>r,r=tcp=>r};
    crate::endings::quic_session(result, &conn)
}
async fn open<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    mut io: S,
    conf: &Config,
    rules: &[Rule],
    tag: &str,
    _permit: OwnedSemaphorePermit,
    account: crate::users::Account,
) -> io::Result<()> {
    let h = Duration::from_secs(conf.handshake_timeout_seconds);
    let target = timeout(h, async {
        if read_int(&mut io).await? != TCP_REQUEST {
            return Err(bad("unknown Hysteria2 request"));
        }
        let len = read_int(&mut io).await? as usize;
        if !(1..=MAX_ADDRESS).contains(&len) {
            return Err(bad("Hysteria2 address length out of range"));
        }
        let mut address = vec![0; len];
        io.read_exact(&mut address).await?;
        let pad = read_int(&mut io).await? as usize;
        if pad > MAX_PADDING {
            return Err(bad("Hysteria2 padding too long"));
        }
        let mut padding = [0; MAX_PADDING];
        io.read_exact(&mut padding[..pad]).await?;
        authority(
            std::str::from_utf8(&address).map_err(|_| bad("Hysteria2 invalid target address"))?,
        )
    })
    .await??;
    let dial = Duration::from_secs(conf.connect_timeout_seconds);
    let ctx = RouteContext {
        port: target.port,
        network: Some(NetKind::Tcp),
        inbound: Some(tag),
        user: Some(account.name()),
        protocol: None,
    };
    mark(Stage::Dial);
    let result = timeout(dial, connect_for(&target, conf, rules, &ctx)).await;
    let upstream = match result
        .map_err(io::Error::from)
        .and_then(|v| v.map_err(crate::outbound::dial_error))
    {
        Ok(v) => v,
        Err(e) => {
            let _ = timeout(
                h,
                send_response(&mut io, 1, b"destination unavailable or denied"),
            )
            .await;
            let _ = io.shutdown().await;
            return Err(e);
        }
    };
    mark(Stage::Reply);
    timeout(h, send_response(&mut io, 0, b"")).await??;
    mark(Stage::Relay);
    crate::transfer_sized(
        io,
        account.meter(upstream.stream),
        Duration::from_secs(conf.idle_timeout_seconds),
        conf.relay_buffer_bytes,
    )
    .await
}
async fn send_response<S: AsyncWrite + Unpin>(
    io: &mut S,
    code: u8,
    message: &[u8],
) -> io::Result<()> {
    let mut out = vec![code];
    push_int(&mut out, message.len())?;
    out.extend_from_slice(message);
    push_int(&mut out, 0)?;
    io.write_all(&out).await
}
pub async fn read_int<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<u64> {
    let first = s.read_u8().await?;
    let count = 1usize << (first >> 6);
    let mut v = u64::from(first & 63);
    for _ in 1..count {
        v = (v << 8) | u64::from(s.read_u8().await?);
    }
    Ok(v)
}
pub fn push_int(out: &mut Vec<u8>, n: usize) -> io::Result<usize> {
    let n = n as u64;
    let (count, bits) = match n {
        0..=63 => (1, 0),
        64..=16383 => (2, 1u64 << 14),
        16384..=1073741823 => (4, 2u64 << 30),
        _ if n < 1u64 << 62 => (8, 3u64 << 62),
        _ => return Err(bad("QUIC varint out of range")),
    };
    out.extend_from_slice(&(n | bits).to_be_bytes()[8 - count..]);
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masq_proxy_url_parses_defaults_and_ports() {
        let (tls1, t1) = parse_masq_proxy("http://127.0.0.1:8080/path").unwrap();
        assert!(!tls1);
        assert_eq!((t1.host.as_str(), t1.port), ("127.0.0.1", 8080));
        let (tls2, t2) = parse_masq_proxy("https://example.com").unwrap();
        assert!(tls2);
        assert_eq!((t2.host.as_str(), t2.port), ("example.com", 443));
        assert!(parse_masq_proxy("ftp://example.com").is_err());
    }

    #[test]
    fn upstream_normalizes_headers_and_preserves_base_path() {
        let req = Request::post("https://example.org/a%2Fb?q=2")
            .header("content-length", "3")
            .header("connection", "x-private")
            .header("x-private", "a")
            .header("hysteria-auth", "secret")
            .body(())
            .unwrap();
        let base = "https://localhost:8000/root/?v=1".parse().unwrap();
        let out = upstream_request(&req, &base, true, Bytes::from_static(b"abc")).unwrap();
        assert_eq!(out.uri(), "/root/a%2Fb?v=1&q=2");
        assert_eq!(out.headers()["host"], "localhost:8000");
        for key in ["content-length", "x-private", "hysteria-auth"] {
            assert!(!out.headers().contains_key(key));
        }
    }
}
