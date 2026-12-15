//! Hysteria 2 over QUIC and HTTP/3 authentication, with optional Salamander obfuscation and masquerade.
#[path = "hysteria2_udp.rs"]
pub(crate) mod udp;
use crate::endings::{mark, Stage};
use crate::{
    brutal::BrutalConfig,
    config::{Config, Hysteria2Config, Hysteria2MasqueradeConfig, NetKind, RouteContext, Rule},
    inbound::{authority, Target},
    outbound::connect_for,
    trojan::make_quic_tls_config,
};
use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode};
use quinn::{
    congestion::BbrConfig, crypto::rustls::QuicServerConfig, Connection, Endpoint, ServerConfig,
    TransportConfig,
};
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
    cc_rx: String,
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
        let cc_rx = match (opts.ignore_client_bandwidth, opts.up_mbps) {
            (false, Some(mbps)) if mbps > 0 => mbps.saturating_mul(125_000).to_string(),
            _ => "auto".to_owned(),
        };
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
        let mut tr = TransportConfig::default();
        tr.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(idle_seconds.max(2)))
                .map_err(net_error)?,
        ));
        if let Some(down_mbps) = opts.down_mbps.filter(|&m| m > 0) {
            tr.congestion_controller_factory(Arc::new(BrutalConfig::new(
                down_mbps.saturating_mul(125_000),
            )));
        } else {
            tr.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        crate::quic_socket::configure_transport(&mut tr, opts.up_mbps, opts.down_mbps, 16);
        config.transport_config(Arc::new(tr));
        Ok(Self {
            tag: opts.tag.clone().unwrap_or_else(|| "hysteria2".to_owned()),
            quic: config,
            obfs_key,
            proof,
            cc_rx,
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
        let cc_rx = Arc::new(self.cc_rx);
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
                    let (conf, rules, proof, tcp_slots, udp_slots, cc_rx, masq, tag) = (
                        conf.clone(),
                        rules.clone(),
                        self.proof.clone(),
                        tcp_slots.clone(),
                        udp_slots.clone(),
                        cc_rx.clone(),
                        masq.clone(),
                        tag.clone(),
                    );
                    tokio::spawn(crate::runtime::scope_pre_auth(pre_auth, async move {
                        let _task = crate::stats::CounterGuard::enter(&crate::stats::ACTIVE_TASKS);
                        let _permit = permit;
                        let _ = crate::stats::HY
                            .connection
                            .observe(Stage::Quic, async move {
                                let h = Duration::from_secs(conf.handshake_timeout_seconds);
                                let conn = timeout(h, incoming).await?.map_err(net_error)?;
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
                                    &cc_rx,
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
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80)
    } else {
        return Err(bad(
            "Hysteria2 masquerade proxy must start with http:// or https://",
        ));
    };
    let host_port = rest.split('/').next().unwrap_or(rest);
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

async fn proxy_masquerade<T: h3::quic::BidiStream<Bytes>>(
    req: &Request<()>,
    stream: &mut h3::server::RequestStream<T, Bytes>,
    proxy_url: &str,
    rewrite_host: bool,
    insecure: bool,
) -> io::Result<()> {
    let (is_https, target) = parse_masq_proxy(proxy_url)?;
    let tcp = timeout(Duration::from_secs(5), async {
        let addrs = tokio::net::lookup_host((target.host.as_str(), target.port)).await?;
        for addr in addrs.take(8) {
            if let Ok(s) = TcpStream::connect(addr).await {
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

    let mut upstream: crate::outbound::Stream = if is_https {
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

    let path_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let host_hdr = if rewrite_host {
        let default_port = if is_https { 443 } else { 80 };
        if target.port == default_port {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        }
    } else {
        req.headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()))
            .unwrap_or_else(|| target.host.clone())
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n",
        req.method(),
        path_query
    );
    for (k, v) in req.headers() {
        let name = k.as_str();
        if matches!(
            name,
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "hysteria-auth"
                | "hysteria-cc-rx"
        ) {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            out.push_str(&format!("{name}: {vs}\r\n"));
        }
    }
    let mut req_body = Vec::new();
    while let Ok(Some(mut chunk)) = stream.recv_data().await {
        if req_body.len() + chunk.remaining() > 1024 * 1024 {
            return Err(bad("masquerade request body too large"));
        }
        req_body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    if !req_body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", req_body.len()));
    }
    out.push_str("\r\n");
    upstream.write_all(out.as_bytes()).await?;
    if !req_body.is_empty() {
        upstream.write_all(&req_body).await?;
    }

    let mut resp_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = upstream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if resp_buf.len() > 16384 {
            return Err(bad("masquerade response header too large"));
        }
    };
    let head = std::str::from_utf8(&resp_buf[..head_end]).map_err(|_| bad("bad upstream HTTP"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let mut builder = Response::builder().status(code);
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
                continue;
            }
            if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("keep-alive") {
                continue;
            }
            builder = builder.header(k.trim(), val);
        }
    }
    let response = builder.body(()).map_err(net_error)?;
    stream.send_response(response).await.map_err(net_error)?;

    let mut rest = resp_buf.split_off(head_end);
    if !is_chunked {
        if !rest.is_empty() {
            stream
                .send_data(Bytes::from(std::mem::take(&mut rest)))
                .await
                .map_err(net_error)?;
        }
        while let Ok(n) = upstream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            stream
                .send_data(Bytes::copy_from_slice(&tmp[..n]))
                .await
                .map_err(net_error)?;
        }
    } else {
        // Read full bounded chunked body (up to 4 MiB) or stream chunks cleanly.
        while rest.len() < 4 * 1024 * 1024 {
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        let decoded = decode_chunked(&rest)?;
        if !decoded.is_empty() {
            stream
                .send_data(Bytes::from(decoded))
                .await
                .map_err(net_error)?;
        }
    }
    Ok(())
}

fn decode_chunked(mut input: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[..pos]).map_err(|_| bad("bad chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| bad("bad chunk hex"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            out.extend_from_slice(&input[..input.len().min(size)]);
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

type H3 = h3::server::Connection<h3_quinn::Connection, Bytes>;
async fn auth(
    conn: Connection,
    proof: &Proofs,
    cc_rx: &str,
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
                if proxy_masquerade(&req, &mut stream, proxy_url, m.rewrite_host, m.insecure)
                    .await
                    .is_ok()
                {
                    let _ = stream.finish().await;
                    continue;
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
    cc_rx: &str,
    masq: Option<&Hysteria2MasqueradeConfig>,
    tag: &str,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    tcp_slots: Arc<Semaphore>,
    udp_slots: Arc<Semaphore>,
) -> io::Result<()> {
    let (_http3, lease) = timeout(
        Duration::from_secs(conf.handshake_timeout_seconds),
        auth(conn.clone(), proof, cc_rx, masq),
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
                                .observe(
                                    Stage::Command,
                                    open(
                                        tokio::io::join(recv, send),
                                        &conf,
                                        &rules,
                                        &tag,
                                        permit,
                                        account,
                                    ),
                                )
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
    fn decode_chunked_reassembles_http_body() {
        let raw = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"hello world");
    }
}
