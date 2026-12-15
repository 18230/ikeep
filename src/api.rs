//! Clash-compatible HTTP/WebSocket management API, active connection tracker, and Prometheus /metrics.
use crate::{
    config::{ApiConfig, Config},
    outbound::Stream,
    stats,
    users::Registry,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use std::{
    collections::HashMap,
    fmt::Write as _,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::RwLock,
};
use zeroize::Zeroizing;

#[derive(Default)]
struct CancelFlag {
    cancelled: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl CancelFlag {
    fn cancel(&self) {
        self.cancelled.store(true, Relaxed);
        if let Ok(mut guard) = self.waker.lock() {
            if let Some(w) = guard.take() {
                w.wake();
            }
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Relaxed)
    }

    fn register(&self, waker: &Waker) -> bool {
        if let Ok(mut guard) = self.waker.lock() {
            *guard = Some(waker.clone());
        }
        self.is_cancelled()
    }
}

pub struct TrackedEntry {
    pub id: u64,
    pub inbound: String,
    pub user: String,
    pub network: String,
    pub target: String,
    pub outbound: String,
    pub start_unix: u64,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    cancel: CancelFlag,
}

#[derive(Default)]
pub struct ConnectionTracker {
    next_id: AtomicU64,
    active: Mutex<HashMap<u64, Arc<TrackedEntry>>>,
}

impl ConnectionTracker {
    pub fn track(
        self: &Arc<Self>,
        stream: Stream,
        inbound: &str,
        user: Option<&str>,
        network: &str,
        target: &str,
        outbound: &str,
    ) -> Stream {
        let id = self.next_id.fetch_add(1, Relaxed) + 1;
        let start_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = Arc::new(TrackedEntry {
            id,
            inbound: inbound.to_owned(),
            user: user.unwrap_or("-").to_owned(),
            network: network.to_owned(),
            target: target.to_owned(),
            outbound: outbound.to_owned(),
            start_unix,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            cancel: CancelFlag::default(),
        });
        if let Ok(mut guard) = self.active.lock() {
            guard.insert(id, entry.clone());
        }
        Box::new(TrackedStream {
            inner: stream,
            entry,
            tracker: self.clone(),
        })
    }

    pub fn active_count(&self) -> usize {
        self.active.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn snapshot(&self) -> Vec<Arc<TrackedEntry>> {
        self.active
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn close_one(&self, id: u64) -> bool {
        if let Ok(guard) = self.active.lock() {
            if let Some(entry) = guard.get(&id) {
                entry.cancel.cancel();
                return true;
            }
        }
        false
    }

    pub fn close_all(&self) {
        if let Ok(guard) = self.active.lock() {
            for entry in guard.values() {
                entry.cancel.cancel();
            }
        }
    }
}

pub(crate) struct TrackedStream {
    inner: Stream,
    entry: Arc<TrackedEntry>,
    tracker: Arc<ConnectionTracker>,
}

// Borrow the socket without moving its owner out of the tracker. Dropping
// the relay still unregisters it, including on cancellation and timeout.
#[derive(Default)]
pub(crate) struct RawTraffic {
    entry: Option<Arc<TrackedEntry>>,
    user: Option<crate::users::Account>,
}

impl RawTraffic {
    #[cfg(target_os = "linux")]
    pub fn borrow(stream: &mut Stream) -> Option<(&mut TcpStream, Self)> {
        let mut traffic = Self::default();
        let stream = if stream.as_ref().as_any().is::<crate::users::Meter>() {
            let m = stream
                .as_mut()
                .as_any_mut()
                .downcast_mut::<crate::users::Meter>()?;
            traffic.user = Some(m.1.clone());
            &mut m.0
        } else {
            return Self::tracked_or_plain(stream, traffic);
        };
        Self::tracked_or_plain(stream, traffic)
    }
    #[cfg(target_os = "linux")]
    fn tracked_or_plain(stream: &mut Stream, mut traffic: Self) -> Option<(&mut TcpStream, Self)> {
        if stream.as_ref().as_any().is::<TrackedStream>() {
            let tracked = stream
                .as_mut()
                .as_any_mut()
                .downcast_mut::<TrackedStream>()?;
            traffic.entry = Some(tracked.entry.clone());
            Some((
                tracked
                    .inner
                    .as_mut()
                    .as_any_mut()
                    .downcast_mut::<TcpStream>()?,
                traffic,
            ))
        } else {
            Some((
                stream.as_mut().as_any_mut().downcast_mut::<TcpStream>()?,
                traffic,
            ))
        }
    }
    #[cfg(target_os = "linux")]
    pub async fn cancelled(&self) {
        std::future::poll_fn(|cx| {
            if self
                .entry
                .as_ref()
                .is_some_and(|e| e.cancel.register(cx.waker()))
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
    pub fn check(&self) -> io::Result<()> {
        if self.entry.as_ref().is_some_and(|e| e.cancel.is_cancelled()) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if self.user.as_ref().is_some_and(|u| !u.quota_ok()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub fn record(&self, up: bool, n: usize) {
        if let Some(e) = &self.entry {
            let counter = if up { &e.upload } else { &e.download };
            counter.fetch_add(n as u64, Relaxed);
        }
        if let Some(u) = &self.user {
            if up {
                u.upload(n)
            } else {
                u.download(n)
            }
        } else if self.entry.is_some() {
            let total = if up {
                &stats::TOTAL_UPLOAD
            } else {
                &stats::TOTAL_DOWNLOAD
            };
            total.fetch_add(n as u64, Relaxed);
        }
    }
}

impl Drop for TrackedStream {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tracker.active.lock() {
            guard.remove(&self.entry.id);
        }
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.entry.cancel.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &res {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len() - before;
                if n > 0 {
                    self.entry.download.fetch_add(n as u64, Relaxed);
                    stats::TOTAL_DOWNLOAD.fetch_add(n as u64, Relaxed);
                }
            }
            Poll::Pending if self.entry.cancel.register(cx.waker()) => {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            _ => {}
        }
        res
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.entry.cancel.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        match &res {
            Poll::Ready(Ok(n)) if *n > 0 => {
                self.entry.upload.fetch_add(*n as u64, Relaxed);
                stats::TOTAL_UPLOAD.fetch_add(*n as u64, Relaxed);
            }
            Poll::Pending if self.entry.cancel.register(cx.waker()) => {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            _ => {}
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct ApiSnapshot {
    pub mixed_port: u16,
    pub sniff: bool,
    pub accounts: Vec<crate::users::Account>,
    pub outbounds: Vec<(String, String)>,
    pub rules: Vec<String>,
    pub router: Option<Arc<crate::outbound::Router>>,
}

pub struct ApiState {
    pub started: Instant,
    pub tracker: Arc<ConnectionTracker>,
    pub limit: std::sync::RwLock<crate::runtime::Limit>,
    pub snapshot: RwLock<ApiSnapshot>,
}

impl ApiState {
    pub fn new(tracker: Arc<ConnectionTracker>) -> Self {
        Self {
            started: Instant::now(),
            tracker,
            limit: std::sync::RwLock::new(crate::runtime::Limit::default()),
            snapshot: RwLock::new(ApiSnapshot {
                mixed_port: 0,
                sniff: false,
                accounts: Vec::new(),
                outbounds: Vec::new(),
                rules: Vec::new(),
                router: None,
            }),
        }
    }

    pub fn set_limit(&self, limit: crate::runtime::Limit) {
        if let Ok(mut g) = self.limit.write() {
            *g = limit;
        }
    }

    pub async fn update(&self, conf: &Config, users: &Registry) {
        let mut guard = self.snapshot.write().await;
        guard.mixed_port = conf.mixed_port;
        guard.sniff = conf.sniff;
        guard.accounts = users.accounts();
        guard.outbounds = conf
            .outbounds
            .iter()
            .map(|o| (o.tag.clone(), o.kind.clone()))
            .collect();
        guard.rules = conf.rules.iter().take(1024).cloned().collect();
        guard.router = conf.router.clone();
    }
}

#[derive(Clone)]
pub struct ApiRuntimeConfig {
    pub listen: SocketAddr,
    pub secret: Option<Zeroizing<String>>,
    pub prometheus: bool,
}

pub fn resolve_config(cfg: &ApiConfig) -> io::Result<ApiRuntimeConfig> {
    if cfg.listen.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "API requires a nonzero listen port",
        ));
    }
    let secret = match (&cfg.secret_env, &cfg.secret) {
        (Some(_), Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "API: choose either secret-env or inline secret, not both",
            ))
        }
        (Some(env), None) => Some(crate::users::secret(env)?),
        (None, Some(s)) if !s.is_empty() => Some(Zeroizing::new(s.clone())),
        (None, Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "API secret cannot be empty",
            ))
        }
        (None, None) => None,
    };
    Ok(ApiRuntimeConfig {
        listen: cfg.listen,
        secret,
        prometheus: cfg.prometheus,
    })
}

pub async fn serve(
    listener: Arc<TcpListener>,
    cfg: ApiRuntimeConfig,
    state: Arc<ApiState>,
) -> io::Result<()> {
    println!("ikeep API listening on {}", cfg.listen);
    let quota = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = quota.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let cfg = cfg.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_conn(stream, &cfg, &state).await;
        });
    }
}

async fn read_json_body(
    stream: &mut TcpStream,
    already: &[u8],
    content_len: usize,
) -> io::Result<Vec<u8>> {
    let want = content_len.min(4096);
    let mut out = Vec::with_capacity(want);
    let take = already.len().min(want);
    out.extend_from_slice(&already[..take]);
    if out.len() < want {
        let mut tmp = [0u8; 1024];
        tokio::time::timeout(Duration::from_secs(5), async {
            while out.len() < want {
                let cap = (want - out.len()).min(1024);
                let n = stream.read(&mut tmp[..cap]).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&tmp[..n]);
            }
            Ok::<_, io::Error>(())
        })
        .await??;
    }
    Ok(out)
}

fn extract_json_string(body: &[u8], key: &str) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?;
    let needle = format!("\"{key}\"");
    let pos = s.find(&needle)?;
    let rest = s[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn check_auth(
    secret: Option<&Zeroizing<String>>,
    auth_header: Option<&str>,
    query: Option<&str>,
) -> bool {
    let Some(expected) = secret else {
        return true;
    };
    if let Some(h) = auth_header {
        if let Some(token) = h
            .strip_prefix("Bearer ")
            .or_else(|| h.strip_prefix("bearer "))
        {
            let token = token.trim();
            if token.len() == expected.len()
                && bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
            {
                return true;
            }
        }
    }
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some(token) = pair.strip_prefix("token=") {
                if token.len() == expected.len()
                    && bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
                {
                    return true;
                }
            }
        }
    }
    false
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n{body}",
        body.len()
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await?
}

async fn handle_conn(
    mut stream: TcpStream,
    cfg: &ApiRuntimeConfig,
    state: &ApiState,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let head_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
            if buf.len() > 8192 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "API header too large",
                ));
            }
        }
    })
    .await??;

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    let mut auth_header = None;
    let mut upgrade_ws = false;
    let mut ws_key = None;
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v);
            } else if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
                upgrade_ws = true;
            } else if k.eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v);
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().unwrap_or(0);
            }
        }
    }

    if method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nConnection: close\r\n\r\n";
        return stream.write_all(resp.as_bytes()).await;
    }

    if !check_auth(cfg.secret.as_ref(), auth_header, query) {
        return write_response(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            r#"{"message":"Unauthorized"}"#,
        )
        .await;
    }

    match (method, path) {
        ("GET", "/") => {
            write_response(
                &mut stream,
                "200 OK",
                "application/json",
                r#"{"hello":"ikeep"}"#,
            )
            .await
        }
        ("GET", "/version") => {
            let body = format!(
                r#"{{"version":"{}","premium":true,"meta":true}}"#,
                env!("CARGO_PKG_VERSION")
            );
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/configs") => {
            let snap = state.snapshot.read().await;
            let body = format!(
                r#"{{"mixed-port":{},"sniff":{},"log-level":{}}}"#,
                snap.mixed_port,
                snap.sniff,
                json_escape(crate::log::level_name())
            );
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("PATCH", "/configs") => {
            let body_bytes = read_json_body(&mut stream, &buf[head_end..], content_len).await?;
            if let Some(level_str) = extract_json_string(&body_bytes, "log-level") {
                match crate::log::parse_level(&level_str) {
                    Ok(lvl) => crate::log::set_level(lvl),
                    Err(_) => {
                        return write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            r#"{"message":"invalid log-level"}"#,
                        )
                        .await;
                    }
                }
            }
            write_response(&mut stream, "204 No Content", "application/json", "").await
        }
        ("GET", "/proxies") => {
            let snap = state.snapshot.read().await;
            let mut body = String::from(
                r#"{"proxies":{"DIRECT":{"type":"Direct","name":"DIRECT"},"REJECT":{"type":"Reject","name":"REJECT"}"#,
            );
            for (tag, kind) in &snap.outbounds {
                if let Some((group_kind, all, now)) =
                    snap.router.as_ref().and_then(|r| r.group_info(tag))
                {
                    let all_json: String = all
                        .iter()
                        .map(|m| json_escape(m))
                        .collect::<Vec<_>>()
                        .join(",");
                    let _ = write!(
                        body,
                        r#",{}:{{"type":{},"name":{},"all":[{}],"now":{}}}"#,
                        json_escape(tag),
                        json_escape(&group_kind),
                        json_escape(tag),
                        all_json,
                        json_escape(&now)
                    );
                } else {
                    let _ = write!(
                        body,
                        r#",{}:{{"type":{},"name":{}}}"#,
                        json_escape(tag),
                        json_escape(kind),
                        json_escape(tag)
                    );
                }
            }
            body.push_str("}}");
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let group_raw = &p["/proxies/".len()..];
            let group_tag = percent_decode(group_raw);
            let body_bytes = read_json_body(&mut stream, &buf[head_end..], content_len).await?;
            let Some(member) = extract_json_string(&body_bytes, "name") else {
                return write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    r#"{"message":"missing name"}"#,
                )
                .await;
            };
            let snap = state.snapshot.read().await;
            let res = snap
                .router
                .as_ref()
                .ok_or("not_group")
                .and_then(|r| r.select_proxy(&group_tag, &member));
            drop(snap);
            match res {
                Ok(()) => {
                    write_response(&mut stream, "204 No Content", "application/json", "").await
                }
                Err("not_group") => {
                    write_response(
                        &mut stream,
                        "404 Not Found",
                        "application/json",
                        r#"{"message":"proxy group not found"}"#,
                    )
                    .await
                }
                Err(_) => {
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        r#"{"message":"unknown group member"}"#,
                    )
                    .await
                }
            }
        }
        ("GET", "/rules") => {
            let snap = state.snapshot.read().await;
            let mut body = String::from(r#"{"rules":["#);
            for (i, r) in snap.rules.iter().enumerate() {
                if i > 0 {
                    body.push(',');
                }
                let _ = write!(body, r#"{{"payload":{}}}"#, json_escape(r));
            }
            body.push_str("]}");
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/memory") => {
            let inuse = read_rss_bytes();
            let oslimit = read_os_limit_bytes();
            let soft_limit = crate::tuning::memory_limit();
            let (pool_cap, pool_used, pool_avail, pool_over, pressure) =
                crate::tuning::budget_detail();
            let (active_tcp, pre_auth, distinct_ips) = state
                .limit
                .read()
                .map(|l| l.snapshot())
                .unwrap_or((0, 0, 0));
            let tracked = state.tracker.active_count();
            let alive_tasks = stats::ACTIVE_TASKS.load(Relaxed);
            let reality_replay = stats::TABLE_REALITY_REPLAY.load(Relaxed);
            let dns_cache = stats::TABLE_DNS_CACHE.load(Relaxed);
            let ss2022_replay = stats::TABLE_SS2022_REPLAY.load(Relaxed);
            let udp_sessions = stats::TABLE_UDP_SESSIONS.load(Relaxed);
            let wg_tunnels = stats::TABLE_WG_TUNNELS.load(Relaxed);
            let body = format!(
                r#"{{"inuse":{inuse},"oslimit":{oslimit},"softLimit":{soft_limit},"poolCapacity":{pool_cap},"poolUsed":{pool_used},"poolAvailable":{pool_avail},"poolOverLimit":{pool_over},"pressureLevel":{pressure},"activeConnections":{active_tcp},"trackedConnections":{tracked},"preAuthConnections":{pre_auth},"distinctPeerIPs":{distinct_ips},"aliveTasks":{alive_tasks},"tables":{{"realityReplay":{reality_replay},"dnsCache":{dns_cache},"ss2022Replay":{ss2022_replay},"udpSessions":{udp_sessions},"wireguardTunnels":{wg_tunnels}}}}}"#
            );
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/debug/stats") => {
            let snap = state.snapshot.read().await;
            let inuse = read_rss_bytes();
            let oslimit = read_os_limit_bytes();
            let soft_limit = crate::tuning::memory_limit();
            let cpu_us = read_cpu_micros();
            let (pool_cap, pool_used, pool_avail, pool_over, pressure) =
                crate::tuning::budget_detail();
            let (dns_p50, dns_p95, _) = stats::DNS_LATENCY.percentiles();
            let (dial_p50, dial_p95, dial_p99) = stats::TCP_DIAL_LATENCY.percentiles();
            let dns_hits = stats::DNS_HITS.load(Relaxed);
            let dns_misses = stats::DNS_MISSES.load(Relaxed);
            let splice_hits = stats::SPLICE_HITS.load(Relaxed);
            let splice_fallbacks = stats::SPLICE_FALLBACKS.load(Relaxed);
            let udp_drops = stats::UDP_DROPS.load(Relaxed);
            let udp_pool = stats::UDP_POOL_INUSE.load(Relaxed);
            let quic_rtt = stats::QUIC_RTT_US.load(Relaxed);
            let quic_retrans = stats::QUIC_RETRANSMITS.load(Relaxed);
            let (active_tcp, pre_auth, distinct_ips) = state
                .limit
                .read()
                .map(|l| l.snapshot())
                .unwrap_or((0, 0, 0));
            let tracked = state.tracker.active_count();
            let alive_tasks = stats::ACTIVE_TASKS.load(Relaxed);
            let reality_replay = stats::TABLE_REALITY_REPLAY.load(Relaxed);
            let dns_cache = stats::TABLE_DNS_CACHE.load(Relaxed);
            let ss2022_replay = stats::TABLE_SS2022_REPLAY.load(Relaxed);
            let udp_sessions = stats::TABLE_UDP_SESSIONS.load(Relaxed);
            let wg_tunnels = stats::TABLE_WG_TUNNELS.load(Relaxed);
            let wg_tags = snap
                .router
                .as_ref()
                .map(|r| r.wireguard_tags())
                .unwrap_or_default();
            let wg_json: String = wg_tags
                .iter()
                .map(|t| json_escape(t))
                .collect::<Vec<_>>()
                .join(",");
            let body = format!(
                r#"{{"rssBytes":{inuse},"osLimitBytes":{oslimit},"softLimitBytes":{soft_limit},"cpuMicros":{cpu_us},"uptimeSeconds":{},"poolCapacity":{pool_cap},"poolUsed":{pool_used},"poolAvailable":{pool_avail},"poolOverLimit":{pool_over},"pressureLevel":{pressure},"dns":{{"hits":{dns_hits},"misses":{dns_misses},"p50Micros":{dns_p50},"p95Micros":{dns_p95}}},"tcpDial":{{"p50Micros":{dial_p50},"p95Micros":{dial_p95},"p99Micros":{dial_p99}}},"splice":{{"hits":{splice_hits},"fallbacks":{splice_fallbacks}}},"udp":{{"drops":{udp_drops},"poolInuse":{udp_pool}}},"quic":{{"rttMicros":{quic_rtt},"retransmits":{quic_retrans}}},"activeConnections":{active_tcp},"trackedConnections":{tracked},"preAuthConnections":{pre_auth},"distinctPeerIPs":{distinct_ips},"aliveTasks":{alive_tasks},"tables":{{"realityReplay":{reality_replay},"dnsCache":{dns_cache},"ss2022Replay":{ss2022_replay},"udpSessions":{udp_sessions},"wireguardTunnels":{wg_tunnels}}},"wireguardOutbounds":[{wg_json}]}}"#,
                state.started.elapsed().as_secs()
            );
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/traffic") => {
            if upgrade_ws {
                if let Some(key) = ws_key {
                    return stream_traffic_ws(stream, key).await;
                }
            }
            let up = stats::TOTAL_UPLOAD.load(Relaxed);
            let down = stats::TOTAL_DOWNLOAD.load(Relaxed);
            let body = format!(r#"{{"up":{up},"down":{down}}}"#);
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/connections") => {
            let up_total = stats::TOTAL_UPLOAD.load(Relaxed);
            let down_total = stats::TOTAL_DOWNLOAD.load(Relaxed);
            let conns = state.tracker.snapshot();
            let mut body = String::with_capacity(256 + conns.len() * 160);
            let _ = write!(
                body,
                r#"{{"downloadTotal":{down_total},"uploadTotal":{up_total},"connections":["#
            );
            for (i, c) in conns.iter().enumerate() {
                if i > 0 {
                    body.push(',');
                }
                let _ = write!(
                    body,
                    r#"{{"id":"{}","metadata":{{"network":{},"type":{},"destinationIP":"","host":{},"destinationPort":"","inbound":{},"user":{}}},"upload":{},"download":{},"start":{},"rule":{},"chains":[{}]}}"#,
                    c.id,
                    json_escape(&c.network),
                    json_escape(&c.inbound),
                    json_escape(&c.target),
                    json_escape(&c.inbound),
                    json_escape(&c.user),
                    c.upload.load(Relaxed),
                    c.download.load(Relaxed),
                    c.start_unix,
                    json_escape(&c.outbound),
                    json_escape(&c.outbound),
                );
            }
            body.push_str("]}");
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("DELETE", "/connections") => {
            state.tracker.close_all();
            write_response(&mut stream, "204 No Content", "application/json", "").await
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id_str = &p["/connections/".len()..];
            if let Ok(id) = id_str.parse::<u64>() {
                if state.tracker.close_one(id) {
                    return write_response(&mut stream, "204 No Content", "application/json", "")
                        .await;
                }
            }
            write_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"message":"connection not found"}"#,
            )
            .await
        }
        ("GET", "/users") => {
            let snap = state.snapshot.read().await;
            let mut body = String::from("[");
            for (i, acc) in snap.accounts.iter().enumerate() {
                let u = acc.snapshot();
                if i > 0 {
                    body.push(',');
                }
                let limit_str = u
                    .traffic_limit_bytes
                    .map_or_else(|| "null".to_owned(), |v| v.to_string());
                let exp_str = u
                    .expires_at
                    .map_or_else(|| "null".to_owned(), |v| v.to_string());
                let _ = write!(
                    body,
                    r#"{{"name":{},"enabled":{},"active":{},"total":{},"rejected":{},"upload":{},"download":{},"trafficLimitBytes":{},"expiresAt":{}}}"#,
                    json_escape(&u.name),
                    u.enabled,
                    u.active,
                    u.total,
                    u.rejected,
                    u.upload,
                    u.download,
                    limit_str,
                    exp_str
                );
            }
            body.push(']');
            write_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/metrics") if cfg.prometheus => {
            let snap = state.snapshot.read().await;
            let body = render_prometheus(state, &snap);
            write_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
            )
            .await
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"message":"not found"}"#,
            )
            .await
        }
    }
}

async fn stream_traffic_ws(mut stream: TcpStream, key: &str) -> io::Result<()> {
    let mut input = Vec::with_capacity(key.len() + 36);
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept_val = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, &input).as_ref());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_val}\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await??;
    let mut prev_up = stats::TOTAL_UPLOAD.load(Relaxed);
    let mut prev_down = stats::TOTAL_DOWNLOAD.load(Relaxed);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut discard = [0u8; 64];
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let cur_up = stats::TOTAL_UPLOAD.load(Relaxed);
                let cur_down = stats::TOTAL_DOWNLOAD.load(Relaxed);
                let up = cur_up.saturating_sub(prev_up);
                let down = cur_down.saturating_sub(prev_down);
                prev_up = cur_up;
                prev_down = cur_down;
                let payload = format!(r#"{{"up":{up},"down":{down}}}"#);
                let mut frame = Vec::with_capacity(4 + payload.len());
                frame.push(0x81); // FIN + text frame
                if payload.len() < 126 {
                    frame.push(payload.len() as u8);
                } else {
                    frame.push(126);
                    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                }
                frame.extend_from_slice(payload.as_bytes());
                if tokio::time::timeout(Duration::from_secs(5), stream.write_all(&frame))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            }
            got = stream.read(&mut discard) => match got {
                Ok(0) | Err(_) => return Ok(()),
                Ok(n) if (discard[0] & 0x0f) == 0x08 && n > 0 => return Ok(()),
                Ok(_) => {}
            }
        }
    }
}

fn render_prometheus(state: &ApiState, snap: &ApiSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "# TYPE ikeep_uptime_seconds gauge\nikeep_uptime_seconds {}",
        state.started.elapsed().as_secs()
    );
    let _ = writeln!(
        out,
        "# TYPE ikeep_active_connections gauge\nikeep_active_connections {}",
        state.tracker.active_count()
    );
    let _ = writeln!(
        out,
        "# TYPE ikeep_total_upload_bytes_total counter\nikeep_total_upload_bytes_total {}",
        stats::TOTAL_UPLOAD.load(Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE ikeep_total_download_bytes_total counter\nikeep_total_download_bytes_total {}",
        stats::TOTAL_DOWNLOAD.load(Relaxed)
    );
    let _ = writeln!(out, "# TYPE ikeep_protocol_events_total counter");
    crate::endings::prometheus(&mut out);
    for s in stats::snapshot_all() {
        let p = s.protocol;
        let _ = writeln!(
            out,
            "ikeep_protocol_events_total{{protocol=\"{p}\",kind=\"errors\"}} {}\nikeep_protocol_events_total{{protocol=\"{p}\",kind=\"capacity\"}} {}\nikeep_protocol_events_total{{protocol=\"{p}\",kind=\"udp_route_failed\"}} {}\nikeep_protocol_events_total{{protocol=\"{p}\",kind=\"udp_send_failed\"}} {}\nikeep_protocol_events_total{{protocol=\"{p}\",kind=\"nonce_exhausted\"}} {}\nikeep_protocol_events_total{{protocol=\"{p}\",kind=\"udp_queue_full\"}} {}\nikeep_protocol_events_total{{protocol=\"{p}\",kind=\"udp_queue_closed\"}} {}",
            s.errors, s.capacity, s.route, s.send, s.boundary, s.full, s.closed
        );
    }
    let _ = writeln!(out, "# TYPE ikeep_user_active_connections gauge");
    let _ = writeln!(out, "# TYPE ikeep_user_upload_bytes_total counter");
    let _ = writeln!(out, "# TYPE ikeep_user_download_bytes_total counter");
    for acc in &snap.accounts {
        let u = acc.snapshot();
        let name = u.name.replace('"', "\\\"");
        let _ = writeln!(
            out,
            "ikeep_user_active_connections{{user=\"{name}\"}} {}\nikeep_user_upload_bytes_total{{user=\"{name}\"}} {}\nikeep_user_download_bytes_total{{user=\"{name}\"}} {}",
            u.active, u.upload, u.download
        );
    }
    let (active_tcp, pre_auth, distinct_ips) = state
        .limit
        .read()
        .map(|l| l.snapshot())
        .unwrap_or((0, 0, 0));
    let _ = writeln!(out, "# TYPE ikeep_active_tasks gauge");
    let _ = writeln!(
        out,
        "ikeep_active_tasks {}",
        stats::ACTIVE_TASKS.load(Relaxed)
    );
    let _ = writeln!(out, "# TYPE ikeep_inbound_connections gauge");
    let _ = writeln!(out, "ikeep_inbound_connections {active_tcp}");
    let _ = writeln!(out, "# TYPE ikeep_pre_auth_connections gauge");
    let _ = writeln!(out, "ikeep_pre_auth_connections {pre_auth}");
    let _ = writeln!(out, "# TYPE ikeep_distinct_peer_ips gauge");
    let _ = writeln!(out, "ikeep_distinct_peer_ips {distinct_ips}");
    let _ = writeln!(out, "# TYPE ikeep_table_entries gauge");
    let _ = writeln!(
        out,
        "ikeep_table_entries{{table=\"reality_replay\"}} {}\nikeep_table_entries{{table=\"dns_cache\"}} {}\nikeep_table_entries{{table=\"ss2022_replay\"}} {}\nikeep_table_entries{{table=\"udp_sessions\"}} {}\nikeep_table_entries{{table=\"wireguard_tunnels\"}} {}",
        stats::TABLE_REALITY_REPLAY.load(Relaxed),
        stats::TABLE_DNS_CACHE.load(Relaxed),
        stats::TABLE_SS2022_REPLAY.load(Relaxed),
        stats::TABLE_UDP_SESSIONS.load(Relaxed),
        stats::TABLE_WG_TUNNELS.load(Relaxed),
    );
    let (pool_cap, pool_inuse, _pool_avail, pool_over, pressure) = crate::tuning::budget_detail();
    let (_, dns_p95, _) = stats::DNS_LATENCY.percentiles();
    let (dial_p50, dial_p95, dial_p99) = stats::TCP_DIAL_LATENCY.percentiles();
    let total_bytes = stats::TOTAL_UPLOAD
        .load(Relaxed)
        .saturating_add(stats::TOTAL_DOWNLOAD.load(Relaxed));
    let cpu_us = read_cpu_micros();
    let cpu_per_gib = if total_bytes >= 1024 * 1024 {
        ((u128::from(cpu_us) * (1024u128 * 1024 * 1024)) / u128::from(total_bytes)) as u64
    } else {
        0
    };
    let _ = writeln!(
        out,
        "# TYPE ikeep_dns_cache_hits_total counter\nikeep_dns_cache_hits_total {}\n# TYPE ikeep_dns_cache_misses_total counter\nikeep_dns_cache_misses_total {}\n# TYPE ikeep_dns_resolve_p95_microseconds gauge\nikeep_dns_resolve_p95_microseconds {dns_p95}\n# TYPE ikeep_tcp_dial_p50_microseconds gauge\nikeep_tcp_dial_p50_microseconds {dial_p50}\n# TYPE ikeep_tcp_dial_p95_microseconds gauge\nikeep_tcp_dial_p95_microseconds {dial_p95}\n# TYPE ikeep_tcp_dial_p99_microseconds gauge\nikeep_tcp_dial_p99_microseconds {dial_p99}\n# TYPE ikeep_memory_pool_capacity_bytes gauge\nikeep_memory_pool_capacity_bytes {pool_cap}\n# TYPE ikeep_memory_pool_inuse_bytes gauge\nikeep_memory_pool_inuse_bytes {pool_inuse}\n# TYPE ikeep_memory_pool_over_limit_bytes gauge\nikeep_memory_pool_over_limit_bytes {pool_over}\n# TYPE ikeep_memory_pressure_level gauge\nikeep_memory_pressure_level {pressure}\n# TYPE ikeep_splice_hits_total counter\nikeep_splice_hits_total {}\n# TYPE ikeep_splice_fallbacks_total counter\nikeep_splice_fallbacks_total {}\n# TYPE ikeep_udp_packets_dropped_total counter\nikeep_udp_packets_dropped_total {}\n# TYPE ikeep_udp_pool_buffers gauge\nikeep_udp_pool_buffers {}\n# TYPE ikeep_quic_rtt_microseconds gauge\nikeep_quic_rtt_microseconds {}\n# TYPE ikeep_quic_retransmits_total counter\nikeep_quic_retransmits_total {}\n# TYPE ikeep_process_cpu_microseconds_total counter\nikeep_process_cpu_microseconds_total {cpu_us}\n# TYPE ikeep_cpu_microseconds_per_gib gauge\nikeep_cpu_microseconds_per_gib {cpu_per_gib}\n# TYPE ikeep_process_resident_bytes gauge\nikeep_process_resident_bytes {}",
        stats::DNS_HITS.load(Relaxed),
        stats::DNS_MISSES.load(Relaxed),
        stats::SPLICE_HITS.load(Relaxed),
        stats::SPLICE_FALLBACKS.load(Relaxed),
        stats::UDP_DROPS.load(Relaxed),
        stats::UDP_POOL_INUSE.load(Relaxed),
        stats::QUIC_RTT_US.load(Relaxed),
        stats::QUIC_RETRANSMITS.load(Relaxed),
        read_rss_bytes(),
    );
    out
}

fn read_cpu_micros() -> u64 {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: ru points to a valid zeroed libc::rusage struct.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } == 0 {
        let ru = unsafe { ru.assume_init() };
        let user = (ru.ru_utime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(ru.ru_utime.tv_usec as u64);
        let sys = (ru.ru_stime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(ru.ru_stime.tv_usec as u64);
        return user.saturating_add(sys);
    }
    0
}

fn read_os_limit_bytes() -> u64 {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let mut limit = u64::MAX;
    // SAFETY: r is a valid writable rlimit structure.
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut r) } == 0 && r.rlim_cur != libc::RLIM_INFINITY
    {
        limit = limit.min(r.rlim_cur);
    }
    #[cfg(target_os = "macos")]
    {
        let mut total = 0u64;
        let mut len = std::mem::size_of::<u64>();
        if unsafe {
            libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&mut total as *mut u64).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            limit = limit.min(total);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let max = crate::tuning::os_memory_limit_bytes();
        if max > 0 {
            limit = limit.min(max);
        }
    }
    if limit == u64::MAX {
        0
    } else {
        limit
    }
}

fn read_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = if page > 0 { page as u64 } else { 4096 };
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                return pages * page_size;
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        #[derive(Default)]
        struct MachTaskBasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: [i32; 2],
            system_time: [i32; 2],
            policy: i32,
            suspend_count: i32,
        }
        extern "C" {
            fn mach_task_self() -> u32;
            fn task_info(
                target_task: u32,
                flavor: i32,
                task_info_out: *mut MachTaskBasicInfo,
                task_info_out_cnt: *mut u32,
            ) -> i32;
        }
        const MACH_TASK_BASIC_INFO: i32 = 20;
        let mut info = MachTaskBasicInfo::default();
        let mut count =
            (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;
        // SAFETY: info and count match MACH_TASK_BASIC_INFO layout in macOS Mach ABI.
        if unsafe {
            task_info(
                mach_task_self(),
                MACH_TASK_BASIC_INFO,
                &mut info,
                &mut count,
            )
        } == 0
        {
            return info.resident_size;
        }
    }
    0
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn api_serves_version_metrics_and_kicks_active_connection() {
        let tracker = Arc::new(ConnectionTracker::default());
        let state = Arc::new(ApiState::new(tracker.clone()));
        let mut conf = Config::default();
        conf.outbounds.push(crate::config::OutboundConfig {
            tag: "select-one".into(),
            kind: "selector".into(),
            outbounds: vec!["DIRECT".into(), "REJECT".into()],
            default: Some("DIRECT".into()),
            ..Default::default()
        });
        conf.router = Some(Arc::new(
            crate::outbound::Router::from_config(&conf).unwrap(),
        ));
        let reg = Registry::default();
        state.update(&conf, &reg).await;
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();
        let cfg = ApiRuntimeConfig {
            listen: addr,
            secret: Some(Zeroizing::new("top-secret".into())),
            prometheus: true,
        };
        let srv = tokio::spawn(serve(listener, cfg, state.clone()));

        let (mut peer, server_stream) = tokio::io::duplex(4096);
        let mut tracked = tracker.track(
            Box::new(server_stream),
            "trojan",
            Some("alice"),
            "tcp",
            "127.0.0.1:443",
            "DIRECT",
        );
        tracked.write_all(b"abc").await.unwrap();
        let mut tmp = [0u8; 3];
        peer.read_exact(&mut tmp).await.unwrap();

        async fn http_req(addr: SocketAddr, req: &str) -> String {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).await.unwrap();
            out
        }

        let unauth = http_req(addr, "GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401 "));

        let ver = http_req(
            addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(ver.contains(env!("CARGO_PKG_VERSION")));

        let conns = http_req(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(conns.contains("\"alice\""));
        assert!(conns.contains("\"127.0.0.1:443\""));

        let metrics = http_req(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(metrics.contains("ikeep_active_connections 1"));
        assert_eq!(
            metrics.matches("# TYPE ikeep_active_connections ").count(),
            1
        );
        assert!(metrics.contains("ikeep_inbound_connections "));
        assert!(metrics.contains("ikeep_memory_pool_capacity_bytes "));
        assert!(metrics.contains("ikeep_tcp_dial_p99_microseconds "));

        let del = http_req(
            addr,
            "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(del.starts_with("HTTP/1.1 204 "));

        let proxies = http_req(
            addr,
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(proxies.contains("\"DIRECT\""));
        assert!(proxies.contains("\"now\":\"DIRECT\""));

        let put_proxy = http_req(
            addr,
            "PUT /proxies/select-one HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\nContent-Length: 17\r\n\r\n{\"name\":\"REJECT\"}",
        )
        .await;
        assert!(put_proxy.starts_with("HTTP/1.1 204 "));
        let proxies2 = http_req(
            addr,
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(proxies2.contains("\"now\":\"REJECT\""));

        let rules = http_req(
            addr,
            "GET /rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(rules.contains("\"rules\""));

        let patch = http_req(
            addr,
            "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\nContent-Length: 20\r\n\r\n{\"log-level\":\"info\"}",
        )
        .await;
        assert!(patch.starts_with("HTTP/1.1 204 "));

        let debug = http_req(
            addr,
            "GET /debug/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(debug.contains("\"aliveTasks\":"));
        assert!(debug.contains("\"tables\":"));
        assert!(debug.contains("\"wireguardOutbounds\":"));
        assert!(debug.contains("\"poolCapacity\":"));
        assert!(debug.contains("\"dns\":"));
        assert!(debug.contains("\"tcpDial\":"));
        assert!(debug.contains("\"splice\":"));

        let mem = http_req(
            addr,
            "GET /memory HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\n\r\n",
        )
        .await;
        assert!(mem.contains("\"inuse\":"));
        assert!(!mem.contains("\"inuse\":0,"));
        assert!(!mem.contains("\"oslimit\":0,"));
        assert!(mem.contains("\"aliveTasks\":"));

        assert!(tracked.write_all(b"more").await.is_err());
        drop(tracked);
        assert_eq!(tracker.active_count(), 0);
        srv.abort();
    }

    #[tokio::test]
    async fn meter_over_tracked_stream_counts_global_traffic_once() {
        const N: usize = 524_288;
        // 1. Meter wrapping TrackedStream (upload + download): global counters count once.
        let (s, mut peer) = tokio::io::duplex(N * 2);
        let tr = Arc::new(ConnectionTracker::default());
        let acc = crate::users::Account::test();
        let mut m =
            acc.meter(tr.track(Box::new(s), "test", Some("alice"), "tcp", "local", "DIRECT"));

        let peer_task = tokio::spawn(async move {
            let mut got = vec![0u8; N];
            peer.read_exact(&mut got).await.unwrap();
            peer.write_all(&vec![0x3c; N]).await.unwrap();
            peer.shutdown().await.unwrap();
        });

        let up_before = stats::TOTAL_UPLOAD.load(Relaxed);
        let down_before = stats::TOTAL_DOWNLOAD.load(Relaxed);
        m.write_all(&vec![0x5a; N]).await.unwrap();
        let mut dl = vec![0u8; N];
        m.read_exact(&mut dl).await.unwrap();
        peer_task.await.unwrap();

        let up_delta = stats::TOTAL_UPLOAD.load(Relaxed) - up_before;
        let down_delta = stats::TOTAL_DOWNLOAD.load(Relaxed) - down_before;
        let snap = tr.snapshot();
        assert_eq!(snap[0].upload.load(Relaxed), N as u64);
        assert_eq!(snap[0].download.load(Relaxed), N as u64);
        let u_snap = acc.snapshot();
        assert_eq!(u_snap.upload, N as u64);
        assert_eq!(u_snap.download, N as u64);
        assert!(
            (N as u64..2 * N as u64).contains(&up_delta),
            "up_delta={up_delta}"
        );
        assert!(
            (N as u64..2 * N as u64).contains(&down_delta),
            "down_delta={down_delta}"
        );

        // 2. Un-metered TrackedStream (mixed inbound) still updates global + connection counters.
        let (s2, mut peer2) = tokio::io::duplex(N * 2);
        let mut t2 = tr.track(Box::new(s2), "mixed", None, "tcp", "local", "DIRECT");
        let p2_task = tokio::spawn(async move {
            let mut got = vec![0u8; N];
            peer2.read_exact(&mut got).await.unwrap();
            peer2.write_all(&vec![0x11; N]).await.unwrap();
        });
        let up2_before = stats::TOTAL_UPLOAD.load(Relaxed);
        let down2_before = stats::TOTAL_DOWNLOAD.load(Relaxed);
        t2.write_all(&vec![0x22; N]).await.unwrap();
        t2.read_exact(&mut dl).await.unwrap();
        p2_task.await.unwrap();
        assert!(
            (N as u64..2 * N as u64).contains(&(stats::TOTAL_UPLOAD.load(Relaxed) - up2_before))
        );
        assert!((N as u64..2 * N as u64)
            .contains(&(stats::TOTAL_DOWNLOAD.load(Relaxed) - down2_before)));

        // 3. Direct UDP accounting updates user + global counters once.
        let udp_up_before = stats::TOTAL_UPLOAD.load(Relaxed);
        let udp_down_before = stats::TOTAL_DOWNLOAD.load(Relaxed);
        acc.upload(N);
        acc.download(N);
        assert_eq!(acc.snapshot().upload, (2 * N) as u64);
        assert_eq!(acc.snapshot().download, (2 * N) as u64);
        assert!(
            (N as u64..2 * N as u64).contains(&(stats::TOTAL_UPLOAD.load(Relaxed) - udp_up_before))
        );
        assert!((N as u64..2 * N as u64)
            .contains(&(stats::TOTAL_DOWNLOAD.load(Relaxed) - udp_down_before)));
    }
}
