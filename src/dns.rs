//! Async DNS resolver with RFC 1035 UDP/TCP, DoT (tls://), DoH (https://), TTL cache, and strategy.
use crate::config::DnsConfig;
use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName, TlsConnector};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamDns {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls {
        addr: Option<SocketAddr>,
        sni: String,
        port: u16,
    },
    Https {
        bootstrap: Option<IpAddr>,
        host: String,
        port: u16,
        path: String,
    },
    Quic {
        addr: Option<SocketAddr>,
        sni: String,
        port: u16,
    },
}

fn split_host_port(raw: &str, default_port: u16) -> io::Result<(String, u16)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IPv6 DNS server address",
            ));
        };
        if tail.is_empty() {
            return Ok((ip_part.to_owned(), default_port));
        }
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS port"))?;
        return Ok((ip_part.to_owned(), port));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((h, p)) = raw.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            if port > 0 && !h.is_empty() {
                return Ok((h.to_owned(), port));
            }
        }
    }
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty DNS server host",
        ));
    }
    Ok((raw.to_owned(), default_port))
}

pub fn parse_upstream(s: &str) -> io::Result<UpstreamDns> {
    if let Some(rest) = s.strip_prefix("udp://") {
        let (h, p) = split_host_port(rest, 53)?;
        let ip: IpAddr = h.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid DNS IP: {s}"))
        })?;
        return Ok(UpstreamDns::Udp(SocketAddr::new(ip, p)));
    }
    if let Some(rest) = s.strip_prefix("tcp://") {
        let (h, p) = split_host_port(rest, 53)?;
        let ip: IpAddr = h.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid DNS IP: {s}"))
        })?;
        return Ok(UpstreamDns::Tcp(SocketAddr::new(ip, p)));
    }
    if let Some(rest) = s.strip_prefix("tls://") {
        let (host_port, sni_hint) = rest
            .split_once('#')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let (host, port) = split_host_port(host_port, 853)?;
        let addr = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));
        let sni = sni_hint
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| host.clone());
        return Ok(UpstreamDns::Tls { addr, sni, port });
    }
    if let Some(rest) = s.strip_prefix("quic://") {
        let (host_port, sni_hint) = rest
            .split_once('#')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let (host, port) = split_host_port(host_port, 853)?;
        let addr = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));
        let sni = sni_hint
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| host.clone());
        return Ok(UpstreamDns::Quic { addr, sni, port });
    }
    if let Some(rest) = s.strip_prefix("https://") {
        let (url_part, frag) = rest
            .split_once('#')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let (host_port, path) = match url_part.find('/') {
            Some(i) => (&url_part[..i], &url_part[i..]),
            None => (url_part, "/dns-query"),
        };
        let (host, port) = split_host_port(host_port, 443)?;
        let bootstrap = frag
            .filter(|x| !x.is_empty())
            .map(|ip_str| {
                ip_str.parse::<IpAddr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid DoH bootstrap IP: {ip_str}"),
                    )
                })
            })
            .transpose()?;
        return Ok(UpstreamDns::Https {
            bootstrap,
            host,
            port,
            path: path.to_owned(),
        });
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(UpstreamDns::Udp(sa));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(UpstreamDns::Udp(SocketAddr::new(ip, 53)));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid DNS server address: {s}"),
    ))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    #[default]
    AsIs,
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl Strategy {
    pub fn parse(s: &str) -> io::Result<Self> {
        match s {
            "as-is" | "as_is" => Ok(Self::AsIs),
            "prefer-ipv4" | "prefer_ipv4" => Ok(Self::PreferIpv4),
            "prefer-ipv6" | "prefer_ipv6" => Ok(Self::PreferIpv6),
            "ipv4-only" | "ipv4_only" => Ok(Self::Ipv4Only),
            "ipv6-only" | "ipv6_only" => Ok(Self::Ipv6Only),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported DNS domain-strategy",
            )),
        }
    }

    pub fn apply(self, addrs: Vec<IpAddr>) -> Vec<IpAddr> {
        match self {
            Self::AsIs => addrs,
            Self::Ipv4Only => addrs.into_iter().filter(IpAddr::is_ipv4).collect(),
            Self::Ipv6Only => addrs.into_iter().filter(IpAddr::is_ipv6).collect(),
            Self::PreferIpv4 => {
                let (mut v4, v6): (Vec<_>, Vec<_>) = addrs.into_iter().partition(IpAddr::is_ipv4);
                v4.extend(v6);
                v4
            }
            Self::PreferIpv6 => {
                let (mut v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(IpAddr::is_ipv6);
                v6.extend(v4);
                v6
            }
        }
    }
}

type Key = (String, u16);
type Answer = Result<Vec<IpAddr>, io::ErrorKind>;
type Flights = Mutex<HashMap<Key, tokio::sync::watch::Sender<Option<Answer>>>>;
#[derive(Default)]
struct Cache {
    entries: HashMap<Key, CacheEntry>,
    expiry: std::collections::BTreeSet<(Instant, Key)>,
}
impl Cache {
    fn insert(&mut self, key: Key, value: CacheEntry, cap: usize) {
        if let Some(old) = self.entries.remove(&key) {
            self.expiry.remove(&(old.expires, key.clone()));
        }
        if self.entries.len() >= cap {
            if let Some((_, old)) = self.expiry.pop_first() {
                self.entries.remove(&old);
            }
        }
        self.expiry.insert((value.expires, key.clone()));
        self.entries.insert(key, value);
        crate::stats::TABLE_DNS_CACHE
            .store(self.entries.len(), std::sync::atomic::Ordering::Relaxed);
    }
}
struct CacheEntry {
    addrs: Vec<IpAddr>,
    expires: Instant,
    refresh_after: Instant,
}

type TlsConn = TlsStream<TcpStream>;
type DohKey = (SocketAddr, String, u16);
type DotKey = (SocketAddr, String);

const POOL_MAX_IDLE: Duration = Duration::from_secs(55);
const POOL_MAX_CONNS: usize = 4;
const UPSTREAM_COOLDOWN: Duration = Duration::from_secs(10);

pub struct Resolver {
    servers: Vec<UpstreamDns>,
    tls: Option<TlsConnector>,
    doh_tls: Option<TlsConnector>,
    quic_cfg: Option<quinn::ClientConfig>,
    quic_ep_v4: tokio::sync::OnceCell<quinn::Endpoint>,
    quic_ep_v6: tokio::sync::OnceCell<quinn::Endpoint>,
    strategy: Strategy,
    cache_capacity: usize,
    min_ttl: Duration,
    max_ttl: Duration,
    query_timeout: Duration,
    cache: Mutex<Cache>,
    inflight: Flights,
    refreshing: Mutex<HashSet<Key>>,
    dot_pool: Mutex<HashMap<DotKey, Vec<(TlsConn, Instant)>>>,
    doh_h1: Mutex<HashMap<DohKey, Vec<(TlsConn, Instant)>>>,
    doh_h2: Mutex<HashMap<DohKey, ::h2::client::SendRequest<Bytes>>>,
    doh_dial_locks: Mutex<HashMap<DohKey, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    doq_conns: Mutex<HashMap<DotKey, quinn::Connection>>,
    unhealthy_until: Mutex<HashMap<usize, Instant>>,
    self_weak: Mutex<Option<Weak<Resolver>>>,
    rng: SystemRandom,
}

impl Default for Resolver {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            tls: None,
            doh_tls: None,
            quic_cfg: None,
            quic_ep_v4: tokio::sync::OnceCell::new(),
            quic_ep_v6: tokio::sync::OnceCell::new(),
            strategy: Strategy::AsIs,
            cache_capacity: 1024,
            min_ttl: Duration::from_secs(30),
            max_ttl: Duration::from_secs(3600),
            query_timeout: Duration::from_secs(3),
            cache: Mutex::default(),
            inflight: Mutex::new(HashMap::new()),
            refreshing: Mutex::new(HashSet::new()),
            dot_pool: Mutex::new(HashMap::new()),
            doh_h1: Mutex::new(HashMap::new()),
            doh_h2: Mutex::new(HashMap::new()),
            doh_dial_locks: Mutex::new(HashMap::new()),
            doq_conns: Mutex::new(HashMap::new()),
            unhealthy_until: Mutex::new(HashMap::new()),
            self_weak: Mutex::new(None),
            rng: SystemRandom::new(),
        }
    }
}

struct InflightGuard<'a> {
    map: &'a Flights,
    key: Key,
}
impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&self.key);
        }
    }
}

fn pop_pooled<K: Eq + std::hash::Hash>(
    pool: &Mutex<HashMap<K, Vec<(TlsConn, Instant)>>>,
    key: &K,
) -> Option<TlsConn> {
    let mut g = pool.lock().ok()?;
    let list = g.get_mut(key)?;
    let now = Instant::now();
    while let Some((conn, ts)) = list.pop() {
        if now.duration_since(ts) < POOL_MAX_IDLE {
            return Some(conn);
        }
    }
    None
}

fn push_pooled<K: Eq + std::hash::Hash>(
    pool: &Mutex<HashMap<K, Vec<(TlsConn, Instant)>>>,
    key: K,
    conn: TlsConn,
) {
    if let Ok(mut g) = pool.lock() {
        let list = g.entry(key).or_default();
        let now = Instant::now();
        list.retain(|(_, ts)| now.duration_since(*ts) < POOL_MAX_IDLE);
        if list.len() < POOL_MAX_CONNS {
            list.push((conn, now));
        }
    }
}

async fn decode_h1_response<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    query_timeout: Duration,
) -> io::Result<(Vec<u8>, bool)> {
    const MAX_HEAD: usize = 16384;
    const MAX_BODY: usize = 65536;
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let head_end = timeout(query_timeout, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
            if buf.len() > MAX_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DoH HTTP header too large",
                ));
            }
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await??;

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad DoH HTTP header"))?;
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") || status != "200" {
        return Err(io::Error::other("DoH HTTP status not 200"));
    }

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut peer_close = version == "HTTP/1.0";
    let mut peer_keep_alive = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            let parsed = v.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "bad DoH Content-Length")
            })?;
            if let Some(prev) = content_len {
                if prev != parsed {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting DoH Content-Length",
                    ));
                }
            }
            content_len = Some(parsed);
        } else if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let tok = tok.trim();
                if tok.eq_ignore_ascii_case("close") {
                    peer_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    peer_keep_alive = true;
                }
            }
        }
    }
    if version == "HTTP/1.0" && peer_keep_alive && !head.to_ascii_lowercase().contains("close") {
        peer_close = false;
    }

    let mut body = buf.split_off(head_end);
    if is_chunked {
        let mut out = Vec::with_capacity(512);
        let mut cur = 0usize;
        timeout(query_timeout, async {
            loop {
                let line_rel = loop {
                    if let Some(pos) = body[cur..].windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if body.len() - cur > MAX_HEAD {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "DoH chunk size line too large",
                        ));
                    }
                    let n = reader.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    body.extend_from_slice(&tmp[..n]);
                };
                let size_str = std::str::from_utf8(&body[cur..cur + line_rel])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk header"))?
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let chunk_len = usize::from_str_radix(size_str, 16)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
                cur += line_rel + 2;
                if chunk_len == 0 {
                    // Consume optional trailer headers up to terminating empty CRLF line.
                    let mut trailer_bytes = 0usize;
                    loop {
                        let tline = loop {
                            if let Some(pos) = body[cur..].windows(2).position(|w| w == b"\r\n") {
                                break pos;
                            }
                            if body.len() - cur > MAX_HEAD {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "DoH chunk trailer too large",
                                ));
                            }
                            let n = reader.read(&mut tmp).await?;
                            if n == 0 {
                                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                            }
                            body.extend_from_slice(&tmp[..n]);
                        };
                        trailer_bytes += tline + 2;
                        if trailer_bytes > MAX_HEAD {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DoH chunk trailers exceed limit",
                            ));
                        }
                        cur += tline + 2;
                        if tline == 0 {
                            break;
                        }
                    }
                    let reusable = !peer_close && cur == body.len();
                    return Ok((out, reusable));
                }
                if out.len().saturating_add(chunk_len) > MAX_BODY {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DoH response too big",
                    ));
                }
                while body.len() - cur < chunk_len + 2 {
                    let n = reader.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                if &body[cur + chunk_len..cur + chunk_len + 2] != b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing CRLF after chunk payload",
                    ));
                }
                out.extend_from_slice(&body[cur..cur + chunk_len]);
                cur += chunk_len + 2;
                if cur > 4096 {
                    body.drain(..cur);
                    cur = 0;
                }
            }
        })
        .await?
    } else if let Some(expected) = content_len {
        if expected > MAX_BODY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response too big",
            ));
        }
        while body.len() < expected {
            let n = timeout(query_timeout, reader.read(&mut tmp)).await??;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let exact = body.len() == expected;
        body.truncate(expected);
        Ok((body, !peer_close && exact))
    } else {
        while body.len() < MAX_BODY {
            let n = timeout(query_timeout, reader.read(&mut tmp)).await??;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        Ok((body, false))
    }
}

fn prune_tls_pool<K>(pool: &Mutex<HashMap<K, Vec<(TlsConn, Instant)>>>, now: Instant) {
    if let Ok(mut g) = pool.lock() {
        g.retain(|_, list| {
            list.retain(|(_, ts)| now.duration_since(*ts) < POOL_MAX_IDLE);
            !list.is_empty()
        });
    }
}

impl Resolver {
    pub fn prune_idle_pools(&self) {
        let now = Instant::now();
        prune_tls_pool(&self.dot_pool, now);
        prune_tls_pool(&self.doh_h1, now);
        if let Ok(mut g) = self.doq_conns.lock() {
            g.retain(|_, c| c.close_reason().is_none());
        }
        if let Ok(mut g) = self.unhealthy_until.lock() {
            g.retain(|_, &mut until| now < until);
        }
    }

    fn doh_dial_lock_for(&self, key: &DohKey) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        if let Ok(mut g) = self.doh_dial_locks.lock() {
            return g
                .entry(key.clone())
                .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
                .clone();
        }
        std::sync::Arc::new(tokio::sync::Mutex::new(()))
    }

    pub fn from_config_arc(cfg: Option<&DnsConfig>) -> io::Result<std::sync::Arc<Self>> {
        let arc = std::sync::Arc::new(Self::from_config(cfg)?);
        arc.attach_weak();
        Ok(arc)
    }

    pub fn attach_weak(self: &std::sync::Arc<Self>) {
        if let Ok(mut g) = self.self_weak.lock() {
            *g = Some(std::sync::Arc::downgrade(self));
        }
    }

    pub fn from_config(cfg: Option<&DnsConfig>) -> io::Result<Self> {
        let Some(cfg) = cfg else {
            return Ok(Self::default());
        };
        let strategy = cfg
            .strategy
            .as_deref()
            .map(Strategy::parse)
            .transpose()?
            .unwrap_or_default();
        let mut servers = Vec::with_capacity(cfg.servers.len());
        let mut needs_dot = false;
        let mut needs_doh = false;
        let mut needs_quic = false;
        for s in &cfg.servers {
            let u = parse_upstream(s)?;
            match u {
                UpstreamDns::Tls { .. } => needs_dot = true,
                UpstreamDns::Https { .. } => needs_doh = true,
                UpstreamDns::Quic { .. } => needs_quic = true,
                _ => {}
            }
            servers.push(u);
        }
        let tls = if needs_dot {
            Some(crate::fallback::tls_connector(false, &[b"dot"])?)
        } else {
            None
        };
        let doh_tls = if needs_doh {
            Some(crate::fallback::tls_connector(
                false,
                &[b"h2", b"http/1.1"],
            )?)
        } else {
            None
        };
        let quic_cfg = if needs_quic {
            let roots = crate::fallback::system_root_store()?;
            let provider =
                std::sync::Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
            let mut client_tls =
                tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|_| io::Error::other("DoQ TLS setup failed"))?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            client_tls.alpn_protocols = vec![b"doq".to_vec()];
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
                .map_err(|_| io::Error::other("DoQ QUIC config failed"))?;
            Some(quinn::ClientConfig::new(std::sync::Arc::new(crypto)))
        } else {
            None
        };
        let min_ttl = Duration::from_secs(cfg.min_ttl_seconds.unwrap_or(30).clamp(1, 86400));
        let max_ttl = Duration::from_secs(cfg.max_ttl_seconds.unwrap_or(3600).clamp(1, 86400));
        if min_ttl > max_ttl {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS min-ttl-seconds exceeds max-ttl-seconds",
            ));
        }
        let cache_capacity = cfg.cache_capacity.unwrap_or(1024).min(65536);
        Ok(Self {
            servers,
            tls,
            doh_tls,
            quic_cfg,
            strategy,
            cache_capacity,
            min_ttl,
            max_ttl,
            ..Self::default()
        })
    }

    pub fn families(&self, override_strategy: Option<Strategy>) -> Option<[Strategy; 2]> {
        if self.servers.is_empty() {
            return None;
        }
        match override_strategy.unwrap_or(self.strategy) {
            Strategy::PreferIpv6 => Some([Strategy::Ipv6Only, Strategy::Ipv4Only]),
            Strategy::AsIs | Strategy::PreferIpv4 => Some([Strategy::Ipv4Only, Strategy::Ipv6Only]),
            _ => None,
        }
    }
    pub async fn resolve(
        &self,
        host: &str,
        override_strategy: Option<Strategy>,
    ) -> io::Result<Vec<IpAddr>> {
        let strategy = override_strategy.unwrap_or(self.strategy);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(strategy.apply(vec![ip]));
        }
        let host = crate::config::normalized(host);
        let overall = self
            .query_timeout
            .saturating_mul(2)
            .max(Duration::from_secs(5));
        let addrs = timeout(overall, async {
            if self.servers.is_empty() {
                self.records(&host, 0).await
            } else if strategy == Strategy::Ipv4Only {
                self.records(&host, 1).await
            } else if strategy == Strategy::Ipv6Only {
                self.records(&host, 28).await
            } else {
                match tokio::join!(self.records(&host, 1), self.records(&host, 28)) {
                    (Ok(mut a), Ok(b)) => {
                        a.extend(b);
                        Ok(a)
                    }
                    (Ok(a), Err(_)) | (Err(_), Ok(a)) => Ok(a),
                    (Err(e), Err(_)) => Err(e),
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(strategy.apply(addrs))
    }

    fn maybe_refresh(&self, key: &Key) {
        if crate::tuning::pressure_level() >= 2 {
            return;
        }
        let Some(weak) = self.self_weak.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let Some(arc) = weak.upgrade() else {
            return;
        };
        let Ok(mut set) = self.refreshing.lock() else {
            return;
        };
        if !set.insert(key.clone()) {
            return;
        }
        let key_c = key.clone();
        tokio::spawn(async move {
            let _ = arc.fetch_and_cache(&key_c.0, key_c.1).await;
            if let Ok(mut set) = arc.refreshing.lock() {
                set.remove(&key_c);
            }
        });
    }

    fn store_cache(&self, key: &Key, addrs: &[IpAddr], ttl: Duration) {
        if !addrs.is_empty() && self.cache_capacity > 0 {
            let effective = ttl.clamp(self.min_ttl, self.max_ttl);
            let now = Instant::now();
            let refresh_after = now + effective.mul_f32(0.8);
            if let Ok(mut c) = self.cache.lock() {
                c.insert(
                    key.clone(),
                    CacheEntry {
                        addrs: addrs.to_vec(),
                        expires: now + effective,
                        refresh_after,
                    },
                    self.cache_capacity,
                );
            }
        }
    }

    async fn fetch_and_cache(&self, host: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
        let started = Instant::now();
        let result = if qtype == 0 {
            tokio::net::lookup_host((host, 0))
                .await
                .map(|list| (list.map(|s| s.ip()).take(32).collect(), self.min_ttl))
        } else {
            self.query_type(host, qtype).await
        };
        crate::stats::DNS_LATENCY.record_us(started.elapsed().as_micros() as u64);
        let key = (host.to_owned(), qtype);
        result.map(|(addrs, ttl)| {
            self.store_cache(&key, &addrs, ttl);
            addrs
        })
    }

    async fn records(&self, host: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
        let key = (host.to_owned(), qtype);
        // Subscribe under the same lock as leader election. A dropped leader
        // closes the channel and waiters elect a replacement without a timeout.
        loop {
            let follower = {
                let mut map = self
                    .inflight
                    .lock()
                    .map_err(|_| io::Error::other("DNS lock"))?;
                let hit = self.cache.lock().ok().and_then(|c| {
                    let now = Instant::now();
                    c.entries
                        .get(&key)
                        .filter(|e| e.expires > now)
                        .map(|e| (e.addrs.clone(), now >= e.refresh_after))
                });
                if let Some((addrs, near_expiry)) = hit {
                    crate::stats::inc(&crate::stats::DNS_HITS);
                    if near_expiry {
                        self.maybe_refresh(&key);
                    }
                    return Ok(addrs);
                }
                if let Some(tx) = map.get(&key) {
                    Some(tx.subscribe())
                } else {
                    map.insert(key.clone(), tokio::sync::watch::channel(None).0);
                    None
                }
            };
            let Some(mut rx) = follower else { break };
            let _ = rx.wait_for(Option::is_some).await;
            let answer = rx.borrow().clone();
            if let Some(res) = answer {
                return res.map_err(io::Error::from);
            }
        }
        crate::stats::inc(&crate::stats::DNS_MISSES);
        let _owner = InflightGuard {
            map: &self.inflight,
            key: key.clone(),
        };
        let answer = self.fetch_and_cache(host, qtype).await;
        if let Ok(map) = self.inflight.lock() {
            if let Some(tx) = map.get(&key) {
                if tx.receiver_count() > 0 {
                    tx.send_replace(Some(answer.as_ref().cloned().map_err(io::Error::kind)));
                }
            }
        }
        answer
    }

    async fn query_type(&self, host: &str, qtype: u16) -> io::Result<(Vec<IpAddr>, Duration)> {
        let mut id_bytes = [0u8; 2];
        self.rng
            .fill(&mut id_bytes)
            .map_err(|_| io::Error::other("RNG unavailable"))?;
        let id = u16::from_be_bytes(id_bytes);
        let pkt = encode_query(id, host, qtype)?;
        let now = Instant::now();
        let (mut healthy, mut cooled): (Vec<usize>, Vec<usize>) = (Vec::new(), Vec::new());
        {
            let map = self.unhealthy_until.lock().ok();
            for i in 0..self.servers.len() {
                if map
                    .as_ref()
                    .and_then(|m| m.get(&i))
                    .is_some_and(|&until| until > now)
                {
                    cooled.push(i);
                } else {
                    healthy.push(i);
                }
            }
        }
        healthy.extend(cooled);
        let overall = self.query_timeout.saturating_mul(2);
        timeout(overall, async {
            for idx in healthy {
                match self
                    .query_upstream_entry(&self.servers[idx], id, &pkt)
                    .await
                {
                    Ok(res) => {
                        if let Ok(mut map) = self.unhealthy_until.lock() {
                            map.remove(&idx);
                        }
                        return Ok(res);
                    }
                    Err(_) => {
                        if let Ok(mut map) = self.unhealthy_until.lock() {
                            map.insert(idx, Instant::now() + UPSTREAM_COOLDOWN);
                        }
                    }
                }
            }
            Err::<(Vec<IpAddr>, Duration), io::Error>(io::Error::other("no DNS server answered"))
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    async fn query_upstream_entry(
        &self,
        upstream: &UpstreamDns,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        match upstream {
            UpstreamDns::Udp(server) => self.query_server(*server, id, pkt).await,
            UpstreamDns::Tcp(server) => self.query_tcp(*server, id, pkt).await,
            UpstreamDns::Tls { addr, sni, port } => {
                let target = match addr {
                    Some(sa) => *sa,
                    None => timeout(
                        self.query_timeout,
                        tokio::net::lookup_host((sni.as_str(), *port)),
                    )
                    .await??
                    .next()
                    .ok_or_else(|| io::Error::other("DoT server host resolved empty"))?,
                };
                self.query_dot(target, sni, id, pkt).await
            }
            UpstreamDns::Https {
                bootstrap,
                host,
                port,
                path,
            } => {
                let target = if let Ok(ip) = host.parse::<IpAddr>() {
                    SocketAddr::new(ip, *port)
                } else if let Some(ip) = bootstrap {
                    SocketAddr::new(*ip, *port)
                } else {
                    timeout(
                        self.query_timeout,
                        tokio::net::lookup_host((host.as_str(), *port)),
                    )
                    .await??
                    .next()
                    .ok_or_else(|| io::Error::other("DoH server host resolved empty"))?
                };
                self.query_doh(target, host, *port, path, id, pkt).await
            }
            UpstreamDns::Quic { addr, sni, port } => {
                let target = match addr {
                    Some(sa) => *sa,
                    None => timeout(
                        self.query_timeout,
                        tokio::net::lookup_host((sni.as_str(), *port)),
                    )
                    .await??
                    .next()
                    .ok_or_else(|| io::Error::other("DoQ server host resolved empty"))?,
                };
                self.query_doq(target, sni, id, pkt).await
            }
        }
    }

    async fn doq_exchange(
        &self,
        conn: &quinn::Connection,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let (mut send, mut recv) = timeout(self.query_timeout, conn.open_bi())
            .await?
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut msg = Vec::with_capacity(2 + pkt.len());
        msg.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        msg.extend_from_slice(pkt);
        let buf = timeout(self.query_timeout, async {
            send.write_all(&msg).await?;
            send.finish().map_err(|e| io::Error::other(e.to_string()))?;
            let mut rlen = [0u8; 2];
            recv.read_exact(&mut rlen)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            let size = u16::from_be_bytes(rlen) as usize;
            let mut buf = vec![0u8; size];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok::<_, io::Error>(buf)
        })
        .await??;
        match decode_response(id, &buf)? {
            Decoded::Truncated => Err(io::Error::other("truncated DoQ DNS response")),
            Decoded::Answers(addrs, ttl) => Ok((addrs, ttl)),
        }
    }

    async fn query_doq(
        &self,
        server: SocketAddr,
        sni: &str,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let key = (server, sni.to_owned());
        let cached = self
            .doq_conns
            .lock()
            .ok()
            .and_then(|g| g.get(&key).filter(|c| c.close_reason().is_none()).cloned());
        if let Some(conn) = cached {
            if let Ok(res) = self.doq_exchange(&conn, id, pkt).await {
                return Ok(res);
            }
            if let Ok(mut g) = self.doq_conns.lock() {
                g.remove(&key);
            }
        }
        let client_cfg = self
            .quic_cfg
            .as_ref()
            .ok_or_else(|| io::Error::other("DNS DoQ client config missing"))?;
        let ep_cell = if server.is_ipv4() {
            &self.quic_ep_v4
        } else {
            &self.quic_ep_v6
        };
        let ep = ep_cell
            .get_or_try_init(|| async {
                let bind = if server.is_ipv4() {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                } else {
                    SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                };
                let mut ep = quinn::Endpoint::client(bind)?;
                ep.set_default_client_config(client_cfg.clone());
                Ok::<_, io::Error>(ep)
            })
            .await?;
        let connecting = ep
            .connect(server, sni)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let conn = timeout(self.query_timeout, connecting)
            .await?
            .map_err(|e| io::Error::other(e.to_string()))?;
        if let Ok(mut g) = self.doq_conns.lock() {
            g.insert(key, conn.clone());
        }
        self.doq_exchange(&conn, id, pkt).await
    }

    async fn dot_exchange(
        &self,
        tls: &mut TlsConn,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let len = (pkt.len() as u16).to_be_bytes();
        timeout(self.query_timeout, async {
            tls.write_all(&len).await?;
            tls.write_all(pkt).await?;
            tls.flush().await
        })
        .await??;
        let mut rlen = [0u8; 2];
        timeout(self.query_timeout, tls.read_exact(&mut rlen)).await??;
        let size = u16::from_be_bytes(rlen) as usize;
        let mut buf = vec![0u8; size];
        timeout(self.query_timeout, tls.read_exact(&mut buf)).await??;
        match decode_response(id, &buf)? {
            Decoded::Truncated => Err(io::Error::other("truncated DoT DNS response")),
            Decoded::Answers(addrs, ttl) => Ok((addrs, ttl)),
        }
    }

    async fn connect_tls(
        &self,
        connector: Option<&TlsConnector>,
        server: SocketAddr,
        sni: &str,
    ) -> io::Result<TlsConn> {
        let connector = connector.ok_or_else(|| io::Error::other("DNS TLS connector missing"))?;
        let tcp = timeout(self.query_timeout, TcpStream::connect(server)).await??;
        let _ = tcp.set_nodelay(true);
        let name = ServerName::try_from(sni.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS TLS SNI"))?;
        timeout(self.query_timeout, connector.connect(name, tcp)).await?
    }

    async fn query_dot(
        &self,
        server: SocketAddr,
        sni: &str,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let key = (server, sni.to_owned());
        let pooled = pop_pooled(&self.dot_pool, &key);
        if let Some(mut tls) = pooled {
            if let Ok(res) = self.dot_exchange(&mut tls, id, pkt).await {
                push_pooled(&self.dot_pool, key, tls);
                return Ok(res);
            }
        }
        let mut tls = self.connect_tls(self.tls.as_ref(), server, sni).await?;
        let res = self.dot_exchange(&mut tls, id, pkt).await?;
        push_pooled(&self.dot_pool, key, tls);
        Ok(res)
    }

    async fn doh_h2_exchange(
        &self,
        tx: &mut ::h2::client::SendRequest<Bytes>,
        host: &str,
        port: u16,
        path: &str,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let authority = if port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let uri = format!("https://{authority}{path}");
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .header("content-length", pkt.len().to_string())
            .body(())
            .map_err(|_| io::Error::other("invalid DoH H2 request"))?;
        let (resp_fut, mut send_stream) = tx.send_request(req, false).map_err(io::Error::other)?;
        send_stream
            .send_data(Bytes::copy_from_slice(pkt), true)
            .map_err(io::Error::other)?;
        let resp = timeout(self.query_timeout, resp_fut)
            .await?
            .map_err(io::Error::other)?;
        if resp.status() != http::StatusCode::OK {
            return Err(io::Error::other("DoH HTTP/2 status not 200"));
        }
        let mut body_stream = resp.into_body();
        let mut body = Vec::with_capacity(512);
        timeout(self.query_timeout, async {
            while let Some(chunk) = body_stream.data().await {
                let chunk = chunk.map_err(io::Error::other)?;
                if body.len() + chunk.len() > 65536 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DoH H2 response too big",
                    ));
                }
                body.extend_from_slice(&chunk);
                let _ = body_stream.flow_control().release_capacity(chunk.len());
            }
            Ok::<(), io::Error>(())
        })
        .await??;
        match decode_response(id, &body)? {
            Decoded::Truncated => Err(io::Error::other("truncated DoH DNS response")),
            Decoded::Answers(addrs, ttl) => Ok((addrs, ttl)),
        }
    }

    async fn doh_h1_exchange(
        &self,
        tls: &mut TlsConn,
        host: &str,
        port: u16,
        path: &str,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<((Vec<IpAddr>, Duration), bool)> {
        let host_hdr = if port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            pkt.len()
        );
        timeout(self.query_timeout, async {
            tls.write_all(req.as_bytes()).await?;
            tls.write_all(pkt).await?;
            tls.flush().await
        })
        .await??;

        let (body, reusable) = decode_h1_response(tls, self.query_timeout).await?;
        match decode_response(id, &body)? {
            Decoded::Truncated => Err(io::Error::other("truncated DoH DNS response")),
            Decoded::Answers(addrs, ttl) => Ok(((addrs, ttl), reusable)),
        }
    }

    async fn query_doh(
        &self,
        server: SocketAddr,
        host: &str,
        port: u16,
        path: &str,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let key = (server, host.to_owned(), port);
        // 1. Try existing multiplexed HTTP/2 client first.
        if let Some(tx) = self.doh_h2.lock().ok().and_then(|g| g.get(&key).cloned()) {
            if let Ok(Ok(mut ready)) = timeout(self.query_timeout, tx.ready()).await {
                if let Ok(res) = self
                    .doh_h2_exchange(&mut ready, host, port, path, id, pkt)
                    .await
                {
                    return Ok(res);
                }
            }
            if let Ok(mut g) = self.doh_h2.lock() {
                g.remove(&key);
            }
        }
        // 2. Try pooled HTTP/1.1 keep-alive connection.
        if let Some(mut tls) = pop_pooled(&self.doh_h1, &key) {
            if let Ok((res, keep)) = self
                .doh_h1_exchange(&mut tls, host, port, path, id, pkt)
                .await
            {
                if keep {
                    push_pooled(&self.doh_h1, key, tls);
                }
                return Ok(res);
            }
        }
        // 3. Coalesce cold TLS/H2 handshake per upstream across concurrent queries.
        let dial_lock = self.doh_dial_lock_for(&key);
        let dial_guard = dial_lock.lock().await;
        let coalesced = self.doh_h2.lock().ok().and_then(|g| g.get(&key).cloned());
        if let Some(tx) = coalesced {
            drop(dial_guard);
            if let Ok(Ok(mut ready)) = timeout(self.query_timeout, tx.ready()).await {
                if let Ok(res) = self
                    .doh_h2_exchange(&mut ready, host, port, path, id, pkt)
                    .await
                {
                    return Ok(res);
                }
            }
            return Err(io::Error::other("DoH H2 coalesced query failed"));
        }
        let mut tls = self
            .connect_tls(self.doh_tls.as_ref().or(self.tls.as_ref()), server, host)
            .await?;
        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        if is_h2 {
            let (tx, conn) = timeout(
                self.query_timeout,
                ::h2::client::Builder::new().handshake::<_, Bytes>(tls),
            )
            .await?
            .map_err(io::Error::other)?;
            tokio::spawn(async move {
                let _task = crate::stats::CounterGuard::enter(&crate::stats::ACTIVE_TASKS);
                let _ = conn.await;
            });
            let mut ready = timeout(self.query_timeout, tx.clone().ready())
                .await?
                .map_err(io::Error::other)?;
            if let Ok(mut g) = self.doh_h2.lock() {
                g.insert(key.clone(), tx);
            }
            drop(dial_guard);
            return self
                .doh_h2_exchange(&mut ready, host, port, path, id, pkt)
                .await;
        }
        drop(dial_guard);
        let (res, keep) = self
            .doh_h1_exchange(&mut tls, host, port, path, id, pkt)
            .await?;
        if keep {
            push_pooled(&self.doh_h1, key, tls);
        }
        Ok(res)
    }

    async fn query_server(
        &self,
        server: SocketAddr,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let bind = if server.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(server).await?;
        timeout(self.query_timeout, sock.send(pkt)).await??;
        let mut resp = [0u8; 2048];
        let n = timeout(self.query_timeout, sock.recv(&mut resp)).await??;
        match decode_response(id, &resp[..n])? {
            Decoded::Truncated => self.query_tcp(server, id, pkt).await,
            Decoded::Answers(addrs, ttl) => Ok((addrs, ttl)),
        }
    }

    async fn query_tcp(
        &self,
        server: SocketAddr,
        id: u16,
        pkt: &[u8],
    ) -> io::Result<(Vec<IpAddr>, Duration)> {
        let mut stream = timeout(self.query_timeout, TcpStream::connect(server)).await??;
        let len = (pkt.len() as u16).to_be_bytes();
        timeout(self.query_timeout, async {
            stream.write_all(&len).await?;
            stream.write_all(pkt).await
        })
        .await??;
        let mut rlen = [0u8; 2];
        timeout(self.query_timeout, stream.read_exact(&mut rlen)).await??;
        let size = u16::from_be_bytes(rlen) as usize;
        if size > 65535 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS TCP too big",
            ));
        }
        let mut buf = vec![0u8; size];
        timeout(self.query_timeout, stream.read_exact(&mut buf)).await??;
        match decode_response(id, &buf)? {
            Decoded::Truncated => Err(io::Error::other("truncated TCP DNS response")),
            Decoded::Answers(addrs, ttl) => Ok((addrs, ttl)),
        }
    }
}

pub fn encode_query(id: u16, host: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0; 6]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label",
            ));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

enum Decoded {
    Truncated,
    Answers(Vec<IpAddr>, Duration),
}

fn skip_name(buf: &[u8], mut pos: usize) -> io::Result<usize> {
    let mut jumps = 0usize;
    let mut end_pos = None;
    loop {
        if pos >= buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS name",
            ));
        }
        let b = buf[pos];
        if b == 0 {
            return Ok(end_pos.unwrap_or(pos + 1));
        }
        if b & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DNS pointer",
                ));
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (usize::from(b & 0x3f) << 8) | usize::from(buf[pos + 1]);
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS pointer loop",
                ));
            }
        } else if b & 0xc0 == 0 {
            pos += 1 + usize::from(b);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS label tag",
            ));
        }
    }
}

fn decode_response(expected_id: u16, buf: &[u8]) -> io::Result<Decoded> {
    if buf.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DNS packet",
        ));
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if id != expected_id || (flags & 0x8000) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DNS header",
        ));
    }
    if (flags & 0x0200) != 0 {
        return Ok(Decoded::Truncated);
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        return Ok(Decoded::Answers(Vec::new(), Duration::from_secs(30)));
    }
    if rcode != 0 {
        return Err(io::Error::other(format!("DNS server rcode {rcode}")));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS question",
            ));
        }
        pos += 4;
    }
    let mut addrs = Vec::new();
    let mut min_ttl = 3600u32;
    for _ in 0..ancount {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS answer",
            ));
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS rdata",
            ));
        }
        if rclass == 1 {
            match (rtype, rdlen) {
                (1, 4) => {
                    let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
                    addrs.push(IpAddr::V4(ip));
                    min_ttl = min_ttl.min(ttl);
                }
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&buf[pos..pos + 16]);
                    let ip = Ipv6Addr::from(octets);
                    addrs.push(IpAddr::V6(ip));
                    min_ttl = min_ttl.min(ttl);
                }
                _ => {}
            }
        }
        pos += rdlen;
    }
    Ok(Decoded::Answers(
        addrs,
        Duration::from_secs(u64::from(min_ttl)),
    ))
}

#[cfg(test)]
pub(crate) fn fuzz_decode(data: &[u8]) {
    let _ = decode_response(0x1234, data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_upstream(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_decode_dns_packet_with_compression() {
        let q = encode_query(0x1234, "example.com", 1).unwrap();
        // Build response echoing question + compressed A record 93.184.216.34 TTL 120
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01;
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);

        let Decoded::Answers(addrs, ttl) = decode_response(0x1234, &resp).unwrap() else {
            panic!("expected answers");
        };
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(ttl, Duration::from_secs(120));
    }

    #[test]
    fn strategy_filters_and_orders() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(Strategy::PreferIpv4.apply(vec![v6, v4]), vec![v4, v6]);
        assert_eq!(Strategy::PreferIpv6.apply(vec![v4, v6]), vec![v6, v4]);
        assert_eq!(Strategy::Ipv4Only.apply(vec![v6, v4]), vec![v4]);
        assert_eq!(Strategy::Ipv6Only.apply(vec![v6, v4]), vec![v6]);
    }

    #[test]
    fn parses_udp_tcp_dot_and_doh_upstreams() {
        assert_eq!(
            parse_upstream("1.1.1.1").unwrap(),
            UpstreamDns::Udp("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("tcp://8.8.8.8:5353").unwrap(),
            UpstreamDns::Tcp("8.8.8.8:5353".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("tls://1.1.1.1:853#cloudflare-dns.com").unwrap(),
            UpstreamDns::Tls {
                addr: Some("1.1.1.1:853".parse().unwrap()),
                sni: "cloudflare-dns.com".to_owned(),
                port: 853,
            }
        );
        assert_eq!(
            parse_upstream("https://dns.google/dns-query#8.8.8.8").unwrap(),
            UpstreamDns::Https {
                bootstrap: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                host: "dns.google".to_owned(),
                port: 443,
                path: "/dns-query".to_owned(),
            }
        );
        assert_eq!(
            parse_upstream("quic://94.140.14.14:853#dns.adguard-dns.com").unwrap(),
            UpstreamDns::Quic {
                addr: Some("94.140.14.14:853".parse().unwrap()),
                sni: "dns.adguard-dns.com".to_owned(),
                port: 853,
            }
        );
        assert!(parse_upstream("ftp://1.1.1.1").is_err());
    }

    #[test]
    fn dns_decoder_fuzz_resistance_and_pointer_loop_guard() {
        // Explicit DNS compression pointer self-loop (0xc0 0x0c pointing to offset 12)
        let mut loop_pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        loop_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert!(decode_response(0x1234, &loop_pkt).is_err());

        let mut seed = 0xf00d_beef_cafe_1234u64;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for iter in 0..1500usize {
            let len = (iter * 23) % 512;
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let _ = decode_response(0x1234, &buf);
        }
    }

    #[tokio::test]
    async fn record_families_do_not_poison_each_other() {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut r = Resolver::default();
        r.servers
            .push(parse_upstream(&s.local_addr().unwrap().to_string()).unwrap());
        tokio::spawn(async move {
            loop {
                let mut buf = [0; 512];
                let (n, p) = s.recv_from(&mut buf).await.unwrap();
                let mut a = buf[..n].to_vec();
                a[2] = 129;
                a[3] = 128;
                a[7] = 1;
                let q = a[n - 3];
                a.extend_from_slice(&[192, 12, 0, q, 0, 1, 0, 0, 0, 120]);
                if q == 1 {
                    a.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
                } else {
                    a.extend_from_slice(&[0, 16]);
                    a.extend_from_slice(&[1; 16]);
                }
                s.send_to(&a, p).await.unwrap();
            }
        });
        for (host, strat) in [
            ("a.test", Strategy::Ipv4Only),
            ("a.test", Strategy::Ipv6Only),
            ("b.test", Strategy::Ipv6Only),
        ] {
            let ips = r.resolve(host, Some(strat)).await.unwrap();
            assert_eq!(ips.len(), 1);
            assert_eq!(ips[0].is_ipv4(), strat == Strategy::Ipv4Only);
        }
    }

    fn make_local_tls_pair(alpn: &[&[u8]]) -> (tokio_rustls::TlsAcceptor, TlsConnector) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
            cert.signing_key.serialize_der().into(),
        );
        let provider =
            std::sync::Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_cfg =
            tokio_rustls::rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
        srv_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(srv_cfg));

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut cli_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let connector = TlsConnector::from(std::sync::Arc::new(cli_cfg));
        (acceptor, connector)
    }

    fn mock_dns_answer(req: &[u8]) -> Vec<u8> {
        let mut resp = req.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]);
        resp
    }

    #[tokio::test]
    async fn dot_pool_reuses_tls_connection_across_queries() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        let (acceptor, connector) = make_local_tls_pair(&[b"dot"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = std::sync::Arc::new(AtomicUsize::new(0));
        let accepts_c = accepts.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepts_c.fetch_add(1, Relaxed);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    loop {
                        let mut len_b = [0u8; 2];
                        if tls.read_exact(&mut len_b).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_b) as usize;
                        let mut req = vec![0u8; len];
                        if tls.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let ans = mock_dns_answer(&req);
                        if tls
                            .write_all(&(ans.len() as u16).to_be_bytes())
                            .await
                            .is_err()
                            || tls.write_all(&ans).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let mut r = Resolver {
            tls: Some(connector),
            ..Default::default()
        };
        r.servers.push(UpstreamDns::Tls {
            addr: Some(addr),
            sni: "localhost".into(),
            port: addr.port(),
        });
        for host in ["one.dot.test", "two.dot.test", "three.dot.test"] {
            let ips = r.resolve(host, Some(Strategy::Ipv4Only)).await.unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]);
        }
        assert_eq!(accepts.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn doh_h2_multiplexes_queries_on_single_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        let (acceptor, connector) = make_local_tls_pair(&[b"h2", b"http/1.1"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = std::sync::Arc::new(AtomicUsize::new(0));
        let accepts_c = accepts.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepts_c.fetch_add(1, Relaxed);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = ::h2::server::Builder::new()
                        .handshake::<_, Bytes>(tls)
                        .await
                    else {
                        return;
                    };
                    while let Some(Ok((mut req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let mut body = Vec::new();
                            while let Some(Ok(c)) = req.body_mut().data().await {
                                body.extend_from_slice(&c);
                            }
                            let ans = mock_dns_answer(&body);
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            if let Ok(mut tx) = respond.send_response(resp, false) {
                                let _ = tx.send_data(Bytes::from(ans), true);
                            }
                        });
                    }
                });
            }
        });

        let mut r = Resolver {
            doh_tls: Some(connector),
            ..Default::default()
        };
        r.servers.push(UpstreamDns::Https {
            bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            host: "localhost".into(),
            port: addr.port(),
            path: "/dns-query".into(),
        });
        let (a, b, c) = tokio::join!(
            r.resolve("h2-a.test", Some(Strategy::Ipv4Only)),
            r.resolve("h2-b.test", Some(Strategy::Ipv4Only)),
            r.resolve("h2-c.test", Some(Strategy::Ipv4Only)),
        );
        for res in [a, b, c] {
            assert_eq!(
                res.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
            );
        }
        assert_eq!(accepts.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn unhealthy_upstream_enters_cooldown_and_background_refreshes() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let bad_hits_c = bad_hits.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = bad_listener.accept().await {
                bad_hits_c.fetch_add(1, Relaxed);
                drop(s);
            }
        });

        let good_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_sock.local_addr().unwrap();
        let good_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let good_hits_c = good_hits.clone();
        tokio::spawn(async move {
            loop {
                let mut buf = [0u8; 512];
                let Ok((n, p)) = good_sock.recv_from(&mut buf).await else {
                    break;
                };
                good_hits_c.fetch_add(1, Relaxed);
                let mut a = mock_dns_answer(&buf[..n]);
                a[n - 3] = buf[n - 3];
                let _ = good_sock.send_to(&a, p).await;
            }
        });

        let cfg = DnsConfig {
            servers: vec![format!("tcp://{bad_addr}"), good_addr.to_string()],
            strategy: Some("ipv4-only".into()),
            min_ttl_seconds: Some(1),
            ..Default::default()
        };
        let r = Resolver::from_config_arc(Some(&cfg)).unwrap();

        assert_eq!(
            r.resolve("one.cool.test", None).await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        assert_eq!(bad_hits.load(Relaxed), 1);
        assert_eq!(good_hits.load(Relaxed), 1);

        // Next cold query must skip bad server (still in cooldown) and go straight to healthy server.
        assert_eq!(
            r.resolve("two.cool.test", None).await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        assert_eq!(bad_hits.load(Relaxed), 1);
        assert_eq!(good_hits.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn doh_h1_supports_chunked_trailers_close_and_keepalive_reuse() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        let (acc, cli) = make_local_tls_pair(&[b"http/1.1"]);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let accepts = std::sync::Arc::new(AtomicUsize::new(0));
        let accepts_c = accepts.clone();
        let srv = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                accepts_c.fetch_add(1, Relaxed);
                let acc = acc.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(s).await else {
                        return;
                    };
                    // Serve two sequential keep-alive chunked responses with trailers.
                    for req_idx in 0..2 {
                        let mut raw = Vec::new();
                        let head_end = loop {
                            let mut q = [0u8; 1024];
                            let Ok(n) = tls.read(&mut q).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            raw.extend_from_slice(&q[..n]);
                            if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p + 4;
                            }
                        };
                        let hdr = std::str::from_utf8(&raw[..head_end]).unwrap_or("");
                        let clen = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while raw.len() < head_end + clen {
                            let mut q = [0u8; 1024];
                            let Ok(n) = tls.read(&mut q).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            raw.extend_from_slice(&q[..n]);
                        }
                        let ans = mock_dns_answer(&raw[head_end..head_end + clen]);
                        let split = ans.len() / 2;
                        let part1 = &ans[..split];
                        let part2 = &ans[split..];
                        let close_hdr = if req_idx == 1 {
                            "Connection: close\r\n"
                        } else {
                            ""
                        };
                        let mut frame = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n{close_hdr}\r\n{:x};ext=1\r\n",
                            part1.len()
                        )
                        .into_bytes();
                        frame.extend_from_slice(part1);
                        frame.extend_from_slice(format!("\r\n{:x}\r\n", part2.len()).as_bytes());
                        frame.extend_from_slice(part2);
                        frame.extend_from_slice(b"\r\n0\r\nX-Trailer: done\r\n\r\n");
                        if tls.write_all(&frame).await.is_err() || tls.flush().await.is_err() {
                            return;
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                });
            }
        });

        let mut r = Resolver {
            doh_tls: Some(cli),
            query_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        r.servers.push(UpstreamDns::Https {
            bootstrap: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            host: "localhost".into(),
            port: addr.port(),
            path: "/dns-query".into(),
        });
        assert_eq!(
            r.resolve("chunked-1.test", Some(Strategy::Ipv4Only))
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        // Second query reuses the pooled keep-alive TLS socket without hitting Connection: close EOF hang.
        assert_eq!(
            r.resolve("chunked-2.test", Some(Strategy::Ipv4Only))
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        assert_eq!(accepts.load(Relaxed), 1);

        // Connection: close response returns reusable=false even when chunked/Content-Length valid.
        let pkt = encode_query(77, "chunked-close.test", 1).unwrap();
        let ans = mock_dns_answer(&pkt);
        let raw_close = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ans.len()
        );
        let mut cursor = std::io::Cursor::new([raw_close.into_bytes(), ans.clone()].concat());
        let (decoded, reusable) = decode_h1_response(&mut cursor, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(decoded, ans);
        assert!(!reusable);
        srv.abort();
    }
}
