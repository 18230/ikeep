//! Stage the entire generation, including newly bound sockets, before changing live listeners.
use crate::{
    anytls, api,
    config::{Config, Rule},
    hysteria2, log,
    outbound::Direct,
    reality, ss2022, stats, trojan, tuic, users, vmess,
};
use quinn::Endpoint;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};

tokio::task_local! {
    static PRE_AUTH: Arc<Mutex<Option<PreAuthPermit>>>;
}

pub fn scope_pre_auth<F: std::future::Future>(
    pre_auth: PreAuthPermit,
    fut: F,
) -> impl std::future::Future<Output = F::Output> {
    PRE_AUTH.scope(Arc::new(Mutex::new(Some(pre_auth))), fut)
}

pub fn release_pre_auth() {
    let _ = PRE_AUTH.try_with(|slot| {
        if let Ok(mut guard) = slot.lock() {
            guard.take();
        }
    });
}

#[derive(Clone, Default)]
pub struct Limit {
    active: Arc<AtomicUsize>,
    pre_auth: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max: usize,
    max_per_ip: usize,
    max_pre_auth: usize,
}
pub struct Permit {
    active: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}
pub struct PreAuthPermit(Arc<AtomicUsize>);
impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Relaxed);
        if let Ok(mut map) = self.per_ip.lock() {
            if let Some(count) = map.get_mut(&self.ip) {
                if *count <= 1 {
                    map.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
            if map.is_empty() && map.capacity() > 1024 {
                map.shrink_to_fit();
            }
        }
    }
}
impl Limit {
    pub fn snapshot(&self) -> (usize, usize, usize) {
        let distinct_ips = self.per_ip.lock().map(|m| m.len()).unwrap_or(0);
        (
            self.active.load(Relaxed),
            self.pre_auth.load(Relaxed),
            distinct_ips,
        )
    }

    pub fn acquire_ip(&self, ip: IpAddr) -> Result<(Permit, PreAuthPermit), ()> {
        let ip = ip.to_canonical();
        self.pre_auth
            .try_update(Relaxed, Relaxed, |n| {
                (n < self.max_pre_auth).then_some(n + 1)
            })
            .map_err(|_| ())?;
        let pre = PreAuthPermit(self.pre_auth.clone());

        if self
            .active
            .try_update(Relaxed, Relaxed, |n| (n < self.max).then_some(n + 1))
            .is_err()
        {
            return Err(());
        }

        let ip_ok = if let Ok(mut map) = self.per_ip.lock() {
            let entry = map.entry(ip).or_insert(0);
            if *entry < self.max_per_ip {
                *entry += 1;
                true
            } else {
                false
            }
        } else {
            false
        };
        if !ip_ok {
            self.active.fetch_sub(1, Relaxed);
            return Err(());
        }

        Ok((
            Permit {
                active: self.active.clone(),
                per_ip: self.per_ip.clone(),
                ip,
            },
            pre,
        ))
    }
}
fn bind_tcp(addr: SocketAddr, tfo: bool) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    if tfo {
        use std::os::fd::AsRawFd;
        extern "C" {
            fn setsockopt(
                s: std::ffi::c_int,
                level: std::ffi::c_int,
                optname: std::ffi::c_int,
                optval: *const std::ffi::c_void,
                optlen: u32,
            ) -> std::ffi::c_int;
        }
        let qlen: std::ffi::c_int = 256;
        let rc = unsafe {
            setsockopt(
                sock.as_raw_fd(),
                6,  // IPPROTO_TCP
                23, // TCP_FASTOPEN
                (&raw const qlen).cast(),
                std::mem::size_of::<std::ffi::c_int>() as u32,
            )
        };
        if rc != 0 {
            log::warn(format_args!(
                "setsockopt TCP_FASTOPEN failed on {addr}: {}",
                io::Error::last_os_error()
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = tfo;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    TcpListener::from_std(std::net::TcpListener::from(sock))
}
enum Tcp {
    Mixed,
    Trojan(Arc<trojan::Server>),
    Any(anytls::Server),
    Vm(Arc<vmess::Server>),
    Reality(Arc<reality::Server>),
    Ss(Arc<ss2022::Server>),
}
enum Udp {
    Hy(hysteria2::Server),
    Tuic(tuic::Server),
    Ss(Arc<ss2022::Server>),
}
struct Plan {
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    tcp: HashMap<SocketAddr, Tcp>,
    udp: HashMap<SocketAddr, Udp>,
    users: users::Registry,
    api: Option<api::ApiRuntimeConfig>,
}
fn insert<T>(map: &mut HashMap<SocketAddr, T>, addr: SocketAddr, item: T) -> io::Result<()> {
    if map.insert(addr, item).is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("duplicate listener {addr}"),
        ));
    }
    Ok(())
}
impl Plan {
    fn read(
        path: &str,
        old: &users::Registry,
        tracker: Arc<api::ConnectionTracker>,
    ) -> io::Result<Self> {
        let (mut conf, rules) = Config::load(path)?;
        crate::tuning::startup::configure(&mut conf)?;
        if let Some(l) = &conf.log {
            if let Some(level) = &l.level {
                log::parse_level(level)?;
            }
        }
        conf.tcp_congestion_control.validate()?;
        let api = conf.api.as_ref().map(api::resolve_config).transpose()?;
        conf.router = Some(Arc::new(crate::outbound::Router::from_config_with_tracker(
            &conf, tracker,
        )?));
        let mut users = users::Builder {
            old,
            next: Default::default(),
        };
        let mut tcp = HashMap::new();
        let mut udp = HashMap::new();
        if conf.mixed_port != 0 {
            insert(
                &mut tcp,
                SocketAddr::from((conf.mixed_listen, conf.mixed_port)),
                Tcp::Mixed,
            )?;
        }
        if let Some(api_cfg) = &api {
            if tcp.contains_key(&api_cfg.listen)
                || conf.trojan.iter().any(|x| x.listen == api_cfg.listen)
                || conf.anytls.iter().any(|x| x.listen == api_cfg.listen)
                || conf.vmess.iter().any(|x| x.listen == api_cfg.listen)
                || conf.reality.iter().any(|x| x.listen == api_cfg.listen)
                || conf.ss2022.iter().any(|x| x.listen == api_cfg.listen)
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "API listener {} conflicts with proxy listener",
                        api_cfg.listen
                    ),
                ));
            }
        }
        for o in &conf.trojan {
            insert(
                &mut tcp,
                o.listen,
                Tcp::Trojan(Arc::new(trojan::Server::new(&mut users, o)?)),
            )?;
        }
        for o in &conf.anytls {
            insert(
                &mut tcp,
                o.listen,
                Tcp::Any(anytls::Server::new(&mut users, o, conf.max_connections)?),
            )?;
        }
        for o in &conf.vmess {
            insert(
                &mut tcp,
                o.listen,
                Tcp::Vm(Arc::new(vmess::Server::new(&mut users, o)?)),
            )?;
        }
        for o in &conf.reality {
            insert(
                &mut tcp,
                o.listen,
                Tcp::Reality(Arc::new(reality::Server::new(&mut users, o)?)),
            )?;
        }
        for o in &conf.ss2022 {
            let server = Arc::new(ss2022::Server::new(&mut users, o)?);
            insert(&mut tcp, o.listen, Tcp::Ss(server.clone()))?;
            insert(&mut udp, o.listen, Udp::Ss(server))?;
        }
        for o in &conf.hysteria2 {
            insert(
                &mut udp,
                o.listen,
                Udp::Hy(hysteria2::Server::new(
                    &mut users,
                    o,
                    conf.idle_timeout_seconds,
                )?),
            )?;
        }
        for o in &conf.tuic {
            insert(
                &mut udp,
                o.listen,
                Udp::Tuic(tuic::Server::new(&mut users, o, conf.idle_timeout_seconds)?),
            )?;
        }
        Ok(Self {
            conf: Arc::new(conf),
            rules: Arc::new(rules),
            tcp,
            udp,
            users: users.next,
            api,
        })
    }
}
impl Tcp {
    fn stats(&self) -> Option<&'static stats::Stats> {
        Some(match self {
            Self::Mixed => return None,
            Self::Trojan(_) => &stats::TROJAN,
            Self::Ss(_) => &stats::SS,
            Self::Any(_) => &stats::ANY,
            Self::Vm(_) => &stats::VM,
            Self::Reality(_) => &stats::REALITY,
        })
    }
    async fn serve(&self, s: TcpStream, c: Arc<Config>, r: Arc<Vec<Rule>>) -> io::Result<()> {
        match self {
            Self::Mixed => Box::pin(crate::serve(s, &c, &r, &Direct)).await,
            Self::Trojan(t) => {
                Box::pin(
                    stats::TROJAN
                        .connection
                        .observe(crate::endings::Stage::Setup, t.serve(s, c, r)),
                )
                .await
            }
            Self::Ss(t) => {
                Box::pin(
                    stats::SS
                        .connection
                        .observe(crate::endings::Stage::Setup, t.serve(s, c, r)),
                )
                .await
            }
            Self::Any(t) => {
                Box::pin(
                    stats::ANY
                        .connection
                        .observe(crate::endings::Stage::Setup, t.serve(s, c, r)),
                )
                .await
            }
            Self::Vm(t) => {
                Box::pin(
                    stats::VM
                        .connection
                        .observe(crate::endings::Stage::Setup, t.serve(s, c, r)),
                )
                .await
            }
            Self::Reality(t) => Box::pin(t.serve(s, c, r))
                .await
                .inspect_err(|e| reality::trace(e)),
        }
    }
    async fn listen(
        self,
        l: Arc<TcpListener>,
        c: Arc<Config>,
        r: Arc<Vec<Rule>>,
        limit: Limit,
    ) -> io::Result<()> {
        let server = Arc::new(self);
        loop {
            let Ok((s, peer)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            crate::tune_tcp(&s);
            let metrics = server.stats();
            let Ok((permit, pre_auth)) = limit.acquire_ip(peer.ip()) else {
                if let Some(m) = metrics {
                    stats::inc(&m.capacity)
                }
                continue;
            };
            let (server, c, r) = (server.clone(), c.clone(), r.clone());
            tokio::spawn(
                PRE_AUTH.scope(Arc::new(Mutex::new(Some(pre_auth))), async move {
                    let _task = stats::CounterGuard::enter(&stats::ACTIVE_TASKS);
                    let _permit = permit;
                    if let Err(error) = server.serve(s, c, r).await {
                        if stats::is_idle(&error) {
                            return;
                        }
                        if let Some(m) = metrics {
                            stats::inc(&m.errors)
                        }
                    }
                }),
            );
        }
    }
}
struct QuicEndpoint {
    endpoint: Endpoint,
    obfs_key: Option<Vec<u8>>,
}
struct Live {
    tcp: HashMap<SocketAddr, Arc<TcpListener>>,
    quic: HashMap<SocketAddr, QuicEndpoint>,
    ss: HashMap<SocketAddr, Arc<UdpSocket>>,
    api_listener: Option<(SocketAddr, Arc<TcpListener>)>,
    tracker: Arc<api::ConnectionTracker>,
    api_state: Arc<api::ApiState>,
    windows: Arc<Mutex<ss2022::udp::Windows>>,
    limit: Limit,
    users: users::Registry,
    drain_seconds: u64,
    tasks: JoinSet<io::Result<()>>,
}
impl Live {
    fn new() -> Self {
        let tracker = Arc::new(api::ConnectionTracker::default());
        let api_state = Arc::new(api::ApiState::new(tracker.clone()));
        Self {
            tcp: HashMap::new(),
            quic: HashMap::new(),
            ss: HashMap::new(),
            api_listener: None,
            tracker,
            api_state,
            windows: Arc::new(Mutex::new(ss2022::udp::Windows::default())),
            limit: Limit::default(),
            users: users::Registry::default(),
            drain_seconds: 0,
            tasks: JoinSet::new(),
        }
    }
    fn report(&self) {
        stats::report();
        self.users.report()
    }
    async fn shutdown(mut self) {
        self.tasks.shutdown().await;
        for entry in self.quic.values() {
            entry.endpoint.close(0u32.into(), b"server shutdown");
        }
        if self.drain_seconds > 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(self.drain_seconds);
            while self.limit.active.load(Relaxed) > 0 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        self.report();
    }
    async fn apply(&mut self, plan: Plan) -> io::Result<()> {
        let Plan {
            conf,
            rules,
            tcp,
            udp,
            users,
            api,
        } = plan;
        let mut next = Self {
            tcp: HashMap::new(),
            quic: HashMap::new(),
            ss: HashMap::new(),
            api_listener: None,
            tracker: self.tracker.clone(),
            api_state: self.api_state.clone(),
            users,
            drain_seconds: conf.shutdown_drain_seconds,
            windows: self.windows.clone(),
            limit: Limit {
                active: self.limit.active.clone(),
                pre_auth: self.limit.pre_auth.clone(),
                per_ip: self.limit.per_ip.clone(),
                max: conf.max_connections,
                max_per_ip: conf.max_connections_per_ip,
                max_pre_auth: conf.max_pre_auth_connections,
            },
            tasks: JoinSet::new(),
        };
        if let Some(api_cfg) = &api {
            let l = match &self.api_listener {
                Some((addr, l)) if *addr == api_cfg.listen => l.clone(),
                _ => Arc::new(bind_tcp(api_cfg.listen, false)?),
            };
            next.api_listener = Some((api_cfg.listen, l));
        }
        for &addr in tcp.keys() {
            let l = match self.tcp.get(&addr) {
                Some(l) => l.clone(),
                None => Arc::new(bind_tcp(addr, conf.tcp_fast_open)?),
            };
            next.tcp.insert(addr, l);
        }
        for (&addr, kind) in &udp {
            if matches!(kind, Udp::Ss(_)) {
                let l = match self.ss.get(&addr) {
                    Some(l) => l.clone(),
                    None => Arc::new(crate::outbound::prepare_udp(UdpSocket::bind(addr).await?)?),
                };
                next.ss.insert(addr, l);
            } else {
                let want_obfs = match kind {
                    Udp::Hy(hy) => hy.obfs_key.as_ref().map(|k| k.to_vec()),
                    _ => None,
                };
                let existing = self
                    .quic
                    .get(&addr)
                    .filter(|q| q.obfs_key == want_obfs)
                    .map(|q| q.endpoint.clone());
                let ep = match existing {
                    Some(e) => e,
                    None => {
                        let std_sock = std::net::UdpSocket::bind(addr)?;
                        crate::quic_socket::tune_udp(&std_sock);
                        if let Udp::Hy(hy) = kind {
                            if let Some(key) = &hy.obfs_key {
                                let wrapped = crate::salamander::SalamanderSocket::wrap(
                                    std_sock,
                                    key.clone(),
                                )?;
                                Endpoint::new_with_abstract_socket(
                                    crate::quic_socket::endpoint_config(),
                                    None,
                                    wrapped,
                                    Arc::new(quinn::TokioRuntime),
                                )?
                            } else {
                                Endpoint::new(
                                    crate::quic_socket::endpoint_config(),
                                    None,
                                    std_sock,
                                    Arc::new(quinn::TokioRuntime),
                                )?
                            }
                        } else {
                            Endpoint::new(
                                crate::quic_socket::endpoint_config(),
                                None,
                                std_sock,
                                Arc::new(quinn::TokioRuntime),
                            )?
                        }
                    }
                };
                next.quic.insert(
                    addr,
                    QuicEndpoint {
                        endpoint: ep,
                        obfs_key: want_obfs,
                    },
                );
            }
        }
        // No fallible operations after this point. Only accept loops are replaced.
        log::configure(conf.log.as_ref())?;
        conf.tcp_congestion_control.commit();
        crate::tuning::set_memory_limit(conf.soft_memory_limit_bytes);
        next.api_state.set_limit(next.limit.clone());
        next.api_state.update(&conf, &next.users).await;
        self.tasks.shutdown().await;
        for (addr, entry) in &self.quic {
            let keep = next
                .quic
                .get(addr)
                .is_some_and(|n| n.obfs_key == entry.obfs_key);
            if !keep {
                entry.endpoint.close(0u32.into(), b"listener removed");
            }
        }
        if let (Some(api_cfg), Some((_, listener))) = (api, &next.api_listener) {
            next.tasks.spawn(api::serve(
                listener.clone(),
                api_cfg,
                next.api_state.clone(),
            ));
        }
        for (addr, server) in tcp {
            println!("ikeep listening on {addr} TCP");
            if let Tcp::Reality(r) = &server {
                let r_bg = r.clone();
                next.tasks
                    .spawn(async move { r_bg.run_shape_refresher().await });
            }
            next.tasks.spawn(server.listen(
                next.tcp[&addr].clone(),
                conf.clone(),
                rules.clone(),
                next.limit.clone(),
            ));
        }
        for (addr, server) in udp {
            println!("ikeep listening on {addr} UDP");
            match server {
                Udp::Ss(s) => {
                    next.tasks.spawn(ss2022::udp::run(
                        next.ss[&addr].clone(),
                        next.windows.clone(),
                        s,
                        conf.clone(),
                        rules.clone(),
                    ));
                }
                Udp::Hy(s) => {
                    let ep = next.quic[&addr].endpoint.clone();
                    ep.set_server_config(Some(s.quic.clone()));
                    next.tasks
                        .spawn(s.run(ep, conf.clone(), rules.clone(), next.limit.clone()));
                }
                Udp::Tuic(s) => {
                    let ep = next.quic[&addr].endpoint.clone();
                    ep.set_server_config(Some(s.quic.clone()));
                    next.tasks
                        .spawn(s.run(ep, conf.clone(), rules.clone(), next.limit.clone()));
                }
            }
        }
        for r in rules.iter() {
            if let Rule::Dynamic(dyn_set) = r {
                next.tasks.spawn(run_dynamic_rule_updater(dyn_set.clone()));
            }
        }
        if let Some(router) = &conf.router {
            let dns_pruner = router.clone();
            next.tasks.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(60));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    dns_pruner.dns.prune_idle_pools();
                }
                #[allow(unreachable_code)]
                Ok::<(), io::Error>(())
            });
            for (_tag, group) in router.probe_configs() {
                let router_c = router.clone();
                next.tasks.spawn(async move {
                    let mut tick = tokio::time::interval(group.interval);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tick.tick().await;
                        router_c.probe_group_once(&group).await;
                    }
                    #[allow(unreachable_code)]
                    Ok::<(), io::Error>(())
                });
            }
        }
        *self = next;
        Ok(())
    }
    fn spawn_acme_renewer(
        &mut self,
        acme: crate::config::AcmeConfig,
        notify: Arc<tokio::sync::Notify>,
    ) {
        self.tasks.spawn(async move {
            let secs = acme
                .check_interval_seconds
                .unwrap_or(43200)
                .clamp(60, 86400);
            let days = acme.renew_before_days.unwrap_or(30).clamp(1, 365);
            let mut tick = tokio::time::interval(Duration::from_secs(secs));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                if crate::acme::cert_needs_renewal(&acme.certificate, days) {
                    match crate::acme::obtain_certificate(&acme).await {
                        Ok(()) => {
                            log::info(format_args!(
                                "ACME renewed certificate {}",
                                acme.certificate.display()
                            ));
                            notify.notify_one();
                        }
                        Err(e) => log::warn(format_args!("ACME renewal failed: {e}")),
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        });
    }
}

async fn run_dynamic_rule_updater(dyn_set: Arc<crate::config::DynamicRuleSet>) -> io::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(dyn_set.interval_seconds.max(30)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // If cache file didn't pre-populate the set, do the initial fetch right away; otherwise wait first tick.
    let skip_first = dyn_set.set.read().map(|s| s.count > 0).unwrap_or(false);
    if skip_first {
        tick.tick().await;
    }
    loop {
        tick.tick().await;
        match tokio::time::timeout(Duration::from_secs(20), fetch_http_text(&dyn_set.url)).await {
            Ok(Ok(text)) => {
                match crate::config::parse_rule_set_text(
                    &text,
                    &dyn_set.kind,
                    dyn_set.action.clone(),
                    &dyn_set.action_str,
                    &dyn_set.outbounds,
                ) {
                    Ok((next_set, _)) => {
                        if let Ok(mut guard) = dyn_set.set.write() {
                            *guard = next_set;
                        }
                        if let Some(cache) = dyn_set.cache_path.clone() {
                            let bytes = text.into_bytes();
                            let _ =
                                tokio::task::spawn_blocking(move || std::fs::write(cache, bytes))
                                    .await;
                        }
                    }
                    Err(e) => log::warn(format_args!("rule-set parse {}: {e}", dyn_set.url)),
                }
            }
            Ok(Err(e)) => log::warn(format_args!("rule-set fetch {}: {e}", dyn_set.url)),
            Err(_) => log::warn(format_args!("rule-set timeout fetching {}", dyn_set.url)),
        }
    }
}

pub(crate) async fn fetch_http_text(url: &str) -> io::Result<String> {
    use tokio::io::AsyncWriteExt;
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rule-set url must be http:// or https://",
        ));
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        match h.split_once(']') {
            Some((ipv6, tail)) => {
                let p = tail
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(if is_https { 443 } else { 80 });
                (ipv6, p)
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid IPv6 host in rule-set url",
                ))
            }
        }
    } else if let Some((h, p_str)) = authority.split_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port in url"))?;
        (h, p)
    } else {
        (authority, if is_https { 443 } else { 80 })
    };
    let tcp = TcpStream::connect((host, port)).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ikeep/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let raw = if is_https {
        let connector = crate::fallback::tls_connector(false, &[b"http/1.1"])?;
        let sni = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI host"))?;
        let mut tls = connector.connect(sni, tcp).await?;
        tls.write_all(req.as_bytes()).await?;
        read_http_body(&mut tls, 8 * 1024 * 1024).await?
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        read_http_body(&mut tcp, 8 * 1024 * 1024).await?
    };
    String::from_utf8(raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

async fn read_http_body<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP header",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if raw.len() > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized HTTP header",
            ));
        }
    }
    let head = std::str::from_utf8(&raw[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 HTTP header"))?;
    let status_ok = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .is_some_and(|c| c == "200");
    if !status_ok {
        return Err(io::Error::other("non-200 HTTP response"));
    }
    let is_chunked = head.lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let mut body = raw.split_off(head_end + 4);
    while body.len() <= max_bytes {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    if body.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP body exceeds limit",
        ));
    }
    if !is_chunked {
        return Ok(body);
    }
    let mut out = Vec::with_capacity(body.len());
    let mut cur = body.as_slice();
    loop {
        let Some(crlf) = cur.windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed chunked response",
            ));
        };
        let size_line = std::str::from_utf8(&cur[..crlf])
            .ok()
            .and_then(|s| s.split(';').next())
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(size_line, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        cur = &cur[crlf + 2..];
        if len == 0 {
            break;
        }
        if cur.len() < len + 2 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk payload",
            ));
        }
        out.extend_from_slice(&cur[..len]);
        cur = &cur[len + 2..];
    }
    Ok(out)
}
fn trim_memory() {
    #[cfg(target_env = "gnu")]
    unsafe {
        extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        malloc_trim(0);
    }
}

pub async fn run(path: &str, check: bool) -> io::Result<()> {
    let mut live = Live::new();
    if !check {
        if let Ok((init_conf, _)) = Config::load(path) {
            if let Some(ac) = &init_conf.acme {
                let days = ac.renew_before_days.unwrap_or(30).clamp(1, 365);
                if crate::acme::cert_needs_renewal(&ac.certificate, days) {
                    crate::acme::obtain_certificate(ac).await?;
                }
            }
        }
    }
    let plan = Plan::read(path, &live.users, live.tracker.clone())?;
    if let Some(p) = crate::tuning::startup::current() {
        if check {
            println!("{}", p.summary());
        } else {
            eprintln!("{}", p.summary());
        }
    }
    if check {
        println!(
            "configuration OK: TCP={} UDP={} users={}",
            plan.tcp.len(),
            plan.udp.len(),
            plan.users.current.len()
        );
        return Ok(());
    }
    use tokio::signal::unix::{signal, SignalKind};
    let mut hup = signal(SignalKind::hangup())?;
    let mut usr = signal(SignalKind::user_defined1())?;
    let acme_notify = Arc::new(tokio::sync::Notify::new());
    let init_acme = plan.conf.acme.clone();
    live.apply(plan).await?;
    if let Some(ac) = init_acme {
        live.spawn_acme_renewer(ac, acme_notify.clone());
    }
    let mut sampling = tokio::time::interval(Duration::from_secs(15));
    let mut reporting = tokio::time::interval(Duration::from_secs(60));
    let stop = crate::shutdown_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
        result=&mut stop=>{live.shutdown().await;return result},
        _ = sampling.tick(), if crate::tuning::startup::current().is_none() => {
            crate::tuning::refresh();
            if crate::tuning::pressure_level() >= 2 {
                trim_memory();
            }
        }
        _=reporting.tick()=>{live.report();trim_memory();},
        _=usr.recv()=>live.report(),
        _=hup.recv()=>{
        let result=async{
            let plan=Plan::read(path,&live.users,live.tracker.clone())?;
            let next_acme=plan.conf.acme.clone();
            live.apply(plan).await?;
            if let Some(ac)=next_acme{live.spawn_acme_renewer(ac,acme_notify.clone());}
            Ok::<(),io::Error>(())
        }.await;
        match result{Ok(())=>{trim_memory();eprintln!("ikeep reload OK")},Err(e)=>eprintln!("ikeep reload rejected: {e}")}
        }
        _=acme_notify.notified()=>{
        let result=async{
            let plan=Plan::read(path,&live.users,live.tracker.clone())?;
            let next_acme=plan.conf.acme.clone();
            live.apply(plan).await?;
            if let Some(ac)=next_acme{live.spawn_acme_renewer(ac,acme_notify.clone());}
            Ok::<(),io::Error>(())
        }.await;
        match result{Ok(())=>{trim_memory();eprintln!("ikeep ACME reload OK")},Err(e)=>eprintln!("ikeep ACME reload rejected: {e}")}
        }
        result=live.tasks.join_next()=>{return result.ok_or_else(||io::Error::other("no listeners"))?.map_err(io::Error::other)?;}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn per_ip_and_pre_auth_caps_prevent_slowloris_and_prune_on_drop() {
        let limit = Limit {
            active: Arc::new(AtomicUsize::new(0)),
            pre_auth: Arc::new(AtomicUsize::new(0)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max: 10,
            max_per_ip: 2,
            max_pre_auth: 3,
        };
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

        // ip1 hits per-IP limit of 2
        let (p1, pre1) = limit.acquire_ip(ip1).unwrap();
        let (p2, pre2) = limit.acquire_ip(ip1).unwrap();
        assert!(limit.acquire_ip(ip1).is_err());

        // ip2 can still connect as pre_auth=3 not exceeded yet
        let (p3, pre3) = limit.acquire_ip(ip2).unwrap();
        assert_eq!(limit.snapshot(), (3, 3, 2));
        // ip3 rejected while pre_auth == 3
        assert!(limit.acquire_ip(ip3).is_err());

        // Dropping pre_auth permits (simulating auth completion) lets ip3 connect even though 3 connections are active
        drop(pre1);
        drop(pre2);
        let (p4, pre4) = limit.acquire_ip(ip3).unwrap();
        assert_eq!(limit.snapshot(), (4, 2, 3));

        drop((p1, p2, p3, p4, pre3, pre4));
        assert_eq!(limit.snapshot(), (0, 0, 0));
    }

    #[tokio::test]
    async fn failed_reload_does_not_overwrite_soft_memory_limit() {
        let _mem_guard = crate::tuning::TEST_MEM_LOCK.lock().await;
        crate::tuning::set_memory_limit(64 * 1024 * 1024);
        let dir = std::env::temp_dir().join(format!("ikeep-reload-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("cfg.yaml");
        let port = {
            let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        std::fs::write(
            &cfg_path,
            format!(
                "mixed-listen: 127.0.0.1\nmixed-port: {port}\nsoft-memory-limit-bytes: 16777216\napi:\n  listen: 127.0.0.1:{port}\nrules: [\"MATCH,DIRECT\"]\n"
            ),
        )
        .unwrap();
        let live = Live::new();
        assert!(Plan::read(
            cfg_path.to_str().unwrap(),
            &live.users,
            live.tracker.clone()
        )
        .is_err());
        assert_eq!(crate::tuning::memory_limit(), 64 * 1024 * 1024);
        crate::tuning::set_memory_limit(0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tcp_serve_future_stays_boxed_and_compact() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = Arc::new(Config::default());
        let r = Arc::new(vec![]);
        let s = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let serve_size = std::mem::size_of_val(&Tcp::Mixed.serve(s, c, r));
        assert!(
            serve_size <= 256,
            "Tcp::serve future bloated to {serve_size} bytes"
        );
    }
}
