//! Multi-outbound router (direct, block, socks5, http) with cached DNS and Happy Eyeballs dialing.
#[path = "outbound_proto.rs"]
pub mod proto;

use crate::{
    config::{self, Action, Config, NetKind, OutboundConfig, RouteContext, Rule},
    dns::{Resolver, Strategy},
    inbound::{authority, valid_host, Outcome, Target},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    task::JoinSet,
};
use zeroize::Zeroizing;

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn as_any(&self) -> &dyn std::any::Any;
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> IoStream for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}
pub type Stream = Box<dyn IoStream>;

pub(crate) enum OutboundUdp {
    Direct(UdpSocket),
    WireGuard {
        sock: crate::wg::WgUdpSocket,
        peer: SocketAddr,
    },
}

impl OutboundUdp {
    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.send(data).await,
            Self::WireGuard { sock, peer } => {
                sock.send_to(data, *peer).await?;
                Ok(data.len())
            }
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.recv(buf).await,
            Self::WireGuard { sock, .. } => {
                let (n, _) = sock.recv_from(buf).await?;
                Ok(n)
            }
        }
    }
}

pub struct OutboundConnection {
    pub stream: Stream,
    pub local: SocketAddr,
}
pub type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OutboundConnection, Outcome>> + Send + 'a>>;
pub trait OutboundHandler: Send + Sync {
    fn connect<'a>(&'a self, t: &'a Target, rules: &'a [Rule]) -> ConnectFuture<'a>;
}
pub struct Direct;
impl OutboundHandler for Direct {
    fn connect<'a>(&'a self, t: &'a Target, rules: &'a [Rule]) -> ConnectFuture<'a> {
        Box::pin(connect(t, rules))
    }
}

#[derive(Clone, Default)]
pub struct DirectOptions {
    pub bind_address: Option<IpAddr>,
    pub bind_addresses: Vec<IpAddr>,
    pub egress_rr: Arc<AtomicUsize>,
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")),
        allow(dead_code)
    )]
    pub bind_interface: Option<String>,
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")),
        allow(dead_code)
    )]
    pub routing_mark: Option<u32>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub tcp_fast_open: bool,
    pub domain_strategy: Option<Strategy>,
}

impl DirectOptions {
    fn pick_bind(&self, dst_is_v4: bool) -> io::Result<Option<IpAddr>> {
        if !self.bind_addresses.is_empty() {
            let matching: Vec<IpAddr> = self
                .bind_addresses
                .iter()
                .copied()
                .filter(|ip| ip.is_ipv4() == dst_is_v4)
                .collect();
            if matching.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no matching egress IP family in bind-addresses",
                ));
            }
            let idx = self.egress_rr.fetch_add(1, Relaxed) % matching.len();
            return Ok(Some(matching[idx]));
        }
        if let Some(ip) = self.bind_address {
            if ip.is_ipv4() != dst_is_v4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bind-address family mismatch",
                ));
            }
            return Ok(Some(ip));
        }
        Ok(None)
    }
}

#[derive(Clone)]
pub struct Socks5Options {
    pub server: Target,
    pub auth: Option<(String, Zeroizing<String>)>,
    pub detour: Option<String>,
}

#[derive(Clone)]
pub struct HttpOptions {
    pub server: Target,
    pub auth_header: Option<Zeroizing<String>>,
    pub detour: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Selector,
    UrlTest,
    Fallback,
}

#[derive(Clone)]
pub struct GroupState {
    pub kind: GroupKind,
    pub members: Vec<String>,
    pub probe_url: String,
    pub interval: Duration,
    pub tolerance_ms: u64,
    pub active: Arc<RwLock<String>>,
    pub delays: Arc<RwLock<HashMap<String, Option<u64>>>>,
}

#[derive(Clone)]
pub enum Outbound {
    Direct(DirectOptions),
    Block,
    Socks5(Socks5Options),
    Http(HttpOptions),
    Trojan(proto::TrojanOptions),
    Ss2022(proto::Ss2022Options),
    Vmess(proto::VmessOutboundOptions),
    WireGuard(Arc<crate::wg::WgTunnel>),
    Group(GroupState),
}

pub struct Router {
    pub dns: Arc<Resolver>,
    pub tracker: Arc<crate::api::ConnectionTracker>,
    outbounds: HashMap<String, Outbound>,
    default_direct: Outbound,
}

fn bad_cfg(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn resolve_outbound_secret(ob: &OutboundConfig) -> io::Result<Option<Zeroizing<String>>> {
    match (&ob.password_env, &ob.password) {
        (Some(_), Some(_)) => Err(bad_cfg(
            "outbound: choose either password-env or password, not both",
        )),
        (Some(env), None) => Ok(Some(crate::users::secret(env)?)),
        (None, Some(p)) => Ok(Some(Zeroizing::new(p.clone()))),
        (None, None) => Ok(None),
    }
}

fn resolve_key_secret(ob: &OutboundConfig) -> io::Result<String> {
    match (&ob.key_env, &ob.key) {
        (Some(_), Some(_)) => Err(bad_cfg("outbound: choose key-env or key, not both")),
        (Some(env), None) => Ok(crate::users::secret(env)?.to_string()),
        (None, Some(k)) => Ok(k.clone()),
        (None, None) => Err(bad_cfg("ss2022 outbound requires key or key-env")),
    }
}

fn resolve_uuid_secret(ob: &OutboundConfig) -> io::Result<Zeroizing<[u8; 16]>> {
    let raw = match (&ob.uuid_env, &ob.uuid) {
        (Some(_), Some(_)) => return Err(bad_cfg("outbound: choose uuid-env or uuid, not both")),
        (Some(env), None) => crate::users::secret(env)?,
        (None, Some(u)) => Zeroizing::new(u.clone()),
        (None, None) => return Err(bad_cfg("vmess outbound requires uuid or uuid-env")),
    };
    let parsed =
        uuid::Uuid::parse_str(raw.trim()).map_err(|_| bad_cfg("invalid outbound vmess uuid"))?;
    Ok(Zeroizing::new(*parsed.as_bytes()))
}

impl Router {
    #[cfg(test)]
    pub fn from_config(conf: &Config) -> io::Result<Self> {
        Self::from_config_with_tracker(conf, Arc::new(crate::api::ConnectionTracker::default()))
    }

    pub fn from_config_with_tracker(
        conf: &Config,
        tracker: Arc<crate::api::ConnectionTracker>,
    ) -> io::Result<Self> {
        let dns = Resolver::from_config_arc(conf.dns.as_ref())?;
        let mut outbounds = HashMap::new();
        for ob in &conf.outbounds {
            let parsed = match ob.kind.as_str() {
                "direct" => {
                    if let Some(mark) = ob.routing_mark {
                        let _ = mark;
                        #[cfg(not(any(
                            target_os = "linux",
                            target_os = "android",
                            target_os = "fuchsia"
                        )))]
                        return Err(bad_cfg("routing-mark is only supported on Linux"));
                    }
                    if let Some(iface) = &ob.bind_interface {
                        if iface.is_empty() || iface.len() > 64 {
                            return Err(bad_cfg("invalid outbound bind-interface"));
                        }
                        #[cfg(not(any(
                            target_os = "linux",
                            target_os = "android",
                            target_os = "fuchsia"
                        )))]
                        return Err(bad_cfg("bind-interface is only supported on Linux"));
                    }
                    let domain_strategy = ob
                        .domain_strategy
                        .as_deref()
                        .map(Strategy::parse)
                        .transpose()?;
                    Outbound::Direct(DirectOptions {
                        bind_address: ob.bind_address,
                        bind_addresses: ob.bind_addresses.clone(),
                        egress_rr: Arc::new(AtomicUsize::new(0)),
                        bind_interface: ob.bind_interface.clone(),
                        routing_mark: ob.routing_mark,
                        tcp_fast_open: ob.tcp_fast_open,
                        domain_strategy,
                    })
                }
                "block" => Outbound::Block,
                "socks5" | "socks" => {
                    let server = ob
                        .server
                        .as_deref()
                        .ok_or_else(|| bad_cfg("socks5 outbound requires server"))
                        .and_then(authority)?;
                    let password = resolve_outbound_secret(ob)?;
                    let auth = match (&ob.username, password) {
                        (Some(u), Some(p)) => {
                            if u.len() > 255 || p.len() > 255 {
                                return Err(bad_cfg("socks5 credentials exceed 255 bytes"));
                            }
                            Some((u.clone(), p))
                        }
                        (None, None) => None,
                        _ => return Err(bad_cfg("socks5 requires both username and password")),
                    };
                    Outbound::Socks5(Socks5Options {
                        server,
                        auth,
                        detour: ob.detour.clone(),
                    })
                }
                "http" => {
                    let server = ob
                        .server
                        .as_deref()
                        .ok_or_else(|| bad_cfg("http outbound requires server"))
                        .and_then(authority)?;
                    let password = resolve_outbound_secret(ob)?;
                    let auth_header = match (&ob.username, password) {
                        (Some(u), Some(p)) => {
                            let raw = Zeroizing::new(format!("{u}:{}", *p));
                            Some(Zeroizing::new(STANDARD.encode(raw.as_bytes())))
                        }
                        (None, None) => None,
                        _ => {
                            return Err(bad_cfg(
                                "http outbound requires both username and password",
                            ))
                        }
                    };
                    Outbound::Http(HttpOptions {
                        server,
                        auth_header,
                        detour: ob.detour.clone(),
                    })
                }
                "trojan" => {
                    let server = ob
                        .server
                        .as_deref()
                        .ok_or_else(|| bad_cfg("trojan outbound requires server"))
                        .and_then(authority)?;
                    let pass = resolve_outbound_secret(ob)?.ok_or_else(|| {
                        bad_cfg("trojan outbound requires password or password-env")
                    })?;
                    Outbound::Trojan(proto::TrojanOptions {
                        server,
                        digest_hex: proto::trojan_digest(&pass),
                        sni: ob.sni.clone(),
                        alpn: ob.alpn.clone(),
                        insecure: ob.insecure,
                        detour: ob.detour.clone(),
                    })
                }
                "ss2022" => {
                    let server = ob
                        .server
                        .as_deref()
                        .ok_or_else(|| bad_cfg("ss2022 outbound requires server"))
                        .and_then(authority)?;
                    let m_str = ob
                        .method
                        .as_deref()
                        .ok_or_else(|| bad_cfg("ss2022 outbound requires method"))?;
                    let method = proto::SsMethod::parse(m_str)?;
                    let raw_key = resolve_key_secret(ob)?;
                    let psk = proto::decode_ss2022_psk(method, &raw_key)?;
                    Outbound::Ss2022(proto::Ss2022Options {
                        server,
                        method,
                        psk,
                        detour: ob.detour.clone(),
                    })
                }
                "vmess" => {
                    let server = ob
                        .server
                        .as_deref()
                        .ok_or_else(|| bad_cfg("vmess outbound requires server"))
                        .and_then(authority)?;
                    let uuid = resolve_uuid_secret(ob)?;
                    Outbound::Vmess(proto::VmessOutboundOptions {
                        server,
                        uuid,
                        sni: ob.sni.clone(),
                        alpn: ob.alpn.clone(),
                        tls: !ob.alpn.is_empty() || ob.sni.is_some() || ob.insecure,
                        insecure: ob.insecure,
                        detour: ob.detour.clone(),
                    })
                }
                "wireguard" | "wg" => {
                    let wg_cfg = crate::wg::parse_outbound(ob)?;
                    Outbound::WireGuard(Arc::new(crate::wg::WgTunnel::new(wg_cfg, dns.clone())))
                }
                "selector" | "urltest" | "fallback" => {
                    let kind = match ob.kind.as_str() {
                        "selector" => GroupKind::Selector,
                        "urltest" => GroupKind::UrlTest,
                        _ => GroupKind::Fallback,
                    };
                    if ob.outbounds.is_empty() {
                        return Err(bad_cfg(format!(
                            "group outbound '{}' requires non-empty outbounds list",
                            ob.tag
                        )));
                    }
                    let initial = ob
                        .default
                        .as_deref()
                        .filter(|d| ob.outbounds.iter().any(|m| m == d))
                        .unwrap_or(&ob.outbounds[0])
                        .to_owned();
                    let delays: HashMap<String, Option<u64>> =
                        ob.outbounds.iter().map(|m| (m.clone(), None)).collect();
                    Outbound::Group(GroupState {
                        kind,
                        members: ob.outbounds.clone(),
                        probe_url: ob
                            .url
                            .clone()
                            .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_owned()),
                        interval: Duration::from_secs(
                            ob.interval_seconds.unwrap_or(300).clamp(10, 86400),
                        ),
                        tolerance_ms: ob.tolerance_ms.unwrap_or(50),
                        active: Arc::new(RwLock::new(initial)),
                        delays: Arc::new(RwLock::new(delays)),
                    })
                }
                other => return Err(bad_cfg(format!("unsupported outbound type '{other}'"))),
            };
            outbounds.insert(ob.tag.clone(), parsed);
        }

        // Validate detour & group references and reject cycles at config load time.
        for tag in outbounds.keys() {
            let mut visiting = HashSet::new();
            validate_outbound_graph(tag, &outbounds, &mut visiting, 0)?;
        }

        Ok(Self {
            dns,
            tracker,
            outbounds,
            default_direct: Outbound::Direct(DirectOptions::default()),
        })
    }

    pub fn select_proxy(&self, group_tag: &str, member: &str) -> Result<(), &'static str> {
        let Some(Outbound::Group(g)) = self.outbounds.get(group_tag) else {
            return Err("not_group");
        };
        if !g.members.iter().any(|m| m == member) {
            return Err("unknown_member");
        }
        if let Ok(mut guard) = g.active.write() {
            *guard = member.to_owned();
        }
        Ok(())
    }

    pub fn group_info(&self, tag: &str) -> Option<(String, Vec<String>, String)> {
        let Outbound::Group(g) = self.outbounds.get(tag)? else {
            return None;
        };
        let kind = match g.kind {
            GroupKind::Selector => "Selector",
            GroupKind::UrlTest => "URLTest",
            GroupKind::Fallback => "Fallback",
        }
        .to_owned();
        let now = g
            .active
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| g.members[0].clone());
        Some((kind, g.members.clone(), now))
    }

    pub fn probe_configs(&self) -> Vec<(String, GroupState)> {
        self.outbounds
            .iter()
            .filter_map(|(tag, ob)| match ob {
                Outbound::Group(g) if g.kind != GroupKind::Selector => {
                    Some((tag.clone(), g.clone()))
                }
                _ => None,
            })
            .collect()
    }

    pub async fn probe_group_once(&self, group: &GroupState) {
        let probe_target = parse_probe_target(&group.probe_url);
        let mut results: Vec<(String, Option<u64>)> = Vec::with_capacity(group.members.len());
        for member in &group.members {
            let start = Instant::now();
            let res = tokio::time::timeout(
                Duration::from_secs(5),
                self.dial_named_outbound(member, &probe_target, 0),
            )
            .await;
            let rtt = match res {
                Ok(Ok(_)) => Some(start.elapsed().as_millis() as u64),
                _ => None,
            };
            results.push((member.clone(), rtt));
        }
        if let Ok(mut dmap) = group.delays.write() {
            for (m, rtt) in &results {
                dmap.insert(m.clone(), *rtt);
            }
        }
        let chosen = match group.kind {
            GroupKind::Fallback => results
                .iter()
                .find(|(_, rtt)| rtt.is_some())
                .map(|(m, _)| m.clone()),
            GroupKind::UrlTest => {
                let best = results
                    .iter()
                    .filter_map(|(m, rtt)| rtt.map(|ms| (m, ms)))
                    .min_by_key(|(_, ms)| *ms);
                if let Some((best_name, best_ms)) = best {
                    let current = group.active.read().ok().map(|s| s.clone());
                    let cur_ms = current
                        .as_ref()
                        .and_then(|c| results.iter().find(|(m, _)| m == c))
                        .and_then(|(_, r)| *r);
                    match (current, cur_ms) {
                        (Some(c), Some(cms))
                            if cms <= best_ms.saturating_add(group.tolerance_ms) =>
                        {
                            Some(c)
                        }
                        _ => Some(best_name.clone()),
                    }
                } else {
                    None
                }
            }
            GroupKind::Selector => None,
        };
        if let Some(pick) = chosen {
            if let Ok(mut guard) = group.active.write() {
                *guard = pick;
            }
        }
    }

    fn action_label(action: &Action) -> &str {
        match action {
            Action::Direct => "DIRECT",
            Action::Reject => "REJECT",
            Action::Outbound(tag) => tag.as_str(),
        }
    }

    fn finish_tcp(
        &self,
        res: Result<OutboundConnection, Outcome>,
        t: &Target,
        ctx: &RouteContext<'_>,
        action: &str,
    ) -> Result<OutboundConnection, Outcome> {
        let inbound = ctx.inbound.unwrap_or("-");
        let target_label = format!("{}:{}", t.host, t.port);
        match res {
            Ok(mut conn) => {
                crate::log::access(inbound, ctx.user, "tcp", &target_label, action, "ok");
                conn.stream = self.tracker.track(
                    conn.stream,
                    inbound,
                    ctx.user,
                    "tcp",
                    &target_label,
                    action,
                );
                Ok(conn)
            }
            Err(o) => {
                let outcome = match o {
                    Outcome::Rejected => "rejected",
                    _ => "unavailable",
                };
                crate::log::access(inbound, ctx.user, "tcp", &target_label, action, outcome);
                Err(o)
            }
        }
    }

    pub fn wireguard_tags(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .outbounds
            .values()
            .filter_map(|ob| match ob {
                Outbound::WireGuard(wg) => Some(wg.tag().to_owned()),
                _ => None,
            })
            .collect();
        out.sort();
        out
    }

    fn lookup_action(&self, action: &Action) -> Option<&Outbound> {
        match action {
            Action::Direct => Some(&self.default_direct),
            Action::Reject => None,
            Action::Outbound(tag) => self.resolve_terminal(tag.as_str(), 0),
        }
    }

    fn resolve_terminal(&self, tag: &str, depth: u8) -> Option<&Outbound> {
        if depth >= 8 {
            return None;
        }
        match self.outbounds.get(tag)? {
            Outbound::Group(g) => {
                let selected = g
                    .active
                    .read()
                    .ok()
                    .map(|s| s.clone())
                    .unwrap_or_else(|| g.members[0].clone());
                self.resolve_terminal(&selected, depth + 1)
            }
            other => Some(other),
        }
    }

    /// Evaluate non-IP rules before DNS so upstream proxy or block decisions avoid local DNS leaks.
    fn pre_dns_action(
        &self,
        target: &Target,
        rules: &[Rule],
        ctx: &RouteContext<'_>,
    ) -> Option<Action> {
        let mut route_ctx = RouteContext {
            port: target.port,
            network: ctx.network,
            inbound: ctx.inbound,
            user: ctx.user,
            protocol: ctx.protocol,
        };
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            route_ctx.port = target.port;
            return Some(config::decision_ctx(rules, &target.host, ip, &route_ctx));
        }
        let norm = config::normalized(&target.host);
        let dummy = IpAddr::from([0, 0, 0, 0]);
        for rule in rules {
            match rule {
                Rule::FastSet(set) => {
                    if let Some(a) = set.matches_domain(&norm) {
                        return Some(a);
                    }
                    if set.has_cidrs() {
                        return None;
                    }
                }
                Rule::Dynamic(dyn_set) => {
                    if let Ok(g) = dyn_set.set.read() {
                        if let Some(a) = g.matches_domain(&norm) {
                            return Some(a);
                        }
                        if g.has_cidrs() {
                            return None;
                        }
                    } else {
                        return None;
                    }
                }
                _ if config::rule_needs_ip(rule) => return None,
                _ => {
                    if let Some(a) =
                        config::decision_for_single_rule(rule, Some(&norm), dummy, &route_ctx)
                    {
                        return Some(a);
                    }
                }
            }
        }
        Some(Action::Reject)
    }

    pub async fn permitted_addresses(
        &self,
        t: &Target,
        rules: &[Rule],
        ctx: &RouteContext<'_>,
    ) -> Result<Vec<SocketAddr>, Outcome> {
        let route_ctx = RouteContext {
            port: t.port,
            network: ctx.network,
            inbound: ctx.inbound,
            user: ctx.user,
            protocol: ctx.protocol,
        };
        if let Some(action) = self.pre_dns_action(t, rules, &route_ctx) {
            if matches!(self.lookup_action(&action), None | Some(Outbound::Block)) {
                return Err(Outcome::Rejected);
            }
        }
        let ips = self
            .dns
            .resolve(&t.host, None)
            .await
            .map_err(|_| Outcome::Unavailable)?;
        let allowed: Vec<_> = ips
            .into_iter()
            .filter(|ip| {
                let action = config::decision_ctx(rules, &t.host, *ip, &route_ctx);
                matches!(
                    self.lookup_action(&action),
                    Some(Outbound::Direct(_)) | Some(Outbound::Socks5(_)) | Some(Outbound::Http(_))
                )
            })
            .map(|ip| SocketAddr::new(ip, t.port))
            .take(32)
            .collect();
        if allowed.is_empty() {
            if crate::log::access_enabled() {
                crate::log::access(
                    ctx.inbound.unwrap_or("-"),
                    ctx.user,
                    "udp",
                    &format!("{}:{}", t.host, t.port),
                    "REJECT",
                    "rejected",
                );
            }
            Err(Outcome::Rejected)
        } else {
            if crate::log::access_enabled() {
                crate::log::access(
                    ctx.inbound.unwrap_or("-"),
                    ctx.user,
                    "udp",
                    &format!("{}:{}", t.host, t.port),
                    "DIRECT",
                    "ok",
                );
            }
            Ok(allowed)
        }
    }

    pub async fn connect_udp(
        &self,
        t: &Target,
        rules: &[Rule],
        ctx: &RouteContext<'_>,
    ) -> Result<OutboundUdp, Outcome> {
        let route_ctx = RouteContext {
            port: t.port,
            network: ctx.network.or(Some(NetKind::Udp)),
            inbound: ctx.inbound,
            user: ctx.user,
            protocol: ctx.protocol,
        };
        if let Some(action) = self.pre_dns_action(t, rules, &route_ctx) {
            if self.lookup_action(&action).is_none() {
                return Err(Outcome::Rejected);
            }
        }
        let ips = self
            .dns
            .resolve(&t.host, None)
            .await
            .map_err(|_| Outcome::Unavailable)?;
        for ip in ips.into_iter().take(32) {
            let action = config::decision_ctx(rules, &t.host, ip, &route_ctx);
            match self.lookup_action(&action) {
                Some(Outbound::WireGuard(wg)) => {
                    if let Ok(sock) = wg.connect_udp(ip.is_ipv6()).await {
                        return Ok(OutboundUdp::WireGuard {
                            sock,
                            peer: SocketAddr::new(ip, t.port),
                        });
                    }
                }
                Some(Outbound::Direct(opts)) => {
                    let addr = match ip {
                        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                            SocketAddr::from((v6.to_canonical(), t.port))
                        }
                        _ => SocketAddr::new(ip, t.port),
                    };
                    let bind_ip = opts
                        .pick_bind(addr.is_ipv4())
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| {
                            if addr.is_ipv4() {
                                IpAddr::from([0, 0, 0, 0])
                            } else {
                                IpAddr::from([0; 16])
                            }
                        });
                    if let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
                        let _ = apply_direct_udp_opts(&sock, opts);
                        if sock.connect(addr).await.is_ok() {
                            if let Ok(ready) = prepare_udp(sock) {
                                return Ok(OutboundUdp::Direct(ready));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Err(Outcome::Unavailable)
    }

    pub async fn connect(
        &self,
        t: &Target,
        rules: &[Rule],
        ctx: &RouteContext<'_>,
    ) -> Result<OutboundConnection, Outcome> {
        let route_ctx = RouteContext {
            port: t.port,
            network: ctx.network.or(Some(NetKind::Tcp)),
            inbound: ctx.inbound,
            user: ctx.user,
            protocol: ctx.protocol,
        };
        if let Some(action) = self.pre_dns_action(t, rules, &route_ctx) {
            let label = Self::action_label(&action);
            let res = self.dial_action(&action, t).await;
            return self.finish_tcp(res, t, &route_ctx, label);
        }
        // IP-dependent rule precedes any match: resolve first, then evaluate per-IP decision.
        let ips = match self.dns.resolve(&t.host, None).await {
            Ok(ips) => ips,
            Err(_) => return self.finish_tcp(Err(Outcome::Unavailable), t, &route_ctx, "DIRECT"),
        };
        let mut direct_addrs = Vec::new();
        let mut selected: Option<(Action, &DirectOptions)> = None;
        let mut proxy_action = None;
        for ip in ips.into_iter().take(32) {
            let action = config::decision_ctx(rules, &t.host, ip, &route_ctx);
            match self.lookup_action(&action) {
                None | Some(Outbound::Block) => {}
                Some(Outbound::Direct(opts)) => {
                    // Never merge IPs that require different egress policies.
                    if let Some((_, first)) = selected.as_ref() {
                        if !std::ptr::eq(*first, opts) {
                            continue;
                        }
                    }
                    if opts.domain_strategy.is_some_and(|s| {
                        matches!(
                            (s, ip),
                            (Strategy::Ipv4Only, IpAddr::V6(_))
                                | (Strategy::Ipv6Only, IpAddr::V4(_))
                        )
                    }) {
                        continue;
                    }
                    selected = Some((action, opts));
                    direct_addrs.push(SocketAddr::new(ip, t.port));
                }
                Some(_) => {
                    proxy_action = Some(action);
                    break;
                }
            }
        }
        if let Some(action) = proxy_action {
            let label = Self::action_label(&action);
            let res = self.dial_action(&action, t).await;
            return self.finish_tcp(res, t, &route_ctx, label);
        }
        if direct_addrs.is_empty() {
            return self.finish_tcp(Err(Outcome::Rejected), t, &route_ctx, "REJECT");
        }
        let (action, opts) = selected.ok_or(Outcome::Rejected)?;
        let res = dial_direct_addrs(direct_addrs, opts).await;
        self.finish_tcp(res, t, &route_ctx, Self::action_label(&action))
    }

    async fn dial_action(
        &self,
        action: &Action,
        target: &Target,
    ) -> Result<OutboundConnection, Outcome> {
        match action {
            Action::Direct => {
                self.dial_outbound_entry(&self.default_direct, target, 0)
                    .await
            }
            Action::Reject => Err(Outcome::Rejected),
            Action::Outbound(tag) => self.dial_named_outbound(tag, target, 0).await,
        }
    }

    fn dial_named_outbound<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
        depth: u8,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundConnection, Outcome>> + Send + 'a>> {
        Box::pin(async move {
            if depth >= 8 {
                return Err(Outcome::Unavailable);
            }
            if tag == "DIRECT" {
                return self
                    .dial_outbound_entry(&self.default_direct, target, depth)
                    .await;
            }
            if tag == "REJECT" {
                return Err(Outcome::Rejected);
            }
            let Some(ob) = self.outbounds.get(tag) else {
                return Err(Outcome::Rejected);
            };
            self.dial_outbound_entry(ob, target, depth).await
        })
    }

    fn dial_outbound_entry<'a>(
        &'a self,
        ob: &'a Outbound,
        target: &'a Target,
        depth: u8,
    ) -> Pin<Box<dyn Future<Output = Result<OutboundConnection, Outcome>> + Send + 'a>> {
        Box::pin(async move {
            match ob {
                Outbound::Block => Err(Outcome::Rejected),
                Outbound::Direct(opts) => {
                    let dial = |strategy| async move {
                        let ips = self
                            .dns
                            .resolve(&target.host, strategy)
                            .await
                            .map_err(|_| Outcome::Unavailable)?;
                        let addrs = ips
                            .into_iter()
                            .take(32)
                            .map(|ip| SocketAddr::new(ip, target.port))
                            .collect();
                        dial_direct_addrs(addrs, opts).await
                    };
                    if let Some([first, second]) = self
                        .dns
                        .families(opts.domain_strategy)
                        .filter(|_| target.host.parse::<IpAddr>().is_err())
                    {
                        let a = dial(Some(first));
                        let b = async {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            dial(Some(second)).await
                        };
                        tokio::pin!(a, b);
                        tokio::select! {
                            r=&mut a=>if r.is_ok(){r}else{b.await},
                            r=&mut b=>if r.is_ok(){r}else{a.await},
                        }
                    } else {
                        dial(opts.domain_strategy).await
                    }
                }
                Outbound::Socks5(s5) => {
                    let base = self
                        .dial_transport(s5.detour.as_deref(), &s5.server, depth)
                        .await?;
                    dial_socks5_on(base, s5, target).await
                }
                Outbound::Http(http) => {
                    let base = self
                        .dial_transport(http.detour.as_deref(), &http.server, depth)
                        .await?;
                    dial_http_on(base, http, target).await
                }
                Outbound::Trojan(tr) => {
                    let base = self
                        .dial_transport(tr.detour.as_deref(), &tr.server, depth)
                        .await?;
                    proto::dial_trojan(base, tr, target).await
                }
                Outbound::Ss2022(ss) => {
                    let base = self
                        .dial_transport(ss.detour.as_deref(), &ss.server, depth)
                        .await?;
                    proto::dial_ss2022(base, ss, target).await
                }
                Outbound::Vmess(vm) => {
                    let base = self
                        .dial_transport(vm.detour.as_deref(), &vm.server, depth)
                        .await?;
                    proto::dial_vmess(base, vm, target).await
                }
                Outbound::WireGuard(wg) => {
                    let (stream, local) = wg.connect_tcp(target, Duration::from_secs(12)).await?;
                    Ok(OutboundConnection { stream, local })
                }
                Outbound::Group(g) => {
                    let selected = g
                        .active
                        .read()
                        .ok()
                        .map(|s| s.clone())
                        .unwrap_or_else(|| g.members[0].clone());
                    self.dial_named_outbound(&selected, target, depth + 1).await
                }
            }
        })
    }

    async fn dial_transport(
        &self,
        detour: Option<&str>,
        server: &Target,
        depth: u8,
    ) -> Result<OutboundConnection, Outcome> {
        if let Some(parent) = detour {
            return self.dial_named_outbound(parent, server, depth + 1).await;
        }
        let s = dial_proxy_tcp(server, &self.dns).await?;
        let local = s.local_addr().map_err(|_| Outcome::Unavailable)?;
        Ok(OutboundConnection {
            stream: Box::new(s),
            local,
        })
    }
}

fn validate_outbound_graph(
    tag: &str,
    map: &HashMap<String, Outbound>,
    visiting: &mut HashSet<String>,
    depth: usize,
) -> io::Result<()> {
    if depth >= 8 || !visiting.insert(tag.to_owned()) {
        return Err(bad_cfg(format!(
            "circular or excessive outbound chain involving '{tag}'"
        )));
    }
    if let Some(ob) = map.get(tag) {
        let mut refs: Vec<&str> = Vec::new();
        match ob {
            Outbound::Socks5(o) => refs.extend(o.detour.as_deref()),
            Outbound::Http(o) => refs.extend(o.detour.as_deref()),
            Outbound::Trojan(o) => refs.extend(o.detour.as_deref()),
            Outbound::Ss2022(o) => refs.extend(o.detour.as_deref()),
            Outbound::Vmess(o) => refs.extend(o.detour.as_deref()),
            Outbound::Group(g) => {
                for m in &g.members {
                    refs.push(m.as_str());
                }
            }
            Outbound::Direct(_) | Outbound::Block | Outbound::WireGuard(_) => {}
        }
        for target_tag in refs {
            if target_tag != "DIRECT" && target_tag != "REJECT" {
                if !map.contains_key(target_tag) {
                    return Err(bad_cfg(format!(
                        "outbound '{tag}' references unknown target '{target_tag}'"
                    )));
                }
                validate_outbound_graph(target_tag, map, visiting, depth + 1)?;
            }
        }
    }
    visiting.remove(tag);
    Ok(())
}

fn parse_probe_target(url: &str) -> Target {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let default_port = if url.starts_with("https://") { 443 } else { 80 };
    let host_port = rest.split('/').next().unwrap_or(rest);
    if let Ok(t) = authority(host_port) {
        return t;
    }
    Target {
        host: host_port.to_owned(),
        port: default_port,
    }
}

pub(crate) fn dial_error(outcome: Outcome) -> io::Error {
    match outcome {
        Outcome::Rejected => io::ErrorKind::PermissionDenied.into(),
        _ => io::Error::other("target unavailable"),
    }
}

pub async fn connect_for(
    t: &Target,
    conf: &Config,
    rules: &[Rule],
    ctx: &RouteContext<'_>,
) -> Result<OutboundConnection, Outcome> {
    if let Some(router) = &conf.router {
        router.connect(t, rules, ctx).await
    } else {
        if config::blocked_before_dns_ctx(rules, &t.host, ctx) {
            return Err(Outcome::Rejected);
        }
        let addrs = tokio::net::lookup_host((t.host.as_str(), t.port))
            .await
            .map_err(|_| Outcome::Unavailable)?;
        let allowed: Vec<_> = addrs
            .take(32)
            .filter(|addr| config::decision_ctx(rules, &t.host, addr.ip(), ctx) == Action::Direct)
            .collect();
        if allowed.is_empty() {
            return Err(Outcome::Rejected);
        }
        dial_direct_addrs(allowed, &DirectOptions::default()).await
    }
}

pub async fn permitted_addresses(t: &Target, rules: &[Rule]) -> Result<Vec<SocketAddr>, Outcome> {
    if config::blocked_before_dns(rules, &t.host) {
        return Err(Outcome::Rejected);
    }
    let addrs = tokio::net::lookup_host((t.host.as_str(), t.port))
        .await
        .map_err(|_| Outcome::Unavailable)?;
    let allowed: Vec<_> = addrs
        .take(32)
        .filter(|addr| config::decision(rules, &t.host, addr.ip()) == Action::Direct)
        .collect();
    if allowed.is_empty() {
        Err(Outcome::Rejected)
    } else {
        Ok(allowed)
    }
}

pub async fn permitted_for(
    t: &Target,
    conf: &Config,
    rules: &[Rule],
    ctx: &RouteContext<'_>,
) -> Result<Vec<SocketAddr>, Outcome> {
    if let Some(router) = &conf.router {
        router.permitted_addresses(t, rules, ctx).await
    } else {
        if config::blocked_before_dns_ctx(rules, &t.host, ctx) {
            return Err(Outcome::Rejected);
        }
        let addrs = tokio::net::lookup_host((t.host.as_str(), t.port))
            .await
            .map_err(|_| Outcome::Unavailable)?;
        let allowed: Vec<_> = addrs
            .take(32)
            .filter(|addr| config::decision_ctx(rules, &t.host, addr.ip(), ctx) == Action::Direct)
            .collect();
        if allowed.is_empty() {
            Err(Outcome::Rejected)
        } else {
            Ok(allowed)
        }
    }
}

const UDP_ROUTE_CACHE_CAP: usize = 64;
const UDP_ROUTE_CACHE_TTL: Duration = Duration::from_secs(5);

struct UdpRouteEntry {
    host: String,
    port: u16,
    protocol: Option<&'static str>,
    addrs: Arc<[SocketAddr]>,
    expires: Instant,
}

/// Short-TTL per-session cache avoiding repeated sniffing, DNS, and rule work on UDP bursts.
pub struct UdpRouteCache {
    dial: Duration,
    entries: Vec<UdpRouteEntry>,
}

impl UdpRouteCache {
    pub fn new(dial: Duration) -> Self {
        Self {
            dial,
            entries: Vec::new(),
        }
    }

    pub async fn resolve(
        &mut self,
        target: &Target,
        payload: &[u8],
        conf: &Config,
        rules: &[Rule],
        inbound: &str,
        user: &str,
    ) -> Option<Arc<[SocketAddr]>> {
        let protocol = if conf.sniff {
            crate::sniff::sniff_udp(target.port, payload).protocol
        } else {
            None
        };
        let now = Instant::now();
        if let Some(entry) = self
            .entries
            .iter()
            .find(|e| e.port == target.port && e.protocol == protocol && e.host == target.host)
        {
            if entry.expires > now {
                return Some(Arc::clone(&entry.addrs));
            }
        }
        let ctx = RouteContext {
            port: target.port,
            network: Some(NetKind::Udp),
            inbound: Some(inbound),
            user: Some(user),
            protocol,
        };
        let addrs = tokio::time::timeout(self.dial, permitted_for(target, conf, rules, &ctx))
            .await
            .ok()?
            .ok()?;
        let arc: Arc<[SocketAddr]> = Arc::from(addrs);
        let expires = now + UDP_ROUTE_CACHE_TTL;
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.port == target.port && e.protocol == protocol && e.host == target.host)
        {
            entry.addrs = Arc::clone(&arc);
            entry.expires = expires;
            return Some(arc);
        }
        if self.entries.len() >= UDP_ROUTE_CACHE_CAP {
            self.entries.retain(|e| e.expires > now);
            if self.entries.len() >= UDP_ROUTE_CACHE_CAP {
                if let Some((idx, _)) = self
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.expires)
                {
                    self.entries.swap_remove(idx);
                }
            }
        }
        self.entries.push(UdpRouteEntry {
            host: target.host.clone(),
            port: target.port,
            protocol,
            addrs: Arc::clone(&arc),
            expires,
        });
        Some(arc)
    }
}

fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() <= 1 {
        return addrs;
    }
    let prefer_v4 = addrs[0].is_ipv4();
    let (v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6());
    let (mut first, mut second) = if v6.is_empty() || v4.is_empty() {
        return if v6.is_empty() { v4 } else { v6 };
    } else {
        if prefer_v4 {
            (v4.into_iter(), v6.into_iter())
        } else {
            (v6.into_iter(), v4.into_iter())
        }
    };
    let mut out = Vec::new();
    loop {
        match (first.next(), second.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

async fn dial_one_with(addr: SocketAddr, opts: &DirectOptions) -> io::Result<OutboundConnection> {
    let sock = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(bind_ip) = opts.pick_bind(addr.is_ipv4())? {
        sock.bind(SocketAddr::new(bind_ip, 0))?;
    }
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        let sock_ref = socket2::SockRef::from(&sock);
        if let Some(iface) = &opts.bind_interface {
            sock_ref.bind_device(Some(iface.as_bytes()))?;
        }
        if let Some(mark) = opts.routing_mark {
            sock_ref.set_mark(mark)?;
        }
    }
    #[cfg(target_os = "linux")]
    if opts.tcp_fast_open {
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
        let enable: std::ffi::c_int = 1;
        unsafe {
            setsockopt(
                sock.as_raw_fd(),
                6,  // IPPROTO_TCP
                30, // TCP_FASTOPEN_CONNECT
                (&raw const enable).cast(),
                std::mem::size_of::<std::ffi::c_int>() as u32,
            );
        }
    }
    let started = std::time::Instant::now();
    let s = sock.connect(addr).await?;
    crate::stats::TCP_DIAL_LATENCY.record_us(started.elapsed().as_micros() as u64);
    crate::tune_tcp(&s);
    let local = s.local_addr()?;
    Ok(OutboundConnection {
        stream: Box::new(s),
        local,
    })
}

pub(crate) async fn resolve_target_ips(
    t: &Target,
    dns: &Resolver,
    strategy: Option<Strategy>,
) -> Result<Vec<IpAddr>, Outcome> {
    dns.resolve(&t.host, strategy)
        .await
        .map_err(|_| Outcome::Unavailable)
}

pub(crate) fn apply_direct_udp_opts(
    sock: &tokio::net::UdpSocket,
    opts: &DirectOptions,
) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        let sock_ref = socket2::SockRef::from(sock);
        if let Some(iface) = &opts.bind_interface {
            sock_ref.bind_device(Some(iface.as_bytes()))?;
        }
        if let Some(mark) = opts.routing_mark {
            sock_ref.set_mark(mark)?;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")))]
    let _ = (sock, opts);
    Ok(())
}

async fn dial_direct_addrs(
    addrs: Vec<SocketAddr>,
    opts: &DirectOptions,
) -> Result<OutboundConnection, Outcome> {
    let addrs = interleave_families(addrs);
    if addrs.is_empty() {
        return Err(Outcome::Unavailable);
    }
    if addrs.len() == 1 {
        return dial_one_with(addrs[0], opts)
            .await
            .map_err(|_| Outcome::Unavailable);
    }
    const STAGGER: Duration = Duration::from_millis(250);
    let mut iter = addrs.into_iter();
    let mut attempts = JoinSet::new();
    if let Some(first) = iter.next() {
        let o = opts.clone();
        attempts.spawn(async move { dial_one_with(first, &o).await });
    }
    let next_delay = tokio::time::sleep(STAGGER);
    tokio::pin!(next_delay);
    let mut has_more = true;
    loop {
        tokio::select! {
            res = attempts.join_next(), if !attempts.is_empty() => {
                match res {
                    Some(Ok(Ok(conn))) => return Ok(conn),
                    _ => {
                        if let Some(addr) = iter.next() {
                            let o = opts.clone();
                            attempts.spawn(async move { dial_one_with(addr, &o).await });
                            next_delay.as_mut().reset(tokio::time::Instant::now() + STAGGER);
                        } else if attempts.is_empty() {
                            return Err(Outcome::Unavailable);
                        } else {
                            has_more = false;
                        }
                    }
                }
            }
            _ = &mut next_delay, if has_more => {
                if let Some(addr) = iter.next() {
                    let o = opts.clone();
                    attempts.spawn(async move { dial_one_with(addr, &o).await });
                    next_delay.as_mut().reset(tokio::time::Instant::now() + STAGGER);
                } else {
                    has_more = false;
                }
            }
        }
    }
}

async fn dial_proxy_tcp(server: &Target, dns: &Resolver) -> Result<TcpStream, Outcome> {
    let ips = dns
        .resolve(&server.host, None)
        .await
        .map_err(|_| Outcome::Unavailable)?;
    let addrs = interleave_families(
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, server.port))
            .take(16)
            .collect(),
    );
    for addr in addrs {
        if let Ok(s) = TcpStream::connect(addr).await {
            crate::tune_tcp(&s);
            return Ok(s);
        }
    }
    Err(Outcome::Unavailable)
}

async fn dial_socks5_on(
    mut base: OutboundConnection,
    opts: &Socks5Options,
    target: &Target,
) -> Result<OutboundConnection, Outcome> {
    let s = &mut base.stream;
    let greet: &[u8] = if opts.auth.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    s.write_all(greet).await.map_err(|_| Outcome::Unavailable)?;
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice)
        .await
        .map_err(|_| Outcome::Unavailable)?;
    if choice[0] != 5 {
        return Err(Outcome::Unavailable);
    }
    match choice[1] {
        0 => {}
        2 => {
            let Some((user, pass)) = &opts.auth else {
                return Err(Outcome::Unavailable);
            };
            let mut auth_msg = Vec::with_capacity(3 + user.len() + pass.len());
            auth_msg.push(1);
            auth_msg.push(user.len() as u8);
            auth_msg.extend_from_slice(user.as_bytes());
            auth_msg.push(pass.len() as u8);
            auth_msg.extend_from_slice(pass.as_bytes());
            s.write_all(&auth_msg)
                .await
                .map_err(|_| Outcome::Unavailable)?;
            let mut auth_rep = [0u8; 2];
            s.read_exact(&mut auth_rep)
                .await
                .map_err(|_| Outcome::Unavailable)?;
            if auth_rep[1] != 0 {
                return Err(Outcome::Rejected);
            }
        }
        _ => return Err(Outcome::Unavailable),
    }
    let mut req = Vec::with_capacity(262);
    req.extend_from_slice(&[5, 1, 0]);
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if !valid_host(&target.host) || target.host.len() > 255 {
            return Err(Outcome::Rejected);
        }
        req.push(3);
        req.push(target.host.len() as u8);
        req.extend_from_slice(target.host.as_bytes());
    }
    req.extend_from_slice(&target.port.to_be_bytes());
    s.write_all(&req).await.map_err(|_| Outcome::Unavailable)?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)
        .await
        .map_err(|_| Outcome::Unavailable)?;
    if hdr[0] != 5 || hdr[1] != 0 {
        return Err(if hdr[1] == 2 {
            Outcome::Rejected
        } else {
            Outcome::Unavailable
        });
    }
    let skip = match hdr[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let len = s.read_u8().await.map_err(|_| Outcome::Unavailable)? as usize;
            len + 2
        }
        _ => return Err(Outcome::Unavailable),
    };
    let mut discard = vec![0u8; skip];
    s.read_exact(&mut discard)
        .await
        .map_err(|_| Outcome::Unavailable)?;
    let local = base.local;
    let s = base.stream;
    drop(discard);
    Ok(OutboundConnection { stream: s, local })
}

async fn dial_http_on(
    base: OutboundConnection,
    opts: &HttpOptions,
    target: &Target,
) -> Result<OutboundConnection, Outcome> {
    let local = base.local;
    let mut s = base.stream;
    let host_port = if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let mut req = format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n");
    if let Some(auth) = &opts.auth_header {
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", **auth));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())
        .await
        .map_err(|_| Outcome::Unavailable)?;
    let mut resp = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    loop {
        let n = s.read(&mut buf).await.map_err(|_| Outcome::Unavailable)?;
        if n == 0 {
            return Err(Outcome::Unavailable);
        }
        resp.extend_from_slice(&buf[..n]);
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&resp[..pos]).map_err(|_| Outcome::Unavailable)?;
            let status_line = head.lines().next().unwrap_or("");
            let code = status_line.split_whitespace().nth(1).unwrap_or("");
            if code != "200" {
                return Err(if code == "403" || code == "407" {
                    Outcome::Rejected
                } else {
                    Outcome::Unavailable
                });
            }
            let leftover = resp.split_off(pos + 4);
            let stream: Stream = if leftover.is_empty() {
                s
            } else {
                Box::new(crate::fallback::Prefixed::new(s, leftover))
            };
            return Ok(OutboundConnection { stream, local });
        }
        if resp.len() > 8192 {
            return Err(Outcome::Unavailable);
        }
    }
}

async fn connect(t: &Target, rules: &[Rule]) -> Result<OutboundConnection, Outcome> {
    let addrs = interleave_families(permitted_addresses(t, rules).await?);
    dial_direct_addrs(addrs, &DirectOptions::default()).await
}

// macOS uses SO_SNDBUF as a per-datagram ceiling (often 9216 bytes).
// Raise it on our own UDP sockets only, preserving larger host defaults.
pub fn prepare_udp(socket: UdpSocket) -> io::Result<UdpSocket> {
    #[cfg(target_os = "macos")]
    {
        let sock = socket2::SockRef::from(&socket);
        if sock.send_buffer_size()? < 65535 {
            sock.set_send_buffer_size(65535)?;
        }
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn interleaves_ipv6_and_ipv4_addresses() {
        let v6a = SocketAddr::from((Ipv6Addr::LOCALHOST, 80));
        let v6b = SocketAddr::from((Ipv6Addr::LOCALHOST, 81));
        let v4a = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
        assert_eq!(
            interleave_families(vec![v6a, v6b, v4a]),
            vec![v6a, v4a, v6b]
        );
    }

    #[tokio::test]
    async fn socks5_and_http_outbound_tunnel_roundtrip() {
        // Target origin
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(b"pong").await.unwrap();
        });

        // Minimal upstream HTTP CONNECT server
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = proxy.accept().await.unwrap();
            let mut req = vec![0u8; 512];
            let n = s.read(&mut req).await.unwrap();
            let head = std::str::from_utf8(&req[..n]).unwrap();
            assert!(head.contains("CONNECT "));
            assert!(head.contains("Proxy-Authorization: Basic "));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut up = TcpStream::connect(origin_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        });

        let mut conf = Config::default();
        conf.outbounds.push(OutboundConfig {
            tag: "corp-http".into(),
            kind: "http".into(),
            server: Some(proxy_addr.to_string()),
            username: Some("u".into()),
            password: Some("p".into()),
            ..Default::default()
        });
        let router = Router::from_config(&conf).unwrap();
        let mut tags = std::collections::HashSet::new();
        tags.insert("corp-http".to_string());
        let rules = vec![Rule::parse_with("MATCH,corp-http", &tags).unwrap()];
        let target = Target {
            host: "example.invalid".into(),
            port: origin_addr.port(),
        };
        let mut conn = router
            .connect(&target, &rules, &RouteContext::default())
            .await
            .unwrap();
        conn.stream.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        conn.stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
    }

    fn write_test_cert(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        use base64::engine::general_purpose::STANDARD;
        use rcgen::generate_simple_self_signed;
        let cert =
            generate_simple_self_signed(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
        let pem_wrap = |lbl: &str, der: &[u8]| {
            let b64 = STANDARD.encode(der);
            let mut s = format!("-----BEGIN {lbl}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                s.push_str(std::str::from_utf8(chunk).unwrap());
                s.push('\n');
            }
            s.push_str(&format!("-----END {lbl}-----\n"));
            s
        };
        let cpath = dir.join("cert.pem");
        let kpath = dir.join("key.pem");
        std::fs::write(&cpath, pem_wrap("CERTIFICATE", cert.cert.der().as_ref())).unwrap();
        std::fs::write(
            &kpath,
            pem_wrap("PRIVATE KEY", &cert.signing_key.serialize_der()),
        )
        .unwrap();
        (cpath, kpath)
    }

    #[tokio::test]
    async fn trojan_ss2022_vmess_detour_and_selector_roundtrip() {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 {
                            break;
                        }
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "ikeep_ob_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (cpath, kpath) = write_test_cert(&dir);

        let direct_rules = Arc::new(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
        let srv_conf = Arc::new(Config::default());
        let reg = crate::users::Registry::default();

        // 1. SS2022 server
        let ss_listener =
            std::sync::Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let ss_addr = ss_listener.local_addr().unwrap();
        let ss_key_b64 = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16-byte AES-128-GCM key
        let mut ub1 = crate::users::Builder {
            old: &reg,
            next: Default::default(),
        };
        let ss_srv = Arc::new(
            crate::ss2022::Server::new(
                &mut ub1,
                &crate::config::Ss2022Config {
                    tag: Some("ss-in".into()),
                    users: None,
                    listen: ss_addr,
                    method: "2022-blake3-aes-128-gcm".into(),
                    key_env: String::new(),
                    key: Some(ss_key_b64.into()),
                },
            )
            .unwrap(),
        );
        let sc = srv_conf.clone();
        let sr = direct_rules.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = ss_listener.accept().await {
                let srv = ss_srv.clone();
                let c = sc.clone();
                let r = sr.clone();
                tokio::spawn(async move {
                    let _ = srv.serve(s, c, r).await;
                });
            }
        });

        // 2. Trojan server (TLS)
        let tr_listener =
            std::sync::Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let tr_addr = tr_listener.local_addr().unwrap();
        let mut ub2 = crate::users::Builder {
            old: &reg,
            next: Default::default(),
        };
        let tr_srv = Arc::new(
            crate::trojan::Server::new(
                &mut ub2,
                &crate::config::TrojanConfig {
                    tag: Some("tr-in".into()),
                    users: None,
                    listen: tr_addr,
                    certificate: cpath,
                    private_key: kpath,
                    password_env: String::new(),
                    password: Some("secret-trojan-pw16".into()),
                    fallback: None,
                    fallback_h2: None,
                    fallback_proxy_protocol: 0,
                    alpn: Vec::new(),
                    transport: None,
                },
            )
            .unwrap(),
        );
        let tc = srv_conf.clone();
        let tr_r = direct_rules.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = tr_listener.accept().await {
                let srv = tr_srv.clone();
                let c = tc.clone();
                let r = tr_r.clone();
                tokio::spawn(async move {
                    let _ = srv.serve(s, c, r).await;
                });
            }
        });

        // 3. VMess server (plain TCP)
        let vm_listener =
            std::sync::Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let vm_addr = vm_listener.local_addr().unwrap();
        let vm_uuid = "a1b2c3d4-e5f6-4789-abcd-ef0123456789";
        let mut ub3 = crate::users::Builder {
            old: &reg,
            next: Default::default(),
        };
        let vm_srv = Arc::new(
            crate::vmess::Server::new(
                &mut ub3,
                &crate::config::VmessConfig {
                    tag: Some("vm-in".into()),
                    users: None,
                    listen: vm_addr,
                    uuid_env: String::new(),
                    uuid: Some(vm_uuid.into()),
                    certificate: None,
                    private_key: None,
                    alpn: Vec::new(),
                    fallback: None,
                    fallback_proxy_protocol: 0,
                    allow_no_fallback: true,
                    transport: None,
                },
            )
            .unwrap(),
        );
        let vc = srv_conf.clone();
        let vr = direct_rules.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = vm_listener.accept().await {
                let srv = vm_srv.clone();
                let c = vc.clone();
                let r = vr.clone();
                tokio::spawn(async move {
                    let _ = srv.serve(s, c, r).await;
                });
            }
        });

        // 4. Router with ss2022, trojan, vmess (chaining via detour over ss2022!), and selector group
        let mut client_conf = Config::default();
        client_conf.outbounds.push(OutboundConfig {
            tag: "hop-ss".into(),
            kind: "ss2022".into(),
            server: Some(ss_addr.to_string()),
            method: Some("2022-blake3-aes-128-gcm".into()),
            key: Some(ss_key_b64.into()),
            ..Default::default()
        });
        client_conf.outbounds.push(OutboundConfig {
            tag: "hop-trojan".into(),
            kind: "trojan".into(),
            server: Some(tr_addr.to_string()),
            password: Some("secret-trojan-pw16".into()),
            sni: Some("localhost".into()),
            insecure: true,
            ..Default::default()
        });
        client_conf.outbounds.push(OutboundConfig {
            tag: "hop-vmess-chain".into(),
            kind: "vmess".into(),
            server: Some(vm_addr.to_string()),
            uuid: Some(vm_uuid.into()),
            detour: Some("hop-ss".into()),
            ..Default::default()
        });
        client_conf.outbounds.push(OutboundConfig {
            tag: "pick".into(),
            kind: "selector".into(),
            outbounds: vec!["hop-trojan".into(), "hop-vmess-chain".into()],
            default: Some("hop-trojan".into()),
            ..Default::default()
        });

        let router = Router::from_config(&client_conf).unwrap();
        let mut tags = std::collections::HashSet::new();
        tags.insert("pick".to_string());
        let rules = vec![Rule::parse_with("MATCH,pick", &tags).unwrap()];
        let target = Target {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        };

        // Roundtrip 1: via selector -> hop-trojan
        let mut c1 = router
            .connect(&target, &rules, &RouteContext::default())
            .await
            .unwrap();
        c1.stream.write_all(b"tr-ok").await.unwrap();
        let mut b1 = [0u8; 5];
        c1.stream.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"tr-ok");

        // Switch selector to hop-vmess-chain (VMess tunneled over SS2022 detour -> echo!)
        router.select_proxy("pick", "hop-vmess-chain").unwrap();
        let mut c2 = router
            .connect(&target, &rules, &RouteContext::default())
            .await
            .unwrap();
        c2.stream.write_all(b"chain-ok").await.unwrap();
        let mut b2 = [0u8; 8];
        c2.stream.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"chain-ok");

        // Detour cycle must be rejected
        client_conf.outbounds.push(OutboundConfig {
            tag: "cyc-a".into(),
            kind: "trojan".into(),
            server: Some(tr_addr.to_string()),
            password: Some("p".into()),
            detour: Some("cyc-b".into()),
            ..Default::default()
        });
        client_conf.outbounds.push(OutboundConfig {
            tag: "cyc-b".into(),
            kind: "trojan".into(),
            server: Some(tr_addr.to_string()),
            password: Some("p".into()),
            detour: Some("cyc-a".into()),
            ..Default::default()
        });
        assert!(Router::from_config(&client_conf).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn named_direct_preserves_egress_options_after_ip_resolution() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });

        let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            loop {
                let mut buf = [0u8; 512];
                let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                    break;
                };
                let mut a = buf[..n].to_vec();
                a[2] = 0x81;
                a[3] = 0x80;
                a[7] = 1;
                let q = a[n - 3];
                a.extend_from_slice(&[192, 12, 0, q, 0, 1, 0, 0, 0, 120]);
                if q == 1 {
                    a.extend_from_slice(&[0, 4, 127, 0, 0, 1]);
                } else {
                    a.extend_from_slice(&[0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                }
                let _ = dns_sock.send_to(&a, peer).await;
            }
        });

        let mut conf = Config {
            dns: Some(crate::config::DnsConfig {
                servers: vec![dns_addr.to_string()],
                ..Default::default()
            }),
            ..Default::default()
        };
        conf.outbounds.push(OutboundConfig {
            tag: "direct-v4".into(),
            kind: "direct".into(),
            bind_addresses: vec!["127.0.0.1".parse().unwrap()],
            domain_strategy: Some("ipv4-only".into()),
            ..Default::default()
        });
        conf.outbounds.push(OutboundConfig {
            tag: "direct-v6".into(),
            kind: "direct".into(),
            bind_addresses: vec!["::1".parse().unwrap()],
            domain_strategy: Some("ipv6-only".into()),
            ..Default::default()
        });

        let mut tags = std::collections::HashSet::new();
        tags.insert("direct-v4".to_string());
        tags.insert("direct-v6".to_string());
        let rules = vec![
            Rule::parse_with("IP-CIDR,127.0.0.1/32,direct-v4", &tags).unwrap(),
            Rule::parse_with("IP-CIDR6,::1/128,direct-v6", &tags).unwrap(),
            Rule::parse("MATCH,REJECT").unwrap(),
        ];

        let tracker = Arc::new(crate::api::ConnectionTracker::default());
        let router = Router::from_config_with_tracker(&conf, tracker.clone()).unwrap();
        let target = Target {
            host: "dual.test".into(),
            port: echo_addr.port(),
        };
        let mut conn = router
            .connect(&target, &rules, &RouteContext::default())
            .await
            .unwrap();
        assert_eq!(conn.local.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        let snap = tracker.snapshot();
        assert_eq!(snap[0].outbound, "direct-v4");

        conn.stream.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        conn.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping");
        echo_task.await.unwrap();
        dns_task.abort();
    }

    #[test]
    fn pre_dns_does_not_evaluate_cidr_rules_against_dummy_zero_ip() {
        let raw = vec![
            Rule::parse("IP-CIDR,0.0.0.0/8,REJECT").unwrap(),
            Rule::parse("IP-CIDR,198.51.100.0/24,REJECT").unwrap(),
            Rule::parse("MATCH,DIRECT").unwrap(),
        ];
        let compiled = config::compile_rules(raw.clone());
        let router = Router::from_config(&Config::default()).unwrap();
        let target = Target {
            host: "example.test".into(),
            port: 80,
        };
        let ctx = RouteContext::default();
        assert_eq!(router.pre_dns_action(&target, &raw, &ctx), None);
        assert_eq!(router.pre_dns_action(&target, &compiled, &ctx), None);
        assert_eq!(
            config::decision(&compiled, "example.test", "192.0.2.5".parse().unwrap()),
            Action::Direct
        );
    }

    #[tokio::test]
    async fn udp_route_cache_hits_and_bounds_capacity() {
        let mut cache = UdpRouteCache::new(Duration::from_secs(2));
        let conf = Config {
            sniff: true,
            ..Config::default()
        };
        let rules = config::compile_rules(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
        let target = Target {
            host: "127.0.0.1".into(),
            port: 5353,
        };
        let first = cache
            .resolve(&target, b"ping", &conf, &rules, "hy2", "u1")
            .await
            .unwrap();
        let second = cache
            .resolve(&target, b"pong", &conf, &rules, "hy2", "u1")
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.entries.len(), 1);

        // Exceeding cap must prune/evict cleanly without panicking or growing unbounded.
        for port in 1..=(UDP_ROUTE_CACHE_CAP as u16 + 10) {
            let t = Target {
                host: "127.0.0.1".into(),
                port,
            };
            assert!(cache
                .resolve(&t, b"x", &conf, &rules, "hy2", "u1")
                .await
                .is_some());
        }
        assert!(cache.entries.len() <= UDP_ROUTE_CACHE_CAP);
    }
}
