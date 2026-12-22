use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Direct,
    Reject,
    Outbound(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetKind {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    pub v4: Vec<(u32, u32)>,
    pub v6: Vec<(u128, u128)>,
}

impl IpSet {
    pub fn from_cidrs(cidrs: &[IpNet]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for c in cidrs {
            match c {
                IpNet::V4(net) => v4.push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
            }
        }
        v4.sort_unstable();
        let mut mv4: Vec<(u32, u32)> = Vec::with_capacity(v4.len());
        for (s, e) in v4 {
            if let Some(last) = mv4.last_mut() {
                if s <= last.1.saturating_add(1) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            mv4.push((s, e));
        }
        mv4.shrink_to_fit();

        v6.sort_unstable();
        let mut mv6: Vec<(u128, u128)> = Vec::with_capacity(v6.len());
        for (s, e) in v6 {
            if let Some(last) = mv6.last_mut() {
                if s <= last.1.saturating_add(1) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            mv6.push((s, e));
        }
        mv6.shrink_to_fit();

        Self { v4: mv4, v6: mv6 }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn contains_exact(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                let x = u32::from(addr);
                let idx = self.v4.partition_point(|&(start, _)| start <= x);
                idx > 0 && x <= self.v4[idx - 1].1
            }
            IpAddr::V6(addr) => {
                let x = u128::from(addr);
                let idx = self.v6.partition_point(|&(start, _)| start <= x);
                idx > 0 && x <= self.v6[idx - 1].1
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.contains_exact(ip) {
            return true;
        }
        let canon = ip.to_canonical();
        canon != ip && self.contains_exact(canon)
    }

    pub fn encode_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13 + self.v4.len() * 8 + self.v6.len() * 32);
        out.extend_from_slice(b"IKIP1");
        out.extend_from_slice(&(self.v4.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.v6.len() as u32).to_le_bytes());
        for &(s, e) in &self.v4 {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&e.to_le_bytes());
        }
        for &(s, e) in &self.v6 {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&e.to_le_bytes());
        }
        out
    }

    pub fn decode_binary(data: &[u8]) -> io::Result<Self> {
        if data.len() < 13 || &data[..5] != b"IKIP1" {
            return Err(bad("invalid IpSet binary header"));
        }
        let n4 = u32::from_le_bytes([data[5], data[6], data[7], data[8]]) as usize;
        let n6 = u32::from_le_bytes([data[9], data[10], data[11], data[12]]) as usize;
        let need = 13usize
            .checked_add(n4.checked_mul(8).ok_or_else(|| bad("IpSet overflow"))?)
            .and_then(|v| v.checked_add(n6.checked_mul(32)?))
            .ok_or_else(|| bad("IpSet overflow"))?;
        if data.len() != need {
            return Err(bad("truncated IpSet binary payload"));
        }
        let mut off = 13;
        let mut v4 = Vec::with_capacity(n4);
        let mut prev_v4_end: Option<u32> = None;
        for _ in 0..n4 {
            let s = u32::from_le_bytes(data[off..off + 4].try_into().map_err(|_| bad("v4"))?);
            let e = u32::from_le_bytes(data[off + 4..off + 8].try_into().map_err(|_| bad("v4"))?);
            if s > e || prev_v4_end.is_some_and(|pe| s <= pe.saturating_add(1)) {
                return Err(bad("unsorted or overlapping v4 interval in IpSet binary"));
            }
            prev_v4_end = Some(e);
            v4.push((s, e));
            off += 8;
        }
        let mut v6 = Vec::with_capacity(n6);
        let mut prev_v6_end: Option<u128> = None;
        for _ in 0..n6 {
            let s = u128::from_le_bytes(data[off..off + 16].try_into().map_err(|_| bad("v6"))?);
            let e =
                u128::from_le_bytes(data[off + 16..off + 32].try_into().map_err(|_| bad("v6"))?);
            if s > e || prev_v6_end.is_some_and(|pe| s <= pe.saturating_add(1)) {
                return Err(bad("unsorted or overlapping v6 interval in IpSet binary"));
            }
            prev_v6_end = Some(e);
            v6.push((s, e));
            off += 32;
        }
        Ok(Self { v4, v6 })
    }
}

#[derive(Debug)]
pub struct FastRuleSet {
    pub domains: HashSet<String>,
    pub suffixes: HashSet<String>,
    pub cidrs: Vec<IpNet>,
    pub ip_set: IpSet,
    pub action: Action,
    pub count: usize,
}

impl FastRuleSet {
    pub fn empty(action: Action) -> Self {
        Self {
            domains: HashSet::new(),
            suffixes: HashSet::new(),
            cidrs: Vec::new(),
            ip_set: IpSet::default(),
            action,
            count: 0,
        }
    }

    pub fn finalize(&mut self) {
        if !self.cidrs.is_empty() {
            self.ip_set = IpSet::from_cidrs(&self.cidrs);
            self.cidrs = Vec::new();
        }
        self.domains.shrink_to_fit();
        self.suffixes.shrink_to_fit();
    }

    pub fn has_cidrs(&self) -> bool {
        !self.ip_set.is_empty() || !self.cidrs.is_empty()
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        self.ip_set.contains(ip)
            || self
                .cidrs
                .iter()
                .any(|c| c.contains(&ip) || c.contains(&ip.to_canonical()))
    }

    pub fn matches_domain(&self, host: &str) -> Option<Action> {
        if self.domains.contains(host) {
            return Some(self.action.clone());
        }
        if !self.suffixes.is_empty() {
            let mut cur = host;
            loop {
                if self.suffixes.contains(cur) {
                    return Some(self.action.clone());
                }
                let Some((_, rest)) = cur.split_once('.') else {
                    break;
                };
                cur = rest;
            }
        }
        None
    }

    fn matches(&self, host: Option<&str>, ip: IpAddr) -> Option<Action> {
        if let Some(h) = host {
            if let Some(a) = self.matches_domain(h) {
                return Some(a);
            }
        }
        if self.contains_ip(ip) {
            return Some(self.action.clone());
        }
        None
    }
}

#[derive(Debug)]
pub struct DynamicRuleSet {
    pub url: String,
    pub kind: String,
    pub action: Action,
    pub action_str: String,
    pub interval_seconds: u64,
    pub cache_path: Option<PathBuf>,
    pub outbounds: HashSet<String>,
    pub set: std::sync::RwLock<FastRuleSet>,
}

#[derive(Clone, Debug)]
pub enum Rule {
    Domain(String, Action),
    Suffix(String, Action),
    Keyword(String, Action),
    DomainRegex(crate::regex::Regex, Action),
    Cidr(IpNet, Action),
    Port(u16, u16, Action),
    Network(NetKind, Action),
    Inbound(String, Action),
    AuthUser(String, Action),
    Protocol(String, Action),
    IpIsPrivate(Action),
    And(Vec<Rule>, Action),
    Or(Vec<Rule>, Action),
    Not(Box<Rule>, Action),
    FastSet(Arc<FastRuleSet>),
    Dynamic(Arc<DynamicRuleSet>),
    Match(Action),
}

pub fn rule_needs_ip(rule: &Rule) -> bool {
    match rule {
        Rule::Cidr(..) | Rule::IpIsPrivate(..) => true,
        Rule::FastSet(set) => set.has_cidrs(),
        Rule::Dynamic(dyn_set) => dyn_set.set.read().map(|g| g.has_cidrs()).unwrap_or(true),
        Rule::And(list, _) | Rule::Or(list, _) => list.iter().any(rule_needs_ip),
        Rule::Not(inner, _) => rule_needs_ip(inner),
        _ => false,
    }
}

#[derive(Default)]
pub struct RouteContext<'a> {
    pub port: u16,
    pub network: Option<NetKind>,
    pub inbound: Option<&'a str>,
    pub user: Option<&'a str>,
    pub protocol: Option<&'a str>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnsConfig {
    pub servers: Vec<String>,
    pub strategy: Option<String>,
    pub cache_capacity: Option<usize>,
    pub min_ttl_seconds: Option<u64>,
    pub max_ttl_seconds: Option<u64>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OutboundConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub bind_address: Option<IpAddr>,
    #[serde(default)]
    pub bind_addresses: Vec<IpAddr>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub key_env: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub uuid_env: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval_seconds: Option<u64>,
    #[serde(default)]
    pub tolerance_ms: Option<u64>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_env: Option<String>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub preshared_key_env: Option<String>,
    #[serde(default)]
    pub local_address: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub reserved: Vec<u8>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct LogConfig {
    pub level: Option<String>,
    pub access: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ApiConfig {
    pub listen: SocketAddr,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default = "default_true")]
    pub prometheus: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AcmeDns01Config {
    pub provider: String,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub api_token_env: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub access_key_id_env: Option<String>,
    #[serde(default)]
    pub access_key_secret: Option<String>,
    #[serde(default)]
    pub access_key_secret_env: Option<String>,
    #[serde(default)]
    pub secret_id: Option<String>,
    #[serde(default)]
    pub secret_id_env: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
    #[serde(default)]
    pub secret_key_env: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub cleanup_endpoint: Option<String>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_header_env: Option<String>,
    #[serde(default)]
    pub propagation_seconds: Option<u64>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub email: String,
    #[serde(default)]
    pub directory: Option<String>,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    #[serde(default)]
    pub account_key: Option<PathBuf>,
    #[serde(default)]
    pub http_listen: Option<SocketAddr>,
    #[serde(default)]
    pub webroot: Option<PathBuf>,
    #[serde(default)]
    pub dns01: Option<AcmeDns01Config>,
    #[serde(default)]
    pub renew_before_days: Option<u64>,
    #[serde(default)]
    pub check_interval_seconds: Option<u64>,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub tuning: Option<crate::tuning::startup::Settings>,
    #[serde(skip)]
    pub tuning_overrides: crate::tuning::startup::Overrides,
    pub mixed_listen: IpAddr,
    pub mixed_port: u16,
    pub mixed_tag: Option<String>,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_pre_auth_connections: usize,
    pub handshake_timeout_seconds: u64,
    pub connect_timeout_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub shutdown_drain_seconds: u64,
    pub relay_buffer_bytes: usize,
    pub soft_memory_limit_bytes: usize,
    pub tcp_congestion_control: crate::congestion::Tcp,
    pub tcp_fast_open: bool,
    pub sniff: bool,
    pub geoip_path: Option<PathBuf>,
    pub geosite_path: Option<PathBuf>,
    pub dns: Option<DnsConfig>,
    pub log: Option<LogConfig>,
    pub api: Option<ApiConfig>,
    pub acme: Option<AcmeConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub rules: Vec<String>,
    pub rule_files: Vec<RuleFileConfig>,
    #[serde(skip)]
    pub router: Option<Arc<crate::outbound::Router>>,
    #[serde(deserialize_with = "listeners")]
    pub trojan: Vec<TrojanConfig>,
    #[serde(deserialize_with = "listeners")]
    pub anytls: Vec<AnyTlsConfig>,
    #[serde(deserialize_with = "listeners")]
    pub hysteria2: Vec<Hysteria2Config>,
    #[serde(deserialize_with = "listeners")]
    pub tuic: Vec<TuicConfig>,
    #[serde(deserialize_with = "listeners")]
    pub reality: Vec<RealityConfig>,
    #[serde(deserialize_with = "listeners")]
    pub vmess: Vec<VmessConfig>,
    #[serde(deserialize_with = "listeners")]
    pub ss2022: Vec<Ss2022Config>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RuleFileConfig {
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub update_interval_seconds: Option<u64>,
    pub action: String,
    #[serde(default = "default_rule_file_type")]
    #[serde(rename = "type")]
    pub kind: String,
}
fn default_rule_file_type() -> String {
    "domain".to_owned()
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct WsTransportConfig {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default = "default_ws_path")]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub certificate: Option<PathBuf>,
    #[serde(default)]
    pub private_key: Option<PathBuf>,
}
fn default_ws_path() -> String {
    "/".to_owned()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TrojanConfig {
    pub tag: Option<String>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub fallback_h2: Option<String>,
    #[serde(default)]
    pub fallback_proxy_protocol: u8,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub transport: Option<WsTransportConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AnyTlsConfig {
    pub tag: Option<String>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub fallback_proxy_protocol: u8,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub padding_scheme: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Hysteria2ObfsConfig {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub password: Option<String>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Hysteria2MasqueradeConfig {
    #[serde(default = "default_masq_status")]
    pub status: u16,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub rewrite_host: bool,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub file: Option<PathBuf>,
}
fn default_masq_status() -> u16 {
    404
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Hysteria2Config {
    pub quic_idle_timeout_seconds: Option<u64>,
    pub udp_idle_timeout_seconds: Option<u64>,
    pub tag: Option<String>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub obfs: Option<Hysteria2ObfsConfig>,
    #[serde(default)]
    pub up_mbps: Option<u64>,
    #[serde(default)]
    pub down_mbps: Option<u64>,
    #[serde(default)]
    pub congestion_control: crate::congestion::Quic,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub masquerade: Option<Hysteria2MasqueradeConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Ss2022Config {
    pub tag: Option<String>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    pub method: String,
    #[serde(default)]
    pub key_env: String,
    #[serde(default)]
    pub key: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct VmessConfig {
    pub tag: Option<String>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    #[serde(default)]
    pub uuid_env: String,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub certificate: Option<PathBuf>,
    #[serde(default)]
    pub private_key: Option<PathBuf>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub fallback_proxy_protocol: u8,
    #[serde(default)]
    pub allow_no_fallback: bool,
    #[serde(default)]
    pub transport: Option<WsTransportConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TuicConfig {
    pub quic_idle_timeout_seconds: Option<u64>,
    pub tag: Option<String>,
    pub udp_idle_timeout_seconds: Option<u64>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    #[serde(default)]
    pub uuid_env: String,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub password: Option<String>,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    #[serde(default)]
    pub congestion_control: Option<crate::congestion::Quic>,
    #[serde(default)]
    pub down_mbps: Option<u64>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub udp_full_cone: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RealityConfig {
    pub flow: Option<crate::reality::Flow>,
    pub tag: Option<String>,
    pub users: Option<Vec<crate::users::User>>,
    pub listen: SocketAddr,
    #[serde(default)]
    pub uuid_env: String,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub private_key_env: String,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(default)]
    pub max_time_difference_seconds: Option<u64>,
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub fallback_proxy_protocol: u8,
    #[serde(default)]
    pub allow_no_fallback: bool,
    #[serde(default)]
    pub transport: Option<WsTransportConfig>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            tuning: None,
            tuning_overrides: Default::default(),
            mixed_listen: IpAddr::V4(Ipv4Addr::LOCALHOST),
            mixed_port: 7890,
            mixed_tag: None,
            max_connections: 1024,
            max_connections_per_ip: 256,
            max_pre_auth_connections: 256,
            handshake_timeout_seconds: 10,
            connect_timeout_seconds: 8,
            idle_timeout_seconds: 60,
            shutdown_drain_seconds: 0,
            relay_buffer_bytes: 0,
            soft_memory_limit_bytes: 0,
            tcp_fast_open: false,
            tcp_congestion_control: Default::default(),
            sniff: false,
            geoip_path: None,
            geosite_path: None,
            dns: None,
            log: None,
            api: None,
            acme: None,
            outbounds: Vec::new(),
            rules: vec!["MATCH,DIRECT".into()],
            rule_files: Vec::new(),
            router: None,
            trojan: Vec::new(),
            anytls: Vec::new(),
            hysteria2: Vec::new(),
            tuic: Vec::new(),
            reality: Vec::new(),
            vmess: Vec::new(),
            ss2022: Vec::new(),
        }
    }
}
fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
impl Config {
    pub fn load(path: &str) -> io::Result<(Self, Vec<Rule>)> {
        let file = std::fs::File::open(path)?;
        if file.metadata()?.len() > 256 * 1024 {
            return Err(bad("configuration too large"));
        }
        let mut input = zeroize::Zeroizing::new(Vec::new());
        std::io::Read::read_to_end(&mut std::io::Read::take(file, 256 * 1024 + 1), &mut input)?;
        if input.len() > 256 * 1024 {
            return Err(bad("configuration too large"));
        }
        let mut conf: Self = serde_yaml_ng::from_slice(&input).map_err(|e| bad(e.to_string()))?;
        if conf.tuning.is_some() {
            conf.tuning_overrides =
                serde_yaml_ng::from_slice(&input).map_err(|e| bad(e.to_string()))?;
        }
        for (quic, udp) in conf
            .hysteria2
            .iter()
            .map(|x| (x.quic_idle_timeout_seconds, x.udp_idle_timeout_seconds))
            .chain(
                conf.tuic
                    .iter()
                    .map(|x| (x.quic_idle_timeout_seconds, x.udp_idle_timeout_seconds)),
            )
        {
            if quic.is_some_and(|n| !(2..=86400).contains(&n)) {
                return Err(bad("quic-idle-timeout-seconds must be 2..=86400"));
            }
            if udp.is_some_and(|n| !(1..=86400).contains(&n)) {
                return Err(bad("udp-idle-timeout-seconds must be 1..=86400"));
            }
        }
        let has_flow = |users: &Option<Vec<crate::users::User>>| {
            users.iter().flatten().any(|u| u.flow.is_some())
        };
        if conf.trojan.iter().any(|x| has_flow(&x.users))
            || conf.anytls.iter().any(|x| has_flow(&x.users))
            || conf.hysteria2.iter().any(|x| has_flow(&x.users))
            || conf.tuic.iter().any(|x| has_flow(&x.users))
            || conf.vmess.iter().any(|x| has_flow(&x.users))
            || conf.ss2022.iter().any(|x| has_flow(&x.users))
        {
            return Err(bad("user flow is only supported by REALITY"));
        }
        if !(1..=65536).contains(&conf.max_connections)
            || !(1..=65536).contains(&conf.max_connections_per_ip)
            || !(1..=65536).contains(&conf.max_pre_auth_connections)
            || (conf.relay_buffer_bytes != 0 && !(4096..=65536).contains(&conf.relay_buffer_bytes))
            || (conf.soft_memory_limit_bytes != 0 && conf.soft_memory_limit_bytes < 4 * 1024 * 1024)
            || conf.shutdown_drain_seconds > 60
            || [
                conf.handshake_timeout_seconds,
                conf.connect_timeout_seconds,
                conf.idle_timeout_seconds,
            ]
            .into_iter()
            .any(|n| !(1..=86400).contains(&n))
            || conf.rules.len() > 4096
        {
            return Err(bad("configuration value out of range"));
        }
        if conf.mixed_port == 0
            && conf.trojan.is_empty()
            && conf.anytls.is_empty()
            && conf.hysteria2.is_empty()
            && conf.tuic.is_empty()
            && conf.reality.is_empty()
            && conf.vmess.is_empty()
            && conf.ss2022.is_empty()
        {
            return Err(bad("at least one listener must be configured"));
        }
        let mut outbound_tags = HashSet::new();
        for ob in &conf.outbounds {
            if ob.tag.is_empty()
                || ob.tag == "DIRECT"
                || ob.tag == "REJECT"
                || !outbound_tags.insert(ob.tag.clone())
            {
                return Err(bad(format!(
                    "invalid or duplicate outbound tag '{}'",
                    ob.tag
                )));
            }
        }
        let base = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
        if let Some(p) = &mut conf.geoip_path {
            *p = base.join(&*p);
        }
        if let Some(p) = &mut conf.geosite_path {
            *p = base.join(&*p);
        }
        if let Some(ac) = &mut conf.acme {
            ac.certificate = base.join(&ac.certificate);
            ac.private_key = base.join(&ac.private_key);
            if let Some(k) = &mut ac.account_key {
                *k = base.join(&*k);
            }
            if let Some(w) = &mut ac.webroot {
                *w = base.join(&*w);
            }
            if let Some(d) = &ac.dns01 {
                if ac.webroot.is_some() || ac.http_listen.is_some() {
                    return Err(bad("ACME cannot combine dns01 with webroot or http-listen"));
                }
                crate::acme::validate_dns01_config(d)?;
            }
        }
        let mut rules = Vec::with_capacity(conf.rules.len());
        for (i, s) in conf.rules.iter().enumerate() {
            let trimmed = s.trim();
            if let Some(rest) = trimmed.strip_prefix("GEOIP,") {
                let Some((code, act_str)) = rest.split_once(',') else {
                    return Err(bad(format!("rule {}: invalid GEOIP rule", i + 1)));
                };
                let act = parse_action(act_str, &outbound_tags)?;
                let gp = conf
                    .geoip_path
                    .as_deref()
                    .ok_or_else(|| bad(format!("rule {}: GEOIP requires geoip-path", i + 1)))?;
                let set = crate::geo::load_geoip_tag(gp, code.trim(), act)
                    .map_err(|e| bad(format!("rule {}: {e}", i + 1)))?;
                rules.push(Rule::FastSet(Arc::new(set)));
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("GEOSITE,") {
                let Some((code, act_str)) = rest.split_once(',') else {
                    return Err(bad(format!("rule {}: invalid GEOSITE rule", i + 1)));
                };
                let act = parse_action(act_str, &outbound_tags)?;
                let gp = conf
                    .geosite_path
                    .as_deref()
                    .ok_or_else(|| bad(format!("rule {}: GEOSITE requires geosite-path", i + 1)))?;
                let (set, extra) = crate::geo::load_geosite_tag(gp, code.trim(), act)
                    .map_err(|e| bad(format!("rule {}: {e}", i + 1)))?;
                if set.count > 0 {
                    rules.push(Rule::FastSet(Arc::new(set)));
                }
                rules.extend(extra);
                continue;
            }
            rules.push(
                Rule::parse_with(s, &outbound_tags)
                    .map_err(|e| bad(format!("rule {}: {e}", i + 1)))?,
            );
        }
        for trojan in &mut conf.trojan {
            if trojan.fallback_proxy_protocol > 2 {
                return Err(bad("fallback-proxy-protocol must be 0, 1, or 2"));
            }
            trojan.certificate = base.join(&trojan.certificate);
            trojan.private_key = base.join(&trojan.private_key);
            if let Some(ws) = &mut trojan.transport {
                if let Some(c) = &mut ws.certificate {
                    *c = base.join(&*c);
                }
                if let Some(k) = &mut ws.private_key {
                    *k = base.join(&*k);
                }
            }
        }
        for any in &mut conf.anytls {
            if any.fallback_proxy_protocol > 2 {
                return Err(bad("fallback-proxy-protocol must be 0, 1, or 2"));
            }
            any.certificate = base.join(&any.certificate);
            any.private_key = base.join(&any.private_key);
        }
        for rel in &conf.reality {
            if rel.fallback_proxy_protocol > 2 {
                return Err(bad("fallback-proxy-protocol must be 0, 1, or 2"));
            }
            if !rel.listen.ip().is_loopback() && rel.fallback.is_none() && !rel.allow_no_fallback {
                return Err(bad(
                    "REALITY on non-loopback address requires fallback target (or allow-no-fallback: true)",
                ));
            }
            if rel.transport.as_ref().is_some_and(|t| t.tls) {
                return Err(bad("REALITY transport cannot enable inner TLS"));
            }
        }
        for hy in &mut conf.hysteria2 {
            hy.certificate = base.join(&hy.certificate);
            hy.private_key = base.join(&hy.private_key);
            if let Some(m) = &mut hy.masquerade {
                if m.proxy.is_some() && m.file.is_some() {
                    return Err(bad("Hysteria2 masquerade cannot set both proxy and file"));
                }
                if let Some(dir) = &mut m.file {
                    *dir = base.join(&*dir);
                    if !dir.is_dir() {
                        return Err(bad(format!(
                            "Hysteria2 masquerade directory not found: {}",
                            dir.display()
                        )));
                    }
                }
            }
        }
        for tuic in &mut conf.tuic {
            tuic.certificate = base.join(&tuic.certificate);
            tuic.private_key = base.join(&tuic.private_key);
        }
        for vmess in &mut conf.vmess {
            if vmess.fallback_proxy_protocol > 2 {
                return Err(bad("fallback-proxy-protocol must be 0, 1, or 2"));
            }
            if vmess.certificate.is_some() ^ vmess.private_key.is_some() {
                return Err(bad("VMess TLS requires both certificate and private-key"));
            }
            if !vmess.listen.ip().is_loopback()
                && vmess.certificate.is_some()
                && vmess.fallback.is_none()
                && !vmess.allow_no_fallback
            {
                return Err(bad(
                    "VMess TLS on non-loopback address requires fallback target (or allow-no-fallback: true)",
                ));
            }
            if let Some(c) = &mut vmess.certificate {
                *c = base.join(&*c);
            }
            if let Some(k) = &mut vmess.private_key {
                *k = base.join(&*k);
            }
            if let Some(ws) = &mut vmess.transport {
                if let Some(c) = &mut ws.certificate {
                    *c = base.join(&*c);
                }
                if let Some(k) = &mut ws.private_key {
                    *k = base.join(&*k);
                }
            }
        }
        let mut combined_rules = Vec::with_capacity(rules.len() + conf.rule_files.len());
        let mut rf_rules = Vec::new();
        let mut rf_entries = 0usize;
        for rf in &mut conf.rule_files {
            let act = parse_action(&rf.action, &outbound_tags)?;
            if let Some(p) = &mut rf.path {
                *p = base.join(&*p);
            }
            match (&rf.path, &rf.url) {
                (None, None) => {
                    return Err(bad("rule-files entry requires path or url"));
                }
                (Some(p), None) => {
                    let (set, extra) =
                        load_rule_file_with_cache(p, &rf.kind, act, &rf.action, &outbound_tags)?;
                    rf_entries += set.count + extra.len();
                    if set.count > 0 {
                        rf_rules.push(Rule::FastSet(Arc::new(set)));
                    }
                    rf_rules.extend(extra);
                }
                (cache_opt, Some(url)) => {
                    if !url.starts_with("https://") && !url.starts_with("http://") {
                        return Err(bad("rule-files url must start with http:// or https://"));
                    }
                    let initial = if let Some(p) = cache_opt.as_ref().filter(|p| p.exists()) {
                        let (set, _) = load_rule_file_with_cache(
                            p,
                            &rf.kind,
                            act.clone(),
                            &rf.action,
                            &outbound_tags,
                        )?;
                        set
                    } else {
                        FastRuleSet::empty(act.clone())
                    };
                    rf_entries += initial.count;
                    rf_rules.push(Rule::Dynamic(Arc::new(DynamicRuleSet {
                        url: url.clone(),
                        kind: rf.kind.clone(),
                        action: act,
                        action_str: rf.action.clone(),
                        interval_seconds: rf
                            .update_interval_seconds
                            .unwrap_or(3600)
                            .clamp(30, 86400),
                        cache_path: cache_opt.clone(),
                        outbounds: outbound_tags.clone(),
                        set: std::sync::RwLock::new(initial),
                    })));
                }
            }
        }
        if rf_entries + rules.len() > 65536 {
            return Err(bad("combined rules exceed limit"));
        }
        // Place rule-files entries right before the final MATCH if present.
        let match_pos = rules
            .iter()
            .position(|r| matches!(r, Rule::Match(_)))
            .unwrap_or(rules.len());
        combined_rules.extend(rules[..match_pos].iter().cloned());
        combined_rules.extend(rf_rules);
        combined_rules.extend(rules[match_pos..].iter().cloned());
        Ok((conf, compile_rules(combined_rules)))
    }
}

/// Merge contiguous same-action CIDR rules into sorted binary-search `IpSet`s
/// while strictly preserving rule evaluation order across different actions.
pub fn compile_rules(rules: Vec<Rule>) -> Vec<Rule> {
    let mut out = Vec::with_capacity(rules.len());
    let mut pending: Option<(Action, Vec<IpNet>)> = None;
    let flush = |pending: &mut Option<(Action, Vec<IpNet>)>, out: &mut Vec<Rule>| {
        if let Some((act, cidrs)) = pending.take() {
            if cidrs.len() == 1 {
                out.push(Rule::Cidr(cidrs[0], act));
            } else if !cidrs.is_empty() {
                let count = cidrs.len();
                let mut set = FastRuleSet {
                    domains: HashSet::new(),
                    suffixes: HashSet::new(),
                    cidrs,
                    ip_set: IpSet::default(),
                    action: act,
                    count,
                };
                set.finalize();
                out.push(Rule::FastSet(Arc::new(set)));
            }
        }
    };
    for r in rules {
        match r {
            Rule::Cidr(net, act) => {
                if let Some((cur_act, list)) = &mut pending {
                    if *cur_act == act {
                        list.push(net);
                        continue;
                    }
                }
                flush(&mut pending, &mut out);
                pending = Some((act, vec![net]));
            }
            other => {
                flush(&mut pending, &mut out);
                out.push(other);
            }
        }
    }
    flush(&mut pending, &mut out);
    out
}

fn parse_action(s: &str, outbounds: &HashSet<String>) -> io::Result<Action> {
    match s.trim() {
        "DIRECT" => Ok(Action::Direct),
        "REJECT" => Ok(Action::Reject),
        tag if outbounds.contains(tag) => Ok(Action::Outbound(tag.to_owned())),
        other => Err(bad(format!("unsupported rule action '{other}'"))),
    }
}

fn read_rule_file_text(path: &Path) -> io::Result<String> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > 8 * 1024 * 1024 {
        return Err(bad("rule-file exceeds 8 MiB limit"));
    }
    std::fs::read_to_string(path)
}

fn write_str_list(out: &mut Vec<u8>, set: &HashSet<String>) -> bool {
    let Ok(len) = u32::try_from(set.len()) else {
        return false;
    };
    out.extend_from_slice(&len.to_le_bytes());
    for s in set {
        let bytes = s.as_bytes();
        let Ok(slen) = u16::try_from(bytes.len()) else {
            return false;
        };
        out.extend_from_slice(&slen.to_le_bytes());
        out.extend_from_slice(bytes);
    }
    true
}

fn read_str_list(data: &[u8], off: &mut usize) -> io::Result<HashSet<String>> {
    let count = u32::from_le_bytes(
        data.get(*off..*off + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad("truncated rule cache list"))?,
    ) as usize;
    *off += 4;
    if count > 2_000_000 {
        return Err(bad("oversized rule cache list"));
    }
    let mut set = HashSet::with_capacity(count);
    for _ in 0..count {
        let slen = u16::from_le_bytes(
            data.get(*off..*off + 2)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| bad("truncated rule cache item length"))?,
        ) as usize;
        *off += 2;
        let bytes = data
            .get(*off..*off + slen)
            .ok_or_else(|| bad("truncated rule cache item"))?;
        let s = std::str::from_utf8(bytes)
            .map_err(|_| bad("non-utf8 rule cache item"))?
            .to_owned();
        set.insert(s);
        *off += slen;
    }
    Ok(set)
}

fn encode_rule_cache_v3(
    source: blake3::Hash,
    kind_norm: &str,
    set: &FastRuleSet,
) -> Option<Vec<u8>> {
    let kind_bytes = kind_norm.as_bytes();
    let kind_len = u16::try_from(kind_bytes.len()).ok()?;
    let ip_bin = set.ip_set.encode_binary();
    let ip_len = u32::try_from(ip_bin.len()).ok()?;
    let mut out = Vec::with_capacity(64 + ip_bin.len());
    out.extend_from_slice(b"IKRS3");
    out.extend_from_slice(source.as_bytes());
    out.extend_from_slice(&kind_len.to_le_bytes());
    out.extend_from_slice(kind_bytes);
    out.extend_from_slice(&(set.count as u64).to_le_bytes());
    if !write_str_list(&mut out, &set.domains) || !write_str_list(&mut out, &set.suffixes) {
        return None;
    }
    out.extend_from_slice(&ip_len.to_le_bytes());
    out.extend_from_slice(&ip_bin);
    let digest = blake3::hash(&out);
    out.extend_from_slice(digest.as_bytes());
    Some(out)
}

fn decode_rule_cache_v3(
    data: &[u8],
    source: blake3::Hash,
    expected_kind: &str,
    action: Action,
) -> io::Result<FastRuleSet> {
    if data.len() < 5 + 32 + 2 + 8 + 32 || &data[..5] != b"IKRS3" {
        return Err(bad("invalid rule cache magic"));
    }
    let (body, tag) = data.split_at(data.len() - 32);
    if blake3::hash(body).as_bytes() != tag {
        return Err(bad("corrupt rule cache digest"));
    }
    if &body[5..37] != source.as_bytes() {
        return Err(bad("stale rule cache source digest"));
    }
    let mut off = 37;
    let kind_len =
        u16::from_le_bytes(body[off..off + 2].try_into().map_err(|_| bad("klen"))?) as usize;
    off += 2;
    let kind_bytes = body
        .get(off..off + kind_len)
        .ok_or_else(|| bad("truncated rule cache kind"))?;
    if kind_bytes != expected_kind.as_bytes() {
        return Err(bad("rule cache kind mismatch"));
    }
    off += kind_len;
    let count_u64 = u64::from_le_bytes(
        body.get(off..off + 8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad("truncated rule cache count"))?,
    );
    off += 8;
    let count = usize::try_from(count_u64).map_err(|_| bad("rule cache count overflow"))?;
    let domains = read_str_list(body, &mut off)?;
    let suffixes = read_str_list(body, &mut off)?;
    let ip_len = u32::from_le_bytes(
        body.get(off..off + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad("truncated ip_set length"))?,
    ) as usize;
    off += 4;
    if off + ip_len != body.len() {
        return Err(bad("rule cache trailing bytes"));
    }
    let ip_set = IpSet::decode_binary(&body[off..])?;
    let mut set = FastRuleSet {
        domains,
        suffixes,
        cidrs: Vec::new(),
        ip_set,
        action,
        count,
    };
    set.domains.shrink_to_fit();
    set.suffixes.shrink_to_fit();
    Ok(set)
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = PathBuf::from(format!(
        "{}.tmp.{}.{seq}",
        target.display(),
        std::process::id()
    ));
    if let Err(e) = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, target)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn load_rule_file_with_cache(
    path: &Path,
    kind: &str,
    action: Action,
    action_str: &str,
    outbounds: &HashSet<String>,
) -> io::Result<(FastRuleSet, Vec<Rule>)> {
    let kind_norm = kind.to_ascii_lowercase();
    let is_cidr_kind = matches!(kind_norm.as_str(), "cidr" | "ipcidr" | "ip-cidr");
    let bin_path = PathBuf::from(format!("{}.ipset", path.display()));
    // Hash exactly the snapshot we parse, even when a replacement preserves size and mtime.
    let text = read_rule_file_text(path)?;
    let source = is_cidr_kind.then(|| blake3::hash(text.as_bytes()));
    if let Some(digest) = source {
        if let Ok(bytes) = std::fs::read(&bin_path) {
            if let Ok(set) = decode_rule_cache_v3(&bytes, digest, &kind_norm, action.clone()) {
                return Ok((set, Vec::new()));
            }
        }
    }
    let (set, extra) = parse_rule_set_text(&text, kind, action, action_str, outbounds)?;
    if extra.is_empty() && set.count > 0 {
        if let Some(digest) = source {
            if let Some(encoded) = encode_rule_cache_v3(digest, &kind_norm, &set) {
                let _ = write_file_atomic(&bin_path, &encoded);
            }
        }
    }
    Ok((set, extra))
}

pub fn parse_rule_set_text(
    text: &str,
    kind: &str,
    action: Action,
    action_str: &str,
    outbounds: &HashSet<String>,
) -> io::Result<(FastRuleSet, Vec<Rule>)> {
    let mut set = FastRuleSet::empty(action.clone());
    let mut extra = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim();
        }
        line = line.trim_matches(|c| c == '\'' || c == '"');
        if line.is_empty() || line == "payload:" {
            continue;
        }
        if line.contains(',') {
            let formatted = format!("{line},{action_str}");
            if let Ok(r) = Rule::parse_with(&formatted, outbounds) {
                match r {
                    Rule::Domain(d, _) => {
                        set.domains.insert(d);
                        set.count += 1;
                    }
                    Rule::Suffix(s, _) => {
                        set.suffixes.insert(s);
                        set.count += 1;
                    }
                    Rule::Cidr(c, _) => {
                        set.cidrs.push(c);
                        set.count += 1;
                    }
                    other_rule => extra.push(other_rule),
                }
                continue;
            }
        }
        if let Ok(cidr) = line.parse::<IpNet>() {
            set.cidrs.push(cidr);
            set.count += 1;
            continue;
        }
        if let Ok(ip) = line.parse::<IpAddr>() {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            if let Ok(net) = IpNet::new(ip, prefix) {
                set.cidrs.push(net);
                set.count += 1;
            }
            continue;
        }
        match kind.to_ascii_lowercase().as_str() {
            "cidr" | "ipcidr" | "ip-cidr" => {
                return Err(bad(format!("invalid CIDR in rule-file: {line}")));
            }
            "suffix" | "domain-suffix" => {
                let clean = line.trim_start_matches("+.").trim_start_matches('.');
                set.suffixes.insert(normalized(clean));
                set.count += 1;
            }
            _ => {
                if let Some(s) = line.strip_prefix("+.").or_else(|| line.strip_prefix('.')) {
                    set.suffixes.insert(normalized(s));
                } else {
                    set.domains.insert(normalized(line));
                }
                set.count += 1;
            }
        }
    }
    set.finalize();
    Ok((set, extra))
}
pub fn normalized(s: &str) -> String {
    s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase()
}
fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        }
    }
}

fn parse_port_range(s: &str) -> io::Result<(u16, u16)> {
    if let Some((a, b)) = s.split_once('-') {
        let lo: u16 = a.trim().parse().map_err(|_| bad("invalid start port"))?;
        let hi: u16 = b.trim().parse().map_err(|_| bad("invalid end port"))?;
        if lo == 0 || lo > hi {
            return Err(bad("invalid port range"));
        }
        Ok((lo, hi))
    } else {
        let p: u16 = s.parse().map_err(|_| bad("invalid port"))?;
        if p == 0 {
            return Err(bad("port cannot be zero"));
        }
        Ok((p, p))
    }
}

fn split_logic_tuple(inner: &str) -> io::Result<Vec<String>> {
    let inner = inner.trim();
    let stripped = inner
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| bad("logical rule predicates must be wrapped in (...)"))?;
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (i, ch) in stripped.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start = Some(i + 1);
                }
                depth += 1;
            }
            ')' => {
                if depth == 0 {
                    return Err(bad("unbalanced ')' in logical rule"));
                }
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        parts.push(stripped[s..i].trim().to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    if depth != 0 || parts.is_empty() {
        return Err(bad("invalid logical rule sub-predicates"));
    }
    Ok(parts)
}

impl Rule {
    #[cfg(test)]
    pub fn parse(s: &str) -> io::Result<Self> {
        Self::parse_with(s, &HashSet::new())
    }

    pub fn parse_with(s: &str, outbounds: &HashSet<String>) -> io::Result<Self> {
        let trimmed = s.trim();
        for (prefix, mode) in [("AND,", 0u8), ("OR,", 1u8), ("NOT,", 2u8)] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let (expr, act_str) = rest
                    .rsplit_once(',')
                    .ok_or_else(|| bad("logical rule missing trailing action"))?;
                let action = parse_action(act_str, outbounds)?;
                let sub_strs = split_logic_tuple(expr)?;
                let mut subs = Vec::with_capacity(sub_strs.len());
                for sub in sub_strs {
                    subs.push(Self::parse_with(&format!("{sub},DIRECT"), outbounds)?);
                }
                return match mode {
                    0 => Ok(Self::And(subs, action)),
                    1 => Ok(Self::Or(subs, action)),
                    _ if subs.len() == 1 => Ok(Self::Not(
                        Box::new(subs.into_iter().next().ok_or_else(|| bad("empty NOT"))?),
                        action,
                    )),
                    _ => Err(bad("NOT logical rule expects exactly one predicate")),
                };
            }
        }
        let x: Vec<_> = trimmed.split(',').map(str::trim).collect();
        let action = match x.last().copied() {
            Some("DIRECT") => Action::Direct,
            Some("REJECT") => Action::Reject,
            Some(tag) if outbounds.contains(tag) => Action::Outbound(tag.to_owned()),
            _ => return Err(bad("unsupported rule action")),
        };
        match x.as_slice() {
            ["MATCH", _] => Ok(Self::Match(action)),
            ["IP-IS-PRIVATE", _] => Ok(Self::IpIsPrivate(action)),
            [kind, v, _] if !v.is_empty() => match *kind {
                "DOMAIN" => Ok(Self::Domain(normalized(v), action)),
                "DOMAIN-SUFFIX" => Ok(Self::Suffix(normalized(v), action)),
                "DOMAIN-KEYWORD" => Ok(Self::Keyword(normalized(v), action)),
                "DOMAIN-REGEX" => {
                    crate::regex::Regex::parse(v).map(|r| Self::DomainRegex(r, action))
                }
                "IP-CIDR" | "IP-CIDR6" => v
                    .parse()
                    .map(|n| Self::Cidr(n, action))
                    .map_err(|_| bad("invalid network")),
                "PORT" | "DST-PORT" => {
                    let (lo, hi) = parse_port_range(v)?;
                    Ok(Self::Port(lo, hi, action))
                }
                "NETWORK" => match v.to_ascii_lowercase().as_str() {
                    "tcp" => Ok(Self::Network(NetKind::Tcp, action)),
                    "udp" => Ok(Self::Network(NetKind::Udp, action)),
                    _ => Err(bad("unsupported NETWORK value")),
                },
                "INBOUND" => Ok(Self::Inbound((*v).to_owned(), action)),
                "AUTH-USER" => Ok(Self::AuthUser((*v).to_owned(), action)),
                "PROTOCOL" => Ok(Self::Protocol(v.to_ascii_lowercase(), action)),
                _ => Err(bad("unsupported rule type")),
            },
            _ => Err(bad("invalid rule syntax")),
        }
    }

    fn matches(&self, host: Option<&str>, ip: IpAddr, ctx: &RouteContext<'_>) -> Option<Action> {
        match self {
            Rule::Domain(s, a) if host == Some(s.as_str()) => Some(a.clone()),
            Rule::Suffix(s, a)
                if host.is_some_and(|h| {
                    h == s || h.strip_suffix(s).is_some_and(|v| v.ends_with('.'))
                }) =>
            {
                Some(a.clone())
            }
            Rule::Keyword(s, a) if host.is_some_and(|h| h.contains(s.as_str())) => Some(a.clone()),
            Rule::DomainRegex(re, a) if host.is_some_and(|h| re.is_match(h)) => Some(a.clone()),
            Rule::Cidr(s, a) if s.contains(&ip) || s.contains(&ip.to_canonical()) => {
                Some(a.clone())
            }
            Rule::Port(lo, hi, a) if ctx.port >= *lo && ctx.port <= *hi => Some(a.clone()),
            Rule::Network(net, a) if ctx.network == Some(*net) => Some(a.clone()),
            Rule::Inbound(tag, a) if ctx.inbound == Some(tag.as_str()) => Some(a.clone()),
            Rule::AuthUser(user, a) if ctx.user == Some(user.as_str()) => Some(a.clone()),
            Rule::Protocol(proto, a) if ctx.protocol == Some(proto.as_str()) => Some(a.clone()),
            Rule::IpIsPrivate(a) if is_private_ip(ip) => Some(a.clone()),
            Rule::And(list, a) => list
                .iter()
                .all(|sub| sub.matches(host, ip, ctx).is_some())
                .then(|| a.clone()),
            Rule::Or(list, a) => list
                .iter()
                .any(|sub| sub.matches(host, ip, ctx).is_some())
                .then(|| a.clone()),
            Rule::Not(inner, a) => inner.matches(host, ip, ctx).is_none().then(|| a.clone()),
            Rule::FastSet(set) => set.matches(host, ip),
            Rule::Dynamic(dyn_set) => dyn_set.set.read().ok().and_then(|g| g.matches(host, ip)),
            Rule::Match(a) => Some(a.clone()),
            _ => None,
        }
    }
}
pub fn decision(rules: &[Rule], host: &str, ip: IpAddr) -> Action {
    decision_ctx(rules, host, ip, &RouteContext::default())
}
pub fn decision_for_single_rule(
    rule: &Rule,
    host: Option<&str>,
    ip: IpAddr,
    ctx: &RouteContext<'_>,
) -> Option<Action> {
    rule.matches(host, ip, ctx)
}
pub fn decision_ctx(rules: &[Rule], host: &str, ip: IpAddr, ctx: &RouteContext<'_>) -> Action {
    let host = (host.parse::<IpAddr>().is_err()).then(|| normalized(host));
    rules
        .iter()
        .find_map(|r| r.matches(host.as_deref(), ip, ctx))
        .unwrap_or(Action::Reject)
}
pub fn blocked_before_dns(rules: &[Rule], host: &str) -> bool {
    blocked_before_dns_ctx(rules, host, &RouteContext::default())
}
pub fn blocked_before_dns_ctx(rules: &[Rule], host: &str, ctx: &RouteContext<'_>) -> bool {
    if let Ok(ip) = host.parse() {
        return decision_ctx(rules, host, ip, ctx) == Action::Reject;
    }
    let host = normalized(host);
    for rule in rules {
        match rule {
            Rule::FastSet(set) => {
                if let Some(a) = set.matches_domain(&host) {
                    return a == Action::Reject;
                }
                if set.has_cidrs() {
                    return false;
                }
            }
            Rule::Dynamic(dyn_set) => {
                if let Ok(g) = dyn_set.set.read() {
                    if let Some(a) = g.matches_domain(&host) {
                        return a == Action::Reject;
                    }
                    if g.has_cidrs() {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            _ if rule_needs_ip(rule) => return false,
            _ => {
                if let Some(a) = rule.matches(Some(&host), IpAddr::from([0, 0, 0, 0]), ctx) {
                    return a == Action::Reject;
                }
            }
        }
    }
    true
}

fn listeners<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match Option::<Input<T>>::deserialize(d)? {
        Some(Input::One(t)) => vec![t],
        Some(Input::Many(v)) => v,
        None => Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_and_dot_bounded() {
        let rules = [
            "DOMAIN,ok.example.org,DIRECT",
            "DOMAIN-SUFFIX,example.org,REJECT",
            "MATCH,DIRECT",
        ]
        .map(|s| Rule::parse(s).unwrap());
        assert_eq!(
            decision(&rules, "OK.EXAMPLE.ORG.", [127, 0, 0, 1].into()),
            Action::Direct
        );
        assert_eq!(
            decision(&rules, "x.example.org", [127, 0, 0, 1].into()),
            Action::Reject
        );
        assert_eq!(
            decision(&rules, "notexample.org", [127, 0, 0, 1].into()),
            Action::Direct
        );
    }
    #[test]
    fn rejects_unknown_and_defaults_closed() {
        assert!(Rule::parse("GEOIP,CN,DIRECT").is_err());
        assert_eq!(
            decision(&[], "localhost", [127, 0, 0, 1].into()),
            Action::Reject
        );
        let rules = ["IP-CIDR6,2001:db8::/32,DIRECT"].map(|s| Rule::parse(s).unwrap());
        assert_eq!(
            decision(&rules, "2001:db8::1", "2001:db8::1".parse().unwrap()),
            Action::Direct
        );
    }

    #[test]
    fn listener_timeout_bounds() {
        let path = std::env::temp_dir().join(format!("ikeep-idle-{}.yaml", std::process::id()));
        for kind in ["hysteria2", "tuic"] {
            for (quic, udp, valid) in [
                (2, 1, true),
                (86400, 86400, true),
                (1, 2, false),
                (2, 0, false),
                (86401, 1, false),
                (2, 86401, false),
            ] {
                let input=format!("mixed-port: 8888\n{kind}:\n  listen: '127.0.0.1:8443'\n  certificate: cert.pem\n  private-key: key.pem\n  quic-idle-timeout-seconds: {quic}\n  udp-idle-timeout-seconds: {udp}\n");
                std::fs::write(&path, input).unwrap();
                let result = Config::load(path.to_str().unwrap());
                assert_eq!(
                    result.is_ok(),
                    valid,
                    "{kind} {quic} {udp}: {:?}",
                    result.err()
                );
            }
        }
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn mixed_port_zero_and_inline_credentials_validate() {
        let path = std::env::temp_dir().join(format!("ikeep-cfg-test-{}.yaml", std::process::id()));
        std::fs::write(&path, "mixed-port: 0\n").unwrap();
        assert!(Config::load(path.to_str().unwrap()).is_err());

        std::fs::write(
            &path,
            "mixed-listen: \"0.0.0.0\"\nmixed-port: 0\nvmess:\n  listen: \"0.0.0.0:10086\"\n  uuid: \"11111111-1111-1111-1111-111111111111\"\n",
        )
        .unwrap();
        let (conf, _) = Config::load(path.to_str().unwrap()).unwrap();
        assert_eq!(conf.mixed_port, 0);
        assert_eq!(conf.mixed_listen, IpAddr::from([0, 0, 0, 0]));
        assert_eq!(conf.vmess.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn extended_rules_match_context_and_outbounds() {
        let outbounds: HashSet<String> = ["corp".to_string()].into_iter().collect();
        let rules = [
            "AUTH-USER,alice,corp",
            "INBOUND,trojan-in,REJECT",
            "PORT,8000-9000,corp",
            "NETWORK,udp,REJECT",
            "PROTOCOL,tls,DIRECT",
            "IP-IS-PRIVATE,REJECT",
            "DOMAIN-REGEX,^api-[0-9]+\\.test$,corp",
            "MATCH,DIRECT",
        ]
        .map(|s| Rule::parse_with(s, &outbounds).unwrap());

        let alice = RouteContext {
            port: 443,
            network: Some(NetKind::Tcp),
            inbound: Some("mixed"),
            user: Some("alice"),
            protocol: Some("tls"),
        };
        assert_eq!(
            decision_ctx(&rules, "example.com", [1, 1, 1, 1].into(), &alice),
            Action::Outbound("corp".into())
        );

        let bob_private = RouteContext {
            port: 443,
            network: Some(NetKind::Tcp),
            inbound: Some("mixed"),
            user: Some("bob"),
            protocol: None,
        };
        assert_eq!(
            decision_ctx(&rules, "internal.local", [10, 0, 0, 1].into(), &bob_private),
            Action::Reject
        );
        assert_eq!(
            decision_ctx(&rules, "api-42.test", [1, 1, 1, 1].into(), &bob_private),
            Action::Outbound("corp".into())
        );
    }

    #[test]
    fn fast_rule_set_matches_domains_suffixes_and_cidrs_o1() {
        let mut set = FastRuleSet {
            domains: HashSet::new(),
            suffixes: HashSet::new(),
            cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            ip_set: IpSet::default(),
            action: Action::Reject,
            count: 3,
        };
        set.domains.insert("exact.example".to_owned());
        set.suffixes.insert("ads.test".to_owned());
        set.finalize();
        let rules = [Rule::FastSet(Arc::new(set)), Rule::Match(Action::Direct)];
        assert!(blocked_before_dns(&rules, "EXACT.EXAMPLE."));
        assert!(blocked_before_dns(&rules, "sub.ads.test"));
        assert!(!blocked_before_dns(&rules, "notads.test"));
        assert_eq!(
            decision(&rules, "clean.test", [203, 0, 113, 9].into()),
            Action::Reject
        );
        assert_eq!(
            decision(&rules, "clean.test", [198, 51, 100, 9].into()),
            Action::Direct
        );
    }

    #[test]
    fn ip_set_merges_overlapping_contiguous_cidrs_and_preserves_rule_order() {
        let mut cidrs = vec![
            "10.0.0.0/24".parse::<IpNet>().unwrap(),
            "10.0.1.0/24".parse::<IpNet>().unwrap(),
            "10.0.0.128/25".parse::<IpNet>().unwrap(),
            "2001:db8::/33".parse::<IpNet>().unwrap(),
            "2001:db8:8000::/33".parse::<IpNet>().unwrap(),
        ];
        // Add 1000 non-overlapping /32s to verify binary search on tail & miss.
        for i in 0..1000u16 {
            let hi = (i >> 8) as u8;
            let lo = (i & 0xff) as u8;
            cidrs.push(IpNet::new(IpAddr::V4(Ipv4Addr::new(172, 16, hi, lo)), 32).unwrap());
        }
        let set = IpSet::from_cidrs(&cidrs);
        // Contiguous 10.0.0.0/24 + 10.0.1.0/24 merge to 1, plus merged 2001:db8::/32.
        assert_eq!(set.v6.len(), 1);
        assert!(set.contains("10.0.1.42".parse().unwrap()));
        assert!(set.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(set.contains("172.16.3.231".parse().unwrap()));
        assert!(!set.contains("172.16.4.0".parse().unwrap()));

        // Binary cache roundtrip.
        let encoded = set.encode_binary();
        let decoded = IpSet::decode_binary(&encoded).unwrap();
        assert_eq!(decoded, set);

        // Compile contiguous CIDR rules without reordering across different actions.
        let raw_rules = vec![
            Rule::parse("IP-CIDR,192.0.2.0/25,REJECT").unwrap(),
            Rule::parse("IP-CIDR,192.0.2.128/25,REJECT").unwrap(),
            Rule::parse("IP-CIDR,192.0.2.0/24,DIRECT").unwrap(),
            Rule::parse("MATCH,DIRECT").unwrap(),
        ];
        let compiled = compile_rules(raw_rules);
        assert_eq!(compiled.len(), 3);
        assert_eq!(
            decision(&compiled, "any.test", [192, 0, 2, 200].into()),
            Action::Reject
        );

        // IPv4-mapped IPv6 addresses must preserve identical routing before/after CIDR compilation.
        let mapped_rules = vec![
            Rule::parse("IP-CIDR6,::ffff:127.0.0.0/104,REJECT").unwrap(),
            Rule::parse("IP-CIDR,198.51.100.0/24,REJECT").unwrap(),
            Rule::parse("MATCH,DIRECT").unwrap(),
        ];
        let mapped_ip: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let compiled_mapped = compile_rules(mapped_rules.clone());
        assert_eq!(decision(&mapped_rules, "m.test", mapped_ip), Action::Reject);
        assert_eq!(
            decision(&compiled_mapped, "m.test", mapped_ip),
            Action::Reject
        );

        // Mixed DOMAIN + CIDR cache roundtrip must preserve both domain and IP matches.
        let tmp_dir = std::env::temp_dir().join(format!("ikeep-ipset-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let rf = tmp_dir.join("mixed.txt");
        let cache = tmp_dir.join("mixed.txt.ipset");
        std::fs::write(&rf, "DOMAIN,example.test\n192.0.2.0/24\n").unwrap();
        let (cold, _) =
            load_rule_file_with_cache(&rf, "cidr", Action::Reject, "REJECT", &HashSet::new())
                .unwrap();
        assert_eq!(cold.matches_domain("example.test"), Some(Action::Reject));
        assert_eq!(cold.count, 2);
        let (warm, _) =
            load_rule_file_with_cache(&rf, "cidr", Action::Reject, "REJECT", &HashSet::new())
                .unwrap();
        assert_eq!(warm.matches_domain("example.test"), Some(Action::Reject));
        assert!(warm.contains_ip([192, 0, 2, 7].into()));
        assert_eq!(warm.count, 2);
        // Reject corrupted / legacy cache files gracefully by reparsing source text.
        std::fs::write(&cache, b"IKIP1\0\0\0\0\0\0\0\0").unwrap();
        let (legacy_inval, _) =
            load_rule_file_with_cache(&rf, "cidr", Action::Reject, "REJECT", &HashSet::new())
                .unwrap();
        assert_eq!(
            legacy_inval.matches_domain("example.test"),
            Some(Action::Reject)
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    #[test]
    fn rule_cache_invalidates_same_size_and_mtime_in_both_directions() {
        let dir = std::env::temp_dir().join(format!("ikeep-digest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.txt");
        let cache = dir.join("rules.txt.ipset");
        let original = "192.0.2.0/24\n";
        let replacement = "127.0.0.0/24\n";
        assert_eq!(original.len(), replacement.len());
        std::fs::write(&path, original).unwrap();
        let stamp = path.metadata().unwrap().modified().unwrap();
        for text in [original, replacement, original] {
            std::fs::write(&path, text).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(stamp)
                .unwrap();
            assert_eq!(path.metadata().unwrap().modified().unwrap(), stamp);
            let (set, _) =
                load_rule_file_with_cache(&path, "cidr", Action::Reject, "REJECT", &HashSet::new())
                    .unwrap();
            assert_eq!(set.contains_ip([127, 0, 0, 1].into()), text == replacement);
            let bytes = std::fs::read(&cache).unwrap();
            let warm = decode_rule_cache_v3(
                &bytes,
                blake3::hash(text.as_bytes()),
                "cidr",
                Action::Reject,
            )
            .unwrap();
            assert_eq!(warm.contains_ip([192, 0, 2, 1].into()), text == original);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
