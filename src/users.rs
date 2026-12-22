//! User names are public accounting labels. Credential values never appear in reports.
use crate::outbound::Stream;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashSet},
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::{Zeroize, Zeroizing};
fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
#[derive(Default)]
struct Counters {
    active: AtomicU64,
    total: AtomicU64,
    rejected: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}
#[derive(Clone)]
pub struct Account {
    name: Arc<str>,
    counters: Arc<Counters>,
    max: u64,
    enabled: bool,
    traffic_limit_bytes: Option<u64>,
    expires_at: Option<u64>,
}
pub struct Lease(pub Account);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.counters.active.fetch_sub(1, Relaxed);
    }
}
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
impl Account {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn quota_ok(&self) -> bool {
        if let Some(limit) = self.traffic_limit_bytes {
            let used = self
                .counters
                .up
                .load(Relaxed)
                .saturating_add(self.counters.down.load(Relaxed));
            if used >= limit {
                return false;
            }
        }
        if let Some(exp) = self.expires_at {
            if now_unix() >= exp {
                return false;
            }
        }
        true
    }
    pub(crate) fn reject(&self) -> io::Error {
        self.counters.rejected.fetch_add(1, Relaxed);
        io::ErrorKind::PermissionDenied.into()
    }
    pub fn enter(&self) -> io::Result<Lease> {
        let c = &self.counters;
        if !self.enabled
            || !self.quota_ok()
            || c.active
                .try_update(Relaxed, Relaxed, |n| (n < self.max).then_some(n + 1))
                .is_err()
        {
            return Err(self.reject());
        }
        c.total.fetch_add(1, Relaxed);
        crate::runtime::release_pre_auth();
        Ok(Lease(self.clone()))
    }
    pub fn upload(&self, n: usize) {
        self.counters.up.fetch_add(n as u64, Relaxed);
        crate::stats::TOTAL_UPLOAD.fetch_add(n as u64, Relaxed);
    }
    pub fn download(&self, n: usize) {
        self.counters.down.fetch_add(n as u64, Relaxed);
        crate::stats::TOTAL_DOWNLOAD.fetch_add(n as u64, Relaxed);
    }
    pub fn meter(&self, stream: Stream) -> Stream {
        let tracked = stream.as_ref().as_any().is::<crate::api::TrackedStream>();
        Box::new(Meter(stream, self.clone(), tracked))
    }
    pub fn snapshot(&self) -> UserSnapshot {
        let c = &self.counters;
        UserSnapshot {
            name: self.name.to_string(),
            enabled: self.enabled,
            active: c.active.load(Relaxed),
            total: c.total.load(Relaxed),
            rejected: c.rejected.load(Relaxed),
            upload: c.up.load(Relaxed),
            download: c.down.load(Relaxed),
            traffic_limit_bytes: self.traffic_limit_bytes,
            expires_at: self.expires_at,
        }
    }
    #[cfg(test)]
    pub fn test() -> Self {
        Self {
            name: Arc::from("test"),
            counters: Arc::default(),
            max: 1,
            enabled: true,
            traffic_limit_bytes: None,
            expires_at: None,
        }
    }
}
pub(crate) struct Meter(pub(crate) Stream, pub(crate) Account, bool);
impl AsyncRead for Meter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.1.quota_ok() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut self.0).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = r {
            let n = buf.filled().len() - before;
            if self.2 {
                self.1.counters.down.fetch_add(n as u64, Relaxed);
            } else {
                self.1.download(n);
            }
        }
        r
    }
}
impl AsyncWrite for Meter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.1.quota_ok() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let r = Pin::new(&mut self.0).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            if self.2 {
                self.1.counters.up.fetch_add(n as u64, Relaxed);
            } else {
                self.1.upload(n);
            }
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct User {
    pub flow: Option<crate::reality::Flow>,
    pub name: String,
    enabled: Option<bool>,
    max_connections: Option<u64>,
    traffic_limit_bytes: Option<u64>,
    expires_at: Option<String>,
    #[serde(default)]
    pub password_env: String,
    #[serde(default)]
    pub uuid_env: String,
    #[serde(default)]
    pub key_env: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
}
impl Drop for User {
    fn drop(&mut self) {
        if let Some(s) = &mut self.password {
            s.zeroize();
        }
        if let Some(s) = &mut self.uuid {
            s.zeroize();
        }
        if let Some(s) = &mut self.key {
            s.zeroize();
        }
    }
}
impl User {
    fn resolve(&self, env_name: &str, inline: Option<&str>) -> io::Result<Zeroizing<String>> {
        match (!env_name.is_empty(), inline) {
            (true, Some(_)) => Err(bad("choose either *-env or inline credential, not both")),
            (false, Some(val)) => {
                if val.is_empty() {
                    return Err(bad("inline credential cannot be empty"));
                }
                Ok(Zeroizing::new(val.to_owned()))
            }
            (true, None) => secret(env_name),
            (false, None) => Err(bad("missing credential")),
        }
    }
    pub fn password(&self) -> io::Result<Zeroizing<String>> {
        let p = self.resolve(&self.password_env, self.password.as_deref())?;
        if !(16..=256).contains(&p.len()) {
            return Err(bad("password must be 16–256 bytes"));
        }
        Ok(p)
    }
    pub fn uuid(&self) -> io::Result<Zeroizing<[u8; 16]>> {
        let raw = self.resolve(&self.uuid_env, self.uuid.as_deref())?;
        let id = uuid::Uuid::parse_str(&raw).map_err(|_| bad("invalid UUID"))?;
        if id.is_nil() {
            return Err(bad("nil UUID"));
        }
        Ok(Zeroizing::new(*id.as_bytes()))
    }
    pub fn key(&self) -> io::Result<Zeroizing<String>> {
        self.resolve(&self.key_env, self.key.as_deref())
    }
    fn has_any_cred(&self) -> bool {
        !self.password_env.is_empty()
            || !self.uuid_env.is_empty()
            || !self.key_env.is_empty()
            || self.password.is_some()
            || self.uuid.is_some()
            || self.key.is_some()
    }
}
pub fn secret(key: &str) -> io::Result<Zeroizing<String>> {
    if key.is_empty()
        || key.len() > 128
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(bad("invalid credential variable name"));
    }
    std::env::var(key)
        .map(Zeroizing::new)
        .map_err(|_| bad(&format!("missing or invalid environment variable {key}")))
}
pub struct UserSnapshot {
    pub name: String,
    pub enabled: bool,
    pub active: u64,
    pub total: u64,
    pub rejected: u64,
    pub upload: u64,
    pub download: u64,
    pub traffic_limit_bytes: Option<u64>,
    pub expires_at: Option<u64>,
}
#[derive(Default)]
pub struct Registry {
    pub current: BTreeMap<String, Account>,
}
impl Registry {
    pub fn report(&self) {
        for (name, a) in &self.current {
            let c = &a.counters;
            eprintln!("ikeep user name={} enabled={} active={} total={} rejected={} upload={} download={}",name,a.enabled,c.active.load(Relaxed),c.total.load(Relaxed),c.rejected.load(Relaxed),c.up.load(Relaxed),c.down.load(Relaxed));
        }
    }
    pub fn accounts(&self) -> Vec<Account> {
        self.current.values().cloned().collect()
    }
}
fn parse_expiry(s: &str) -> io::Result<u64> {
    if let Ok(ts) = s.trim().parse::<u64>() {
        return Ok(ts);
    }
    // Parse basic RFC3339 UTC timestamp: YYYY-MM-DDTHH:MM:SSZ
    let bytes = s.trim().as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err(bad(
            "expires-at must be unix seconds or YYYY-MM-DDTHH:MM:SSZ",
        ));
    }
    let num = |a: usize, b: usize| -> io::Result<i64> {
        std::str::from_utf8(&bytes[a..b])
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .ok_or_else(|| bad("invalid expires-at timestamp"))
    };
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || !(0..=23).contains(&hh)
        || !(0..=59).contains(&mm)
        || !(0..=59).contains(&ss)
        || y < 1970
    {
        return Err(bad("expires-at date/time out of range"));
    }
    // Howard Hinnant civil-from-days inverse algorithm
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs).map_err(|_| bad("expires-at before Unix epoch"))
}
pub struct Builder<'a> {
    pub old: &'a Registry,
    pub next: Registry,
}
pub type List<K> = Vec<(K, Account)>;
impl Builder<'_> {
    pub fn build<K>(
        &mut self,
        label: String,
        users: &Option<Vec<User>>,
        fields: [(&str, Option<&str>); 3],
        required: [bool; 3],
        key: impl FnMut(&User) -> io::Result<K>,
        identity: impl Fn(&K) -> &[u8],
    ) -> io::Result<List<K>> {
        let cap = if required[2] { 8 } else { 1024 };
        self.build_capped(label, users, fields, required, cap, key, identity)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_capped<K>(
        &mut self,
        label: String,
        users: &Option<Vec<User>>,
        fields: [(&str, Option<&str>); 3],
        required: [bool; 3],
        cap: usize,
        mut key: impl FnMut(&User) -> io::Result<K>,
        identity: impl Fn(&K) -> &[u8],
    ) -> io::Result<List<K>> {
        let legacy = [User {
            flow: None,
            name: label,
            enabled: None,
            max_connections: None,
            traffic_limit_bytes: None,
            expires_at: None,
            password_env: fields[0].0.into(),
            uuid_env: fields[1].0.into(),
            key_env: fields[2].0.into(),
            password: fields[0].1.map(str::to_owned),
            uuid: fields[1].1.map(str::to_owned),
            key: fields[2].1.map(str::to_owned),
        }];
        if users.is_some() && legacy[0].has_any_cred() {
            return Err(bad("choose users or legacy credential fields"));
        }
        let entries = users.as_deref().unwrap_or(&legacy);
        if entries.is_empty() || entries.len() > cap {
            return Err(bad(
                "expected 1–8 SS2022 users or 1–1024 other users per listener",
            ));
        }
        let mut names = HashSet::new();
        let mut result = Vec::new();
        for u in entries {
            if users.is_some()
                && (u.name.is_empty()
                    || u.name.len() > 64
                    || !u
                        .name
                        .bytes()
                        .all(|x| x.is_ascii_alphanumeric() || b"_.-".contains(&x)))
            {
                return Err(bad("invalid user name"));
            }
            if !names.insert(&u.name) {
                return Err(bad("duplicate user name on listener"));
            }
            if (!u.password_env.is_empty() && u.password.is_some())
                || (!u.uuid_env.is_empty() && u.uuid.is_some())
                || (!u.key_env.is_empty() && u.key.is_some())
            {
                return Err(bad("choose either *-env or inline credential, not both"));
            }
            if [
                !u.password_env.is_empty() || u.password.is_some(),
                !u.uuid_env.is_empty() || u.uuid.is_some(),
                !u.key_env.is_empty() || u.key.is_some(),
            ] != required
            {
                return Err(bad("incorrect credential fields for protocol"));
            }
            let max = u.max_connections.unwrap_or(u64::MAX);
            if u.max_connections.is_some() && !(1..=65536).contains(&max) {
                return Err(bad("invalid user max-connections"));
            }
            let enabled = u.enabled.unwrap_or(true);
            let traffic_limit_bytes = u.traffic_limit_bytes;
            let expires_at = u.expires_at.as_deref().map(parse_expiry).transpose()?;
            let account = self
                .next
                .current
                .entry(u.name.clone())
                .or_insert_with(|| Account {
                    name: Arc::from(u.name.as_str()),
                    counters: self
                        .old
                        .current
                        .get(&u.name)
                        .map(|a| a.counters.clone())
                        .unwrap_or_default(),
                    max,
                    enabled,
                    traffic_limit_bytes,
                    expires_at,
                });
            if account.max != max
                || account.enabled != enabled
                || account.traffic_limit_bytes != traffic_limit_bytes
                || account.expires_at != expires_at
            {
                return Err(bad(
                    "same name requires identical enabled, max-connections, and quota fields",
                ));
            }
            let cred = key(u)?;
            if result
                .iter()
                .any(|(k, _)| bool::from(identity(k).ct_eq(identity(&cred))))
            {
                return Err(bad("duplicate credential on listener"));
            }
            result.push((cred, account.clone()));
        }
        Ok(result)
    }
}
pub fn authenticate<const N: usize>(
    keys: &List<Zeroizing<[u8; N]>>,
    proof: &[u8],
) -> io::Result<Lease> {
    keys.iter()
        .find(|(k, _)| bool::from(k[..].ct_eq(proof)))
        .ok_or(io::ErrorKind::PermissionDenied)?
        .1
        .enter()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_traffic_quota_and_expiry() {
        assert_eq!(parse_expiry("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_expiry("2026-12-14T00:00:00Z").unwrap(), 1_797_206_400);
        assert!(parse_expiry("bad-date").is_err());

        let mut acc = Account::test();
        acc.traffic_limit_bytes = Some(10);
        {
            let _lease = acc.enter().unwrap();
            acc.upload(6);
            acc.download(4);
        }
        assert!(acc.enter().is_err());

        let mut expired = Account::test();
        expired.expires_at = Some(1);
        assert!(expired.enter().is_err());
    }
}
