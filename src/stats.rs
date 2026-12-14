//! Cumulative, process-local counters. Never include endpoints, identities or payloads.
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use tokio::sync::mpsc;

/// Bounded per-session UDP burst queue capacity shared across UDP inbounds.
pub const UDP_SESSION_QUEUE: usize = 128;

#[derive(Default)]
pub struct Stats {
    pub errors: AtomicU64,
    pub capacity: AtomicU64,
    pub route: AtomicU64,
    pub send: AtomicU64,
    pub boundary: AtomicU64,
    full: AtomicU64,
    closed: AtomicU64,
}

pub fn inc(n: &AtomicU64) {
    n.fetch_add(1, Relaxed);
}

impl Stats {
    pub async fn send_connected_out(
        &self,
        socket: &crate::outbound::OutboundUdp,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let result = socket.send(payload).await.and_then(|n| {
            if n == payload.len() {
                Ok(())
            } else {
                Err(std::io::ErrorKind::WriteZero.into())
            }
        });
        if result.is_err() {
            inc(&self.send);
        }
        result
    }
    pub fn enqueue<T>(&self, tx: &mpsc::Sender<T>, value: T) -> bool {
        match tx.try_send(value) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(_)) => inc(&self.full),
            Err(mpsc::error::TrySendError::Closed(_)) => inc(&self.closed),
        }
        false
    }
    fn report(&self, protocol: &str) {
        let [errors, capacity, route, send, boundary, full, closed] = [
            &self.errors,
            &self.capacity,
            &self.route,
            &self.send,
            &self.boundary,
            &self.full,
            &self.closed,
        ]
        .map(|n| n.load(Relaxed));
        if errors | capacity | route | send | boundary | full | closed != 0 {
            eprintln!("ikeep totals protocol={protocol} errors={errors} capacity={capacity} udp_route_failed={route} udp_send_failed={send} nonce_exhausted={boundary} udp_queue_full={full} udp_queue_closed={closed}");
        }
    }
}

use std::sync::LazyLock;
pub static TROJAN: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static SS: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static ANY: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static VM: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static HY: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static TUIC: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static REALITY: LazyLock<Stats> = LazyLock::new(Stats::default);
pub static TOTAL_UPLOAD: AtomicU64 = AtomicU64::new(0);
pub static TOTAL_DOWNLOAD: AtomicU64 = AtomicU64::new(0);
pub static ACTIVE_TASKS: AtomicUsize = AtomicUsize::new(0);
pub static TABLE_REALITY_REPLAY: AtomicUsize = AtomicUsize::new(0);
pub static TABLE_DNS_CACHE: AtomicUsize = AtomicUsize::new(0);
pub static TABLE_SS2022_REPLAY: AtomicUsize = AtomicUsize::new(0);
pub static TABLE_UDP_SESSIONS: AtomicUsize = AtomicUsize::new(0);
pub static TABLE_WG_TUNNELS: AtomicUsize = AtomicUsize::new(0);
pub static DNS_HITS: AtomicU64 = AtomicU64::new(0);
pub static DNS_MISSES: AtomicU64 = AtomicU64::new(0);
pub static SPLICE_HITS: AtomicU64 = AtomicU64::new(0);
pub static SPLICE_FALLBACKS: AtomicU64 = AtomicU64::new(0);
pub static UDP_DROPS: AtomicU64 = AtomicU64::new(0);
pub static UDP_POOL_INUSE: AtomicUsize = AtomicUsize::new(0);
pub static QUIC_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
pub static QUIC_RTT_US: AtomicU64 = AtomicU64::new(0);
pub static QUIC_RETRANSMITS: AtomicU64 = AtomicU64::new(0);

const RING_LEN: usize = 64;

/// Lock-free fixed-size microsecond latency sample ring for percentile reporting.
pub struct LatencyRing {
    samples: [AtomicU64; RING_LEN],
    cursor: AtomicUsize,
    count: AtomicU64,
}

impl Default for LatencyRing {
    fn default() -> Self {
        Self {
            samples: std::array::from_fn(|_| AtomicU64::new(0)),
            cursor: AtomicUsize::new(0),
            count: AtomicU64::new(0),
        }
    }
}

impl LatencyRing {
    pub fn record_us(&self, us: u64) {
        let idx = self.cursor.fetch_add(1, Relaxed) % RING_LEN;
        self.samples[idx].store(us.max(1), Relaxed);
        self.count.fetch_add(1, Relaxed);
    }

    pub fn percentiles(&self) -> (u64, u64, u64) {
        let total = self.count.load(Relaxed) as usize;
        if total == 0 {
            return (0, 0, 0);
        }
        let n = total.min(RING_LEN);
        let mut vals: Vec<u64> = self
            .samples
            .iter()
            .filter_map(|a| {
                let v = a.load(Relaxed);
                (v > 0).then_some(v)
            })
            .take(n)
            .collect();
        if vals.is_empty() {
            return (0, 0, 0);
        }
        vals.sort_unstable();
        let pick = |num: usize, den: usize| -> u64 {
            let idx = ((vals.len() - 1) * num) / den;
            vals[idx]
        };
        (pick(50, 100), pick(95, 100), pick(99, 100))
    }
}

pub static DNS_LATENCY: LazyLock<LatencyRing> = LazyLock::new(LatencyRing::default);
pub static TCP_DIAL_LATENCY: LazyLock<LatencyRing> = LazyLock::new(LatencyRing::default);

pub struct CounterGuard(pub &'static AtomicUsize);
impl CounterGuard {
    pub fn enter(target: &'static AtomicUsize) -> Self {
        target.fetch_add(1, Relaxed);
        Self(target)
    }
}
impl Drop for CounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub struct StatsSnapshot {
    pub protocol: &'static str,
    pub errors: u64,
    pub capacity: u64,
    pub route: u64,
    pub send: u64,
    pub boundary: u64,
    pub full: u64,
    pub closed: u64,
}

pub fn snapshot_all() -> Vec<StatsSnapshot> {
    [
        ("trojan", &TROJAN),
        ("ss2022", &SS),
        ("anytls", &ANY),
        ("vmess", &VM),
        ("hysteria2", &HY),
        ("tuic", &TUIC),
        ("reality", &REALITY),
    ]
    .into_iter()
    .map(|(protocol, s)| StatsSnapshot {
        protocol,
        errors: s.errors.load(Relaxed),
        capacity: s.capacity.load(Relaxed),
        route: s.route.load(Relaxed),
        send: s.send.load(Relaxed),
        boundary: s.boundary.load(Relaxed),
        full: s.full.load(Relaxed),
        closed: s.closed.load(Relaxed),
    })
    .collect()
}

pub fn report() {
    for (name, s) in [
        ("trojan", &TROJAN),
        ("ss2022", &SS),
        ("anytls", &ANY),
        ("vmess", &VM),
        ("hysteria2", &HY),
        ("tuic", &TUIC),
        ("reality", &REALITY),
    ] {
        s.report(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_and_closed_are_distinct() {
        let stats = Stats::default();
        let (tx, rx) = mpsc::channel(1);
        assert!(stats.enqueue(&tx, 1));
        assert!(!stats.enqueue(&tx, 2));
        drop(rx);
        assert!(!stats.enqueue(&tx, 3));
        assert_eq!(stats.full.load(Relaxed), 1);
        assert_eq!(stats.closed.load(Relaxed), 1);
    }

    #[test]
    fn udp_session_queue_absorbs_bursts_without_drops() {
        let stats = Stats::default();
        let (tx, mut rx) = mpsc::channel(UDP_SESSION_QUEUE);
        for i in 0..64 {
            assert!(stats.enqueue(&tx, i));
        }
        assert_eq!(stats.full.load(Relaxed), 0);
        for i in 0..64 {
            assert_eq!(rx.try_recv().unwrap(), i);
        }
    }
}
