//! Budget queue storage independently of the number of sockets. Never read
//! procfs in a packet handler. Re-evaluate headroom from the runtime timer.
pub mod startup;
use std::{
    ops::{Deref, DerefMut},
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, LazyLock, Mutex,
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
const MIB: usize = 1 << 20;
const UDP_BUF_SIZE: usize = 65_536;
const MAX_POOLED_UDP_BUFS: usize = 64;
static HEADROOM: AtomicUsize = AtomicUsize::new(0);
static SOFT_LIMIT: AtomicUsize = AtomicUsize::new(0);
static INITIAL: LazyLock<usize> = LazyLock::new(available);
type UdpBufEntry = (Vec<u8>, OwnedSemaphorePermit);
static UDP_FREE: LazyLock<Mutex<Vec<UdpBufEntry>>> = LazyLock::new(|| Mutex::new(Vec::new()));
#[cfg(any(target_os = "linux", target_os = "android"))]
fn available() -> usize {
    use std::{fs::read_to_string, path::Path};
    let host = read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(512 * 1024)
        .saturating_mul(1024);
    let mut free = host;
    let groups = read_to_string("/proc/self/cgroup").unwrap_or_default();
    for (root, limit, usage, v2) in [
        ("/sys/fs/cgroup", "memory.max", "memory.current", true),
        (
            "/sys/fs/cgroup/memory",
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            false,
        ),
    ] {
        let root = Path::new(root);
        let sub = groups
            .lines()
            .find_map(|l| {
                let mut it = l.splitn(3, ':');
                it.next()?;
                let ctr = it.next()?;
                if (v2 && ctr.is_empty()) || (!v2 && ctr.split(',').any(|c| c == "memory")) {
                    it.next()
                } else {
                    None
                }
            })
            .unwrap_or("/");
        let path = root.join(sub.trim_start_matches('/'));
        let path = if sub.split('/').any(|p| p == "..") {
            root
        } else {
            &path
        };
        for dir in path.ancestors().take_while(|p| p.starts_with(root)) {
            let number = |name: &str| {
                read_to_string(dir.join(name))
                    .ok()?
                    .trim()
                    .parse::<u64>()
                    .ok()
            };
            if let (Some(max), Some(used)) = (number(limit), number(usage)) {
                free = free.min(max.saturating_sub(used));
            }
        }
    }
    usize::try_from(free).unwrap_or(usize::MAX).max(1)
}
#[cfg(target_os = "macos")]
fn available() -> usize {
    let mut total = 0u64;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: hw.memsize writes one u64 to the supplied buffer.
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
        (total / 4) as usize
    } else {
        512 * MIB
    }
}
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn available() -> usize {
    // Conservative fallback where there is no procfs.
    std::thread::available_parallelism()
        .map_or(2, usize::from)
        .min(8)
        * 128
        * MIB
}
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn os_memory_limit_bytes() -> u64 {
    use std::{fs::read_to_string, path::Path};
    let mut limit = read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("MemTotal:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .map_or(u64::MAX, |kib| kib.saturating_mul(1024));
    let groups = read_to_string("/proc/self/cgroup").unwrap_or_default();
    for (root, limit_file, v2) in [
        ("/sys/fs/cgroup", "memory.max", true),
        ("/sys/fs/cgroup/memory", "memory.limit_in_bytes", false),
    ] {
        let root = Path::new(root);
        let sub = groups
            .lines()
            .find_map(|l| {
                let mut it = l.splitn(3, ':');
                it.next()?;
                let ctr = it.next()?;
                if (v2 && ctr.is_empty()) || (!v2 && ctr.split(',').any(|c| c == "memory")) {
                    it.next()
                } else {
                    None
                }
            })
            .unwrap_or("/");
        let path = root.join(sub.trim_start_matches('/'));
        let path = if sub.split('/').any(|p| p == "..") {
            root
        } else {
            &path
        };
        for dir in path.ancestors().take_while(|p| p.starts_with(root)) {
            if let Some(max) = read_to_string(dir.join(limit_file))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&v| v > 0 && v < (1u64 << 60))
            {
                limit = limit.min(max);
            }
        }
    }
    if limit == u64::MAX {
        0
    } else {
        limit
    }
}
pub fn refresh() {
    HEADROOM.store(available(), Relaxed);
    if pressure_level() >= 1 {
        trim_udp_pool(4);
    }
}
pub fn set_memory_limit(bytes: usize) {
    SOFT_LIMIT.store(bytes, Relaxed);
    if pressure_level() >= 1 {
        trim_udp_pool(0);
    }
}
pub fn memory_limit() -> usize {
    SOFT_LIMIT.load(Relaxed)
}
pub fn headroom() -> usize {
    let base = match HEADROOM.load(Relaxed) {
        0 => *INITIAL,
        n => n,
    };
    let limit = SOFT_LIMIT.load(Relaxed);
    if limit > 0 {
        base.min(limit)
    } else {
        base
    }
}
fn choose(bytes: usize, active: usize) -> usize {
    // Leave at least 7/8 of available memory for the app, kernel and other services.
    match bytes / 16 / active.max(1024) {
        0..=8191 => 4096,
        8192..=16383 => 8192,
        16384..=32767 => 16384,
        _ => 32768,
    }
}
pub fn buffer(configured: usize) -> usize {
    if configured > 0 {
        return configured;
    }
    if let Some(p) = startup::current() {
        return p.relay;
    }
    choose(headroom(), crate::stats::ACTIVE_TASKS.load(Relaxed))
}
pub fn window() -> usize {
    buffer(0) * 16
}
pub fn session() -> usize {
    window() * 8
}
static POOL_CAP: LazyLock<usize> = LazyLock::new(|| (*INITIAL / 8).clamp(4 * MIB, 512 * MIB));
static POOL: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(*POOL_CAP)));
pub fn reserve(bytes: usize) -> Option<OwnedSemaphorePermit> {
    let n = u32::try_from(bytes).ok()?;
    let permit = POOL.clone().try_acquire_many_owned(n).ok()?;
    let soft = SOFT_LIMIT.load(Relaxed);
    if soft > 0 {
        let used_after = (*POOL_CAP).saturating_sub(POOL.available_permits());
        if used_after > soft {
            drop(permit);
            return None;
        }
    }
    Some(permit)
}
fn pool_usage() -> (usize, usize) {
    let soft = SOFT_LIMIT.load(Relaxed);
    let cap = if soft > 0 {
        (*POOL_CAP).min(soft)
    } else {
        *POOL_CAP
    };
    let raw_avail = POOL.available_permits();
    let used = (*POOL_CAP).saturating_sub(raw_avail);
    (cap, used)
}
/// Returns `(cap, used, avail, over_limit, pressure_level)`.
pub fn budget_detail() -> (usize, usize, usize, usize, u8) {
    let (cap, used) = pool_usage();
    let avail = cap.saturating_sub(used);
    let over = used.saturating_sub(cap);
    let level = pressure_from(used, cap, headroom());
    (cap, used, avail, over, level)
}
fn pressure_from(used: usize, cap: usize, avail_mem: usize) -> u8 {
    if avail_mem <= 16 * MIB || used.saturating_mul(100) >= cap.saturating_mul(85) {
        2
    } else if avail_mem <= 32 * MIB || used.saturating_mul(100) >= cap.saturating_mul(60) {
        1
    } else {
        0
    }
}
pub fn pressure_level() -> u8 {
    budget_detail().4
}
pub fn relay_sizes(bytes: u64, current_extra: usize) -> (usize, usize) {
    let (cap, used) = pool_usage();
    projected_sizes(bytes, used.saturating_sub(current_extra), cap, headroom())
}

// Evaluate each candidate against the other allocations plus its own future charge.
// Holding the rest of the pool constant must yield the same choice on the next read.
fn projected_sizes(bytes: u64, other: usize, cap: usize, available: usize) -> (usize, usize) {
    for level in 0..2 {
        let target = adaptive_step(bytes, level);
        let base = adaptive_step(0, level);
        let projected = other.saturating_add(target - base);
        if pressure_from(projected, cap, available) <= level {
            return (target, base);
        }
    }
    let base = adaptive_step(0, 2);
    (base, base)
}
pub fn adaptive_step(bytes_moved: u64, pressure: u8) -> usize {
    if pressure >= 2 {
        4096
    } else if pressure == 1 {
        if bytes_moved >= 512 * 1024 {
            16384
        } else {
            4096
        }
    } else if bytes_moved >= 2 * 1024 * 1024 {
        32768
    } else if bytes_moved >= 512 * 1024 {
        16384
    } else {
        8192
    }
}

/// Short-lived 64 KiB UDP receive buffer leased from the global pool only while reading.
pub struct PooledUdpBuf {
    data: Option<Vec<u8>>,
    permit: Option<OwnedSemaphorePermit>,
}
impl Deref for PooledUdpBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.data.as_deref().unwrap_or(&[])
    }
}
impl DerefMut for PooledUdpBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.data.as_deref_mut().unwrap_or(&mut [])
    }
}
impl Drop for PooledUdpBuf {
    fn drop(&mut self) {
        crate::stats::UDP_POOL_INUSE.fetch_sub(1, Relaxed);
        if let (Some(buf), Some(permit)) = (self.data.take(), self.permit.take()) {
            let (cap, _, _, over, pressure) = budget_detail();
            let cache_limit = (cap / (UDP_BUF_SIZE * 8)).min(MAX_POOLED_UDP_BUFS);
            if pressure == 0 && over == 0 && cache_limit > 0 {
                if let Ok(mut free) = UDP_FREE.lock() {
                    if free.len() < cache_limit {
                        free.push((buf, permit));
                        return;
                    }
                }
            }
            drop(buf);
            drop(permit);
        }
    }
}
pub fn acquire_udp_buf() -> Option<PooledUdpBuf> {
    if let Ok(mut free) = UDP_FREE.lock() {
        if let Some((buf, permit)) = free.pop() {
            crate::stats::UDP_POOL_INUSE.fetch_add(1, Relaxed);
            return Some(PooledUdpBuf {
                data: Some(buf),
                permit: Some(permit),
            });
        }
    }
    let permit = reserve(UDP_BUF_SIZE)?;
    let buf = vec![0u8; UDP_BUF_SIZE];
    crate::stats::UDP_POOL_INUSE.fetch_add(1, Relaxed);
    Some(PooledUdpBuf {
        data: Some(buf),
        permit: Some(permit),
    })
}
pub fn trim_udp_pool(keep: usize) {
    if let Ok(mut free) = UDP_FREE.lock() {
        free.truncate(keep);
        free.shrink_to_fit();
    }
}
pub async fn wait_and_recv_udp(
    sock: &tokio::net::UdpSocket,
    mut on_pkt: impl FnMut(&[u8], std::net::SocketAddr),
) -> std::io::Result<()> {
    sock.readable().await?;
    let Some(mut buf) = acquire_udp_buf() else {
        let mut tiny = [0u8; 1];
        let _ = sock.try_recv_from(&mut tiny);
        crate::stats::inc(&crate::stats::UDP_DROPS);
        return Ok(());
    };
    for _ in 0..16 {
        match sock.try_recv_from(&mut buf) {
            Ok((n, src)) => on_pkt(&buf[..n], src),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
pub fn pipe_slot() -> Option<OwnedSemaphorePermit> {
    static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
        let mut r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: r is a valid writable rlimit structure.
        let max = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) } == 0 {
            r.rlim_cur as usize
        } else {
            256
        };
        Arc::new(Semaphore::new(
            (max.saturating_sub(64) / 8)
                .min(*INITIAL / 1024 / 1024)
                .min(8192),
        ))
    });
    SLOTS.clone().try_acquire_owned().ok()
}
// Charge only live queued data. Dropping a frame or cancelling its worker
// returns both credits even when the session outlives the stream.
pub struct QueueCredit {
    _session: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}
pub fn charge(session: &Arc<Semaphore>, bytes: usize) -> Option<QueueCredit> {
    Some(QueueCredit {
        _session: session
            .clone()
            .try_acquire_many_owned(u32::try_from(bytes).ok()?)
            .ok()?,
        _global: reserve(bytes)?,
    })
}

#[cfg(test)]
pub(crate) static TEST_MEM_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn projected_relay_charge_stays_stable_at_pressure_boundaries() {
        let cap = 64 * MIB;
        let bytes = 3 * MIB as u64;
        for (other, expected) in [
            (cap * 60 / 100 - 18000, (16384, 4096)),
            (cap * 85 / 100 - 6000, (4096, 4096)),
            (cap / 2, (32768, 8192)),
        ] {
            assert_eq!(projected_sizes(bytes, other, cap, cap), expected);
        }
    }

    #[test]
    fn auto_scales_with_headroom_and_load() {
        assert_eq!(choose(64 * MIB, 1), 4096);
        assert_eq!(choose(256 * MIB, 10), 16384);
        assert_eq!(choose(1024 * MIB, 10), 32768);
        assert_eq!(choose(1024 * MIB, 8192), 8192);
        assert_eq!(buffer(12345), 12345);
    }

    #[test]
    fn udp_buf_pool_accounts_permit_and_reuses_buffer() {
        let _guard = TEST_MEM_LOCK.blocking_lock();
        trim_udp_pool(0);
        let (_, _, avail_before, _, _) = budget_detail();
        let buf = acquire_udp_buf().expect("udp buf");
        assert_eq!(buf.len(), UDP_BUF_SIZE);
        let (_, _, avail_during, _, _) = budget_detail();
        assert!(avail_during <= avail_before.saturating_sub(UDP_BUF_SIZE));
        assert!(crate::stats::UDP_POOL_INUSE.load(Relaxed) >= 1);
        drop(buf);
        let buf2 = acquire_udp_buf().expect("reused udp buf");
        assert_eq!(buf2.len(), UDP_BUF_SIZE);
        drop(buf2);
        trim_udp_pool(0);

        // Soft memory limit caps reserve() and accurately reports used & over-limit.
        set_memory_limit(1024 * 1024);
        assert!(reserve(2 * 1024 * 1024).is_none());
        let p = reserve(512 * 1024).expect("within 1 MiB soft limit");
        let (cap, used, avail, over, _) = budget_detail();
        assert_eq!(cap, 1024 * 1024);
        assert!(used >= 512 * 1024);
        assert_eq!(avail, cap.saturating_sub(used));
        assert_eq!(over, 0);
        set_memory_limit(256 * 1024);
        let (cap2, used2, avail2, over2, _) = budget_detail();
        assert_eq!(cap2, 256 * 1024);
        assert!(used2 >= 512 * 1024);
        assert_eq!(avail2, 0);
        assert_eq!(over2, used2 - cap2);
        drop(p);
        set_memory_limit(0);
    }
}
