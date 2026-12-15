#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod acme;
mod anytls;
mod api;
mod brutal;
mod config;
mod congestion;
mod dns;
mod endings;
mod fallback;
mod geo;
mod h2;
mod hysteria2;
mod inbound;
mod log;
mod mux;
mod outbound;
mod quic_socket;
mod reality;
mod reality_tls13;
mod regex;
mod runtime;
mod salamander;
mod sniff;
mod splice;
mod ss2022;
mod stats;
mod trojan;
mod trojan_udp;
mod tuic;
mod tuning;
mod users;
mod vmess;
mod wg;
mod ws;
mod xudp;

#[cfg(test)]
mod fuzz_suite;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use config::{Config, Rule};
use inbound::Outcome;
use outbound::OutboundHandler;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::{sleep, timeout},
};

const SPLICE_THRESHOLD_BYTES: u64 = 256 * 1024;
const SHRINK_IDLE_DURATION: Duration = Duration::from_secs(10);

// One spare base buffer per worker. Never lend a buffer with an outstanding write.
thread_local! {
    static RELAY_SPARE: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

struct CopyHalf {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    bytes_moved: u64,
    last_active: Instant,
    extra_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    fixed_cap: Option<usize>,
    fully_reserved: bool,
    need_flush: bool,
    read_done: bool,
    write_done: bool,
}

impl CopyHalf {
    fn new(fixed_cap: Option<usize>, now: Instant) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            cap: 0,
            bytes_moved: 0,
            last_active: now,
            extra_permit: None,
            fixed_cap,
            fully_reserved: false,
            need_flush: false,
            read_done: false,
            write_done: false,
        }
    }

    fn reserve_fixed(&mut self, size: usize) -> io::Result<()> {
        let permit = tuning::reserve(size)
            .ok_or_else(|| io::Error::other("relay buffer budget exhausted"))?;
        self.extra_permit = Some(permit);
        self.fixed_cap = Some(size);
        self.fully_reserved = true;
        self.buf.resize(size, 0);
        Ok(())
    }

    fn park_base(&mut self) {
        if self.fixed_cap.is_none()
            && self.pos == self.cap
            && self.extra_permit.is_none()
            && !self.buf.is_empty()
            && self.buf.capacity() <= 8192
        {
            RELAY_SPARE.set(std::mem::take(&mut self.buf));
        }
    }

    fn adjust_buffer(&mut self, now: Instant) {
        if self.read_done || self.pos < self.cap {
            return;
        }
        if self.fully_reserved {
            debug_assert_eq!(self.fixed_cap, Some(self.buf.len()));
            return;
        }
        if self.fixed_cap.is_none() && now.duration_since(self.last_active) >= SHRINK_IDLE_DURATION
        {
            // Reset escalation counter so target shrinks back to base step, never zero capacity.
            self.bytes_moved = 0;
        }
        let cur_extra = self.extra_permit.as_ref().map_or(0, |p| p.num_permits());
        let (target, base) = match self.fixed_cap {
            Some(cap) => (cap, tuning::adaptive_step(0, tuning::pressure_level())),
            None => tuning::relay_sizes(self.bytes_moved, cur_extra),
        };
        let desired_extra = target.saturating_sub(base);
        if self.buf.len() == target && cur_extra == desired_extra {
            return;
        }

        if desired_extra <= cur_extra {
            if desired_extra == 0 {
                self.extra_permit = None;
            } else if desired_extra < cur_extra {
                if let Some(p) = &mut self.extra_permit {
                    let excess = cur_extra - desired_extra;
                    drop(p.split(excess));
                }
            }
            if self.fixed_cap.is_none() && self.buf.is_empty() && desired_extra == 0 {
                self.buf = RELAY_SPARE.take();
            }
            if target < self.buf.len() {
                self.buf = vec![0u8; target];
            } else if target > self.buf.len() {
                self.buf.resize(target, 0);
            }
        } else {
            let need = desired_extra - cur_extra;
            if let Some(more) = tuning::reserve(need) {
                match &mut self.extra_permit {
                    Some(p) => p.merge(more),
                    None => self.extra_permit = Some(more),
                }
                if target < self.buf.len() {
                    self.buf = vec![0u8; target];
                } else {
                    self.buf.resize(target, 0);
                }
            } else {
                let allowed = base.saturating_add(cur_extra).min(target);
                if self.buf.is_empty() || self.buf.len() > allowed {
                    self.buf = vec![0u8; allowed.max(1)];
                }
            }
        }
    }

    fn poll_step<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        source: endings::Side,
        reader: &mut R,
        writer: &mut W,
        now: Instant,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.pos < self.cap {
                match Pin::new(&mut *writer).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(source.opposite().tag(e))),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.need_flush = true;
                        self.last_active = now;
                        if self.pos == self.cap {
                            self.pos = 0;
                            self.cap = 0;
                        }
                        continue;
                    }
                }
            }

            if self.read_done {
                if !self.write_done {
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(source.opposite().tag(e)))
                            }
                            Poll::Ready(Ok(())) => self.need_flush = false,
                        }
                    }
                    match Pin::new(&mut *writer).poll_shutdown(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(source.opposite().tag(e))),
                        Poll::Ready(Ok(())) => self.write_done = true,
                    }
                }
                return Poll::Ready(Ok(()));
            }

            self.adjust_buffer(now);
            let mut rb = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        // All pending payload has been written. Flush and shutdown may still block.
                        self.read_done = true;
                        self.buf = Vec::new();
                        self.extra_permit = None;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                        self.bytes_moved = self.bytes_moved.saturating_add(n as u64);
                        self.last_active = now;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(source.tag(e))),
                Poll::Pending => {
                    self.park_base();
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(source.opposite().tag(e)))
                            }
                            Poll::Ready(Ok(())) => self.need_flush = false,
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

async fn copy_adaptive_step<S: AsyncRead + AsyncWrite + Unpin>(
    a: &mut S,
    b: &mut outbound::Stream,
    up: &mut CopyHalf,
    down: &mut CopyHalf,
    idle: Duration,
    check_splice: bool,
) -> io::Result<bool> {
    let base_epoch = up.last_active.min(down.last_active);
    let last_ms = AtomicU64::new(
        up.last_active
            .max(down.last_active)
            .duration_since(base_epoch)
            .as_millis() as u64,
    );
    let (mut ar, mut aw) = tokio::io::split(&mut *a);
    let (mut br, mut bw) = tokio::io::split(&mut *b);
    let shrink_sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(shrink_sleep);
    let mut shrink_deadline: Option<Instant> = None;
    let res = std::future::poll_fn(|cx| {
        let now = Instant::now();
        let a_res = if up.write_done {
            Poll::Ready(Ok(()))
        } else {
            up.poll_step(cx, endings::Side::Client, &mut ar, &mut bw, now)
        };
        if let Poll::Ready(Err(e)) = a_res {
            return Poll::Ready(Err(e));
        }
        let b_res = if down.write_done {
            Poll::Ready(Ok(()))
        } else {
            down.poll_step(cx, endings::Side::Upstream, &mut br, &mut aw, now)
        };
        if let Poll::Ready(Err(e)) = b_res {
            return Poll::Ready(Err(e));
        }
        let newest = up.last_active.max(down.last_active);
        last_ms.store(
            newest.duration_since(base_epoch).as_millis() as u64,
            Relaxed,
        );
        if a_res.is_ready() && b_res.is_ready() {
            return Poll::Ready(Ok(false));
        }
        if check_splice
            && up.pos == up.cap
            && down.pos == down.cap
            && !up.read_done
            && !down.read_done
            && up.bytes_moved.saturating_add(down.bytes_moved) >= SPLICE_THRESHOLD_BYTES
        {
            return Poll::Ready(Ok(true));
        }
        if now.duration_since(newest) >= idle {
            return Poll::Ready(Err(crate::stats::idle_expiry()));
        }
        // Schedule buffer shrink at SHRINK_IDLE_DURATION even if the connection stays idle.
        let base = tuning::startup::current().map_or_else(
            || tuning::adaptive_step(0, tuning::pressure_level()),
            |p| p.relay,
        );
        let mut next_shrink: Option<Instant> = None;
        for half in [&mut *up, &mut *down] {
            if half.fixed_cap.is_none()
                && half.pos == half.cap
                && !half.read_done
                && half.buf.len() > base
            {
                if now.duration_since(half.last_active) >= SHRINK_IDLE_DURATION {
                    half.adjust_buffer(now);
                    half.park_base();
                } else {
                    let t = half.last_active + SHRINK_IDLE_DURATION;
                    next_shrink = Some(next_shrink.map_or(t, |cur: Instant| cur.min(t)));
                }
            }
        }
        if let Some(deadline) = next_shrink {
            if shrink_deadline != Some(deadline) {
                shrink_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::from_std(deadline));
                shrink_deadline = Some(deadline);
            }
            if shrink_sleep.as_mut().poll(cx).is_ready() {
                let now2 = Instant::now();
                up.adjust_buffer(now2);
                down.adjust_buffer(now2);
                up.park_base();
                down.park_base();
                shrink_deadline = None;
            }
        } else {
            shrink_deadline = None;
        }
        Poll::Pending
    });

    let expiry = async {
        loop {
            let quiet = Duration::from_millis(
                (base_epoch.elapsed().as_millis() as u64).saturating_sub(last_ms.load(Relaxed)),
            );
            if quiet >= idle {
                break;
            }
            sleep(idle - quiet).await;
        }
    };
    tokio::select! {
        biased;
        r = res => r,
        _ = expiry => Err(crate::stats::idle_expiry()),
    }
}

async fn transfer_sized<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    mut a: S,
    mut b: outbound::Stream,
    d: Duration,
    buf_size: usize,
) -> io::Result<()> {
    let fixed_cap = (buf_size > 0).then(|| tuning::buffer(buf_size));
    let now = Instant::now();
    let mut up = CopyHalf::new(fixed_cap, now);
    let mut down = CopyHalf::new(fixed_cap, now);
    #[cfg(target_os = "linux")]
    let mut can_splice = {
        let input: &dyn std::any::Any = &a;
        (input.is::<TcpStream>() || input.is::<fallback::Prefixed<TcpStream>>())
            && api::RawTraffic::borrow(&mut b).is_some()
    };
    #[cfg(not(target_os = "linux"))]
    let can_splice = false;

    loop {
        // A failed Linux splice releases both buffers before falling back.
        if let Some(profile) = tuning::startup::current() {
            let size = fixed_cap.unwrap_or(profile.relay);
            up.reserve_fixed(size)?;
            down.reserve_fixed(size)?;
        }
        let should_splice =
            copy_adaptive_step(&mut a, &mut b, &mut up, &mut down, d, can_splice).await?;
        if !should_splice {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            can_splice = false;
            let input: &mut dyn std::any::Any = &mut a;
            let tcp = if let Some(pref) = input.downcast_mut::<fallback::Prefixed<TcpStream>>() {
                (pref.offset >= pref.prefix.len()).then_some(&pref.inner)
            } else {
                (&a as &dyn std::any::Any).downcast_ref::<TcpStream>()
            };
            if let (Some(src), Some((dst, traffic))) = (tcp, api::RawTraffic::borrow(&mut b)) {
                // Free userspace buffers before entering kernel splice.
                up.buf = Vec::new();
                up.extra_permit = None;
                down.buf = Vec::new();
                down.extra_permit = None;
                if splice::try_bidirectional(src, dst, &traffic, d).await? {
                    return Ok(());
                }
            }
        }
    }
}

pub(crate) fn tune_tcp(s: &tokio::net::TcpStream) {
    congestion::apply_tcp(s);
    let _ = s.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let ka = ka.with_retries(4);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
}
async fn serve(
    mut downstream: TcpStream,
    conf: &Config,
    rules: &[Rule],
    outbound: &dyn OutboundHandler,
) -> io::Result<()> {
    downstream.set_nodelay(true)?;
    let sec = Duration::from_secs;
    let hs = sec(conf.handshake_timeout_seconds);
    let (p, mut t, early) = timeout(hs, inbound::accept(&mut downstream)).await??;
    crate::runtime::release_pre_auth();
    let sniffed = if conf.sniff && !early.is_empty() {
        sniff::sniff_bytes(&early)
    } else {
        sniff::Sniffed::default()
    };
    if t.host.parse::<std::net::IpAddr>().is_ok() {
        if let Some(domain) = sniffed.domain {
            t.host = domain;
        }
    }
    let ctx = config::RouteContext {
        port: t.port,
        network: Some(config::NetKind::Tcp),
        inbound: Some(conf.mixed_tag.as_deref().unwrap_or("mixed")),
        user: None,
        protocol: sniffed.protocol,
    };
    let dial_fut = async {
        if conf.router.is_some() {
            outbound::connect_for(&t, conf, rules, &ctx).await
        } else {
            outbound.connect(&t, rules).await
        }
    };
    let mut upstream = match timeout(sec(conf.connect_timeout_seconds), Box::pin(dial_fut))
        .await
        .unwrap_or(Err(Outcome::Unavailable))
    {
        Ok(s) => s,
        Err(o) => {
            timeout(hs, p.reply(&mut downstream, o)).await??;
            return Ok(());
        }
    };

    timeout(hs, p.reply(&mut downstream, Outcome::Ok(upstream.local))).await??;
    if !early.is_empty() {
        timeout(hs, upstream.stream.write_all(&early)).await??;
    }
    drop(early);
    transfer_sized(
        downstream,
        upstream.stream,
        sec(conf.idle_timeout_seconds),
        conf.relay_buffer_bytes,
    )
    .await
}
async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r=tokio::signal::ctrl_c()=>r,
            _=term.recv()=>Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut arg = args.next();
    if matches!(arg.as_deref(), Some("--help" | "-h")) {
        println!("Usage: ikeep [check|--check] [config.yaml]\nSIGHUP reloads the configuration. SIGUSR1 reports counters.");
        return Ok(());
    }
    if matches!(arg.as_deref(), Some("--version" | "-V")) {
        println!("ikeep {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let check = matches!(arg.as_deref(), Some("check" | "--check"));
    if check {
        arg = args.next()
    }
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one config path",
        ));
    }
    runtime::run(arg.as_deref().unwrap_or("config.yaml"), check).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn startup_relay_keeps_size_after_idle_and_splice_fallback() {
        let _guard = tuning::TEST_MEM_LOCK.lock().await;
        let now = Instant::now();
        let mut half = CopyHalf::new(Some(16384), now);
        for _ in 0..2 {
            half.reserve_fixed(16384).unwrap();
            half.bytes_moved = 10 * 1024 * 1024;
            half.adjust_buffer(now);
            half.adjust_buffer(now + SHRINK_IDLE_DURATION);
            half.park_base();
            assert_eq!(half.buf.len(), 16384);
            assert_eq!(half.extra_permit.as_ref().unwrap().num_permits(), 16384);
            half.buf = Vec::new();
            half.extra_permit = None;
        }
    }

    #[tokio::test]
    async fn relay_reuses_empty_buffers_but_keeps_partial_writes_private() {
        let now = Instant::now();
        let mut half = CopyHalf::new(None, now);
        let (mut tx, mut rx) = tokio::io::duplex(64);
        let (mut writer, mut reader) = tokio::io::duplex(3);
        tx.write_all(b"abcdef").await.unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(half
            .poll_step(&mut cx, endings::Side::Client, &mut rx, &mut writer, now)
            .is_pending());
        assert_eq!(&half.buf[half.pos..half.cap], b"def");
        half.park_base();
        let mut other = CopyHalf::new(None, now);
        other.adjust_buffer(now);
        other.buf.fill(42);
        other.park_base();
        let mut data = [0; 6];
        reader.read_exact(&mut data[..3]).await.unwrap();
        assert!(half
            .poll_step(&mut cx, endings::Side::Client, &mut rx, &mut writer, now)
            .is_pending());
        reader.read_exact(&mut data[3..]).await.unwrap();
        assert_eq!(&data, b"abcdef");
        assert_eq!(half.buf.capacity(), 0);
        let mut spare = RELAY_SPARE.take();
        assert!(!spare.is_empty());
        let ptr = spare.as_mut_ptr();
        RELAY_SPARE.set(spare);
        half.adjust_buffer(now);
        assert_eq!(half.buf.as_ptr(), ptr);
        let mut fixed = CopyHalf::new(Some(8192), now);
        fixed.adjust_buffer(now);
        fixed.park_base();
        assert_eq!(fixed.buf.len(), 8192);
    }

    #[tokio::test]
    async fn finished_half_releases_buffer_and_stays_empty_on_timer() {
        let now = Instant::now();
        let mut half = CopyHalf::new(None, now);
        half.bytes_moved = 3 * 1024 * 1024;
        let mut reader = tokio::io::empty();
        let mut writer = tokio::io::sink();
        std::future::poll_fn(|cx| {
            half.poll_step(cx, endings::Side::Client, &mut reader, &mut writer, now)
        })
        .await
        .unwrap();
        assert!(half.write_done);
        assert_eq!(half.buf.capacity(), 0);
        assert!(half.extra_permit.is_none());
        half.adjust_buffer(now + SHRINK_IDLE_DURATION);
        assert_eq!(half.buf.capacity(), 0);
        assert!(half.extra_permit.is_none());
    }

    #[tokio::test]
    async fn adaptive_copy_scales_per_direction_and_shrinks_on_idle() {
        let _mem_guard = tuning::TEST_MEM_LOCK.lock().await;
        let now = Instant::now();
        let mut h = CopyHalf::new(None, now);
        h.adjust_buffer(now);
        assert_eq!(h.buf.len(), 8192);
        assert!(h.extra_permit.is_none());

        h.bytes_moved = 512 * 1024;
        h.adjust_buffer(now);
        assert_eq!(h.buf.len(), 16384);
        assert!(h.extra_permit.is_some());

        h.bytes_moved = 2 * 1024 * 1024;
        h.adjust_buffer(now);
        assert_eq!(h.buf.len(), 32768);
        assert!(h.extra_permit.is_some());

        h.last_active = now;
        h.adjust_buffer(now + SHRINK_IDLE_DURATION);
        // Must shrink back to base step (non-zero) so next poll_read does not observe ReadBuf(0) as EOF.
        assert_eq!(
            h.buf.len(),
            tuning::adaptive_step(0, tuning::pressure_level())
        );
        assert!(h.extra_permit.is_none());
        assert_eq!(h.bytes_moved, 0);

        // Verify pending readable data is forwarded after idle shrink instead of closing early.
        let (mut tx, mut rx) = tokio::io::duplex(256);
        tx.write_all(b"hello").await.unwrap();
        let (mut w, mut r) = tokio::io::duplex(256);
        let idle_now = now + SHRINK_IDLE_DURATION + Duration::from_secs(1);
        let _ = timeout(
            Duration::from_millis(20),
            std::future::poll_fn(|cx| {
                h.poll_step(cx, endings::Side::Client, &mut rx, &mut w, idle_now)
            }),
        )
        .await;
        assert!(!h.read_done);
        assert!(!h.write_done);
        let mut out = [0u8; 5];
        r.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");

        // Verify exact permit delta when pressure shrinks 32 KiB -> 16 KiB (base 4 KiB => 12 KiB extra).
        let mut p = CopyHalf::new(None, now);
        p.bytes_moved = 3 * 1024 * 1024;
        p.adjust_buffer(now);
        assert_eq!(p.buf.len(), 32768);
        assert_eq!(
            p.extra_permit.as_ref().map(|x| x.num_permits()),
            Some(24576)
        );
        tuning::set_memory_limit(16 * 1024 * 1024);
        let p_base = tuning::adaptive_step(0, tuning::pressure_level());
        p.adjust_buffer(now);
        assert_eq!(
            p.buf.len(),
            tuning::adaptive_step(p.bytes_moved, tuning::pressure_level())
        );
        assert_eq!(
            p.extra_permit.as_ref().map(|x| x.num_permits()),
            (p.buf.len() > p_base).then_some(p.buf.len() - p_base)
        );
        tuning::set_memory_limit(0);

        // End-to-end 2.5 MiB download after small upload half-close through transfer_sized.
        const DOWN_LEN: usize = 2_600_000;
        let expected: Vec<u8> = (0..DOWN_LEN).map(|i| (i % 251) as u8).collect();
        let (mut client, srv_a) = tokio::io::duplex(65536);
        let (srv_b, mut origin) = tokio::io::duplex(65536);
        let relay = tokio::spawn(transfer_sized(
            srv_a,
            Box::new(srv_b),
            Duration::from_secs(5),
            0,
        ));
        let send_expected = expected.clone();
        let origin_task = tokio::spawn(async move {
            let mut req = Vec::new();
            origin.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"hello-adaptive");
            origin.write_all(&send_expected).await.unwrap();
            origin.shutdown().await.unwrap();
        });

        client.write_all(b"hello-adaptive").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::with_capacity(DOWN_LEN);
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);
        origin_task.await.unwrap();
        relay.await.unwrap().unwrap();
    }
}
