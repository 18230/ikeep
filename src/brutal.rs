//! Hysteria2 Brutal congestion controller for Quinn QUIC.
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

const WINDOW_SECS: usize = 5;
const MIN_SAMPLE_BYTES: u64 = 16 * 1024;
const MIN_ACK_RATE: f64 = 0.5;
const DEFAULT_RTT: Duration = Duration::from_millis(100);
const BASE_MTU: u64 = 1200;

#[derive(Clone, Copy, Default)]
struct Slot {
    sec: u64,
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
pub struct BrutalConfig {
    pub target_bps: u64,
}

impl BrutalConfig {
    pub fn new(target_bps: u64) -> Self {
        Self {
            target_bps: target_bps.max(64 * 1024),
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(self.target_bps, now, current_mtu))
    }
}

#[derive(Clone)]
struct Brutal {
    target_bps: u64,
    mtu: u64,
    origin: Instant,
    slots: [Slot; WINDOW_SECS],
    last_rtt: Duration,
    ack_rate: f64,
}

impl Brutal {
    fn new(target_bps: u64, origin: Instant, current_mtu: u16) -> Self {
        Self {
            target_bps,
            mtu: u64::from(current_mtu).max(BASE_MTU),
            origin,
            slots: [Slot::default(); WINDOW_SECS],
            last_rtt: DEFAULT_RTT,
            ack_rate: 1.0,
        }
    }
    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let sec = now.saturating_duration_since(self.origin).as_secs();
        let idx = (sec as usize) % WINDOW_SECS;
        if self.slots[idx].sec != sec {
            self.slots[idx] = Slot {
                sec,
                acked: 0,
                lost: 0,
            };
        }
        self.slots[idx].acked = self.slots[idx].acked.saturating_add(acked);
        self.slots[idx].lost = self.slots[idx].lost.saturating_add(lost);

        let mut total_ack = 0u64;
        let mut total_lost = 0u64;
        for s in &self.slots {
            if sec.saturating_sub(s.sec) < WINDOW_SECS as u64 {
                total_ack = total_ack.saturating_add(s.acked);
                total_lost = total_lost.saturating_add(s.lost);
            }
        }
        let total = total_ack.saturating_add(total_lost);
        self.ack_rate = if total < MIN_SAMPLE_BYTES {
            1.0
        } else {
            (total_ack as f64 / total as f64).clamp(MIN_ACK_RATE, 1.0)
        };
    }

    fn effective_bps(&self) -> u64 {
        ((self.target_bps as f64) / self.ack_rate).round() as u64
    }

    fn record_ack(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        if !rtt.is_zero() {
            self.last_rtt = rtt;
        }
        self.record(now, bytes, 0);
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack(now, bytes, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes > 0 {
            self.record(now, 0, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(BASE_MTU);
    }

    fn window(&self) -> u64 {
        let rtt_secs = self.last_rtt.as_secs_f64().max(0.005);
        let target = (self.effective_bps() as f64 * rtt_secs * 1.2) as u64;
        let min_win = self.mtu.saturating_mul(10);
        target.max(min_win).min(64 * 1024 * 1024)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        m.pacing_rate = Some(self.effective_bps().saturating_mul(8));
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_compensates_loss_and_clamps_floor() {
        let start = Instant::now();
        let mut ctrl = Brutal::new(10_000_000, start, 1200); // 80 Mbps

        // 20% packet loss -> ack_rate = 0.8 -> effective_bps = 12.5 MB/s
        ctrl.record_ack(start, 80_000, Duration::from_millis(100));
        ctrl.on_congestion_event(start, start, false, 20_000);
        let m = ctrl.metrics();
        assert_eq!(m.pacing_rate, Some(12_500_000 * 8));

        // 90% packet loss -> clamped at MIN_ACK_RATE = 0.5 -> max 2x rate
        ctrl.on_congestion_event(start + Duration::from_secs(1), start, false, 900_000);
        let m2 = ctrl.metrics();
        assert_eq!(m2.pacing_rate, Some(20_000_000 * 8));
        assert!(ctrl.window() >= 1200 * 10);
    }
}
