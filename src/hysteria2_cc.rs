//! One negotiation per QUIC connection, including any subsequent path changes.
use super::{bad, net_error, trace};
use crate::{config::Hysteria2Config, congestion::Quic};
use quinn::{
    congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics},
    Incoming, ServerConfig, TransportConfig,
};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    io,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

pub(super) struct Policy {
    mode: Quic,
    ignore: bool,
    up: Option<u64>,
    down: Option<u64>,
    idle: quinn::IdleTimeout,
    udp_idle: Duration,
}

impl Policy {
    pub fn new(opts: &Hysteria2Config, idle: u64) -> io::Result<Self> {
        Ok(Self {
            mode: opts.congestion_control,
            ignore: opts.ignore_client_bandwidth,
            up: opts.up_mbps,
            down: opts.down_mbps,
            udp_idle: Duration::from_secs(opts.udp_idle_timeout_seconds.unwrap_or(idle)),
            idle: Duration::from_secs(opts.quic_idle_timeout_seconds.unwrap_or(idle.max(2)))
                .try_into()
                .map_err(net_error)?,
        })
    }

    fn transport(&self) -> TransportConfig {
        let mut t = TransportConfig::default();
        t.max_idle_timeout(Some(self.idle));
        crate::quic_socket::configure_transport(&mut t, self.up, self.down, 16);
        t
    }

    pub fn configure(&self, server: &mut ServerConfig) -> io::Result<()> {
        let mut t = self.transport();
        self.mode
            .configure(&mut t, crate::congestion::Protocol::Hysteria2, self.down)?;
        server.transport_config(Arc::new(t));
        Ok(())
    }

    pub fn accept(
        self: &Arc<Self>,
        server: &ServerConfig,
        incoming: Incoming,
    ) -> io::Result<(quinn::Connecting, Negotiation)> {
        // A factory shared by the listener would mix different clients' rates.
        let rate = if self.mode == Quic::Auto && !self.ignore {
            Some(Arc::new(OnceLock::new()))
        } else {
            None
        };
        let connecting = if let Some(signal) = &rate {
            let mut config = server.clone();
            let mut transport = self.transport();
            transport.congestion_controller_factory(Arc::new(Factory(signal.clone())));
            config.transport_config(Arc::new(transport));
            incoming.accept_with(Arc::new(config))
        } else {
            incoming.accept()
        }
        .map_err(net_error)?;
        Ok((
            connecting,
            Negotiation {
                policy: self.clone(),
                rate,
            },
        ))
    }

    fn negotiate(&self, rx: u64) -> (String, u64) {
        // iKeep's settings are from the client's perspective, in decimal Mbps.
        let advertised = if self.ignore {
            "auto".to_owned()
        } else {
            self.up
                .unwrap_or_default()
                .saturating_mul(125_000)
                .to_string()
        };
        let cap = self.down.unwrap_or_default().saturating_mul(125_000);
        let target = if self.ignore || self.mode != Quic::Auto {
            0
        } else if cap == 0 {
            rx
        } else {
            rx.min(cap)
        };
        (advertised, target)
    }
}

pub(super) struct Negotiation {
    policy: Arc<Policy>,
    rate: Option<Arc<OnceLock<u64>>>,
}
impl Negotiation {
    pub fn udp_idle(&self) -> Duration {
        self.policy.udp_idle
    }
    pub fn authenticated(&self, headers: &http::HeaderMap) -> io::Result<String> {
        let rx = headers
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let (advertised, rate) = self.policy.negotiate(rx);
        if let Some(signal) = &self.rate {
            signal
                .set(rate)
                .map_err(|_| bad("duplicate bandwidth negotiation"))?;
            trace(format_args!(
                "auto congestion negotiated rate={rate} B/s (0=BBR)"
            ));
        }
        Ok(advertised)
    }
}

// Quinn owns the controller. Publish the authenticated rate once, then drop the
// reader on the first callback. No connection handles, global map or worker task.
struct Factory(Arc<OnceLock<u64>>);
impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let mut ctrl = Adaptive {
            inner: Arc::new(BbrConfig::default()).build(now, mtu),
            pending: Some(self.0.clone()),
            mtu,
        };
        ctrl.apply(now);
        Box::new(ctrl)
    }
}
struct Adaptive {
    inner: Box<dyn Controller>,
    pending: Option<Arc<OnceLock<u64>>>,
    mtu: u16,
}
impl Adaptive {
    fn apply(&mut self, now: Instant) {
        if let Some(&rate) = self.pending.as_ref().and_then(|p| p.get()) {
            self.pending = None;
            if rate > 0 {
                self.inner =
                    Arc::new(crate::brutal::BrutalConfig { target_bps: rate }).build(now, self.mtu);
            }
        }
    }
}
impl Controller for Adaptive {
    fn on_sent(&mut self, now: Instant, bytes: u64, number: u64) {
        self.apply(now);
        self.inner.on_sent(now, bytes, number);
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.apply(now);
        self.inner.on_ack(now, sent, bytes, limited, rtt);
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        self.inner.on_end_acks(now, flight, limited, largest);
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.inner.on_congestion_event(now, sent, persistent, lost);
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.inner.on_mtu_update(mtu);
    }
    fn window(&self) -> u64 {
        self.inner.window()
    }
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            pending: self.pending.clone(),
            mtu: self.mtu,
        })
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            mode: Quic::Auto,
            ignore: false,
            up: Some(10),
            down: Some(20),
            udp_idle: Duration::from_secs(60),
            idle: Duration::from_secs(60).try_into().unwrap(),
        }
    }
    #[test]
    fn rates_and_overrides() {
        let mut p = policy();
        assert_eq!(p.negotiate(0), ("1250000".into(), 0));
        assert_eq!(p.negotiate(950000).1, 950000);
        assert_eq!(p.negotiate(u64::MAX).1, 2500000);
        p.up = None;
        p.down = None;
        assert_eq!(p.negotiate(1234), ("0".into(), 1234));
        p.ignore = true;
        assert_eq!(p.negotiate(100), ("auto".into(), 0));
        p.ignore = false;
        for mode in [Quic::Bbr, Quic::Cubic, Quic::NewReno, Quic::Brutal] {
            p.mode = mode;
            assert_eq!(p.negotiate(99000).1, 0);
        }
    }
    #[test]
    fn negotiated_rates_are_isolated_and_released() {
        let mut sessions = Vec::new();
        let mut refs = Vec::new();
        let now = Instant::now();
        for rx in [0, 125000, 3000000] {
            let signal = Arc::new(OnceLock::new());
            refs.push(Arc::downgrade(&signal));
            let factory = Arc::new(Factory(signal.clone()));
            let controller = factory.clone().build(now, 1200);
            let auth = Negotiation {
                policy: Arc::new(policy()),
                rate: Some(signal),
            };
            let mut headers = http::HeaderMap::new();
            headers.insert("hysteria-cc-rx", rx.to_string().parse().unwrap());
            auth.authenticated(&headers).unwrap();
            assert!(auth.authenticated(&headers).is_err());
            sessions.push((factory, controller));
        }
        for ((factory, mut controller), rate) in sessions.into_iter().zip([0, 125000, 2500000]) {
            controller.on_sent(now, 1200, 1);
            let next_path = factory.build(now, 1350);
            for c in [controller, next_path] {
                let c = c.into_any().downcast::<Adaptive>().unwrap();
                assert!(c.pending.is_none());
                if rate > 0 {
                    assert_eq!(c.metrics().pacing_rate, Some(rate * 8));
                } else {
                    assert!(c.inner.into_any().is::<quinn::congestion::Bbr>());
                }
            }
        }
        assert!(refs.iter().all(|r| r.upgrade().is_none()));
    }
}
