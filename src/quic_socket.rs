use quinn::{Connection, EndpointConfig, TransportConfig};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

// Keep ordinary QUIC fixed-bit behavior for peer compatibility.
pub(crate) fn endpoint_config() -> EndpointConfig {
    let mut endpoint = EndpointConfig::default();
    endpoint.grease_quic_bit(false);
    endpoint
}

/// Raise UDP socket buffer sizes for high-BDP QUIC protocols (Hysteria2 / TUIC),
/// scaled down when available memory headroom is tight.
pub(crate) fn tune_udp(sock: &std::net::UdpSocket) {
    let sock_ref = socket2::SockRef::from(sock);
    let sizes: &[usize] = if let Some(p) = crate::tuning::startup::current() {
        std::slice::from_ref(&p.udp)
    } else if crate::tuning::headroom() >= 256 * 1024 * 1024 {
        &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024]
    } else {
        &[2 * 1024 * 1024, 1024 * 1024, 512 * 1024]
    };
    for &size in sizes {
        if sock_ref.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in sizes {
        if sock_ref.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

pub(crate) fn compute_initial_windows(
    up_mbps: Option<u64>,
    down_mbps: Option<u64>,
    pressure: u8,
    active_quic: usize,
) -> (u32, u32, u64, usize) {
    let bw_mbps = down_mbps.or(up_mbps).unwrap_or(100).max(10);
    // Estimate 100ms BDP in bytes for initial sizing.
    let bdp_100ms = usize::try_from(bw_mbps.saturating_mul(12_500)).unwrap_or(16 * 1024 * 1024);
    let max_win = if pressure >= 2 || active_quic > 256 {
        2 * 1024 * 1024
    } else if pressure == 1 || active_quic > 64 {
        4 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    let conn_win = bdp_100ms.clamp(2 * 1024 * 1024, max_win);
    let stream_win = (conn_win / 4).clamp(512 * 1024, 4 * 1024 * 1024);
    let dgram = if pressure >= 2 {
        128 * 1024
    } else {
        256 * 1024
    };
    (stream_win as u32, conn_win as u32, conn_win as u64, dgram)
}

pub(crate) fn configure_transport(
    tr: &mut TransportConfig,
    up_mbps: Option<u64>,
    down_mbps: Option<u64>,
    max_uni_streams: u32,
) {
    let (stream_win, conn_win, send_win, dgram) = if let Some(p) = crate::tuning::startup::current()
    {
        let w = p.quic as u32;
        ((w / 4).max(512 * 1024), w, u64::from(w), 256 * 1024)
    } else {
        compute_initial_windows(
            up_mbps,
            down_mbps,
            crate::tuning::pressure_level(),
            crate::stats::QUIC_CONNECTIONS.load(Relaxed),
        )
    };
    tr.enable_segmentation_offload(cfg!(target_os = "linux"))
        .stream_receive_window(stream_win.into())
        .receive_window(conn_win.into())
        .send_window(send_win)
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(max_uni_streams.into())
        .datagram_receive_buffer_size(Some(dgram))
        .datagram_send_buffer_size(dgram);
}

pub(crate) fn compute_dynamic_window(
    cwnd_bytes: u64,
    rtt: Duration,
    lost_packets: u64,
    sent_packets: u64,
    target_mbps: Option<u64>,
    pressure: u8,
    active_quic: usize,
) -> usize {
    if pressure >= 2 || active_quic > 256 {
        return 1024 * 1024;
    }
    let target_bps = target_mbps.unwrap_or(100) as f64 * 125_000.0;
    let rtt_bdp = (target_bps * rtt.as_secs_f64()).round() as usize;
    let live_bdp = (cwnd_bytes as usize).max(rtt_bdp);
    let max_allowed = if pressure == 1 || active_quic > 64 {
        4 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    let loss_high = sent_packets >= 20 && lost_packets.saturating_mul(20) >= sent_packets; // >= 5%
    let capped = if loss_high {
        max_allowed.min(4 * 1024 * 1024)
    } else {
        max_allowed
    };
    live_bdp.saturating_mul(2).clamp(2 * 1024 * 1024, capped)
}

/// Periodically tunes QUIC send/receive windows from live RTT, cwnd/BDP, packet loss,
/// active QUIC connections, and global memory pressure; returns a guard that cancels on drop.
pub(crate) fn spawn_conn_tuner(
    conn: Connection,
    target_mbps: Option<u64>,
) -> tokio::task::AbortHandle {
    let handle = tokio::spawn(async move {
        let mut prev_lost = 0u64;
        let mut prev_sent = 0u64;
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            if conn.close_reason().is_some() {
                break;
            }
            let rtt = conn.rtt();
            let st = conn.stats();
            let d_lost = st.path.lost_packets.saturating_sub(prev_lost);
            let d_sent = st.path.sent_packets.saturating_sub(prev_sent);
            prev_lost = st.path.lost_packets;
            prev_sent = st.path.sent_packets;
            crate::stats::QUIC_RTT_US.store(rtt.as_micros() as u64, Relaxed);
            if d_lost > 0 {
                crate::stats::QUIC_RETRANSMITS.fetch_add(d_lost, Relaxed);
            }
            // Keep RTT and loss counters available without changing flow control.
            if crate::tuning::startup::current().is_some() {
                continue;
            }
            let win = compute_dynamic_window(
                st.path.cwnd,
                rtt,
                d_lost,
                d_sent,
                target_mbps,
                crate::tuning::pressure_level(),
                crate::stats::QUIC_CONNECTIONS.load(Relaxed),
            );
            conn.set_receive_window((win as u32).into());
            conn.set_send_window(win as u64);
        }
    });
    handle.abort_handle()
}

pub(crate) struct QuicConnLease {
    _count: crate::stats::CounterGuard,
    _budget: tokio::sync::OwnedSemaphorePermit,
    tuner: tokio::task::AbortHandle,
}

impl QuicConnLease {
    pub(crate) fn try_enter(conn: Connection, target_mbps: Option<u64>) -> Option<Arc<Self>> {
        let _budget = crate::tuning::reserve(256 * 1024)?;
        let _count = crate::stats::CounterGuard::enter(&crate::stats::QUIC_CONNECTIONS);
        let tuner = spawn_conn_tuner(conn, target_mbps);
        Some(Arc::new(Self {
            _count,
            _budget,
            tuner,
        }))
    }
}

impl Drop for QuicConnLease {
    fn drop(&mut self) {
        self.tuner.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_quic_window_scales_with_bdp_loss_and_pressure() {
        // High BDP (1 Gbps @ 100 ms => ~12.5 MB BDP) expands to 16 MiB cap when headroom healthy.
        let hi = compute_dynamic_window(
            12 * 1024 * 1024,
            Duration::from_millis(100),
            0,
            100,
            Some(1000),
            0,
            2,
        );
        assert_eq!(hi, 16 * 1024 * 1024);

        // High memory pressure (>= 2) clamps down to 1 MiB.
        let tight = compute_dynamic_window(
            12 * 1024 * 1024,
            Duration::from_millis(100),
            0,
            100,
            Some(1000),
            2,
            2,
        );
        assert_eq!(tight, 1024 * 1024);

        // High packet loss (>= 5%) caps at 4 MiB even under normal memory.
        let lossy = compute_dynamic_window(
            8 * 1024 * 1024,
            Duration::from_millis(100),
            10,
            100,
            Some(1000),
            0,
            2,
        );
        assert_eq!(lossy, 4 * 1024 * 1024);
    }
}
