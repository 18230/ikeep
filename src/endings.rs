//! Fixed-cardinality termination counters. No addresses, user IDs or error strings.
use futures_util::FutureExt;
use std::{
    io,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

macro_rules! labels {
    ($name:ident { $($v:ident => $s:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum $name { $($v),+ }
        impl $name { const VALUES: &'static [Self]=&[$(Self::$v),+]; const LABELS: &'static [&'static str] = &[$($s),+]; }
    };
}

labels!(Stage {
    Auth => "auth", Quic => "quic", Session => "session", Command => "command",
    Setup => "setup", Hello => "hello", Tls => "tls", Fallback => "fallback",
    Transport => "transport", Request => "vless", Dial => "dial", Reply => "reply",
    Relay => "relay", Vision => "vision", Udp => "udp", Xudp => "xudp", PacketAddr => "packetaddr", Mux => "mux",
});
labels!(Reason {
    Complete => "complete", Idle => "idle", Timeout => "timeout",
    AuthDenied => "auth_denied", PolicyDenied => "policy_denied",
    Unavailable => "unavailable", Permission => "permission_denied",
    ClientReset => "client_reset", ClientStopped => "client_stopped",
    UpstreamReset => "upstream_reset", QuicConnectionLost => "quic_connection_lost",
    ZeroRttRejected => "zero_rtt_rejected",
    QuicReset => "quic_reset", H2Reset => "h2_reset", TlsAlert => "tls_alert",
    Reset => "reset", Aborted => "aborted", BrokenPipe => "broken_pipe",
    Truncated => "unexpected_eof", Invalid => "invalid_data", Refused => "refused",
    WorkerExit => "worker_exit", Cancelled => "cancelled", Capacity => "capacity",
    Other => "other",
});

labels!(Class {
    Normal => "normal", Idle => "idle", Interrupted => "interrupted",
    Denied => "denied", Failed => "failed",
});

impl Reason {
    fn class(self) -> Class {
        match self {
            Self::Complete => Class::Normal,
            Self::Idle => Class::Idle,
            Self::ClientReset
            | Self::ClientStopped
            | Self::UpstreamReset
            | Self::QuicConnectionLost
            | Self::ZeroRttRejected
            | Self::Cancelled
            | Self::QuicReset
            | Self::H2Reset
            | Self::TlsAlert
            | Self::Reset
            | Self::Aborted
            | Self::BrokenPipe
            | Self::Truncated => Class::Interrupted,
            Self::Capacity | Self::AuthDenied | Self::PolicyDenied | Self::Permission => {
                Class::Denied
            }
            Self::WorkerExit
            | Self::Timeout
            | Self::Invalid
            | Self::Unavailable
            | Self::Refused
            | Self::Other => Class::Failed,
        }
    }
}

// Carry the endpoint with the returned error, never in mutable task state.
// The winning I/O operation alone determines the ending of a duplex relay.
#[derive(Debug)]
struct Reset {
    reason: Reason,
    source: io::Error,
}
impl std::fmt::Display for Reset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}
impl std::error::Error for Reset {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Side {
    Client,
    Upstream,
}
impl Side {
    pub(crate) fn opposite(self) -> Self {
        match self {
            Self::Client => Self::Upstream,
            Self::Upstream => Self::Client,
        }
    }
    pub(crate) fn tag(self, e: io::Error) -> io::Error {
        // Preserve typed transport errors (including Quinn) for their own classifier.
        if e.kind() != io::ErrorKind::ConnectionReset || e.get_ref().is_some() {
            return e;
        }
        tagged(
            match self {
                Self::Client => Reason::ClientReset,
                Self::Upstream => Reason::UpstreamReset,
            },
            e,
        )
    }
}
pub(crate) fn client(e: io::Error) -> io::Error {
    Side::Client.tag(e)
}
pub(crate) fn upstream(e: io::Error) -> io::Error {
    Side::Upstream.tag(e)
}
pub(crate) fn tagged(reason: Reason, source: io::Error) -> io::Error {
    io::Error::new(source.kind(), Reset { reason, source })
}

fn reason(stage: Stage, result: &io::Result<()>) -> Reason {
    use io::ErrorKind as K;
    let Err(e) = result else {
        return Reason::Complete;
    };
    if let Some(inner) = e.get_ref() {
        if let Some(reset) = inner.downcast_ref::<Reset>() {
            return reset.reason;
        }
        if let Some(h2) = inner.downcast_ref::<::h2::Error>() {
            if h2.is_reset() {
                return Reason::H2Reset;
            }
        }
    }
    match e.kind() {
        K::TimedOut if crate::stats::is_idle(e) => Reason::Idle,
        K::TimedOut => Reason::Timeout,
        K::PermissionDenied => match stage {
            Stage::Quic => Reason::Capacity,
            Stage::Auth | Stage::Hello | Stage::Request => Reason::AuthDenied,
            Stage::Dial => Reason::PolicyDenied,
            _ => Reason::Permission,
        },
        // These phases have only inbound socket I/O. Mixed phases must tag
        // the failing operation explicitly, including fallback and Vision.
        K::ConnectionReset if e.raw_os_error().is_some() => match stage {
            Stage::Setup
            | Stage::Hello
            | Stage::Tls
            | Stage::Auth
            | Stage::Transport
            | Stage::Request
            | Stage::Command
            | Stage::Reply
            | Stage::Mux => Reason::ClientReset,
            Stage::Dial => Reason::UpstreamReset,
            _ => Reason::Reset,
        },
        K::ConnectionReset => Reason::Reset,
        K::ConnectionAborted => Reason::Aborted,
        K::BrokenPipe => Reason::BrokenPipe,
        K::UnexpectedEof => Reason::Truncated,
        K::InvalidData | K::InvalidInput => Reason::Invalid,
        K::ConnectionRefused => Reason::Refused,
        _ if stage == Stage::Dial => Reason::Unavailable,
        _ => Reason::Other,
    }
}

// Only for HY2/TUIC bidirectional streams. Quinn preserves the stream error
// inside io::Error. The other end of a relay is the outbound transport.
fn quic_stream_reason(stage: Stage, result: &io::Result<()>) -> Reason {
    use quinn::{ReadError as R, WriteError as W};
    if let Err(e) = result {
        if let Some(inner) = e.get_ref() {
            match (inner.downcast_ref::<R>(), inner.downcast_ref::<W>()) {
                (Some(R::Reset(_)), _) => return Reason::ClientReset,
                (_, Some(W::Stopped(_))) => return Reason::ClientStopped,
                (Some(R::ConnectionLost(_)), _) | (_, Some(W::ConnectionLost(_))) => {
                    return Reason::QuicConnectionLost;
                }
                (Some(R::ZeroRttRejected), _) | (_, Some(W::ZeroRttRejected)) => {
                    return Reason::ZeroRttRejected;
                }
                _ => {}
            }
        }
    }
    reason(stage, result)
}

const N: usize = Reason::LABELS.len();
pub(crate) struct Endings([AtomicU64; Stage::VALUES.len() * N]);

// The association owns its ending. Worker abort and queue teardown may race
// with removal, so neither worker completion nor individual packets count again.
pub(crate) struct UdpSession {
    counts: &'static Endings,
    reason: Reason,
}
impl UdpSession {
    pub(crate) fn new(counts: &'static Endings) -> Self {
        Self {
            counts,
            reason: Reason::Cancelled,
        }
    }
    pub(crate) fn retain(&mut self, expired: bool, worker_closed: bool) -> bool {
        if worker_closed {
            self.reason = Reason::WorkerExit;
        } else if expired {
            self.reason = Reason::Idle;
        } else {
            return true;
        }
        false
    }
    pub(crate) fn dissociate(&mut self) {
        self.reason = Reason::Complete;
    }
}
impl Drop for UdpSession {
    fn drop(&mut self) {
        self.counts.add(Stage::Udp, self.reason);
    }
}

impl Default for Endings {
    fn default() -> Self {
        Self::new()
    }
}

// A spawned stream gets its own scope. A dropped future never counts as success.
struct Active {
    counts: &'static Endings,
    stage: std::cell::Cell<Stage>,
    done: std::cell::Cell<bool>,
}
impl Drop for Active {
    fn drop(&mut self) {
        if !self.done.get() {
            self.counts.add(self.stage.get(), Reason::Cancelled);
        }
    }
}
tokio::task_local! {
    static CURRENT: Active;
}
pub(crate) fn mark(stage: Stage) {
    let _ = CURRENT.try_with(|active| active.stage.set(stage));
}

pub(crate) fn quic_session(result: io::Result<()>, conn: &quinn::Connection) -> io::Result<()> {
    use quinn::ConnectionError as E;
    match conn.close_reason() {
        Some(E::ApplicationClosed(c)) if c.error_code.into_inner() == 0 => Ok(()),
        Some(E::ConnectionClosed(c))
            if c.error_code == quinn_proto::TransportErrorCode::NO_ERROR =>
        {
            Ok(())
        }
        Some(E::LocallyClosed) => Ok(()),
        Some(E::TimedOut) => Err(crate::stats::idle_expiry()),
        Some(E::Reset) => Err(tagged(
            Reason::QuicReset,
            io::ErrorKind::ConnectionReset.into(),
        )),
        _ => result,
    }
}

impl Endings {
    // Return the task-local scope directly. Nested async wrappers would store
    // another copy of the whole protocol future at each layer in debug builds.
    pub(crate) fn observe(
        &'static self,
        stage: Stage,
        work: impl std::future::Future<Output = io::Result<()>>,
    ) -> impl std::future::Future<Output = io::Result<()>> {
        self.observe_with(stage, work, reason)
    }

    pub(crate) fn observe_quic_stream(
        &'static self,
        work: impl std::future::Future<Output = io::Result<()>>,
    ) -> impl std::future::Future<Output = io::Result<()>> {
        self.observe_with(Stage::Command, work, quic_stream_reason)
    }

    fn observe_with(
        &'static self,
        stage: Stage,
        work: impl std::future::Future<Output = io::Result<()>>,
        classify: impl FnOnce(Stage, &io::Result<()>) -> Reason,
    ) -> impl std::future::Future<Output = io::Result<()>> {
        let active = Active {
            counts: self,
            stage: stage.into(),
            done: false.into(),
        };
        CURRENT.scope(
            active,
            work.map(move |result| {
                CURRENT.with(|a| {
                    let stage = a.stage.get();
                    self.add(stage, classify(stage, &result));
                    a.done.set(true);
                });
                result
            }),
        )
    }
    pub(crate) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; Stage::VALUES.len() * N])
    }

    pub(crate) fn record(&self, stage: Stage, result: &io::Result<()>) {
        self.add(stage, reason(stage, result));
    }
    fn add(&self, stage: Stage, reason: Reason) {
        self.0[stage as usize * N + reason as usize].fetch_add(1, Relaxed);
    }

    fn each(&self, mut visit: impl FnMut(&str, &str, Class, u64)) {
        for (i, c) in self.0.iter().enumerate() {
            let count = c.load(Relaxed);
            if count > 0 {
                visit(
                    Stage::LABELS[i / N],
                    Reason::LABELS[i % N],
                    Reason::VALUES[i % N].class(),
                    count,
                );
            }
        }
    }
}

fn log_fields(counters: &Endings) -> String {
    use std::fmt::Write;
    let mut totals = [0u64; Class::VALUES.len()];
    let mut fields = String::new();
    counters.each(|stage, reason, class, n| {
        totals[class as usize] += n;
        let _ = write!(fields, " {stage}_{reason}={n}");
    });
    if !fields.is_empty() {
        for (label, n) in Class::LABELS.iter().zip(totals) {
            let _ = write!(fields, " {label}={n}");
        }
    }
    fields
}

fn scopes(stats: &crate::stats::Stats) -> [(&'static str, &Endings); 4] {
    [
        ("connection", &stats.connection),
        ("stream", &stats.stream),
        ("mux_stream", &stats.mux_stream),
        ("udp_session", &stats.udp_session),
    ]
}

pub(crate) fn report() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for (protocol, stats) in crate::stats::protocols() {
        for (scope, counters) in scopes(stats) {
            let fields = log_fields(counters);
            if !fields.is_empty() {
                eprintln!("ikeep endings ts={ts} protocol={protocol} scope={scope}{fields}");
            }
        }
    }
}
pub(crate) fn prometheus(out: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(out, "# TYPE ikeep_protocol_endings_total counter");
    for (protocol, stats) in crate::stats::protocols() {
        for (scope, counters) in scopes(stats) {
            counters.each(|stage, reason, class, n| {
                let class=Class::LABELS[class as usize];
                let _ = writeln!(out,r#"ikeep_protocol_endings_total{{protocol="{protocol}",scope="{scope}",class="{class}",stage="{stage}",reason="{reason}"}} {n}"#);
            });
        }
    }
    let _ = writeln!(out, "# TYPE ikeep_reality_endings_total counter");
    for (scope, counters) in scopes(&crate::stats::REALITY) {
        counters.each(|stage, reason, class, n| {
            let class=Class::LABELS[class as usize];
            let _ = writeln!(out,
                r#"ikeep_reality_endings_total{{scope="{scope}",class="{class}",stage="{stage}",reason="{reason}"}} {n}"#
            );
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn observation_does_not_multiply_future_size() {
        static COUNTS: super::Endings = super::Endings::new();
        let data = [0u8; 8192];
        let work = async move {
            std::future::pending::<()>().await;
            std::hint::black_box(&data);
            Ok(())
        };
        let size = std::mem::size_of_val(&work);
        let observed = COUNTS.observe(super::Stage::Setup, work);
        assert!(std::mem::size_of_val(&observed) < size + 512);
    }

    use super::*;
    #[tokio::test]
    async fn fallback_tcp_reset_counts_the_failing_endpoint_once() {
        use std::time::Duration;
        use tokio::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counts = Endings::new();
        for client_first in [true, false] {
            let client = TcpStream::connect(addr).await.unwrap();
            let downstream = listener.accept().await.unwrap().0;
            let upstream = TcpStream::connect(addr).await.unwrap();
            let target = listener.accept().await.unwrap().0;
            let (resetter, _open) = if client_first {
                (client, target)
            } else {
                (target, client)
            };
            socket2::SockRef::from(&resetter)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(resetter);
            let result =
                crate::transfer_sized(downstream, Box::new(upstream), Duration::from_secs(2), 4096)
                    .await;
            assert_eq!(
                result.as_ref().unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
            counts.record(Stage::Fallback, &result);
        }
        let fields = log_fields(&counts);
        assert!(fields.contains(" fallback_client_reset=1"), "{fields}");
        assert!(fields.contains(" fallback_upstream_reset=1"), "{fields}");
        assert!(
            fields.ends_with("normal=0 idle=0 interrupted=2 denied=0 failed=0"),
            "{fields}"
        );
    }

    #[test]
    fn transport_specific_reasons_survive_relay_tagging() {
        for expected in [Reason::TlsAlert, Reason::H2Reset, Reason::QuicReset] {
            let e = tagged(expected, io::ErrorKind::ConnectionReset.into());
            assert_eq!(reason(Stage::Vision, &Err(client(e))), expected);
            assert_eq!(expected.class(), Class::Interrupted);
        }
        for stage in [
            Stage::Vision,
            Stage::Relay,
            Stage::Udp,
            Stage::Xudp,
            Stage::PacketAddr,
            Stage::Fallback,
        ] {
            let reset = || io::ErrorKind::ConnectionReset.into();
            assert_eq!(reason(stage, &Err(reset())), Reason::Reset);
            assert_eq!(reason(stage, &Err(client(reset()))), Reason::ClientReset);
            assert_eq!(
                reason(stage, &Err(upstream(reset()))),
                Reason::UpstreamReset
            );
            assert_eq!(
                reason(stage, &Err(client(crate::stats::idle_expiry()))),
                Reason::Idle
            );
        }
    }

    #[test]
    fn normal_idle_and_transport_errors_are_disjoint() {
        use io::ErrorKind as K;
        let counters = Endings::new();
        assert!(log_fields(&counters).is_empty());
        counters.record(Stage::Relay, &Ok(()));
        counters.record(Stage::Relay, &Err(crate::stats::idle_expiry()));
        counters.record(Stage::Relay, &Err(K::TimedOut.into()));
        counters.record(Stage::Hello, &Err(K::TimedOut.into()));
        counters.record(Stage::Tls, &Err(K::InvalidData.into()));
        counters.record(Stage::Request, &Err(K::PermissionDenied.into()));
        counters.record(
            Stage::Dial,
            &Err(crate::outbound::dial_error(
                crate::inbound::Outcome::Rejected,
            )),
        );
        counters.record(
            Stage::Dial,
            &Err(crate::outbound::dial_error(
                crate::inbound::Outcome::Unavailable,
            )),
        );
        for kind in [
            K::UnexpectedEof,
            K::BrokenPipe,
            K::ConnectionAborted,
            K::ConnectionReset,
        ] {
            counters.record(Stage::Vision, &Err(kind.into()));
        }
        let fields = log_fields(&counters);
        assert!(
            fields.ends_with("normal=1 idle=1 interrupted=4 denied=2 failed=4"),
            "{fields}"
        );
        for key in [
            "relay_idle",
            "relay_timeout",
            "hello_timeout",
            "tls_invalid_data",
            "vless_auth_denied",
            "dial_policy_denied",
            "dial_unavailable",
            "vision_reset",
            "vision_unexpected_eof",
        ] {
            assert!(fields.contains(&format!(" {key}=1")), "{fields}");
        }
    }
    #[tokio::test]
    async fn concurrent_nested_and_cancelled_scopes_record_once() {
        static C: Endings = Endings::new();
        let (first, second) = tokio::join!(
            C.observe(Stage::Auth, async {
                mark(Stage::Dial);
                C.observe(Stage::Relay, async {
                    tokio::task::yield_now().await;
                    Ok(())
                })
                .await?;
                Err(io::ErrorKind::PermissionDenied.into())
            }),
            C.observe(Stage::Auth, async {
                tokio::task::yield_now().await;
                Err(io::ErrorKind::PermissionDenied.into())
            })
        );
        assert!(first.is_err() && second.is_err());
        let task = tokio::spawn(C.observe(Stage::Command, async {
            mark(Stage::Udp);
            std::future::pending().await
        }));
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let fields = log_fields(&C);
        for key in [
            "relay_complete",
            "dial_policy_denied",
            "auth_denied",
            "udp_cancelled",
        ] {
            assert!(fields.contains(&format!("{key}=1")), "{fields}");
        }
        assert!(fields.ends_with("normal=1 idle=0 interrupted=1 denied=2 failed=0"));
    }

    #[test]
    fn association_teardown_has_a_single_owner() {
        static C: Endings = Endings::new();
        {
            let mut idle = UdpSession::new(&C);
            assert!(idle.retain(false, false));
            assert!(!idle.retain(true, false));
            let mut failed = UdpSession::new(&C);
            assert!(!failed.retain(true, true));
            UdpSession::new(&C).dissociate();
            drop(UdpSession::new(&C));
        }
        assert!(log_fields(&C).ends_with("normal=1 idle=1 interrupted=1 denied=0 failed=1"));
    }

    #[test]
    fn counters_do_not_log_error_text() {
        let counts = Endings::new();
        counts.record(Stage::Relay, &Err(io::Error::other("private target")));
        assert!(!log_fields(&counts).contains("private"));
    }
}

#[cfg(test)]
mod quic_tests;
