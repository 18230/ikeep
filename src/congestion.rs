//! Congestion control is selected per QUIC listener and per new proxy TCP socket.
use quinn::{
    congestion::{BbrConfig, CubicConfig, NewRenoConfig},
    TransportConfig,
};
use serde::Deserialize;
use std::{io, sync::Arc};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Quic {
    #[default]
    Auto,
    Bbr,
    Cubic,
    #[serde(alias = "new_reno")]
    NewReno,
    Brutal,
}

pub(crate) enum Protocol {
    Hysteria2,
    Tuic,
}

impl Quic {
    fn resolve(self, protocol: Protocol, down_mbps: Option<u64>) -> io::Result<Self> {
        let bandwidth = down_mbps.unwrap_or(0);
        match (self, protocol) {
            (Self::Auto, Protocol::Hysteria2) if bandwidth > 0 => Ok(Self::Brutal),
            (Self::Auto, Protocol::Hysteria2) => Ok(Self::Bbr),
            (Self::Auto, Protocol::Tuic) => Ok(Self::Cubic),
            (Self::Brutal, _) if bandwidth == 0 => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "congestion-control: brutal requires down-mbps > 0",
            )),
            (explicit, _) => Ok(explicit),
        }
    }

    pub(crate) fn configure(
        self,
        transport: &mut TransportConfig,
        protocol: Protocol,
        down_mbps: Option<u64>,
    ) -> io::Result<()> {
        transport.congestion_controller_factory(match self.resolve(protocol, down_mbps)? {
            Self::Bbr => Arc::new(BbrConfig::default()),
            Self::Cubic => Arc::new(CubicConfig::default()),
            Self::NewReno => Arc::new(NewRenoConfig::default()),
            Self::Brutal => Arc::new(crate::brutal::BrutalConfig::new(
                down_mbps.unwrap_or_default().saturating_mul(125_000),
            )),
            Self::Auto => unreachable!("auto resolved above"),
        });
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Tcp {
    #[default]
    Auto,
    Bbr,
    Cubic,
    Reno,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::Tcp;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

    // Shared by accepted sockets and all proxy dialers. Only changed on commit.
    static MODE: AtomicU8 = AtomicU8::new(Tcp::Auto as u8);
    static WARNED: AtomicBool = AtomicBool::new(false);

    pub(super) fn name(mode: u8) -> Option<&'static str> {
        match mode {
            n if n == Tcp::Bbr as u8 => Some("bbr"),
            n if n == Tcp::Cubic as u8 => Some("cubic"),
            n if n == Tcp::Reno as u8 => Some("reno"),
            _ => None,
        }
    }
    pub(super) fn commit(mode: Tcp) {
        MODE.store(mode as u8, Relaxed);
        WARNED.store(false, Relaxed);
    }
    pub(super) fn apply(socket: &tokio::net::TcpStream) {
        if let Some(algo) = name(MODE.load(Relaxed)) {
            if let Err(e) = socket2::SockRef::from(socket).set_tcp_congestion(algo.as_bytes()) {
                if !WARNED.swap(true, Relaxed) {
                    eprintln!("ikeep TCP congestion control {algo} unavailable on socket, keeping kernel setting: {e}");
                }
            }
        }
    }
}

impl Tcp {
    pub(crate) fn validate(self) -> io::Result<()> {
        if self == Self::Auto {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
            if let Some(algo) = linux::name(self as u8) {
                socket.set_tcp_congestion(algo.as_bytes()).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("tcp-congestion-control: {algo} unavailable: {e}"),
                    )
                })?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "explicit tcp-congestion-control requires Linux, use auto on this platform",
        ))
    }

    pub(crate) fn commit(self) {
        #[cfg(target_os = "linux")]
        linux::commit(self);
    }
}

pub(crate) fn apply_tcp(_socket: &tokio::net::TcpStream) {
    #[cfg(target_os = "linux")]
    linux::apply(_socket);
}

#[cfg(test)]
mod tests {
    use super::*;
    use Protocol::{Hysteria2, Tuic};

    #[test]
    fn auto_preserves_each_listeners_defaults() {
        let cfg: crate::config::Config = serde_yaml_ng::from_str(
            r#"
hysteria2:
  listen: 127.0.0.1:8000
  certificate: cert.pem
  private-key: key.pem
tuic:
  listen: 127.0.0.1:8443
  certificate: cert.pem
  private-key: key.pem
"#,
        )
        .unwrap();
        assert_eq!(cfg.tcp_congestion_control, Tcp::Auto);
        cfg.tcp_congestion_control.validate().unwrap();
        let hy = cfg.hysteria2[0].congestion_control;
        let tuic = cfg.tuic[0].congestion_control.unwrap_or_default();
        for rate in [None, Some(0), Some(200)] {
            let expected = if rate == Some(200) {
                Quic::Brutal
            } else {
                Quic::Bbr
            };
            assert_eq!(hy.resolve(Hysteria2, rate).unwrap(), expected);
            assert_eq!(tuic.resolve(Tuic, rate).unwrap(), Quic::Cubic);
        }
    }

    #[test]
    fn explicit_quic_mode_overrides_bandwidth_default() {
        for (key, mode) in [
            ("bbr", Quic::Bbr),
            ("cubic", Quic::Cubic),
            ("new-reno", Quic::NewReno),
            ("new_reno", Quic::NewReno),
            ("brutal", Quic::Brutal),
        ] {
            let parsed: Quic = serde_yaml_ng::from_str(key).unwrap();
            assert_eq!(parsed, mode);
            for protocol in [Hysteria2, Tuic] {
                assert_eq!(parsed.resolve(protocol, Some(500)).unwrap(), mode);
            }
            parsed
                .configure(&mut TransportConfig::default(), Hysteria2, Some(500))
                .unwrap();
        }
        for rate in [None, Some(0)] {
            for protocol in [Hysteria2, Tuic] {
                assert!(Quic::Brutal
                    .configure(&mut TransportConfig::default(), protocol, rate)
                    .is_err());
            }
        }
        assert!(serde_yaml_ng::from_str::<Quic>("reno").is_err());
        assert!(serde_yaml_ng::from_str::<Tcp>("brutal").is_err());
        for key in ["auto", "cubic", "reno", "bbr"] {
            let cfg: crate::config::Config =
                serde_yaml_ng::from_str(&format!("tcp-congestion-control: {key}")).unwrap();
            assert_eq!(
                cfg.tcp_congestion_control,
                serde_yaml_ng::from_str::<Tcp>(key).unwrap()
            );
            #[cfg(not(target_os = "linux"))]
            assert_eq!(cfg.tcp_congestion_control.validate().is_ok(), key == "auto");
        }
    }
}
