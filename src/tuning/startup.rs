//! One immutable sizing decision for the lifetime of the server, including reloads.
use super::{INITIAL, MIB};
use crate::config::Config;
use serde::Deserialize;
use std::{io, sync::OnceLock};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Auto,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Settings {
    pub mode: Mode,
    pub udp_buffer_bytes: Option<usize>,
    pub quic_window_bytes: Option<usize>,
}

// Read presence separately: an explicit 1024 must win even though it is the
// legacy default. Config retains its numeric fields for existing callers.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct Overrides {
    max_connections: Option<usize>,
    max_connections_per_ip: Option<usize>,
    max_pre_auth_connections: Option<usize>,
    relay_buffer_bytes: Option<usize>,
    soft_memory_limit_bytes: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    settings: Settings,
    overrides: Overrides,
    connections: usize,
    per_ip: usize,
    pre_auth: usize,
    pub relay: usize,
    memory: usize,
    pub udp: usize,
    pub quic: usize,
}

static PROFILE: OnceLock<Option<Profile>> = OnceLock::new();

pub fn current() -> Option<&'static Profile> {
    PROFILE.get().and_then(Option::as_ref)
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

impl Profile {
    fn size(settings: Settings, o: Overrides, cpus: usize, free: usize) -> Self {
        let pool = (free / 8).clamp(4 * MIB, 256 * MIB);
        let memory = o.soft_memory_limit_bytes.unwrap_or(pool);
        let budget = if memory == 0 { pool } else { pool.min(memory) };
        let connections = o
            .max_connections
            .unwrap_or_else(|| (budget / (64 * 1024)).clamp(1, cpus.clamp(1, 8) * 1024));
        let small = budget < 32 * MIB;
        let large = budget >= 128 * MIB;
        let relay = o
            .relay_buffer_bytes
            .filter(|&n| n != 0)
            .unwrap_or(if small {
                4096
            } else if large {
                16384
            } else {
                8192
            });
        Self {
            settings,
            overrides: o,
            connections,
            per_ip: o.max_connections_per_ip.unwrap_or((connections / 4).max(1)),
            pre_auth: o
                .max_pre_auth_connections
                .unwrap_or((connections / 8).clamp(1, 256)),
            relay,
            memory,
            udp: settings
                .udp_buffer_bytes
                .unwrap_or(if small { 2 * MIB } else { 4 * MIB }),
            quic: settings.quic_window_bytes.unwrap_or(if small {
                2 * MIB
            } else if large {
                8 * MIB
            } else {
                4 * MIB
            }),
        }
    }

    fn apply(&self, c: &mut Config) {
        c.max_connections = self.connections;
        c.max_connections_per_ip = self.per_ip;
        c.max_pre_auth_connections = self.pre_auth;
        c.relay_buffer_bytes = self.relay;
        c.soft_memory_limit_bytes = self.memory;
    }

    pub fn summary(&self) -> String {
        format!("tuning mode=auto startup-only max-connections={} max-connections-per-ip={} max-pre-auth-connections={} soft-memory-limit-bytes={} relay-buffer-bytes={} udp-buffer-bytes={} quic-window-bytes={}",
            self.connections,self.per_ip,self.pre_auth,self.memory,self.relay,self.udp,self.quic)
    }
}

fn resolve<'a>(
    state: &'a OnceLock<Option<Profile>>,
    c: &mut Config,
    detect: impl FnOnce() -> (usize, usize),
) -> io::Result<Option<&'a Profile>> {
    if let Some(s) = c.tuning {
        if s.udp_buffer_bytes
            .is_some_and(|n| !(65536..=16 * MIB).contains(&n))
            || s.quic_window_bytes
                .is_some_and(|n| !(MIB..=16 * MIB).contains(&n))
            || c.tuning_overrides
                .soft_memory_limit_bytes
                .is_some_and(|n| n != 0 && n < 4 * MIB)
        {
            return Err(invalid("startup tuning parameter out of range"));
        }
    }
    let profile = state.get_or_init(|| {
        c.tuning.map(|settings| {
            let (cpus, free) = detect();
            Profile::size(settings, c.tuning_overrides, cpus, free)
        })
    });
    if profile.as_ref().map(|p| (p.settings, p.overrides))
        != c.tuning.map(|s| (s, c.tuning_overrides))
    {
        return Err(invalid("changing startup tuning requires a restart"));
    }
    if let Some(p) = profile {
        p.apply(c);
    }
    Ok(profile.as_ref())
}

pub fn configure(c: &mut Config) -> io::Result<()> {
    resolve(&PROFILE, c, || {
        (
            std::thread::available_parallelism().map_or(1, usize::from),
            *INITIAL,
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auto() -> Config {
        Config {
            tuning: Some(Settings {
                mode: Mode::Auto,
                udp_buffer_bytes: None,
                quic_window_bytes: None,
            }),
            ..Config::default()
        }
    }

    #[test]
    fn sizes_are_bounded_by_cpu_and_available_memory() {
        let s = auto().tuning.unwrap();
        for (cpus, free, max, buf, udp, quic) in [
            (1, 128, 256, 4096, 2, 2),
            (1, 768, 1024, 8192, 4, 4),
            (2, 2048, 2048, 16384, 4, 8),
            (1, 4096, 1024, 16384, 4, 8),
        ] {
            let p = Profile::size(s, Overrides::default(), cpus, free * MIB);
            assert_eq!(
                (p.connections, p.relay, p.udp, p.quic),
                (max, buf, udp * MIB, quic * MIB)
            );
            assert!(p.memory <= 256 * MIB);
        }
    }

    #[test]
    fn reload_reuses_profile_and_rejects_changes() {
        let state = OnceLock::new();
        let mut c = auto();
        let p = *resolve(&state, &mut c, || (2, 2048 * MIB))
            .unwrap()
            .unwrap();
        let mut next = auto();
        next.idle_timeout_seconds = 15;
        assert_eq!(
            *resolve(&state, &mut next, || panic!("resampled"))
                .unwrap()
                .unwrap(),
            p
        );
        assert_eq!(next.max_connections, 2048);
        assert_eq!(next.idle_timeout_seconds, 15);
        next.tuning_overrides.max_connections = Some(100);
        assert!(resolve(&state, &mut next, || panic!()).is_err());
        assert!(resolve(&state, &mut Config::default(), || panic!()).is_err());
        assert_eq!(state.get(), Some(&Some(p)));
    }

    #[test]
    fn legacy_skips_detection_and_invalid_sizes_are_rejected() {
        let state = OnceLock::new();
        assert!(resolve(&state, &mut Config::default(), || panic!())
            .unwrap()
            .is_none());
        assert!(resolve(&state, &mut auto(), || panic!()).is_err());
        let mut c = auto();
        c.tuning.as_mut().unwrap().quic_window_bytes = Some(0);
        assert!(resolve(&OnceLock::new(), &mut c, || panic!()).is_err());
        let mut tiny_mem = auto();
        tiny_mem.tuning_overrides.soft_memory_limit_bytes = Some(1024);
        assert!(resolve(&OnceLock::new(), &mut tiny_mem, || panic!()).is_err());
        let mut min_mem = auto();
        min_mem.tuning_overrides.soft_memory_limit_bytes = Some(4 * MIB);
        assert!(resolve(&OnceLock::new(), &mut min_mem, || (1, 128 * MIB)).is_ok());
        assert!(serde_yaml_ng::from_str::<Config>("tuning: { mode: dynamic }").is_err());
        assert!(serde_yaml_ng::from_str::<Config>("tuning: { mode: auto, interval: 2 }").is_err());
    }
}
