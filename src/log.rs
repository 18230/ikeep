//! Lightweight structured logging with configurable level and access audit.
use crate::config::LogConfig;
use std::{
    io,
    sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Warn as u8);
static ACCESS: AtomicBool = AtomicBool::new(false);

pub fn parse_level(s: &str) -> io::Result<Level> {
    match s.to_ascii_lowercase().as_str() {
        "off" | "silent" => Ok(Level::Off),
        "error" => Ok(Level::Error),
        "warn" | "warning" => Ok(Level::Warn),
        "info" => Ok(Level::Info),
        "debug" => Ok(Level::Debug),
        "trace" => Ok(Level::Trace),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported log level",
        )),
    }
}

pub fn configure(cfg: Option<&LogConfig>) -> io::Result<()> {
    match cfg {
        Some(c) => {
            let lvl = c
                .level
                .as_deref()
                .map(parse_level)
                .transpose()?
                .unwrap_or(Level::Info);
            LEVEL.store(lvl as u8, Relaxed);
            ACCESS.store(c.access, Relaxed);
        }
        None => {
            LEVEL.store(Level::Warn as u8, Relaxed);
            ACCESS.store(false, Relaxed);
        }
    }
    Ok(())
}

pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Relaxed);
}

pub fn level_name() -> &'static str {
    match LEVEL.load(Relaxed) {
        0 => "silent",
        1 => "error",
        2 => "warn",
        3 => "info",
        4 => "debug",
        _ => "trace",
    }
}

pub fn enabled(lvl: Level) -> bool {
    LEVEL.load(Relaxed) >= lvl as u8
}

pub fn access_enabled() -> bool {
    ACCESS.load(Relaxed) && enabled(Level::Info)
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn info(msg: std::fmt::Arguments<'_>) {
    if enabled(Level::Info) {
        eprintln!("ts={} level=info msg=\"{}\"", epoch_secs(), msg);
    }
}

pub fn warn(msg: std::fmt::Arguments<'_>) {
    if enabled(Level::Warn) {
        eprintln!("ts={} level=warn msg=\"{}\"", epoch_secs(), msg);
    }
}

pub fn access(
    inbound: &str,
    user: Option<&str>,
    network: &str,
    target: &str,
    action: &str,
    outcome: &str,
) {
    if access_enabled() {
        eprintln!(
            "ts={} level=info event=access inbound={} user={} network={} target={} action={} outcome={}",
            epoch_secs(),
            inbound,
            user.unwrap_or("-"),
            network,
            target,
            action,
            outcome
        );
    }
}
