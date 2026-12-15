//! Linux zero-copy TCP relay via `pipe2` + `splice(2)`.

#[cfg(target_os = "linux")]
mod linux {
    use crate::api::RawTraffic;
    use std::{
        io,
        net::Shutdown,
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        sync::atomic::{AtomicU64, Ordering::Relaxed},
        time::{Duration, Instant},
    };
    use tokio::{io::Interest, net::TcpStream, time::sleep};

    const O_NONBLOCK: std::ffi::c_int = 0o4000;
    const O_CLOEXEC: std::ffi::c_int = 0o2000000;
    const SPLICE_F_MOVE: std::ffi::c_uint = 1;
    const SPLICE_F_NONBLOCK: std::ffi::c_uint = 2;
    const F_SETPIPE_SZ: std::ffi::c_int = 1031;
    const CHUNK: usize = 65_536;
    const PIPE_CAP: std::ffi::c_int = 65_536;

    extern "C" {
        fn pipe2(fds: *mut std::ffi::c_int, flags: std::ffi::c_int) -> std::ffi::c_int;
        fn splice(
            fd_in: std::ffi::c_int,
            off_in: *mut u64,
            fd_out: std::ffi::c_int,
            off_out: *mut u64,
            len: usize,
            flags: std::ffi::c_uint,
        ) -> isize;
        fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
    }

    pub struct Pipe {
        _slot: tokio::sync::OwnedSemaphorePermit,
        r: OwnedFd,
        w: OwnedFd,
    }

    impl Pipe {
        pub fn new() -> io::Result<Self> {
            let slot = crate::tuning::pipe_slot().ok_or(io::ErrorKind::WouldBlock)?;
            let mut fds = [-1i32; 2];
            if unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let _ = unsafe { fcntl(w.as_raw_fd(), F_SETPIPE_SZ, PIPE_CAP) };
            Ok(Self { r, w, _slot: slot })
        }
    }

    #[inline]
    fn splice_once(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        let n = unsafe {
            splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                SPLICE_F_MOVE | SPLICE_F_NONBLOCK,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    pub async fn one_way_with_pipe(
        pipe: Pipe,
        source: crate::endings::Side,
        src: &TcpStream,
        dst: &TcpStream,
        mut on_bytes: impl FnMut(usize) -> io::Result<()>,
    ) -> io::Result<()> {
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let pipe_r = pipe.r.as_raw_fd();
        let pipe_w = pipe.w.as_raw_fd();
        let mut pending = 0usize;
        let mut eof = false;

        loop {
            while !eof && pending < CHUNK {
                src.readable().await.map_err(|e| source.tag(e))?;
                match src.try_io(Interest::READABLE, || splice_once(src_fd, pipe_w, CHUNK)) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        pending += n;
                        on_bytes(n)?;
                        if n < CHUNK {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(source.tag(e)),
                }
            }

            while pending > 0 {
                dst.writable().await.map_err(|e| source.opposite().tag(e))?;
                match dst.try_io(Interest::WRITABLE, || splice_once(pipe_r, dst_fd, pending)) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(n) => {
                        pending -= n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(source.opposite().tag(e)),
                }
            }

            if eof {
                return Ok(());
            }
        }
    }

    /// Returns `Ok(true)` if handled via splice, `Ok(false)` if kernel pipes could not be
    /// allocated (before touching either socket so caller can fall back safely).
    pub async fn try_bidirectional(
        a: &TcpStream,
        b: &TcpStream,
        traffic: &RawTraffic,
        idle_limit: Duration,
    ) -> io::Result<bool> {
        let (Ok(p1), Ok(p2)) = (Pipe::new(), Pipe::new()) else {
            crate::stats::inc(&crate::stats::SPLICE_FALLBACKS);
            return Ok(false);
        };
        crate::stats::inc(&crate::stats::SPLICE_HITS);
        let start = Instant::now();
        let last = AtomicU64::new(0);
        let touch = || {
            last.fetch_max(start.elapsed().as_millis() as u64, Relaxed);
        };
        let a_to_b = async {
            one_way_with_pipe(p1, crate::endings::Side::Client, a, b, |n| {
                touch();
                traffic.check()?;
                traffic.record(true, n);
                Ok(())
            })
            .await?;
            let _ = socket2::SockRef::from(b).shutdown(Shutdown::Write);
            Ok::<_, io::Error>(())
        };
        let b_to_a = async {
            one_way_with_pipe(p2, crate::endings::Side::Upstream, b, a, |n| {
                touch();
                traffic.check()?;
                traffic.record(false, n);
                Ok(())
            })
            .await?;
            let _ = socket2::SockRef::from(a).shutdown(Shutdown::Write);
            Ok::<_, io::Error>(())
        };
        let expiry = async {
            loop {
                let idle = Duration::from_millis(
                    (start.elapsed().as_millis() as u64).saturating_sub(last.load(Relaxed)),
                );
                if idle >= idle_limit {
                    break;
                }
                sleep(idle_limit - idle).await;
            }
        };
        tokio::select! {
            biased;
            _=traffic.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            r = async { tokio::try_join!(a_to_b, b_to_a) } => r.map(|_| true),
            _ = expiry => Err(crate::stats::idle_expiry()),
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{one_way_with_pipe, try_bidirectional, Pipe};
