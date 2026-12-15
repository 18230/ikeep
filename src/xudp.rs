//! VLESS Mux.Cool UDP sessions and v2ray PacketAddr, after VLESS authentication.
use crate::{
    config::{Config, NetKind, RouteContext, Rule},
    endings::Stage,
    inbound::{valid_host, Target},
    outbound::OutboundUdp,
    stats::{inc, REALITY},
    users::Account,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{timeout, Instant},
};

// Longest response prefix: metadata length + session + status/options +
// network + port + IPv6 type/address + payload length.
const PREFIX: usize = 28;
type Reply = (crate::tuning::PooledUdpBuf, usize, SocketAddr);
const MAX_PAYLOAD: usize = 65507;
const MAX_METADATA: usize = 512;
const MAX_SESSIONS: usize = 64;
const MAX_ROUTES: usize = 64;
const MAX_PARKED: usize = 128;
const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEPALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const UDP: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Xudp,
    PacketAddr,
}
impl Encoding {
    pub(crate) fn stage(self) -> Stage {
        match self {
            Self::Xudp => Stage::Xudp,
            Self::PacketAddr => Stage::PacketAddr,
        }
    }
}

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VLESS UDP frame")
}
fn take<const N: usize>(s: &mut &[u8]) -> io::Result<[u8; N]> {
    s.split_off(..N)
        .ok_or_else(bad)?
        .try_into()
        .map_err(|_| bad())
}
fn address(bytes: &mut &[u8], encoding: Encoding) -> io::Result<Target> {
    let port = if encoding == Encoding::Xudp {
        u16::from_be_bytes(take(bytes)?)
    } else {
        0
    };
    let host = match (encoding, take::<1>(bytes)?[0]) {
        (_, 1) => Ipv4Addr::from(take::<4>(bytes)?).to_string(),
        (Encoding::Xudp, 3) | (Encoding::PacketAddr, 2) => {
            Ipv6Addr::from(take::<16>(bytes)?).to_string()
        }
        (Encoding::Xudp, 2) => {
            let n = take::<1>(bytes)?[0] as usize;
            let name =
                std::str::from_utf8(bytes.split_off(..n).ok_or_else(bad)?).map_err(|_| bad())?;
            if !valid_host(name) {
                return Err(bad());
            }
            name.to_owned()
        }
        _ => return Err(bad()),
    };
    let port = if encoding == Encoding::PacketAddr {
        u16::from_be_bytes(take(bytes)?)
    } else {
        port
    };
    if port == 0 {
        return Err(bad());
    }
    Ok(Target { host, port })
}

struct Frame {
    id: u16,
    status: u8,
    options: u8,
    target: Option<Target>,
    global: Option<[u8; 8]>,
    offset: usize,
}
fn metadata(mut b: &[u8]) -> io::Result<Frame> {
    let id = u16::from_be_bytes(take(&mut b)?);
    let [status, options] = take(&mut b)?;
    if !matches!(status, NEW | KEEP | END | KEEPALIVE) || options & !(DATA | ERROR) != 0 {
        return Err(bad());
    }
    let target = if status == NEW || (status == KEEP && !b.is_empty()) {
        if take::<1>(&mut b)?[0] != UDP {
            return Err(bad());
        }
        Some(address(&mut b, Encoding::Xudp)?)
    } else {
        None
    };
    let global = if status == NEW && b.len() == 8 {
        Some(take(&mut b)?).filter(|v| *v != [0; 8])
    } else {
        None
    };
    if !b.is_empty() {
        return Err(bad());
    }
    Ok(Frame {
        id,
        status,
        options,
        target,
        global,
        offset: 0,
    })
}
async fn read_frame(
    r: &mut (impl AsyncRead + Unpin),
    encoding: Encoding,
    data: &mut Vec<u8>,
) -> io::Result<Option<Frame>> {
    let mut size = [0; 2];
    if r.read(&mut size[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut size[1..]).await?;
    let n = u16::from_be_bytes(size) as usize;
    data.clear();
    if encoding == Encoding::PacketAddr {
        data.resize(n, 0);
        r.read_exact(data).await?;
        let mut bytes = data.as_slice();
        let target = address(&mut bytes, encoding)?;
        if bytes.len() > MAX_PAYLOAD {
            return Err(bad());
        }
        return Ok(Some(Frame {
            id: 0,
            status: KEEP,
            options: DATA,
            target: Some(target),
            global: None,
            offset: n - bytes.len(),
        }));
    }
    if !(4..=MAX_METADATA).contains(&n) {
        return Err(bad());
    }
    let mut header = [0; MAX_METADATA];
    r.read_exact(&mut header[..n]).await?;
    let frame = metadata(&header[..n])?;
    if frame.options & DATA != 0 {
        let len = r.read_u16().await? as usize;
        if len > MAX_PAYLOAD {
            return Err(bad());
        }
        data.resize(len, 0);
        r.read_exact(data).await?;
    }
    Ok(Some(frame))
}

fn response_header(out: &mut Vec<u8>, format: Encoding, id: u16, addr: SocketAddr, n: usize) {
    out.clear();
    out.extend_from_slice(&[0, 0]);
    if format == Encoding::Xudp {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[KEEP, DATA, UDP]);
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(if format == Encoding::Xudp { 3 } else { 2 });
            out.extend_from_slice(&ip.octets());
        }
    }
    let len = if format == Encoding::Xudp {
        out.len() - 2
    } else {
        out.len() + n
    };
    out[..2].copy_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(
        &if format == Encoding::Xudp {
            n as u16
        } else {
            addr.port()
        }
        .to_be_bytes(),
    );
}

struct Session {
    default: Target,
    global: Option<[u8; 8]>,
    last: Instant,
}
struct Route {
    id: u16,
    target: Target,
    socket: OutboundUdp,
    last: Instant,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl Route {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<Reply>> {
        // Never pin a 64 KiB receive buffer to an idle session.
        if let OutboundUdp::Direct(s) = &self.socket {
            std::task::ready!(s.poll_recv_ready(cx))?;
        }
        let Some(mut packet) = crate::tuning::acquire_udp_buf() else {
            inc(&REALITY.capacity);
            return Poll::Ready(Err(io::Error::other("UDP buffer budget exhausted")));
        };
        let data = &mut packet[PREFIX..];
        let (n, addr) = match &self.socket {
            OutboundUdp::Direct(s) => {
                let mut buf = ReadBuf::new(data);
                let addr = std::task::ready!(s.poll_recv_from(cx, &mut buf))?;
                (buf.filled().len(), addr)
            }
            OutboundUdp::WireGuard { sock, peer } => {
                let (n, addr) = std::task::ready!(sock.poll_recv_from(cx, data))?;
                if addr != *peer {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                (n, addr)
            }
        };
        Poll::Ready(Ok((packet, n, addr)))
    }
}
fn same(a: &Target, b: &Target) -> bool {
    a.port == b.port && a.host == b.host
}

// A global ID can resume a recently detached UDP socket on this server, never
// across accounts or targets. The cache is scoped to the listener configuration.
struct Parked {
    user: String,
    global: [u8; 8],
    route: Route,
    until: Instant,
}
#[derive(Default)]
pub(crate) struct Associations(Arc<Mutex<Cache>>);
#[derive(Default)]
struct Cache {
    entries: Vec<Parked>,
    cleaning: bool,
}
impl Associations {
    fn resume(&self, user: &str, global: [u8; 8], target: &Target) -> Option<Route> {
        let mut cache = self.0.lock().ok()?;
        let pos = cache.entries.iter().position(|p| {
            p.user == user
                && p.global == global
                && same(&p.route.target, target)
                && p.until > Instant::now()
        })?;
        Some(cache.entries.swap_remove(pos).route)
    }
    fn park(&self, user: &str, global: [u8; 8], route: Route, idle: Duration) {
        let until = route.last + idle.min(Duration::from_secs(60));
        if until <= Instant::now() {
            return;
        }
        let Ok(mut cache) = self.0.lock() else { return };
        cache.entries.retain(|p| {
            !(p.user == user && p.global == global && same(&p.route.target, &route.target))
        });
        if cache.entries.len() >= MAX_PARKED {
            return;
        }
        if !cache.cleaning {
            cache.cleaning = true;
            let weak = Arc::downgrade(&self.0);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let Some(pool) = weak.upgrade() else { return };
                    let Ok(mut state) = pool.lock() else { return };
                    state.entries.retain(|p| p.until > Instant::now());
                    if state.entries.is_empty() {
                        state.cleaning = false;
                        return;
                    }
                }
            });
        }
        cache.entries.push(Parked {
            user: user.to_owned(),
            global,
            route,
            until,
        });
    }
}

struct Relay<'a> {
    sessions: HashMap<u16, Session>,
    routes: Vec<Route>,
    cursor: usize,
    associations: &'a Associations,
    account: &'a Account,
    idle: Duration,
}
impl Drop for Relay<'_> {
    fn drop(&mut self) {
        for route in self.routes.drain(..) {
            if let Some(global) = self.sessions.get(&route.id).and_then(|s| s.global) {
                self.associations
                    .park(self.account.name(), global, route, self.idle);
            }
        }
    }
}
impl Relay<'_> {
    fn close(&mut self, id: u16) {
        self.sessions.remove(&id);
        self.routes.retain(|r| r.id != id);
    }
    fn expire(&mut self) {
        self.sessions.retain(|_, s| s.last.elapsed() < self.idle);
        self.routes.retain(|r| r.last.elapsed() < self.idle);
    }
    async fn recv(&mut self) -> (usize, io::Result<Reply>) {
        std::future::poll_fn(|cx| {
            for j in 0..self.routes.len() {
                let i = (self.cursor + j) % self.routes.len();
                if let Poll::Ready(r) = self.routes[i].poll(cx) {
                    self.cursor = i + 1;
                    return Poll::Ready((i, r));
                }
            }
            Poll::Pending
        })
        .await
    }

    async fn send(
        &mut self,
        mut frame: Frame,
        data: &[u8],
        conf: &Config,
        rules: &[Rule],
        tag: &str,
    ) -> io::Result<()> {
        let id = frame.id;
        if frame.status == KEEPALIVE {
            return Ok(());
        }
        if frame.status == END || frame.options & ERROR != 0 {
            self.close(id);
            return Ok(());
        }
        if frame.status == NEW {
            if self.sessions.contains_key(&id) {
                return Err(bad());
            }
            if self.sessions.len() >= MAX_SESSIONS {
                inc(&REALITY.capacity);
                return Err(bad());
            }
            self.sessions.insert(
                id,
                Session {
                    default: frame.target.take().ok_or_else(bad)?,
                    global: frame.global,
                    last: Instant::now(),
                },
            );
        }
        if frame.options & DATA == 0 {
            return Ok(());
        }
        let session = self.sessions.get(&id);
        let target = frame
            .target
            .as_ref()
            .or_else(|| session.map(|s| &s.default))
            .ok_or_else(bad)?;
        let dial = Duration::from_secs(conf.connect_timeout_seconds);
        let i = if let Some(i) = self
            .routes
            .iter()
            .position(|r| r.id == id && same(&r.target, target))
        {
            i
        } else {
            let restored = session
                .and_then(|s| s.global)
                .and_then(|gid| self.associations.resume(self.account.name(), gid, target));
            let mut route = if let Some(r) = restored {
                r
            } else {
                let Some(permit) = crate::tuning::reserve(4096) else {
                    inc(&REALITY.capacity);
                    return Ok(());
                };
                let ctx = RouteContext {
                    port: target.port,
                    network: Some(NetKind::Udp),
                    inbound: Some(tag),
                    user: Some(self.account.name()),
                    protocol: None,
                };
                let socket = match timeout(
                    dial,
                    crate::vmess::connect_udp_ctx(target, conf, rules, &ctx),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => {
                        inc(&REALITY.route);
                        return Ok(());
                    }
                };
                Route {
                    id,
                    target: target.clone(),
                    socket,
                    last: Instant::now(),
                    _permit: permit,
                }
            };
            route.id = id;
            if self.routes.len() >= MAX_ROUTES {
                let oldest = self
                    .routes
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, r)| r.last)
                    .ok_or_else(bad)?
                    .0;
                self.routes.swap_remove(oldest);
            }
            self.routes.push(route);
            self.routes.len() - 1
        };
        let route = &mut self.routes[i];
        match timeout(dial, REALITY.send_connected_out(&route.socket, data)).await {
            Ok(Ok(())) => {
                route.last = Instant::now();
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.last = route.last;
                }
                self.account.upload(data.len());
            }
            Ok(Err(_)) => {
                self.routes.swap_remove(i);
            }
            Err(_) => inc(&REALITY.send),
        }
        Ok(())
    }
}

impl Associations {
    pub(crate) async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        format: Encoding,
        conf: &Config,
        rules: &[Rule],
        account: &Account,
        tag: &str,
    ) -> io::Result<()> {
        let idle = Duration::from_secs(conf.idle_timeout_seconds);
        let mut relay = Relay {
            sessions: HashMap::new(),
            routes: Vec::new(),
            cursor: 0,
            associations: self,
            account,
            idle,
        };
        let (mut rd, mut wr) = tokio::io::split(stream);
        let mut input = Vec::new();
        let mut header = Vec::with_capacity(32);
        let mut deadline = Instant::now() + idle;
        loop {
            // Keep partially read frames pinned while forwarding asynchronous replies.
            let frame = {
                let next = read_frame(&mut rd, format, &mut input);
                tokio::pin!(next);
                loop {
                    relay.expire();
                    if !account.quota_ok() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    tokio::select! {
                        _=tokio::time::sleep_until(deadline)=>return Err(crate::stats::idle_expiry()),
                        value=&mut next=>break value.map_err(crate::endings::client)?,
                        (i,result)=relay.recv()=>{
                            let Ok((mut output,n,addr))=result else{relay.routes.swap_remove(i);continue};
                            if n>MAX_PAYLOAD{inc(&REALITY.send);continue}
                            let route=&mut relay.routes[i];
                            response_header(&mut header,format,route.id,addr,n);
                            let start=PREFIX-header.len();
                            output[start..PREFIX].copy_from_slice(&header);
                            timeout(idle,async{
                                wr.write_all(&output[start..PREFIX+n]).await?;
                                wr.flush().await
                            }).await?.map_err(crate::endings::client)?;
                            account.download(n);
                            route.last=Instant::now();
                            if let Some(s)=relay.sessions.get_mut(&route.id){s.last=route.last;}
                            deadline=route.last+idle;
                        }
                    }
                }
            };
            let Some(frame) = frame else { return Ok(()) };
            if Instant::now() >= deadline {
                return Err(crate::stats::idle_expiry());
            }
            relay.expire();
            if format == Encoding::Xudp
                && frame.status == KEEP
                && !relay.sessions.contains_key(&frame.id)
            {
                let [hi, lo] = frame.id.to_be_bytes();
                timeout(idle, async {
                    wr.write_all(&[0, 4, hi, lo, END, ERROR]).await?;
                    wr.flush().await
                })
                .await?
                .map_err(crate::endings::client)?;
                continue;
            }
            let offset = frame.offset;
            let active = frame.options & DATA != 0 && matches!(frame.status, NEW | KEEP);
            relay
                .send(frame, &input[offset..], conf, rules, tag)
                .await?;
            if active {
                deadline = Instant::now() + idle;
            }
        }
    }
}

#[cfg(test)]
pub(crate) async fn fuzz_frames(data: &[u8]) {
    let _ = metadata(data);
    for encoding in [Encoding::Xudp, Encoding::PacketAddr] {
        let _ = read_frame(&mut &data[..], encoding, &mut Vec::new()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    fn xframe(
        id: u16,
        status: u8,
        port: Option<u16>,
        global: Option<[u8; 8]>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut b = vec![0, 0];
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&[status, if payload.is_empty() { 0 } else { DATA }]);
        if let Some(p) = port {
            b.push(UDP);
            b.extend_from_slice(&p.to_be_bytes());
            b.extend_from_slice(&[1, 127, 0, 0, 1]);
        }
        if let Some(g) = global {
            b.extend_from_slice(&g)
        }
        b[1] = (b.len() - 2) as u8;
        if !payload.is_empty() {
            b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            b.extend_from_slice(payload);
        }
        b
    }
    #[test]
    fn domain_and_global_id_have_exact_boundaries() {
        let mut h = vec![0, 17, NEW, DATA, UDP, 0, 53, 2, 9];
        h.extend_from_slice(b"localhost");
        h.extend_from_slice(&[9; 8]);
        let frame = metadata(&h).unwrap();
        assert_eq!(frame.target.unwrap().host, "localhost");
        assert_eq!(frame.global, Some([9; 8]));
        h.pop();
        assert!(metadata(&h).is_err());
        h[4] = 1;
        assert!(metadata(&h[..18]).is_err());
        assert!(metadata(&[0, 1, KEEP, 4]).is_err());
        assert!(metadata(&[0, 1, NEW, 0]).is_err());
    }
    #[tokio::test]
    async fn address_families_and_payload_limits() {
        for addr in ["127.0.0.1:1234", "[::1]:443"] {
            let addr: SocketAddr = addr.parse().unwrap();
            for enc in [Encoding::Xudp, Encoding::PacketAddr] {
                let mut wire = Vec::new();
                response_header(&mut wire, enc, 321, addr, MAX_PAYLOAD);
                assert!(wire.len() <= PREFIX);
                wire.resize(wire.len() + MAX_PAYLOAD, 17);
                let mut data = Vec::new();
                let f = read_frame(&mut &wire[..], enc, &mut data)
                    .await
                    .unwrap()
                    .unwrap();
                let t = f.target.unwrap();
                assert_eq!(t.host, addr.ip().to_string());
                assert_eq!(t.port, addr.port());
                assert_eq!(data.len() - f.offset, MAX_PAYLOAD);
                assert!(data[f.offset..].iter().all(|x| *x == 17));
                if enc == Encoding::Xudp {
                    assert_eq!(f.id, 321)
                }
            }
        }
    }
    #[tokio::test]
    async fn rejects_malformed_lengths_and_truncated_payloads() {
        for wire in [
            &[0, 3, 1, 2, 3][..],
            &[2, 1],
            &[0, 4, 0, 1, 2, 1, 255, 255],
            &[0, 4, 0, 1, 2, 1, 0, 2, 4],
            &[0],
        ] {
            assert!(read_frame(&mut &wire[..], Encoding::Xudp, &mut Vec::new())
                .await
                .is_err())
        }
        for wire in [&[0, 0][..], &[0, 1, 3], &[0, 7, 1, 127, 0, 0, 1, 0, 0]] {
            assert!(
                read_frame(&mut &wire[..], Encoding::PacketAddr, &mut Vec::new())
                    .await
                    .is_err()
            )
        }
    }
    #[tokio::test]
    async fn interleaved_frames_keep_partial_header_and_isolate_sessions() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        timeout(Duration::from_secs(4), async {
            let host = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = host.local_addr().unwrap().port();
            let (server, mut client) = tokio::io::duplex(1024);
            let registry = Associations::default();
            let cfg = Config::default();
            let account = Account::test();
            let rules = [
                Rule::parse("IP-CIDR,127.0.0.1/32,DIRECT").unwrap(),
                Rule::parse("MATCH,REJECT").unwrap(),
            ];
            let run = registry.relay(server, Encoding::Xudp, &cfg, &rules, &account, "test");
            let verify = async {
                let first = xframe(12, NEW, Some(port), Some([1; 8]), b"one");
                let other = xframe(19, NEW, Some(port), None, b"two");
                client.write_all(&first).await.unwrap();
                client.write_all(&other[..3]).await.unwrap();
                let mut buf = [0; 16];
                let (n, a) = host.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"one");
                host.send_to(b"reply", a).await.unwrap();
                let mut out = Vec::new();
                let reply = read_frame(&mut client, Encoding::Xudp, &mut out)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(reply.id, 12);
                assert_eq!(out, b"reply");
                client.write_all(&other[3..]).await.unwrap();
                let (_, b) = host.recv_from(&mut buf).await.unwrap();
                assert_ne!(a, b);
                let mut frames = xframe(0, KEEPALIVE, None, None, &[]);
                frames.extend(xframe(19, END, None, None, &[]));
                frames.extend(xframe(19, KEEP, None, None, b"no"));
                frames.extend(xframe(12, KEEP, None, None, b"three"));
                client.write_all(&frames).await.unwrap();
                let end = read_frame(&mut client, Encoding::Xudp, &mut out)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!((end.status, end.options, end.id), (END, ERROR, 19));
                let (n, c) = host.recv_from(&mut buf).await.unwrap();
                assert_eq!(a, c);
                assert_eq!(&buf[..n], b"three");
                client.shutdown().await.unwrap();
                a
            };
            let (result, a) = tokio::join!(run, verify);
            result.unwrap();
            let t = Target {
                host: "127.0.0.1".into(),
                port,
            };
            assert!(registry.resume("other", [1; 8], &t).is_none());
            assert!(registry.resume(account.name(), [2; 8], &t).is_none());
            let route = registry.resume(account.name(), [1; 8], &t).unwrap();
            route.socket.send(b"resume").await.unwrap();
            let (_, d) = host.recv_from(&mut [0; 8]).await.unwrap();
            assert_eq!(d, a);
            assert!(registry.resume(account.name(), [1; 8], &t).is_none());
            assert_eq!(account.snapshot().upload, 11);
            assert_eq!(account.snapshot().download, 5);
            registry.park(account.name(), [1; 8], route, Duration::from_millis(20));
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(registry.resume(account.name(), [1; 8], &t).is_none());
            tokio::time::sleep(Duration::from_millis(1050)).await;
            let cache = registry.0.lock().unwrap();
            assert!(cache.entries.is_empty() && !cache.cleaning);
        })
        .await
        .unwrap()
    }
}
