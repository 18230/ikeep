use super::{bad, destination, net_error, DISSOCIATE, HEARTBEAT, PACKET, VERSION};
use crate::stats::{inc, TUIC};
use crate::{
    config::{Config, NetKind, RouteContext, Rule},
    inbound::Target,
    outbound::permitted_for,
    ss2022::udp::{canonical, make_egress},
};
use bytes::{Buf, Bytes};
use quinn::Connection;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{interval, timeout, Instant},
};

const MAX_BODY: usize = 65507;
const MAX_FRAGMENTS: usize = 64;
const MAX_ASSEMBLIES: usize = 64;
const MAX_SESSIONS: usize = 64;
const FRAGMENT_TTL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    Stream,
}
struct Fragment {
    association: u16,
    seq: u16,
    count: u8,
    part: u8,
    target: Option<Target>,
    data: Bytes,
}
enum Message {
    Packet(Fragment, Mode),
    Close(u16),
    Heartbeat,
}
async fn parse(mut input: Bytes, mode: Mode) -> io::Result<Message> {
    if input.len() < 2 || input.get_u8() != VERSION {
        return Err(bad("unsupported TUIC version"));
    }
    match input.get_u8() {
        HEARTBEAT if mode == Mode::Native && input.is_empty() => Ok(Message::Heartbeat),
        DISSOCIATE if mode == Mode::Stream && input.len() == 2 => {
            Ok(Message::Close(input.get_u16()))
        }
        PACKET => {
            if input.len() < 9 {
                return Err(bad("short TUIC datagram"));
            }
            let association = input.get_u16();
            let seq = input.get_u16();
            let count = input.get_u8();
            let part = input.get_u8();
            let size = usize::from(input.get_u16());
            if count == 0 || usize::from(count) > MAX_FRAGMENTS || part >= count || size > MAX_BODY
            {
                return Err(bad("invalid TUIC datagram length"));
            }
            let mut cursor = &input[..];
            let target = destination(&mut cursor).await?;
            let consumed = input.len() - cursor.len();
            if cursor.len() != size || target.is_some() != (part == 0) {
                return Err(bad("TUIC datagram address or size mismatch"));
            }
            input.advance(consumed);
            Ok(Message::Packet(
                Fragment {
                    association,
                    seq,
                    count,
                    part,
                    target,
                    data: input,
                },
                mode,
            ))
        }
        _ => Err(bad("unexpected TUIC command")),
    }
}
struct Payload {
    target: Target,
    data: Bytes,
}
struct Pending {
    parts: Vec<Option<Bytes>>,
    target: Option<Target>,
    count: usize,
    bytes: usize,
    until: Instant,
    mode: Mode,
}
type Fragments = HashMap<(u16, u16), Pending>;
fn collect(state: &mut Fragments, packet: Fragment, mode: Mode) -> Option<Payload> {
    if packet.count == 1 {
        return Some(Payload {
            target: packet.target?,
            data: packet.data,
        });
    }
    let key = (packet.association, packet.seq);
    if state.len() >= MAX_ASSEMBLIES && !state.contains_key(&key) {
        return None;
    }
    let new = || Pending {
        parts: vec![None; usize::from(packet.count)],
        target: None,
        count: 0,
        bytes: 0,
        until: Instant::now() + FRAGMENT_TTL,
        mode,
    };
    let p = state.entry(key).or_insert_with(new);
    if p.until <= Instant::now() {
        *p = new();
    }
    if p.mode != mode || p.parts.len() != usize::from(packet.count) {
        state.remove(&key);
        return None;
    }
    let part = &mut p.parts[usize::from(packet.part)];
    if part.is_some() {
        return None;
    }
    p.bytes += packet.data.len();
    if p.bytes > MAX_BODY {
        state.remove(&key);
        return None;
    }
    *part = Some(packet.data);
    p.count += 1;
    if packet.part == 0 {
        p.target = packet.target;
    }
    if p.count != p.parts.len() {
        return None;
    }
    let p = state.remove(&key)?;
    let mut body = Vec::with_capacity(p.bytes);
    for part in p.parts.into_iter().flatten() {
        body.extend_from_slice(&part);
    }
    Some(Payload {
        target: p.target?,
        data: Bytes::from(body),
    })
}
fn encode_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(2);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}
struct Response<'a> {
    association: u16,
    seq: u16,
    source: SocketAddr,
    data: &'a [u8],
}
async fn emit(conn: &Connection, mode: Mode, response: Response<'_>) -> io::Result<()> {
    let addr = encode_addr(response.source);
    let width = match mode {
        Mode::Stream => MAX_BODY,
        Mode::Native => conn
            .max_datagram_size()
            .and_then(|max| max.checked_sub(10 + addr.len()))
            .filter(|x| *x > 0)
            .ok_or_else(|| bad("TUIC QUIC datagrams unavailable"))?,
    };
    let n = response.data.len().div_ceil(width).max(1);
    if n > MAX_FRAGMENTS {
        return Err(bad("too many TUIC fragments"));
    }
    for part in 0..n {
        let off = part * width;
        let frag = &response.data[off..(off + width).min(response.data.len())];
        let mut wire = Vec::with_capacity(10 + addr.len() + frag.len());
        wire.extend_from_slice(&[VERSION, PACKET]);
        wire.extend_from_slice(&response.association.to_be_bytes());
        wire.extend_from_slice(&response.seq.to_be_bytes());
        wire.extend_from_slice(&[n as u8, part as u8]);
        wire.extend_from_slice(&(frag.len() as u16).to_be_bytes());
        if part == 0 {
            wire.extend_from_slice(&addr);
        } else {
            wire.push(255);
        }
        wire.extend_from_slice(frag);
        match mode {
            Mode::Native => conn.send_datagram(Bytes::from(wire)).map_err(net_error)?,
            Mode::Stream => {
                let mut send = conn.open_uni().await.map_err(net_error)?;
                send.write_all(&wire).await.map_err(net_error)?;
                send.finish().map_err(net_error)?;
            }
        }
    }
    Ok(())
}
// Stop pending DNS and socket work too, even if the queue is not drained.
impl Drop for Session {
    fn drop(&mut self) {
        self.abort.abort();
    }
}
struct Session {
    abort: tokio::task::AbortHandle,
    input: mpsc::Sender<Payload>,
    active: Instant,
    mode: Mode,
}
struct Environment {
    account: crate::users::Account,
    conn: Connection,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    tag: String,
    dial: Duration,
    idle: Duration,
    full_cone: bool,
}
async fn actor(
    id: u16,
    mode: Mode,
    mut requests: mpsc::Receiver<Payload>,
    env: Arc<Environment>,
    _permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let _sess_guard = crate::stats::CounterGuard::enter(&crate::stats::TABLE_UDP_SESSIONS);
    let (socket, dual) = make_egress()?;
    let mut authorized: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut last_outbound = None::<Instant>;
    let mut seq = 0u16;
    let mut batch: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    loop {
        tokio::select! {
            req=requests.recv()=>{
                let Some(req)=req else{break;};
                let sniffed = if env.conf.sniff {
                    crate::sniff::sniff_udp(req.target.port, &req.data)
                } else {
                    crate::sniff::Sniffed::default()
                };
                let ctx = RouteContext {
                    port: req.target.port,
                    network: Some(NetKind::Udp),
                    inbound: Some(&env.tag),
                    user: Some(env.account.name()),
                    protocol: sniffed.protocol,
                };
                let Ok(Ok(addrs))=timeout(env.dial,permitted_for(&req.target,&env.conf,&env.rules,&ctx)).await else{inc(&TUIC.route);continue;};
                let mut sent=false;
                for ip in addrs {
                    let peer=canonical(ip);
                    if !dual&&peer.is_ipv6(){continue;}
                    if authorized.len()>=64&&!authorized.contains_key(&peer){
                        authorized.retain(|_,until|*until>Instant::now());
                        if authorized.len()>=64{continue;}
                    }
                    let to=match peer{
                        SocketAddr::V4(ip) if dual=>SocketAddr::from((ip.ip().to_ipv6_mapped(),ip.port())),
                        _=>peer,
                    };
                    if matches!(timeout(env.dial,socket.send_to(&req.data,to)).await,Ok(Ok(n)) if n==req.data.len()){
                        let until = Instant::now() + env.idle;
                        env.account.upload(req.data.len());
                        authorized.insert(peer, until);
                        last_outbound = Some(until);
                        sent=true;break;
                    }
                }
                if !sent{inc(&TUIC.send);}
            }
            packet=crate::tuning::wait_and_recv_udp(&socket, |data, src| {
                let src = canonical(src);
                let now = Instant::now();
                let allowed = authorized.get(&src).is_some_and(|until| *until > now)
                    || (env.full_cone && last_outbound.is_some_and(|until| until > now));
                if data.len() <= MAX_BODY && allowed {
                    batch.push((src, data.to_vec()));
                }
            })=>{
                packet?;
                for (src, payload) in batch.drain(..) {
                    env.account.download(payload.len());
                    let response = Response {
                        association: id,
                        seq,
                        source: src,
                        data: &payload,
                    };
                    if !matches!(timeout(env.dial, emit(&env.conn, mode, response)).await, Ok(Ok(()))) {
                        inc(&TUIC.send);
                    }
                    seq = seq.wrapping_add(1);
                }
            }
        }
    }
    Ok(())
}
async fn stream_message(
    mut stream: quinn::RecvStream,
    prefix: Option<[u8; 2]>,
    dial: Duration,
) -> Option<Message> {
    let limit = MAX_BODY + 512;
    let body = timeout(
        dial,
        stream.read_to_end(limit - if prefix.is_some() { 2 } else { 0 }),
    )
    .await
    .ok()?
    .ok()?;
    let bytes = match prefix {
        Some(header) => [header.as_slice(), body.as_slice()].concat(),
        None => body,
    };
    parse(Bytes::from(bytes), Mode::Stream).await.ok()
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    conn: Connection,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    quota: Arc<Semaphore>,
    deferred: super::Deferred,
    account: crate::users::Account,
    idle_seconds: u64,
    full_cone: bool,
    tag: String,
) -> io::Result<()> {
    let idle = Duration::from_secs(idle_seconds);
    let dial = Duration::from_secs(conf.connect_timeout_seconds);
    let env = Arc::new(Environment {
        account,
        conn,
        conf,
        rules,
        tag,
        dial,
        idle,
        full_cone,
    });
    let mut packets = JoinSet::<Option<Message>>::new();
    for (prefix, stream) in deferred {
        packets.spawn(stream_message(stream, Some(prefix), dial));
    }
    let mut actors = JoinSet::new();
    let mut cleanup = interval(Duration::from_secs(1));
    let mut sessions = HashMap::<u16, Session>::new();
    let mut fragments = Fragments::new();
    loop {
        let event = tokio::select! {
            datagram=env.conn.read_datagram()=>parse(datagram.map_err(net_error)?,Mode::Native).await.ok(),
            uni=env.conn.accept_uni()=>{
                let mut uni=uni.map_err(net_error)?;
                if packets.len()<64{
                    packets.spawn(stream_message(uni,None,dial));
                }else{inc(&TUIC.capacity);let _=uni.stop(1u32.into());}
                None
            }
            event=packets.join_next(),if !packets.is_empty()=>event.and_then(Result::ok).flatten(),
            done=actors.join_next(),if !actors.is_empty()=>{
                match done {
                    Some(Ok(Ok(()))) => (),
                    Some(Err(e)) if e.is_cancelled() => (),
                    _=>inc(&TUIC.errors),
                }
                None
            },
            _=cleanup.tick()=>{
                sessions.retain(|_,s|s.active.elapsed()<idle&&!s.input.is_closed());
                if sessions.is_empty() && sessions.capacity() > 64 {
                    sessions.shrink_to_fit();
                }
                fragments.retain(|_,p|p.until>Instant::now());
                None
            }
        };
        match event {
            Some(Message::Close(id)) => {
                sessions.remove(&id);
                fragments.retain(|(assoc, _), _| *assoc != id);
            }
            Some(Message::Packet(packet, mode)) => {
                let id = packet.association;
                let Some(payload) = collect(&mut fragments, packet, mode) else {
                    continue;
                };
                if !sessions.contains_key(&id) {
                    if sessions.len() >= MAX_SESSIONS {
                        inc(&TUIC.capacity);
                        continue;
                    }
                    let Ok(permit) = quota.clone().try_acquire_owned() else {
                        inc(&TUIC.capacity);
                        continue;
                    };
                    let (input, rx) = mpsc::channel(8);
                    let abort = actors.spawn(actor(id, mode, rx, env.clone(), permit));
                    sessions.insert(
                        id,
                        Session {
                            abort,
                            input,
                            active: Instant::now(),
                            mode,
                        },
                    );
                }
                if let Some(session) = sessions.get_mut(&id) {
                    if session.mode == mode && TUIC.enqueue(&session.input, payload) {
                        session.active = Instant::now();
                    }
                }
            }
            _ => {}
        }
    }
}
#[cfg(test)]
pub(crate) async fn fuzz_parse(data: &[u8]) {
    let b = Bytes::copy_from_slice(data);
    let _ = parse(b.clone(), Mode::Native).await;
    let _ = parse(b, Mode::Stream).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn accepts_out_of_order_with_address_on_first_only() {
        let mut state = Fragments::new();
        let second = Bytes::from_static(b"\x05\x02\0\x0c\0\x01\x02\x01\0\x03\xffend");
        let first =
            Bytes::from_static(b"\x05\x02\0\x0c\0\x01\x02\0\0\x05\x01\x7f\0\0\x01\0\x35hello");
        let Message::Packet(f, _) = parse(second, Mode::Native).await.unwrap() else {
            panic!()
        };
        assert!(collect(&mut state, f, Mode::Native).is_none());
        let Message::Packet(f, _) = parse(first, Mode::Native).await.unwrap() else {
            panic!()
        };
        let p = collect(&mut state, f, Mode::Native).unwrap();
        assert_eq!(
            (p.target.host.as_str(), p.target.port, &p.data[..]),
            ("127.0.0.1", 53, b"helloend".as_slice())
        );
    }

    #[tokio::test]
    async fn dissociate_cancels_busy_worker_and_returns_permit() {
        let quota = Arc::new(Semaphore::new(1));
        for _ in 0..100 {
            let permit = quota.clone().try_acquire_owned().unwrap();
            let (input, rx) = mpsc::channel(8);
            let task = tokio::spawn(async move {
                let _guard = (permit, rx);
                std::future::pending::<()>().await;
            });
            let session = Session {
                input,
                abort: task.abort_handle(),
                active: Instant::now(),
                mode: Mode::Native,
            };
            tokio::task::yield_now().await;
            drop(session);
            assert!(timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled());
            assert_eq!(quota.available_permits(), 1);
        }
    }
}
