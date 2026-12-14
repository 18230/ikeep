use super::{bad, diagnostic, net_error, push_int, trace, MAX_ADDRESS};
use crate::stats::{inc, HY};
use crate::{
    config::{Config, NetKind, RouteContext, Rule},
    inbound::{authority, Target},
    outbound::permitted_for,
    ss2022::udp::{canonical, make_egress},
};
use bytes::{Buf, Bytes};
use quinn::Connection;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{interval, timeout, Instant},
};

const MAX_DATAGRAM: usize = 65507;
const MAX_PENDING: usize = 64;
const MAX_FRAGMENTS: usize = 64;
const MAX_SESSIONS: usize = 64;
const FRAGMENT_TTL: Duration = Duration::from_secs(2);

fn int_from(data: &mut Bytes) -> io::Result<usize> {
    if data.is_empty() {
        return Err(bad("missing QUIC integer"));
    }
    let first = data.get_u8();
    let count = 1usize << (first >> 6);
    if data.remaining() < count - 1 {
        return Err(bad("short QUIC integer"));
    }
    let mut n = usize::from(first & 63);
    for _ in 1..count {
        n = n
            .checked_mul(256)
            .and_then(|x| x.checked_add(usize::from(data.get_u8())))
            .ok_or_else(|| bad("oversized QUIC integer"))?;
    }
    Ok(n)
}
struct Fragment {
    id: u32,
    seq: u16,
    part: u8,
    count: u8,
    destination: Bytes,
    payload: Bytes,
}
fn parse(mut data: Bytes) -> io::Result<Fragment> {
    if data.len() < 9 {
        return Err(bad("short Hysteria datagram"));
    }
    let id = data.get_u32();
    let seq = data.get_u16();
    let part = data.get_u8();
    let count = data.get_u8();
    if count == 0 || usize::from(count) > MAX_FRAGMENTS || count > 1 && part >= count {
        return Err(bad("bad Hysteria fragment index"));
    }
    let n = int_from(&mut data)?;
    if n == 0 || n > MAX_ADDRESS || data.len() < n {
        return Err(bad("bad Hysteria UDP address length"));
    }
    let destination = data.split_to(n);
    Ok(Fragment {
        id,
        seq,
        part,
        count,
        destination,
        payload: data,
    })
}
struct Pending {
    destination: Bytes,
    parts: Vec<Option<Bytes>>,
    bytes: usize,
    count: usize,
    expiry: Instant,
}
type Fragments = HashMap<(u32, u16), Pending>;
struct Datagram {
    target: Target,
    data: Bytes,
}
fn reassemble(pending: &mut Fragments, packet: Fragment) -> Option<Datagram> {
    let target = authority(std::str::from_utf8(&packet.destination).ok()?).ok()?;
    if packet.count == 1 {
        return (packet.payload.len() <= MAX_DATAGRAM).then_some(Datagram {
            target,
            data: packet.payload,
        });
    }
    let key = (packet.id, packet.seq);
    if pending.len() >= MAX_PENDING && !pending.contains_key(&key) {
        return None;
    }
    let fresh = || Pending {
        destination: packet.destination.clone(),
        parts: vec![None; usize::from(packet.count)],
        bytes: 0,
        count: 0,
        expiry: Instant::now() + FRAGMENT_TTL,
    };
    let p = pending.entry(key).or_insert_with(fresh);
    if p.expiry <= Instant::now() {
        *p = fresh();
    }
    if p.destination != packet.destination || p.parts.len() != usize::from(packet.count) {
        pending.remove(&key);
        return None;
    }
    let place = &mut p.parts[usize::from(packet.part)];
    if place.is_some() {
        return None;
    }
    p.bytes += packet.payload.len();
    if p.bytes > MAX_DATAGRAM {
        pending.remove(&key);
        return None;
    }
    p.count += 1;
    *place = Some(packet.payload);
    if p.count != p.parts.len() {
        return None;
    }
    let p = pending.remove(&key)?;
    let mut body = Vec::with_capacity(p.bytes);
    for part in p.parts.into_iter().flatten() {
        body.extend_from_slice(&part);
    }
    Some(Datagram {
        target,
        data: Bytes::from(body),
    })
}
fn emit(
    conn: &Connection,
    id: u32,
    seq: u16,
    source: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let Some(maximum) = conn.max_datagram_size() else {
        return Err(bad("destination does not accept QUIC datagrams"));
    };
    let address = source.to_string();
    let mut head = Vec::new();
    head.extend_from_slice(&id.to_be_bytes());
    head.extend_from_slice(&seq.to_be_bytes());
    head.extend_from_slice(&[0, 1]);
    push_int(&mut head, address.len())?;
    head.extend_from_slice(address.as_bytes());
    let maximum = maximum
        .checked_sub(head.len())
        .filter(|n| *n > 0)
        .ok_or_else(|| bad("QUIC datagram limit too small"))?;
    let count = payload.len().div_ceil(maximum).max(1);
    if count > MAX_FRAGMENTS {
        return Err(bad("too many Hysteria UDP fragments"));
    }
    for part in 0..count {
        head[6] = part as u8;
        head[7] = count as u8;
        let mut wire = head.clone();
        let from = part * maximum;
        let to = (from + maximum).min(payload.len());
        wire.extend_from_slice(&payload[from..to]);
        if diagnostic() {
            trace(format_args!(
                "UDP emitted fragment {part}/{count}, bytes {}",
                wire.len()
            ));
        }
        conn.send_datagram(Bytes::from(wire)).map_err(net_error)?;
    }
    Ok(())
}
struct Session {
    input: mpsc::Sender<Datagram>,
    last: Instant,
}
struct Environment {
    account: crate::users::Account,
    conn: Connection,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    tag: String,
    dial: Duration,
    idle: Duration,
}
async fn actor(
    id: u32,
    mut queue: mpsc::Receiver<Datagram>,
    env: Arc<Environment>,
    _permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let _sess_guard = crate::stats::CounterGuard::enter(&crate::stats::TABLE_UDP_SESSIONS);
    let (egress, dual) = make_egress()?;
    let mut peers: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut seq = 0u16;
    loop {
        tokio::select! {
            p=queue.recv()=>{
                let Some(p)=p else {break;};
                let sniffed = if env.conf.sniff {
                    crate::sniff::sniff_udp(p.target.port, &p.data)
                } else {
                    crate::sniff::Sniffed::default()
                };
                let ctx = RouteContext {
                    port: p.target.port,
                    network: Some(NetKind::Udp),
                    inbound: Some(&env.tag),
                    user: Some(env.account.name()),
                    protocol: sniffed.protocol,
                };
                let Ok(Ok(destinations))=timeout(env.dial,permitted_for(&p.target,&env.conf,&env.rules,&ctx)).await else{inc(&HY.route);continue;};
                let mut sent=false;
                for address in destinations{
                    let c=canonical(address);
                    if !dual&&c.is_ipv6(){continue;}
                    if peers.len()>=64&&!peers.contains_key(&c){
                        peers.retain(|_,expiry|*expiry>Instant::now());
                        if peers.len()>=64{continue;}
                    }
                    let endpoint=match c{
                        SocketAddr::V4(v) if dual=>SocketAddr::from((v.ip().to_ipv6_mapped(),v.port())),
                        _=>c,
                    };
                    if matches!(timeout(env.dial,egress.send_to(&p.data,endpoint)).await,Ok(Ok(n)) if n==p.data.len()){
                        env.account.upload(p.data.len());peers.insert(c,Instant::now()+env.idle);
                        sent=true;break;
                    }
                }
                if !sent{inc(&HY.send);}
            }
            got=crate::tuning::wait_and_recv_udp(&egress, |data, source| {
                let source = canonical(source);
                if data.len() <= MAX_DATAGRAM && peers.get(&source).is_some_and(|e| *e > Instant::now()) {
                    env.account.download(data.len());
                    if let Err(e) = emit(&env.conn, id, seq, source, data) {
                        inc(&HY.send);
                        trace(format_args!("UDP emit failed: {e}"));
                    }
                    seq = seq.wrapping_add(1);
                }
            })=>{
                got?;
            }
        }
    }
    Ok(())
}
pub async fn run(
    conn: Connection,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    slots: Arc<Semaphore>,
    account: crate::users::Account,
    tag: String,
) -> io::Result<()> {
    let idle = Duration::from_secs(conf.idle_timeout_seconds);
    let env = Arc::new(Environment {
        account,
        conn,
        conf: conf.clone(),
        rules,
        tag,
        dial: Duration::from_secs(conf.connect_timeout_seconds),
        idle,
    });
    let mut sessions: HashMap<u32, Session> = HashMap::new();
    let mut fragments = Fragments::new();
    let mut workers = JoinSet::new();
    let mut tick = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            got=env.conn.read_datagram()=>{
                let Ok(packet)=parse(got.map_err(net_error)?) else{continue;};
                if diagnostic(){
                    trace(format_args!("UDP received fragment {}/{}, bytes {}",packet.part,packet.count,packet.payload.len()));
                }
                let id=packet.id;
                let Some(p)=reassemble(&mut fragments,packet) else {continue;};
                if !sessions.contains_key(&id){
                    if sessions.len()>=MAX_SESSIONS {inc(&HY.capacity);continue;}
                    let Ok(permit)=slots.clone().try_acquire_owned() else{inc(&HY.capacity);continue;};
                    let (input,queue)=mpsc::channel(8);
                    workers.spawn(actor(id,queue,env.clone(),permit));
                    sessions.insert(id,Session{input,last:Instant::now()});
                }
                if let Some(s)=sessions.get_mut(&id){
                    if HY.enqueue(&s.input,p){s.last=Instant::now();}
                }
            }
            _=tick.tick()=>{
                sessions.retain(|_,s|s.last.elapsed()<idle&&!s.input.is_closed());
                if sessions.is_empty() && sessions.capacity() > 64 {
                    sessions.shrink_to_fit();
                }
                fragments.retain(|_,p|p.expiry>Instant::now());
            }
            done=workers.join_next(), if !workers.is_empty()=>{if !matches!(done,Some(Ok(Ok(())))){inc(&HY.errors);}}
        }
    }
}
#[cfg(test)]
pub(crate) fn fuzz_parse(data: &[u8]) {
    if let Ok(frag) = parse(Bytes::copy_from_slice(data)) {
        let mut fragments = Fragments::new();
        let _ = reassemble(&mut fragments, frag);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fragment(part: u8, count: u8, payload: &'static [u8]) -> Fragment {
        Fragment {
            id: 81,
            seq: 41,
            part,
            count,
            destination: Bytes::from_static(b"127.0.0.1:53"),
            payload: Bytes::from_static(payload),
        }
    }
    #[test]
    fn reorders_and_deduplicates() {
        let mut pending = Fragments::default();
        assert!(reassemble(&mut pending, fragment(1, 2, b"world")).is_none());
        assert!(reassemble(&mut pending, fragment(1, 2, b"world")).is_none());
        let d = reassemble(&mut pending, fragment(0, 2, b"hello ")).unwrap();
        assert_eq!(&d.data[..], b"hello world");
        assert!(pending.is_empty());
    }
}
