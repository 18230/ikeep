use super::{bad, diagnostic, net_error, push_int, trace, MAX_ADDRESS};
use crate::stats::{inc, HY, UDP_SESSION_QUEUE};
use crate::{
    config::{Config, Rule},
    inbound::{authority, Target},
    outbound::UdpRouteCache,
    ss2022::udp::{canonical, make_egress},
};
use bytes::{Buf, Bytes};
use quinn::Connection;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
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
    if count == 0 || usize::from(count) > MAX_FRAGMENTS || part >= count {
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
    budget: OwnedSemaphorePermit,
}
type Fragments = HashMap<(u32, u16), Pending>;
struct Datagram {
    target: Target,
    data: Bytes,
    _budget: OwnedSemaphorePermit,
}
fn reassemble(pending: &mut Fragments, packet: Fragment) -> Option<Datagram> {
    let target = authority(std::str::from_utf8(&packet.destination).ok()?).ok()?;
    if packet.payload.len() > MAX_DATAGRAM {
        return None;
    }
    let reserve = |n| {
        crate::tuning::reserve(n).or_else(|| {
            inc(&HY.capacity);
            None
        })
    };
    if packet.count == 1 {
        return Some(Datagram {
            _budget: reserve(packet.payload.len() + packet.destination.len() + 9)?,
            target,
            data: packet.payload,
        });
    }
    let key = (packet.id, packet.seq);
    let now = Instant::now();
    if pending.get(&key).is_some_and(|p| p.expiry <= now) {
        pending.remove(&key);
    }
    if pending.len() >= MAX_PENDING && !pending.contains_key(&key) {
        return None;
    }
    let p = match pending.entry(key) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let count = usize::from(packet.count);
            let budget = reserve(count * std::mem::size_of::<Option<Bytes>>())?;
            e.insert(Pending {
                budget,
                destination: packet.destination.clone(),
                parts: vec![None; count],
                bytes: 0,
                count: 0,
                expiry: now + FRAGMENT_TTL,
            })
        }
    };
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
    let Some(credit) = reserve(packet.payload.len() + packet.destination.len() + 9) else {
        pending.remove(&key);
        return None;
    };
    p.budget.merge(credit);
    p.count += 1;
    *place = Some(packet.payload);
    if p.count != p.parts.len() {
        return None;
    }
    let p = pending.remove(&key)?;
    // Both the fragments and the contiguous datagram exist while joining.
    // Only the latter remains charged until delivery or queue cancellation.
    let budget = reserve(p.bytes + packet.destination.len())?;
    let mut body = Vec::with_capacity(p.bytes);
    for part in p.parts.into_iter().flatten() {
        body.extend_from_slice(&part);
    }
    Some(Datagram {
        target,
        data: Bytes::from(body),
        _budget: budget,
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
        let from = part * maximum;
        let to = (from + maximum).min(payload.len());
        let mut wire = Vec::with_capacity(head.len() + to - from);
        wire.extend_from_slice(&head);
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
    ending: crate::endings::UdpSession,
    input: mpsc::Sender<Datagram>,
    activity: Arc<Activity>,
    abort: tokio::task::AbortHandle,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

// Both directions refresh the idle deadline without a timer task per session.
struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}
impl Activity {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }
    fn touch(&self) {
        self.last_ms
            .fetch_max(self.start.elapsed().as_millis() as u64, Relaxed);
    }
    fn idle(&self, timeout: Duration) -> bool {
        self.start
            .elapsed()
            .saturating_sub(Duration::from_millis(self.last_ms.load(Relaxed)))
            >= timeout
    }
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
    activity: Arc<Activity>,
    _permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let _sess_guard = crate::stats::CounterGuard::enter(&crate::stats::TABLE_UDP_SESSIONS);
    let (egress, dual) = make_egress()?;
    let mut peers: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut route_cache = UdpRouteCache::new(env.dial);
    let mut seq = 0u16;
    loop {
        tokio::select! {
            p=queue.recv()=>{
                let Some(p)=p else {break;};
                let Some(destinations)=route_cache.resolve(&p.target,&p.data,&env.conf,&env.rules,&env.tag,env.account.name()).await else{inc(&HY.route);continue;};
                let mut sent=false;
                for &address in destinations.iter(){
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
                let Some(expiry)=peers.get_mut(&source) else {return;};
                let now=Instant::now();
                if data.len() <= MAX_DATAGRAM && *expiry > now {
                    *expiry=now+env.idle;
                    activity.touch();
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
    idle: Duration,
) -> io::Result<()> {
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
                    let (input,queue)=mpsc::channel(UDP_SESSION_QUEUE);
                    let activity=Arc::new(Activity::new());
                    let abort=workers.spawn(actor(id,queue,env.clone(),activity.clone(),permit));
                    sessions.insert(id,Session{ending:crate::endings::UdpSession::new(&HY.udp_session),input,activity,abort});
                }
                if let Some(s)=sessions.get_mut(&id){
                    if HY.enqueue(&s.input,p){s.activity.touch();}
                }
            }
            _=tick.tick()=>{
                sessions.retain(|_,s|s.ending.retain(s.activity.idle(idle),s.input.is_closed()));
                if sessions.is_empty() && sessions.capacity() > 64 {
                    sessions.shrink_to_fit();
                }
                fragments.retain(|_,p|p.expiry>Instant::now());
            }
            done=workers.join_next(), if !workers.is_empty()=>match done {
                Some(Ok(Ok(())))=>(),
                Some(Err(e)) if e.is_cancelled()=>(),
                _=>inc(&HY.errors),
            }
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
    fn largest_udp_packet_and_one_over() {
        let _guard = crate::tuning::TEST_MEM_LOCK.blocking_lock();
        let mut pending = Fragments::default();
        for size in [MAX_DATAGRAM, MAX_DATAGRAM + 1] {
            let mut first = fragment(0, 2, b"");
            first.payload = Bytes::from(vec![42; size - 1]);
            assert!(reassemble(&mut pending, first).is_none());
            let packet = reassemble(&mut pending, fragment(1, 2, b"x"));
            assert!(pending.is_empty());
            if size == MAX_DATAGRAM {
                let packet = packet.unwrap();
                assert_eq!(packet.data.len(), size);
                assert_eq!(packet.data[size - 1], b'x');
                assert!(packet._budget.num_permits() >= size);
            } else {
                assert!(packet.is_none());
            }
        }
    }
    #[test]
    fn reorders_and_deduplicates() {
        let _guard = crate::tuning::TEST_MEM_LOCK.blocking_lock();
        let mut pending = Fragments::default();
        assert!(reassemble(&mut pending, fragment(1, 2, b"world")).is_none());
        assert!(reassemble(&mut pending, fragment(1, 2, b"world")).is_none());
        let d = reassemble(&mut pending, fragment(0, 2, b"hello ")).unwrap();
        assert_eq!(&d.data[..], b"hello world");
        assert!(pending.is_empty());
    }
}
