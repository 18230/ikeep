//! SIP022 session-based UDP (AES-GCM & XChaCha20-Poly1305) with optional SIP023 EIH.
use super::{decrypt_identity, invalid, now, Cipher, Method, Server, TAG};
use crate::stats::{inc, SS};
use crate::{
    config::{Config, NetKind, RouteContext, Rule},
    inbound::{read_target, Target},
    outbound::permitted_for,
};
use aes::{
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
    Aes128, Aes256,
};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::AsyncReadExt,
    net::UdpSocket,
    sync::{mpsc, watch},
    time::{interval, timeout, Instant},
};
use zeroize::Zeroizing;

const UDP_MAX: usize = 65507;
const SESSION_TTL: Duration = Duration::from_secs(61);
const QUEUE: usize = 8;
const SESSION_CAP: usize = 256;

enum HeaderKey {
    K128(Box<Aes128>),
    K256(Box<Aes256>),
    None,
}
impl HeaderKey {
    fn new(method: Method, psk: &[u8]) -> io::Result<Self> {
        match method {
            Method::Aes128 => Aes128::new_from_slice(psk).map(Box::new).map(Self::K128),
            Method::Aes256 => Aes256::new_from_slice(psk).map(Box::new).map(Self::K256),
            Method::ChaCha20 => return Ok(Self::None),
        }
        .map_err(|_| invalid("invalid SS2022 UDP setup"))
    }
    fn decrypt(&self, head: &mut [u8; 16]) {
        match self {
            Self::K128(c) => c.decrypt_block(head.into()),
            Self::K256(c) => c.decrypt_block(head.into()),
            Self::None => {}
        }
    }
    fn encrypt(&self, head: &mut [u8; 16]) {
        match self {
            Self::K128(c) => c.encrypt_block(head.into()),
            Self::K256(c) => c.encrypt_block(head.into()),
            Self::None => {}
        }
    }
}

fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        let base = i * 4;
        s[4 + i] = u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
    }
    for i in 0..4 {
        let base = i * 4;
        s[12 + i] = u32::from_le_bytes([
            nonce16[base],
            nonce16[base + 1],
            nonce16[base + 2],
            nonce16[base + 3],
        ]);
    }
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..4 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + i * 4..16 + (i + 1) * 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    out
}

fn xchacha20_poly1305(key: &[u8], nonce24: &[u8; 24]) -> io::Result<(LessSafeKey, Nonce)> {
    let key32: &[u8; 32] = key
        .try_into()
        .map_err(|_| invalid("invalid XChaCha20 key length"))?;
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let subkey = hchacha20(key32, &n16);
    let cipher = UnboundKey::new(&aead::CHACHA20_POLY1305, &*subkey)
        .map(LessSafeKey::new)
        .map_err(|_| invalid("invalid XChaCha20 subkey"))?;
    let mut sub_nonce = [0u8; 12];
    sub_nonce[4..].copy_from_slice(&nonce24[16..24]);
    Ok((cipher, Nonce::assume_unique_for_key(sub_nonce)))
}

#[derive(Default)]
struct Window {
    high: Option<u64>,
    bits: u128,
}
impl Window {
    fn insert(&mut self, n: u64) -> bool {
        let Some(h) = self.high else {
            self.high = Some(n);
            self.bits = 1;
            return true;
        };
        if n > h {
            let offset = n - h;
            self.bits = if offset >= 128 {
                1
            } else {
                self.bits << offset | 1
            };
            self.high = Some(n);
            return true;
        }
        let offset = h - n;
        if offset >= 128 || self.bits & (1u128 << offset) != 0 {
            return false;
        }
        self.bits |= 1u128 << offset;
        true
    }
}

struct Packet {
    target: Target,
    data: Vec<u8>,
}
struct Session {
    latest: Instant,

    queue: mpsc::Sender<Packet>,
    peer: watch::Sender<SocketAddr>,
}

fn nonce(head: &[u8; 16]) -> Nonce {
    let mut bytes = [0; 12];
    bytes.copy_from_slice(&head[4..]);
    Nonce::assume_unique_for_key(bytes)
}

async fn unpack_aes(
    key: &HeaderKey,
    method: Method,
    psk: &[u8],
    has_eih: bool,
    wire: &mut [u8],
) -> io::Result<(u64, u64, Packet)> {
    let eih_off = if has_eih { 16 } else { 0 };
    if !(16 + eih_off + TAG + 11..=UDP_MAX).contains(&wire.len()) {
        return Err(invalid("invalid SS2022 UDP packet length"));
    }
    let mut header = [0; 16];
    header.copy_from_slice(&wire[..16]);
    key.decrypt(&mut header);
    let mut id = [0; 8];
    let mut seq = [0; 8];
    id.copy_from_slice(&header[..8]);
    seq.copy_from_slice(&header[8..]);
    let cipher = Cipher::new(method, psk, &id)?;
    let mut body: &[u8] = cipher
        .key
        .open_in_place(nonce(&header), Aad::empty(), &mut wire[16 + eih_off..])
        .map_err(|_| super::permission())?;
    let kind = body.read_u8().await?;
    let stamp = body.read_u64().await?;
    let padding = body.read_u16().await? as usize;
    if kind != 0 || stamp.abs_diff(now()?) > 30 || padding > body.len() {
        return Err(super::permission());
    }
    body = &body[padding..];
    let atyp = body.read_u8().await?;
    let target = read_target(&mut body, atyp, false).await?;
    Ok((
        u64::from_be_bytes(id),
        u64::from_be_bytes(seq),
        Packet {
            target,
            data: body.to_vec(),
        },
    ))
}

async fn unpack_chacha(
    psk: &[u8],
    has_eih: bool,
    wire: &mut [u8],
) -> io::Result<(u64, u64, Packet)> {
    let eih_off = if has_eih { 16 } else { 0 };
    if !(24 + eih_off + TAG + 27..=UDP_MAX).contains(&wire.len()) {
        return Err(invalid("invalid SS2022 ChaCha20 UDP packet length"));
    }
    let mut nonce24 = [0u8; 24];
    nonce24.copy_from_slice(&wire[..24]);
    let (cipher, n) = xchacha20_poly1305(psk, &nonce24)?;
    let mut body: &[u8] = cipher
        .open_in_place(n, Aad::empty(), &mut wire[24 + eih_off..])
        .map_err(|_| super::permission())?;
    let id = body.read_u64().await?;
    let seq = body.read_u64().await?;
    let kind = body.read_u8().await?;
    let stamp = body.read_u64().await?;
    let padding = body.read_u16().await? as usize;
    if kind != 0 || stamp.abs_diff(now()?) > 30 || padding > body.len() {
        return Err(super::permission());
    }
    body = &body[padding..];
    let atyp = body.read_u8().await?;
    let target = read_target(&mut body, atyp, false).await?;
    Ok((
        id,
        seq,
        Packet {
            target,
            data: body.to_vec(),
        },
    ))
}

struct Reply {
    client: u64,
    id: u64,
    seq: u64,
}

fn pack_aes(
    key: &HeaderKey,
    cipher: &Cipher,
    reply: &Reply,
    source: SocketAddr,
    data: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let addr = source.ip().to_canonical();
    let size = if addr.is_ipv4() { 7 } else { 19 };
    if 16 + TAG + 19 + size + data.len() > UDP_MAX {
        return Err(invalid("SS2022 UDP response too large"));
    }
    let mut header = [0; 16];
    header[..8].copy_from_slice(&reply.id.to_be_bytes());
    header[8..].copy_from_slice(&reply.seq.to_be_bytes());
    out.clear();
    out.extend_from_slice(&header);
    out.push(1);
    out.extend_from_slice(&now()?.to_be_bytes());
    out.extend_from_slice(&reply.client.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    match addr {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(data);
    let tag = cipher
        .key
        .seal_in_place_separate_tag(nonce(&header), Aad::empty(), &mut out[16..])
        .map_err(|_| invalid("SS2022 UDP response encryption failed"))?;
    out.extend_from_slice(tag.as_ref());
    key.encrypt(&mut header);
    out[..16].copy_from_slice(&header);
    Ok(())
}

fn pack_chacha(
    psk: &[u8],
    reply: &Reply,
    source: SocketAddr,
    data: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let addr = source.ip().to_canonical();
    let size = if addr.is_ipv4() { 7 } else { 19 };
    if 24 + TAG + 35 + size + data.len() > UDP_MAX {
        return Err(invalid("SS2022 ChaCha20 UDP response too large"));
    }
    let mut nonce24 = [0u8; 24];
    SystemRandom::new()
        .fill(&mut nonce24)
        .map_err(|_| io::Error::other("SS2022 random generator unavailable"))?;
    let (cipher, n) = xchacha20_poly1305(psk, &nonce24)?;
    out.clear();
    out.extend_from_slice(&nonce24);
    out.extend_from_slice(&reply.id.to_be_bytes());
    out.extend_from_slice(&reply.seq.to_be_bytes());
    out.push(1);
    out.extend_from_slice(&now()?.to_be_bytes());
    out.extend_from_slice(&reply.client.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    match addr {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(data);
    let tag = cipher
        .seal_in_place_separate_tag(n, Aad::empty(), &mut out[24..])
        .map_err(|_| invalid("SS2022 ChaCha20 UDP response encryption failed"))?;
    out.extend_from_slice(tag.as_ref());
    Ok(())
}
pub(crate) fn make_egress() -> io::Result<(UdpSocket, bool)> {
    let socket6 = (|| {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_only_v6(false)?;
        s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        s.set_nonblocking(true)?;
        UdpSocket::from_std(s.into()).and_then(crate::outbound::prepare_udp)
    })();
    match socket6 {
        Ok(s) => Ok((s, true)),
        Err(_) => {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s.into())
                .and_then(crate::outbound::prepare_udp)
                .map(|s| (s, false))
        }
    }
}
pub(crate) fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) if a.ip().to_ipv4_mapped().is_some() => {
            SocketAddr::from((a.ip().to_canonical(), a.port()))
        }
        _ => addr,
    }
}
struct Shared {
    listen: Arc<UdpSocket>,
    key: HeaderKey,
    server: Arc<Server>,
    index: usize,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    dial: Duration,
}
async fn actor(
    shared: Arc<Shared>,
    client_id: u64,
    lease: crate::users::Lease,
    mut packets: mpsc::Receiver<Packet>,
    mut peer: watch::Receiver<SocketAddr>,
) -> io::Result<()> {
    let _sess_guard = crate::stats::CounterGuard::enter(&crate::stats::TABLE_UDP_SESSIONS);
    let (egress, dual) = make_egress()?;
    let rng = SystemRandom::new();
    let mut id = [0; 8];
    loop {
        rng.fill(&mut id)
            .map_err(|_| io::Error::other("SS2022 UDP random generator unavailable"))?;
        if u64::from_be_bytes(id) != client_id {
            break;
        }
    }
    let cipher = if shared.server.method == Method::ChaCha20 {
        None
    } else {
        Some(Cipher::new(
            shared.server.method,
            &shared.server.keys[shared.index].0.psk,
            &id,
        )?)
    };
    let mut reply = Reply {
        client: client_id,
        id: u64::from_be_bytes(id),
        seq: 0,
    };
    let mut allow: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut wire = Vec::new();
    let mut batch: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    loop {
        tokio::select! {
            packet=packets.recv()=>{
                let Some(packet)=packet else{return Ok(());};
                let sniffed = if shared.conf.sniff {
                    crate::sniff::sniff_udp(packet.target.port, &packet.data)
                } else {
                    crate::sniff::Sniffed::default()
                };
                let ctx = RouteContext {
                    port: packet.target.port,
                    network: Some(NetKind::Udp),
                    inbound: Some(&shared.server.tag),
                    user: Some(lease.0.name()),
                    protocol: sniffed.protocol,
                };
                let Ok(Ok(addrs))=timeout(shared.dial,permitted_for(&packet.target,&shared.conf,&shared.rules,&ctx)).await else {inc(&SS.route);continue;};
                let mut sent=false;
                for addr in addrs {
                    let target=canonical(addr);
                    if !dual && target.is_ipv6(){continue;}
                    if allow.len()>=64&&!allow.contains_key(&target){
                        allow.retain(|_,expiry|*expiry>Instant::now());
                        if allow.len()>=64 {continue;}
                    }
                    let dst=if let SocketAddr::V4(v4)=target {
                        if dual{SocketAddr::from((v4.ip().to_ipv6_mapped(),v4.port()))}else{target}
                    } else {target};
                    if matches!(timeout(shared.dial,egress.send_to(&packet.data,dst)).await,Ok(Ok(n)) if n==packet.data.len()) {
                        lease.0.upload(packet.data.len());allow.insert(target,Instant::now()+SESSION_TTL);
                        sent=true;break;
                    }
                }
                if !sent{inc(&SS.send);}
            }
            got=crate::tuning::wait_and_recv_udp(&egress, |data, src| {
                if allow.get(&canonical(src)).is_some_and(|expires| *expires > Instant::now()) {
                    batch.push((src, data.to_vec()));
                }
            })=>{
                got?;
                for (src, payload) in batch.drain(..) {
                    lease.0.download(payload.len());
                    let packed = if let Some(c) = &cipher {
                        pack_aes(&shared.key, c, &reply, src, &payload, &mut wire)
                    } else {
                        pack_chacha(
                            &shared.server.keys[shared.index].0.psk,
                            &reply,
                            src,
                            &payload,
                            &mut wire,
                        )
                    };
                    if packed.is_err() {
                        inc(&SS.send);
                        continue;
                    }
                    reply.seq = reply
                        .seq
                        .checked_add(1)
                        .ok_or_else(|| invalid("SS2022 UDP packet counter exhausted"))?;
                    let dst = *peer.borrow_and_update();
                    if !matches!(
                        timeout(shared.dial, shared.listen.send_to(&wire, dst)).await,
                        Ok(Ok(n)) if n == wire.len()
                    ) {
                        inc(&SS.send);
                    }
                }
            }
        }
    }
}

type SessionId = ([u8; 32], u64);
#[derive(Default)]
pub struct Windows(HashMap<SessionId, (Instant, Window)>);
impl Windows {
    fn prune_expired(&mut self) {
        self.0.retain(|_, (time, _)| time.elapsed() < SESSION_TTL);
        if self.0.capacity() > 256 && self.0.len() * 4 < self.0.capacity() {
            self.0.shrink_to_fit();
        }
    }
    fn insert(&mut self, id: SessionId, seq: u64) -> bool {
        if self.0.len() >= SESSION_CAP && !self.0.contains_key(&id) {
            self.prune_expired();
            if self.0.len() >= SESSION_CAP {
                return false;
            }
        }
        let (latest, window) = self
            .0
            .entry(id)
            .or_insert_with(|| (Instant::now(), Window::default()));
        if !window.insert(seq) {
            return false;
        }
        *latest = Instant::now();
        true
    }
}
pub async fn run(
    listen: Arc<UdpSocket>,
    windows: Arc<std::sync::Mutex<Windows>>,
    server: Arc<Server>,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
) -> io::Result<()> {
    let ipsk_header_key = server
        .ipsk
        .as_deref()
        .map(|k| HeaderKey::new(server.method, k))
        .transpose()?;
    let mut entries = Vec::new();
    for (index, (user_key, _)) in server.keys.iter().enumerate() {
        let key = HeaderKey::new(server.method, &user_key.psk)?;
        entries.push((
            *blake3::hash(&user_key.psk).as_bytes(),
            Arc::new(Shared {
                listen: listen.clone(),
                key,
                server: server.clone(),
                index,
                conf: conf.clone(),
                rules: rules.clone(),
                dial: Duration::from_secs(conf.connect_timeout_seconds),
            }),
        ));
    }
    let mut scratch = vec![0; UDP_MAX + 1];
    let mut workers = tokio::task::JoinSet::new();
    let mut sessions: HashMap<SessionId, Session> = HashMap::new();
    let mut incoming = vec![0u8; UDP_MAX + 1];
    let mut cleanup = interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            got=listen.recv_from(&mut incoming)=>{
                let (n,from)=got?;
                if n>UDP_MAX {continue;}
                let mut decoded=None;
                if let Some(ipsk) = &server.ipsk {
                    if server.method == Method::ChaCha20 {
                        if n >= 24 + 16 + TAG + 27 {
                            let mut eih = [0u8; 16];
                            eih.copy_from_slice(&incoming[24..40]);
                            if decrypt_identity(server.method, ipsk, &incoming[..16], &mut eih).is_ok() {
                                if let Some((hash, shared)) = entries.iter().find(|(_, s)| {
                                    bool::from(server.keys[s.index].0.id.ct_eq(&eih))
                                }) {
                                    let account = &server.keys[shared.index].1;
                                    let psk = &server.keys[shared.index].0.psk;
                                    if let Ok((id, seq, p)) = unpack_chacha(psk, true, &mut incoming[..n]).await {
                                        decoded = Some(((*hash, id), seq, p, shared, account));
                                    }
                                }
                            }
                        }
                    } else if let Some(hk) = &ipsk_header_key {
                        if n >= 32 + TAG + 11 {
                            let mut hdr = [0u8; 16];
                            hdr.copy_from_slice(&incoming[..16]);
                            hk.decrypt(&mut hdr);
                            let mut eih = [0u8; 16];
                            eih.copy_from_slice(&incoming[16..32]);
                            if decrypt_identity(server.method, ipsk, &hdr, &mut eih).is_ok() {
                                if let Some((hash, shared)) = entries.iter().find(|(_, s)| {
                                    bool::from(server.keys[s.index].0.id.ct_eq(&eih))
                                }) {
                                    let account = &server.keys[shared.index].1;
                                    let psk = &server.keys[shared.index].0.psk;
                                    if let Ok((id, seq, p)) = unpack_aes(hk, server.method, psk, true, &mut incoming[..n]).await {
                                        decoded = Some(((*hash, id), seq, p, shared, account));
                                    }
                                }
                            }
                        }
                    }
                } else {
                    for (hash,shared) in &entries {
                        // A failed AEAD open can modify the input. Keep the original for the next PSK.
                        let body=if entries.len()==1{&mut incoming[..n]}else{scratch[..n].copy_from_slice(&incoming[..n]);&mut scratch[..n]};
                        let (user_key,account)=&server.keys[shared.index];
                        let res = if server.method == Method::ChaCha20 {
                            unpack_chacha(&user_key.psk, false, body).await
                        } else {
                            unpack_aes(&shared.key, server.method, &user_key.psk, false, body).await
                        };
                        if let Ok((id,seq,p))=res{
                            decoded=Some(((*hash,id),seq,p,shared,account));break;
                        }
                    }
                }
                let Some((key,seq,p,shared,account))=decoded else{continue};
                if !sessions.contains_key(&key)&&sessions.len()>=conf.max_connections.min(SESSION_CAP){inc(&SS.capacity);continue;}
                if !windows.lock().map_err(|_|invalid("UDP session state unavailable"))?.insert(key,seq){continue;}
                if let std::collections::hash_map::Entry::Vacant(entry)=sessions.entry(key){
                    let Ok(lease)=account.enter() else{continue};
                    let (queue,packets)=mpsc::channel(QUEUE);
                    let (peer,rx)=watch::channel(from);
                    workers.spawn(actor(shared.clone(),key.1,lease,packets,rx));
                    entry.insert(Session{latest:Instant::now(),queue,peer});
                }
                let Some(session)=sessions.get_mut(&key) else {continue};
                session.latest=Instant::now();
                session.peer.send_replace(from);
                SS.enqueue(&session.queue,p);
            }
            _=cleanup.tick()=>{
                sessions.retain(|_,s|s.latest.elapsed()<SESSION_TTL);
                if sessions.capacity()>256&&sessions.len()*4<sessions.capacity(){
                    sessions.shrink_to_fit();
                }
                if let Ok(mut w)=windows.lock(){
                    w.prune_expired();
                }
            }
            done=workers.join_next(), if !workers.is_empty()=>{if !matches!(done,Some(Ok(Ok(())))){inc(&SS.errors);}}
        }
    }
}

#[cfg(test)]
pub(crate) async fn fuzz_unpack(data: &[u8]) {
    let psk16 = [0x11u8; 16];
    let psk32 = [0x22u8; 32];
    if let Ok(hk) = HeaderKey::new(Method::Aes128, &psk16) {
        let mut buf = data.to_vec();
        let _ = unpack_aes(&hk, Method::Aes128, &psk16, false, &mut buf).await;
    }
    let mut buf = data.to_vec();
    let _ = unpack_chacha(&psk32, true, &mut buf).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hchacha20_matches_draft_vector_and_udp_roundtrip() {
        // draft-irtf-cfrg-xchacha §2.2.1 test vector
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let expected: [u8; 32] = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(&*hchacha20(&key, &nonce), &expected);

        let mut wire = Vec::new();
        let reply = Reply {
            client: 11,
            id: 22,
            seq: 33,
        };
        let src: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        pack_chacha(&key, &reply, src, b"hello", &mut wire).unwrap();
        let mut nonce24 = [0u8; 24];
        nonce24.copy_from_slice(&wire[..24]);
        let (cipher, n) = xchacha20_poly1305(&key, &nonce24).unwrap();
        let plain = cipher
            .open_in_place(n, Aad::empty(), &mut wire[24..])
            .unwrap();
        assert_eq!(&plain[..8], &22u64.to_be_bytes());
        assert_eq!(&plain[8..16], &33u64.to_be_bytes());
        assert_eq!(plain[16], 1);
    }

    #[test]
    fn sliding_window_never_accepts_twice() {
        let mut w = Window::default();
        assert!(w.insert(5));
        assert!(!w.insert(5));
        assert!(w.insert(3));
        assert!(w.insert(131));
        assert!(!w.insert(3));
        assert!(!w.insert(5));
        assert!(w.insert(4));
        assert!(w.insert(999));
        assert!(!w.insert(131));
    }

    #[test]
    fn windows_prune_expired_reclaims_stale_sessions() {
        let mut ws = Windows::default();
        let id1 = ([1u8; 32], 1);
        let id2 = ([2u8; 32], 2);
        assert!(ws.insert(id1, 1));
        assert!(ws.insert(id2, 1));
        if let Some((ts, _)) = ws.0.get_mut(&id1) {
            *ts = Instant::now() - (SESSION_TTL + Duration::from_secs(5));
        }
        ws.prune_expired();
        assert!(!ws.0.contains_key(&id1));
        assert!(ws.0.contains_key(&id2));
    }
}
