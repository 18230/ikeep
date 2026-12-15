//! VMess AEAD version 1. Scoped to raw TCP transport, with direct TCP or UDP exits.
use crate::endings::{mark, Stage};
use crate::{
    config::{Config, NetKind, RouteContext, Rule, VmessConfig},
    inbound::{valid_host, Target},
    outbound::{connect_for, permitted_for, Stream},
};
use aes::{
    cipher::{BlockDecrypt, KeyInit},
    Aes128,
};
use md5::Md5;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128, Shake128Reader,
};
use std::sync::Arc;
use std::{
    collections::{HashSet, VecDeque},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

const MAX_HEADER: usize = 1024;
const REPLAY_CAP: usize = 32768;
const REPLAY_WINDOW: u64 = 120;
const TAG: usize = 16;
const MAX_FRAME: usize = 16384;
const STREAM: u8 = 1;
const MASK: u8 = 4;
const PAD: u8 = 8;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn deny() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn wall() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|n| n.as_secs())
        .map_err(|_| bad("clock before Unix epoch"))
}

fn nested_hmac(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((key, prev)) = keys.split_last() else {
        return Sha256::digest(data).into();
    };
    let mut material = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        material[..32].copy_from_slice(&nested_hmac(prev, key));
    } else {
        material[..key.len()].copy_from_slice(key);
    }
    let mut inner = Zeroizing::new(Vec::with_capacity(64 + data.len()));
    inner.extend(material.iter().map(|v| v ^ 0x36));
    inner.extend_from_slice(data);
    let h = Zeroizing::new(nested_hmac(prev, &inner));
    let mut outer = Zeroizing::new(Vec::with_capacity(96));
    outer.extend(material.iter().map(|v| v ^ 0x5c));
    outer.extend_from_slice(&*h);
    nested_hmac(prev, &outer)
}
fn kdf(secret: &[u8], path: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let root = b"VMess AEAD KDF".as_slice();
    let mut keys = Vec::with_capacity(path.len() + 1);
    keys.push(root);
    keys.extend_from_slice(path);
    Zeroizing::new(nested_hmac(&keys, secret))
}
fn aead(algo: &'static aead::Algorithm, key: &[u8]) -> io::Result<LessSafeKey> {
    UnboundKey::new(algo, key)
        .map(LessSafeKey::new)
        .map_err(|_| bad("VMess invalid AEAD key"))
}
fn kdf_aead(
    key: &[u8],
    iv: &[u8],
    keypath: &[&[u8]],
    ivpath: &[&[u8]],
) -> io::Result<(LessSafeKey, Nonce)> {
    let k = kdf(key, keypath);
    let n = kdf(iv, ivpath);
    let mut bytes = [0; 12];
    bytes.copy_from_slice(&n[..12]);
    Ok((
        aead(&aead::AES_128_GCM, &k[..16])?,
        Nonce::assume_unique_for_key(bytes),
    ))
}
#[derive(Default)]
struct Recent {
    seen: HashSet<[u8; 16]>,
    fifo: VecDeque<(Instant, [u8; 16])>,
}
impl Recent {
    fn insert(&mut self, id: [u8; 16]) -> bool {
        let at = Instant::now();
        while self.fifo.front().is_some_and(|(t, _)| {
            at.duration_since(*t) >= Duration::from_secs(2 * REPLAY_WINDOW + 1)
        }) {
            if let Some((_, old)) = self.fifo.pop_front() {
                self.seen.remove(&old);
            }
        }
        if self.seen.capacity() > 4096 && self.seen.len() * 4 < self.seen.capacity() {
            self.seen.shrink_to_fit();
            self.fifo.shrink_to_fit();
        }
        if self.seen.len() >= REPLAY_CAP || !self.seen.insert(id) {
            return false;
        }
        self.fifo.push_back((at, id));
        true
    }
}
struct Credential {
    cmd: Zeroizing<[u8; 16]>,
    auth: Aes128,
}
pub struct Server {
    tag: String,
    keys: crate::users::List<Credential>,
    tls: Option<crate::trojan::TlsAcceptor>,
    transport: Option<crate::ws::InboundTransport>,
    fallback: Option<Target>,
    fallback_pp: u8,
    recent: Arc<Mutex<Recent>>,
}
impl Server {
    pub fn new(users: &mut crate::users::Builder<'_>, opts: &VmessConfig) -> io::Result<Self> {
        if opts.listen.port() == 0 {
            return Err(bad("VMess requires a nonzero listen port"));
        }
        let transport = opts
            .transport
            .as_ref()
            .map(crate::ws::InboundTransport::from_transport)
            .transpose()?;
        let default_h2_alpn = ["h2".to_owned(), "http/1.1".to_owned()];
        let alpn = if opts.alpn.is_empty() && transport.as_ref().is_some_and(|t| t.is_h2()) {
            &default_h2_alpn[..]
        } else {
            &opts.alpn[..]
        };
        let tls = match (&opts.certificate, &opts.private_key) {
            (Some(c), Some(k)) => Some(crate::trojan::make_tls_alpn(c, k, alpn)?),
            (None, None) => None,
            _ => return Err(bad("VMess TLS requires both certificate and private-key")),
        };
        let fallback = crate::fallback::parse(&opts.fallback)?;
        let keys = users.build(
            format!("vmess@{}", opts.listen),
            &opts.users,
            [
                ("", None),
                (&opts.uuid_env, opts.uuid.as_deref()),
                ("", None),
            ],
            [false, true, false],
            |user| {
                let id = user.uuid()?;
                let mut digest = Md5::new();
                Digest::update(&mut digest, &id[..]);
                Digest::update(&mut digest, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
                let cmd = Zeroizing::<[u8; 16]>::new(digest.finalize().into());
                let key = kdf(&*cmd, &[b"AES Auth ID Encryption"]);
                let auth = Aes128::new_from_slice(&key[..16])
                    .map_err(|_| bad("VMess invalid auth key"))?;
                Ok(Credential { cmd, auth })
            },
            |v| &v.cmd[..],
        )?;
        Ok(Self {
            tag: opts.tag.clone().unwrap_or_else(|| "vmess".to_owned()),
            keys,
            tls,
            transport,
            fallback,
            fallback_pp: opts.fallback_proxy_protocol,
            recent: Arc::new(Mutex::new(Recent::default())),
        })
    }
    async fn hello(&self, s: &mut Stream) -> io::Result<(Request, crate::users::Lease)> {
        let mut encoded = [0u8; 16];
        s.read_exact(&mut encoded).await?;
        let now = wall()?;
        let (key, account, stamp) = self
            .keys
            .iter()
            .find_map(|(key, a)| {
                let mut proof = encoded;
                key.auth.decrypt_block((&mut proof).into());
                let stamp = u64::from_be_bytes(proof[..8].try_into().ok()?);
                let checksum = u32::from_be_bytes(proof[12..].try_into().ok()?);
                (stamp.abs_diff(now) <= REPLAY_WINDOW && crc32fast::hash(&proof[..12]) == checksum)
                    .then_some((key, a, stamp))
            })
            .ok_or_else(deny)?;
        let mut length = [0u8; 2 + TAG];
        let mut seed = [0u8; 8];
        s.read_exact(&mut length).await?;
        s.read_exact(&mut seed).await?;
        let (cipher, n) = kdf_aead(
            &*key.cmd,
            &*key.cmd,
            &[b"VMess Header AEAD Key_Length", &encoded, &seed],
            &[b"VMess Header AEAD Nonce_Length", &encoded, &seed],
        )?;
        let len = cipher
            .open_in_place(n, Aad::from(&encoded), &mut length)
            .map_err(|_| deny())?;
        let count = u16::from_be_bytes(len.try_into().map_err(|_| deny())?) as usize;
        if !(46..=MAX_HEADER).contains(&count) {
            return Err(bad("VMess header length out of range"));
        }
        let mut header = Zeroizing::new(vec![0; count + TAG]);
        s.read_exact(&mut header).await?;
        let (cipher, n) = kdf_aead(
            &*key.cmd,
            &*key.cmd,
            &[b"VMess Header AEAD Key", &encoded, &seed],
            &[b"VMess Header AEAD Nonce", &encoded, &seed],
        )?;
        let content = cipher
            .open_in_place(n, Aad::from(&encoded), &mut header)
            .map_err(|_| deny())?;
        let request = parse(content)?;
        if stamp.abs_diff(wall()?) > REPLAY_WINDOW
            || !self
                .recent
                .lock()
                .map_err(|_| bad("VMess replay state unavailable"))?
                .insert(encoded)
        {
            return Err(deny());
        }
        Ok((request, account.enter()?))
    }
    pub async fn serve(
        self: &Arc<Self>,
        socket: TcpStream,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        socket.set_nodelay(true)?;
        let peer = socket.peer_addr().ok();
        let local = socket.local_addr().ok();
        let hs = Duration::from_secs(conf.handshake_timeout_seconds);
        if let (Some(_), Some(fb)) = (&self.tls, &self.fallback) {
            let mut lead = [0u8; 1];
            if timeout(hs, socket.peek(&mut lead)).await?? == 1 && lead[0] != 22 {
                mark(Stage::Fallback);
                return crate::fallback::forward_with(
                    socket,
                    fb,
                    &conf,
                    peer,
                    local,
                    self.fallback_pp,
                )
                .await;
            }
        }
        let stream: Stream = if let Some(tls) = &self.tls {
            mark(Stage::Tls);
            Box::new(timeout(hs, tls.accept(socket)).await??)
        } else {
            Box::new(socket)
        };
        match &self.transport {
            None => self.serve_session(stream, &conf, &rules).await,
            Some(crate::ws::InboundTransport::Single(ws)) => {
                mark(Stage::Transport);
                let s = timeout(hs, crate::ws::accept(stream, ws)).await??;
                self.serve_session(s, &conf, &rules).await
            }
            Some(crate::ws::InboundTransport::Multi { tls, mode }) => {
                let s = if let Some(inner_tls) = tls {
                    Box::new(timeout(hs, inner_tls.accept(stream)).await??)
                } else {
                    stream
                };
                mark(Stage::Transport);
                crate::h2::serve_transport(
                    s,
                    mode.clone(),
                    Duration::from_secs(conf.handshake_timeout_seconds),
                    Duration::from_secs(conf.idle_timeout_seconds),
                    |inner| {
                        let me = self.clone();
                        let conf = conf.clone();
                        let rules = rules.clone();
                        async move {
                            crate::stats::VM
                                .stream
                                .observe(Stage::Auth, me.serve_session(inner, &conf, &rules))
                                .await
                        }
                    },
                )
                .await
            }
        }
    }

    async fn serve_session(
        &self,
        mut stream: Stream,
        conf: &Arc<Config>,
        rules: &Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        let hs = Duration::from_secs(conf.handshake_timeout_seconds);
        mark(Stage::Auth);
        let (req, lease) = timeout(hs, self.hello(&mut stream)).await??;
        let dial = Duration::from_secs(conf.connect_timeout_seconds);
        let idle = Duration::from_secs(conf.idle_timeout_seconds);
        if req.udp {
            let ctx = RouteContext {
                port: req.target.port,
                network: Some(NetKind::Udp),
                inbound: Some(&self.tag),
                user: Some(lease.0.name()),
                protocol: None,
            };
            mark(Stage::Dial);
            let sock = timeout(dial, connect_udp_ctx(&req.target, conf, rules, &ctx)).await??;
            mark(Stage::Reply);
            timeout(idle, response_header(&mut stream, &req)).await??;
            mark(Stage::Udp);
            relay_udp(stream, sock, &lease.0, req, idle).await
        } else if crate::mux::is_mux_target(&req.target.host) {
            mark(Stage::Reply);
            timeout(idle, response_header(&mut stream, &req)).await??;
            let (relay_stream, bridge) = tokio::io::duplex(32768);
            let relay_task = relay_tcp(stream, Box::new(bridge), req, idle);
            mark(Stage::Mux);
            let mux_task = crate::mux::serve(
                &crate::stats::VM.mux_stream,
                Box::new(relay_stream),
                conf.clone(),
                rules.clone(),
                lease.0.clone(),
                self.tag.clone(),
            );
            tokio::select! {
                r = relay_task => r,
                r = mux_task => r,
            }
        } else {
            let ctx = RouteContext {
                port: req.target.port,
                network: Some(NetKind::Tcp),
                inbound: Some(&self.tag),
                user: Some(lease.0.name()),
                protocol: None,
            };
            mark(Stage::Dial);
            let out = timeout(dial, connect_for(&req.target, conf, rules, &ctx))
                .await?
                .map_err(crate::outbound::dial_error)?;
            mark(Stage::Reply);
            timeout(idle, response_header(&mut stream, &req)).await??;
            mark(Stage::Relay);
            relay_tcp(stream, lease.0.meter(out.stream), req, idle).await
        }
    }
}
#[derive(Clone, Copy)]
enum Security {
    Aes128,
    Chacha,
}
struct Request {
    target: Target,
    udp: bool,
    opts: u8,
    security: Security,
    auth: u8,
    key: Zeroizing<[u8; 16]>,
    iv: Zeroizing<[u8; 16]>,
}
fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c9dc5u32, |v, x| {
        (v ^ u32::from(*x)).wrapping_mul(16777619)
    })
}
fn parse(h: &[u8]) -> io::Result<Request> {
    if h.len() < 46 || h[0] != 1 || h[36] != 0 {
        return Err(bad("invalid VMess request version or format"));
    }
    let opts = h[34];
    if opts & STREAM == 0
        || opts & !(STREAM | MASK | PAD) != 0
        || opts & PAD != 0 && opts & MASK == 0
    {
        return Err(bad("unsupported VMess framing options"));
    }
    let security = match h[35] & 15 {
        3 => Security::Aes128,
        4 => Security::Chacha,
        _ => return Err(bad("unsupported VMess payload security")),
    };
    let padding = (h[35] >> 4) as usize;
    let udp = match h[37] {
        1 => false,
        2 => true,
        _ => return Err(bad("unsupported VMess request command")),
    };
    let port = u16::from_be_bytes([h[38], h[39]]);
    if port == 0 {
        return Err(bad("VMess target port is zero"));
    }
    let addr_len = match h[40] {
        1 => 4,
        2 => 1 + usize::from(h[41]),
        3 => 16,
        _ => return Err(bad("unsupported VMess address type")),
    };
    let end = 41 + addr_len;
    if end + padding + 4 != h.len() {
        return Err(bad("wrong VMess address or padding length"));
    }
    if fnv1a(&h[..h.len() - 4]).to_be_bytes() != h[h.len() - 4..] {
        return Err(bad("bad VMess header checksum"));
    }
    let host = match h[40] {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(&h[41..end]).map_err(|_| deny())?).to_string(),
        3 => Ipv6Addr::from(<[u8; 16]>::try_from(&h[41..end]).map_err(|_| deny())?).to_string(),
        _ => {
            let label = std::str::from_utf8(&h[42..end]).map_err(|_| deny())?;
            if !valid_host(label) {
                return Err(bad("VMess target name invalid"));
            }
            label.into()
        }
    };
    let key = Zeroizing::new(h[17..33].try_into().map_err(|_| deny())?);
    let iv = Zeroizing::new(h[1..17].try_into().map_err(|_| deny())?);
    Ok(Request {
        target: Target { host, port },
        udp,
        opts,
        security,
        auth: h[33],
        key,
        iv,
    })
}
fn response_material(req: &Request) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    (
        Zeroizing::new(Sha256::digest(*req.key).into()),
        Zeroizing::new(Sha256::digest(*req.iv).into()),
    )
}
async fn response_header<W: AsyncWrite + Unpin>(w: &mut W, req: &Request) -> io::Result<()> {
    let (rkey, riv) = response_material(req);
    let (length, n) = kdf_aead(
        &rkey[..16],
        &riv[..16],
        &[b"AEAD Resp Header Len Key"],
        &[b"AEAD Resp Header Len IV"],
    )?;
    let (body, m) = kdf_aead(
        &rkey[..16],
        &riv[..16],
        &[b"AEAD Resp Header Key"],
        &[b"AEAD Resp Header IV"],
    )?;
    let mut l = 4u16.to_be_bytes().to_vec();
    length
        .seal_in_place_append_tag(n, Aad::empty(), &mut l)
        .map_err(|_| deny())?;
    let mut r = vec![req.auth, 0, 0, 0];
    body.seal_in_place_append_tag(m, Aad::empty(), &mut r)
        .map_err(|_| deny())?;
    l.extend_from_slice(&r);
    w.write_all(&l).await
}
struct Framing {
    key: LessSafeKey,
    tail: [u8; 10],
    seq: u16,
    mask: Option<Shake128Reader>,
    padding: bool,
}
impl Framing {
    fn new(kind: Security, opts: u8, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let key = match kind {
            Security::Aes128 => aead(&aead::AES_128_GCM, key)?,
            Security::Chacha => {
                let mut derived = Zeroizing::new([0; 32]);
                let first = Zeroizing::new(<[u8; 16]>::from(Md5::digest(key)));
                derived[..16].copy_from_slice(&*first);
                derived[16..].copy_from_slice(&Md5::digest(*first));
                aead(&aead::CHACHA20_POLY1305, &*derived)?
            }
        };
        let mut tail = [0; 10];
        tail.copy_from_slice(&iv[2..12]);
        let mask = (opts & MASK != 0).then(|| {
            let mut shake = Shake128::default();
            Update::update(&mut shake, iv);
            shake.finalize_xof()
        });
        Ok(Self {
            key,
            tail,
            seq: 0,
            mask,
            padding: opts & PAD != 0,
        })
    }
    fn length_state(&mut self) -> (usize, u16) {
        let Some(r) = self.mask.as_mut() else {
            return (0, 0);
        };
        let mut temp = [0; 2];
        let padding = if self.padding {
            XofReader::read(r, &mut temp);
            usize::from(u16::from_be_bytes(temp) % 64)
        } else {
            0
        };
        XofReader::read(r, &mut temp);
        (padding, u16::from_be_bytes(temp))
    }
    fn nonce(&mut self) -> io::Result<Nonce> {
        let n = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let mut bytes = [0; 12];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        bytes[2..].copy_from_slice(&self.tail);
        Ok(Nonce::assume_unique_for_key(bytes))
    }
    async fn read<R: AsyncRead + Unpin>(
        &mut self,
        src: &mut R,
        buf: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let mut l = [0; 2];
        if src.read(&mut l[..1]).await? == 0 {
            return Ok(false);
        }
        src.read_exact(&mut l[1..]).await?;
        let (p, mask) = self.length_state();
        let n = usize::from(u16::from_be_bytes(l) ^ mask);
        if n > MAX_FRAME || n < TAG + p {
            return Err(bad("invalid VMess frame length"));
        }
        buf.resize(n, 0);
        src.read_exact(buf).await?;
        let nonce = self.nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut buf[..n - p])
            .map_err(|_| deny())?
            .len();
        buf.truncate(plain);
        Ok(plain > 0)
    }
    async fn write<W: AsyncWrite + Unpin>(
        &mut self,
        dst: &mut W,
        d: &[u8],
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        let (p, mask) = self.length_state();
        if d.len() + p + TAG > MAX_FRAME {
            return Err(bad("VMess frame too large"));
        }
        let n = (d.len() + p + TAG) as u16;
        buf.clear();
        buf.extend_from_slice(&(n ^ mask).to_be_bytes());
        buf.extend_from_slice(d);
        let nonce = self.nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut buf[2..])
            .map_err(|_| deny())?;
        buf.extend_from_slice(tag.as_ref());
        let start = buf.len();
        buf.resize(start + p, 0);
        if p > 0 {
            SystemRandom::new()
                .fill(&mut buf[start..])
                .map_err(|_| io::Error::other("VMess random generator unavailable"))?;
        }
        dst.write_all(buf).await
    }
}
struct Idle {
    at: Instant,
    last: AtomicU64,
}
impl Idle {
    fn new() -> Self {
        Self {
            at: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
    fn activity(&self) {
        self.last
            .fetch_max(self.at.elapsed().as_millis() as u64, Relaxed);
    }
    async fn until(&self, d: Duration) {
        loop {
            let idle = Duration::from_millis(
                (self.at.elapsed().as_millis() as u64).saturating_sub(self.last.load(Relaxed)),
            );
            if idle >= d {
                break;
            }
            sleep(d - idle).await;
        }
    }
}
fn codecs(req: &Request) -> io::Result<(Framing, Framing)> {
    let (k, v) = response_material(req);
    Ok((
        Framing::new(req.security, req.opts, &*req.key, &*req.iv)?,
        Framing::new(req.security, req.opts, &k[..16], &v[..16])?,
    ))
}
async fn relay_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    upstream: Stream,
    req: Request,
    limit: Duration,
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(socket);
    let (mut up, mut down) = tokio::io::split(upstream);
    let (mut rx, mut tx) = codecs(&req)?;
    let clock = Idle::new();
    let a = async {
        let mut buf = Vec::new();
        while rx
            .read(&mut read, &mut buf)
            .await
            .map_err(crate::endings::client)?
        {
            down.write_all(&buf)
                .await
                .map_err(crate::endings::upstream)?;
            clock.activity();
        }
        down.shutdown().await.map_err(crate::endings::upstream)
    };
    let b = async {
        // Use the available frame budget, including worst-case optional padding.
        let mut raw = vec![0; MAX_FRAME - TAG - if tx.padding { 63 } else { 0 }];
        let mut buf = Vec::with_capacity(MAX_FRAME + 2);
        loop {
            let n = up.read(&mut raw).await.map_err(crate::endings::upstream)?;
            tx.write(&mut write, &raw[..n], &mut buf)
                .await
                .map_err(crate::endings::client)?;
            if n == 0 {
                break;
            }
            clock.activity();
        }
        write.shutdown().await.map_err(crate::endings::client)
    };
    tokio::select! {
        r=async{tokio::try_join!(a,b)}=>r.map(|_|()),
        _=clock.until(limit)=>Err(crate::stats::idle_expiry()),
    }
}
pub(crate) async fn connect_udp_ctx(
    target: &Target,
    conf: &Config,
    rules: &[Rule],
    ctx: &RouteContext<'_>,
) -> io::Result<crate::outbound::OutboundUdp> {
    if let Some(router) = &conf.router {
        return router
            .connect_udp(target, rules, ctx)
            .await
            .map_err(crate::outbound::dial_error);
    }
    for addr in permitted_for(target, conf, rules, ctx)
        .await
        .map_err(crate::outbound::dial_error)?
    {
        let addr = match addr {
            SocketAddr::V6(x) if x.ip().to_ipv4_mapped().is_some() => {
                SocketAddr::from((x.ip().to_canonical(), x.port()))
            }
            _ => addr,
        };
        let local = if addr.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        if let Ok(sock) = UdpSocket::bind(local).await {
            if sock.connect(addr).await.is_ok() {
                return crate::outbound::prepare_udp(sock)
                    .map(crate::outbound::OutboundUdp::Direct);
            }
        }
    }
    Err(io::Error::other("VMess UDP destination unreachable"))
}
async fn relay_udp<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    udp: crate::outbound::OutboundUdp,
    account: &crate::users::Account,
    req: Request,
    limit: Duration,
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(socket);
    let (mut rx, mut tx) = codecs(&req)?;
    let clock = Idle::new();
    let a = async {
        let mut buf = Vec::new();
        while rx
            .read(&mut read, &mut buf)
            .await
            .map_err(crate::endings::client)?
        {
            crate::stats::VM.send_connected_out(&udp, &buf).await?;
            account.upload(buf.len());
            clock.activity();
        }
        Ok::<_, io::Error>(())
    };
    let b = async {
        let mut data = vec![0; MAX_FRAME];
        let mut buf = Vec::new();
        loop {
            let n = udp
                .recv(&mut data)
                .await
                .map_err(crate::endings::upstream)?;
            if n == 0 || n > MAX_FRAME - TAG - 63 {
                crate::stats::inc(&crate::stats::VM.send);
                continue;
            }
            account.download(n);
            tx.write(&mut write, &data[..n], &mut buf)
                .await
                .map_err(crate::endings::client)?;
            clock.activity();
        }
    };
    tokio::select! {
        r=a=>r,
        r=b=>r,
        _=clock.until(limit)=>Err(crate::stats::idle_expiry()),
    }
}
#[cfg(test)]
pub(crate) fn fuzz_parse(h: &[u8]) {
    let _ = parse(h);
}
#[cfg(test)]
mod tests {
    use super::*;
    fn header(cmd: &[u8; 16], port: u16, body_key: [u8; 16], body_iv: [u8; 16]) -> Vec<u8> {
        use aes::cipher::BlockEncrypt;
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&wall().unwrap().to_be_bytes());
        id[8..12].copy_from_slice(&[1, 2, 3, 4]);
        let crc = crc32fast::hash(&id[..12]);
        id[12..].copy_from_slice(&crc.to_be_bytes());
        let key = kdf(cmd, &[b"AES Auth ID Encryption"]);
        Aes128::new_from_slice(&key[..16])
            .unwrap()
            .encrypt_block((&mut id).into());
        let seed = [7u8; 8];
        let mut plain = vec![1];
        plain.extend_from_slice(&body_iv);
        plain.extend_from_slice(&body_key);
        plain.extend_from_slice(&[19, STREAM | MASK, 3, 0, 2]);
        plain.extend_from_slice(&port.to_be_bytes());
        plain.extend_from_slice(&[1, 127, 0, 0, 1]);
        plain.extend_from_slice(&fnv1a(&plain).to_be_bytes());
        let (cipher, nonce) = kdf_aead(
            cmd,
            cmd,
            &[b"VMess Header AEAD Key_Length", &id, &seed],
            &[b"VMess Header AEAD Nonce_Length", &id, &seed],
        )
        .unwrap();
        let mut n = (plain.len() as u16).to_be_bytes().to_vec();
        cipher
            .seal_in_place_append_tag(nonce, Aad::from(&id), &mut n)
            .unwrap();
        let (cipher, nonce) = kdf_aead(
            cmd,
            cmd,
            &[b"VMess Header AEAD Key", &id, &seed],
            &[b"VMess Header AEAD Nonce", &id, &seed],
        )
        .unwrap();
        cipher
            .seal_in_place_append_tag(nonce, Aad::from(&id), &mut plain)
            .unwrap();
        [
            id.as_slice(),
            n.as_slice(),
            seed.as_slice(),
            plain.as_slice(),
        ]
        .concat()
    }
    #[tokio::test]
    async fn classic_udp_round_trip_and_replay_rejected() {
        let raw = [9u8; 16];
        let key = kdf(&raw, &[b"AES Auth ID Encryption"]);
        let server = std::sync::Arc::new(Server {
            tag: "vmess".to_owned(),
            keys: vec![(
                Credential {
                    cmd: Zeroizing::new(raw),
                    auth: Aes128::new_from_slice(&key[..16]).unwrap(),
                },
                crate::users::Account::test(),
            )],
            tls: None,
            transport: None,
            fallback: None,
            fallback_pp: 0,
            recent: Arc::new(Mutex::new(Recent::default())),
        });
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = [4; 16];
        let iv = [5; 16];
        let header = header(&raw, origin_port, key, iv);
        let accept = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let rules = Arc::new(vec![Rule::parse("IP-CIDR,127.0.0.1/32,DIRECT").unwrap()]);
            server
                .serve(s, Arc::new(Config::default()), rules)
                .await
                .unwrap();
            let (second, _) = listener.accept().await.unwrap();
            let mut second_stream: Stream = Box::new(second);
            assert!(server.hello(&mut second_stream).await.is_err());
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&header).await.unwrap();
        let mut response = [0; 38];
        timeout(Duration::from_secs(2), client.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        let mut tx = Framing::new(Security::Aes128, STREAM | MASK, &key, &iv).unwrap();
        let rkey = Sha256::digest(key);
        let riv = Sha256::digest(iv);
        let mut rx =
            Framing::new(Security::Aes128, STREAM | MASK, &rkey[..16], &riv[..16]).unwrap();
        let mut scratch = Vec::new();
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            tx.write(&mut client, payload, &mut scratch).await.unwrap();
            let mut buf = [0; 32];
            let (n, from) = timeout(Duration::from_secs(2), origin.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], payload);
            origin.send_to(payload, from).await.unwrap();
            assert!(
                timeout(Duration::from_secs(2), rx.read(&mut client, &mut scratch))
                    .await
                    .unwrap()
                    .unwrap()
            );
            assert_eq!(&scratch, payload);
        }
        tx.write(&mut client, &[], &mut scratch).await.unwrap();
        let mut replay = TcpStream::connect(address).await.unwrap();
        replay.write_all(&header).await.unwrap();
        timeout(Duration::from_secs(2), accept)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn masked_authenticated_chunks_match() {
        for kind in [Security::Aes128, Security::Chacha] {
            let mut f = Framing::new(kind, 1 | 4 | 8, &[6; 16], &[11; 16]).unwrap();
            let mut g = Framing::new(kind, 1 | 4 | 8, &[6; 16], &[11; 16]).unwrap();
            let mut out = Vec::new();
            let mut scratch = Vec::new();
            f.write(&mut out, b"hello", &mut scratch).await.unwrap();
            f.write(&mut out, b"", &mut scratch).await.unwrap();
            let mut data = out.as_slice();
            assert!(g.read(&mut data, &mut scratch).await.unwrap());
            assert_eq!(scratch, b"hello");
            assert!(!g.read(&mut data, &mut scratch).await.unwrap());
        }
    }

    #[tokio::test]
    async fn nonce_wraps_cleanly_past_65536_frames() {
        for kind in [Security::Aes128, Security::Chacha] {
            let codec = || Framing::new(kind, STREAM | MASK | PAD, &[6; 16], &[11; 16]).unwrap();
            let (mut tx, mut rx) = (codec(), codec());
            tx.seq = u16::MAX;
            rx.seq = u16::MAX;
            let mut wire = Vec::new();
            let mut buf = Vec::new();
            let payloads = [
                vec![42; MAX_FRAME - TAG - 63],
                b"frame-65536-wrapped-0".to_vec(),
                b"frame-65537-wrapped-1".to_vec(),
            ];
            for p in &payloads {
                tx.write(&mut wire, p, &mut buf).await.unwrap();
            }
            let mut slice = wire.as_slice();
            for expected in &payloads {
                assert!(rx.read(&mut slice, &mut buf).await.unwrap());
                assert_eq!(&buf, expected);
            }
            assert_eq!(tx.seq, 2);
            assert_eq!(rx.seq, 2);
        }
    }

    #[tokio::test]
    async fn tcp_half_close_preserves_reverse_traffic() {
        for security in [Security::Aes128, Security::Chacha] {
            for origin_first in [true, false] {
                let req = Request {
                    target: Target {
                        host: "127.0.0.1".into(),
                        port: 1,
                    },
                    udp: false,
                    opts: STREAM | MASK | PAD,
                    security,
                    auth: 1,
                    key: Zeroizing::new([3; 16]),
                    iv: Zeroizing::new([4; 16]),
                };
                let (mut tx, mut rx) = codecs(&req).unwrap();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (socket, _) = listener.accept().await.unwrap();
                let (upstream, mut origin) = tokio::io::duplex(4096);
                let relay = tokio::spawn(relay_tcp(
                    socket,
                    Box::new(upstream),
                    req,
                    Duration::from_secs(3),
                ));
                let upload = async {
                    let mut buf = Vec::new();
                    tx.write(&mut client, b"request", &mut buf).await.unwrap();
                    tx.write(&mut client, b"", &mut buf).await.unwrap();
                    let mut data = Vec::new();
                    origin.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"request");
                };
                if !origin_first {
                    upload.await;
                } else {
                    drop(upload);
                }
                origin.write_all(b"reply").await.unwrap();
                origin.shutdown().await.unwrap();
                let mut buf = Vec::new();
                assert!(rx.read(&mut client, &mut buf).await.unwrap());
                assert_eq!(buf, b"reply");
                assert!(!rx.read(&mut client, &mut buf).await.unwrap());
                if origin_first {
                    tx.write(&mut client, b"late", &mut buf).await.unwrap();
                    tx.write(&mut client, b"", &mut buf).await.unwrap();
                    let mut data = Vec::new();
                    origin.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"late");
                }
                relay.await.unwrap().unwrap();
            }
        }
    }
}
