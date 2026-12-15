//! SIP022 AES-GCM / ChaCha20-Poly1305 modes, SIP023 EIH multi-user, and UoT v2.
#[path = "ss2022_udp.rs"]
pub mod udp;
use crate::endings::{mark, Stage};
use crate::{
    config::{Config, NetKind, RouteContext, Rule, Ss2022Config},
    inbound::{read_target, Target},
    outbound::{self, Stream},
};
use aes::{
    cipher::{BlockDecrypt, KeyInit},
    Aes128, Aes256,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::{HashSet, VecDeque},
    io,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

const TAG: usize = 16;
const REQUEST_FIXED: usize = 11;
// Preserve the entire inclusive timestamp window across integer-second rounding.
const REPLAY_SECONDS: u64 = 61;
const REPLAY_LIMIT: usize = 65536;
const SALT_LIMIT: usize = 32;
const CHUNK: usize = 16384;
const CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn permission() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(|_| invalid("clock before Unix epoch"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Aes128,
    Aes256,
    ChaCha20,
}
impl Method {
    fn len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha20 => 32,
        }
    }
    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha20 => &aead::CHACHA20_POLY1305,
        }
    }
}
struct Cipher {
    key: LessSafeKey,
    counter: u128,
}
impl Cipher {
    fn new(method: Method, psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let n = method.len();
        if psk.len() != n || !matches!(salt.len(), 8) && salt.len() != n {
            return Err(invalid("invalid SS2022 key material length"));
        }
        let mut material = Zeroizing::new([0u8; 64]);
        material[..n].copy_from_slice(psk);
        material[n..n + salt.len()].copy_from_slice(salt);
        let subkey = Zeroizing::new(blake3::derive_key(CONTEXT, &material[..n + salt.len()]));
        let raw = UnboundKey::new(method.algorithm(), &subkey[..n])
            .map_err(|_| invalid("cannot construct SS2022 cipher"))?;
        Ok(Self {
            key: LessSafeKey::new(raw),
            counter: 0,
        })
    }
    fn nonce(&mut self) -> io::Result<Nonce> {
        if self.counter >= 1u128 << 96 {
            return Err(invalid("SS2022 nonce space exhausted"));
        }
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&self.counter.to_le_bytes()[..12]);
        self.counter += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }
    fn seal(&mut self, wire: &mut [u8]) -> io::Result<()> {
        let nonce = self.nonce()?;
        let end = wire.len() - TAG;
        let (body, tail) = wire.split_at_mut(end);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), body)
            .map_err(|_| invalid("SS2022 encryption failed"))?;
        tail.copy_from_slice(tag.as_ref());
        Ok(())
    }
    #[cfg(test)]
    fn seal_into(&mut self, plain: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        let start = wire.len();
        wire.extend_from_slice(plain);
        wire.resize(wire.len() + TAG, 0);
        self.seal(&mut wire[start..])
    }
    fn open_slice(&mut self, wire: &mut [u8]) -> io::Result<usize> {
        let nonce = self.nonce()?;
        self.key
            .open_in_place(nonce, Aad::empty(), wire)
            .map(|plain| plain.len())
            .map_err(|_| permission())
    }
    fn open(&mut self, wire: &mut Vec<u8>) -> io::Result<()> {
        let len = self.open_slice(wire)?;
        wire.truncate(len);
        Ok(())
    }
}
#[derive(Default)]
struct Replay {
    entries: HashSet<[u8; SALT_LIMIT]>,
    expiry: VecDeque<(Instant, [u8; SALT_LIMIT])>,
}
impl Replay {
    fn insert(&mut self, salt: [u8; SALT_LIMIT], at: Instant) -> bool {
        while self.expiry.front().is_some_and(|(t, _)| {
            at.saturating_duration_since(*t) >= Duration::from_secs(REPLAY_SECONDS)
        }) {
            if let Some((_, old)) = self.expiry.pop_front() {
                self.entries.remove(&old);
            }
        }
        if self.entries.capacity() > 4096 && self.entries.len() * 4 < self.entries.capacity() {
            self.entries.shrink_to_fit();
            self.expiry.shrink_to_fit();
        }
        if self.entries.len() >= REPLAY_LIMIT || !self.entries.insert(salt) {
            crate::stats::TABLE_SS2022_REPLAY
                .store(self.entries.len(), std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        self.expiry.push_back((at, salt));
        crate::stats::TABLE_SS2022_REPLAY
            .store(self.entries.len(), std::sync::atomic::Ordering::Relaxed);
        true
    }
}
pub(crate) struct UserKey {
    pub psk: Zeroizing<Vec<u8>>,
    pub id: [u8; 16],
}
pub struct Server {
    pub(crate) tag: String,
    method: Method,
    ipsk: Option<Zeroizing<Vec<u8>>>,
    keys: crate::users::List<UserKey>,
    seen: Arc<Mutex<Replay>>,
}
fn decode_psk(method: Method, raw: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    if raw.len() > 64 {
        return Err(invalid("invalid SS2022 base64 key length"));
    }
    let psk = Zeroizing::new(
        STANDARD
            .decode(raw.as_bytes())
            .map_err(|_| invalid("invalid SS2022 base64 key"))?,
    );
    if psk.len() != method.len() {
        return Err(invalid("incorrect SS2022 key length for method"));
    }
    Ok(psk)
}
pub(crate) fn decrypt_identity(
    method: Method,
    ipsk: &[u8],
    salt: &[u8],
    block: &mut [u8; 16],
) -> io::Result<()> {
    let n = method.len();
    let mut mat = Zeroizing::new(Vec::with_capacity(ipsk.len() + salt.len()));
    mat.extend_from_slice(ipsk);
    mat.extend_from_slice(salt);
    let subkey = Zeroizing::new(blake3::derive_key(IDENTITY_CONTEXT, &mat));
    match n {
        16 => {
            let c = Aes128::new_from_slice(&subkey[..16])
                .map_err(|_| invalid("invalid SS2022 identity key"))?;
            c.decrypt_block(block.into());
        }
        32 => {
            let c = Aes256::new_from_slice(&subkey[..32])
                .map_err(|_| invalid("invalid SS2022 identity key"))?;
            c.decrypt_block(block.into());
        }
        _ => return Err(invalid("unsupported SS2022 identity key length")),
    }
    Ok(())
}
impl Server {
    pub fn new(users: &mut crate::users::Builder<'_>, opts: &Ss2022Config) -> io::Result<Self> {
        if opts.listen.port() == 0 {
            return Err(invalid("SS2022 requires a nonzero listen port"));
        }
        let method = match opts.method.as_str() {
            "2022-blake3-aes-128-gcm" => Method::Aes128,
            "2022-blake3-aes-256-gcm" => Method::Aes256,
            "2022-blake3-chacha20-poly1305" => Method::ChaCha20,
            _ => return Err(invalid("unsupported SS2022 key method")),
        };
        let has_listener_key = !opts.key_env.is_empty() || opts.key.is_some();
        let eih_mode = opts.users.is_some() && has_listener_key;
        let ipsk = if eih_mode {
            let raw = match (!opts.key_env.is_empty(), opts.key.as_deref()) {
                (true, Some(_)) => {
                    return Err(invalid("choose either key-env or inline key, not both"))
                }
                (false, Some(k)) => Zeroizing::new(k.to_owned()),
                (true, None) => crate::users::secret(&opts.key_env)?,
                (false, None) => unreachable!(),
            };
            Some(decode_psk(method, &raw)?)
        } else {
            None
        };
        let (fields, cap) = if eih_mode {
            ([("", None), ("", None), ("", None)], 1024)
        } else {
            (
                [("", None), ("", None), (&opts.key_env, opts.key.as_deref())],
                8,
            )
        };
        let keys = users.build_capped(
            format!("ss2022@{}", opts.listen),
            &opts.users,
            fields,
            [false, false, true],
            cap,
            |user| {
                let psk = decode_psk(method, &user.key()?)?;
                let hash = blake3::hash(&psk);
                let mut id = [0u8; 16];
                id.copy_from_slice(&hash.as_bytes()[..16]);
                Ok(UserKey { psk, id })
            },
            |v| &v.psk[..],
        )?;
        Ok(Self {
            tag: opts.tag.clone().unwrap_or_else(|| "ss2022".to_owned()),
            method,
            ipsk,
            keys,
            seen: Arc::new(Mutex::new(Replay::default())),
        })
    }
    async fn read_handshake(&self, sock: &mut TcpStream) -> io::Result<Handshake> {
        let n = self.method.len();
        let mut salt = [0; SALT_LIMIT];
        sock.read_exact(&mut salt[..n]).await?;
        let (index, mut cipher, mut buf) = if let Some(ipsk) = &self.ipsk {
            let mut eih = [0u8; 16];
            sock.read_exact(&mut eih).await?;
            decrypt_identity(self.method, ipsk, &salt[..n], &mut eih)?;
            let (index, user_key) = self
                .keys
                .iter()
                .enumerate()
                .find(|(_, (k, _))| bool::from(k.id.ct_eq(&eih)))
                .map(|(i, (k, _))| (i, k))
                .ok_or_else(permission)?;
            let mut wire = [0; REQUEST_FIXED + TAG];
            sock.read_exact(&mut wire).await?;
            let mut trial = wire.to_vec();
            let mut cipher = Cipher::new(self.method, &user_key.psk, &salt[..n])?;
            cipher.open(&mut trial).map_err(|_| permission())?;
            (index, cipher, trial)
        } else {
            let mut wire = [0; REQUEST_FIXED + TAG];
            sock.read_exact(&mut wire).await?;
            self.keys
                .iter()
                .enumerate()
                .find_map(|(i, (k, _))| {
                    let mut trial = wire.to_vec();
                    let mut cipher = Cipher::new(self.method, &k.psk, &salt[..n]).ok()?;
                    cipher.open(&mut trial).ok()?;
                    Some((i, cipher, trial))
                })
                .ok_or_else(permission)?
        };
        let ts = u64::from_be_bytes(
            buf[1..9]
                .try_into()
                .map_err(|_| invalid("invalid SS2022 timestamp"))?,
        );
        if buf[0] != 0 || ts.abs_diff(now()?) > 30 {
            return Err(permission());
        }
        let count = u16::from_be_bytes([buf[9], buf[10]]) as usize;
        if count < 6 {
            return Err(invalid("invalid SS2022 variable header length"));
        }
        encrypted_exact(sock, &mut cipher, &mut buf, count).await?;
        let mut frame = buf.as_slice();
        let atyp = frame.read_u8().await?;
        let target = read_target(&mut frame, atyp, true).await?;
        if target.port == 0 && !target.host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa") {
            return Err(invalid("invalid SS2022 destination port"));
        }
        let pad = frame.read_u16().await? as usize;
        if pad > 900 || frame.len() < pad || frame.is_empty() {
            return Err(invalid("invalid SS2022 padding or empty initial request"));
        }
        if ts.abs_diff(now()?) > 30 {
            return Err(permission());
        }
        let offset = buf.len() - frame.len() + pad;
        let payload = buf.split_off(offset);
        let fresh = self
            .seen
            .lock()
            .map_err(|_| invalid("SS2022 replay table unavailable"))?
            .insert(salt, Instant::now());
        if !fresh {
            return Err(permission());
        }
        Ok(Handshake {
            index,
            target,
            payload,
            salt,
            cipher,
        })
    }
    pub async fn serve(
        &self,
        mut sock: TcpStream,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        sock.set_nodelay(true)?;
        mark(Stage::Auth);
        let mut h = timeout(
            Duration::from_secs(conf.handshake_timeout_seconds),
            self.read_handshake(&mut sock),
        )
        .await??;
        let (user_key, account) = &self.keys[h.index];
        let _lease = account.enter()?;
        let n = self.method.len();
        let mut salt = [0; SALT_LIMIT];
        SystemRandom::new()
            .fill(&mut salt[..n])
            .map_err(|_| io::Error::other("SS2022 random generator unavailable"))?;
        let cipher = Cipher::new(self.method, &user_key.psk, &salt[..n])?;
        let is_uot = h
            .target
            .host
            .eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa");
        let is_mux = crate::mux::is_mux_target(&h.target.host);
        if is_uot || is_mux {
            mark(if is_mux { Stage::Mux } else { Stage::Udp });
            let (relay_stream, bridge) = tokio::io::duplex(32768);
            let relay_task = relay(
                sock,
                Box::new(bridge),
                h,
                cipher,
                &salt[..n],
                Duration::from_secs(conf.idle_timeout_seconds),
            );
            if is_mux {
                let mux_task = crate::mux::serve(
                    &crate::stats::SS.mux_stream,
                    Box::new(relay_stream),
                    conf.clone(),
                    rules.clone(),
                    account.clone(),
                    self.tag.clone(),
                );
                return tokio::select! {
                    r = relay_task => r,
                    r = mux_task => r,
                };
            } else {
                let uot_task = crate::trojan_udp::relay_uot(
                    relay_stream,
                    &conf,
                    &rules,
                    account,
                    Some(&self.tag),
                );
                return tokio::select! {
                    r = relay_task => r,
                    r = uot_task => r,
                };
            }
        }
        let sniffed = if conf.sniff && !h.payload.is_empty() {
            crate::sniff::sniff_bytes(&h.payload)
        } else {
            crate::sniff::Sniffed::default()
        };
        if h.target.host.parse::<std::net::IpAddr>().is_ok() {
            if let Some(domain) = sniffed.domain {
                h.target.host = domain;
            }
        }
        let ctx = RouteContext {
            port: h.target.port,
            network: Some(NetKind::Tcp),
            inbound: Some(&self.tag),
            user: Some(account.name()),
            protocol: sniffed.protocol,
        };
        mark(Stage::Dial);
        let upstream = timeout(
            Duration::from_secs(conf.connect_timeout_seconds),
            outbound::connect_for(&h.target, &conf, &rules, &ctx),
        )
        .await?
        .map_err(crate::outbound::dial_error)?;
        mark(Stage::Relay);
        relay(
            sock,
            account.meter(upstream.stream),
            h,
            cipher,
            &salt[..n],
            Duration::from_secs(conf.idle_timeout_seconds),
        )
        .await
    }
}
struct Handshake {
    index: usize,
    target: Target,
    payload: Vec<u8>,
    salt: [u8; SALT_LIMIT],
    cipher: Cipher,
}
async fn encrypted_exact<R: AsyncRead + Unpin>(
    read: &mut R,
    cipher: &mut Cipher,
    buf: &mut Vec<u8>,
    plain: usize,
) -> io::Result<()> {
    buf.resize(plain + TAG, 0);
    read.read_exact(buf).await?;
    cipher.open(buf)
}
async fn relay(
    sock: TcpStream,
    upstream: Stream,
    h: Handshake,
    mut tx: Cipher,
    salt: &[u8],
    idle: Duration,
) -> io::Result<()> {
    let (mut cr, mut cw) = sock.into_split();
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let clock = Instant::now();
    let last = AtomicU64::new(0);
    let mark = || {
        last.fetch_max(clock.elapsed().as_millis() as u64, Relaxed);
    };
    let Handshake {
        payload,
        salt: request_salt,
        cipher: mut rx,
        ..
    } = h;
    let send = async {
        if !payload.is_empty() {
            uw.write_all(&payload)
                .await
                .map_err(crate::endings::upstream)?;
            mark();
        }
        drop(payload);
        let mut buf = Vec::new();
        let mut length = [0u8; 2 + TAG];
        loop {
            if cr
                .read(&mut length[..1])
                .await
                .map_err(crate::endings::client)?
                == 0
            {
                break;
            }
            cr.read_exact(&mut length[1..])
                .await
                .map_err(crate::endings::client)?;
            rx.open_slice(&mut length)?;
            let n = u16::from_be_bytes([length[0], length[1]]) as usize;
            encrypted_exact(&mut cr, &mut rx, &mut buf, n)
                .await
                .map_err(crate::endings::client)?;
            if n > 0 {
                uw.write_all(&buf).await.map_err(crate::endings::upstream)?;
                mark();
            }
        }
        uw.shutdown().await.map_err(crate::endings::upstream)
    };
    let receive = async {
        // Read directly into the output frame, reserving room for the longest
        // first-response header and the payload authentication tag.
        const PREFIX: usize = 2 * SALT_LIMIT + 11 + TAG;
        let mut first = true;
        let mut wire = vec![0; PREFIX + CHUNK + TAG];
        loop {
            let n = ur
                .read(&mut wire[PREFIX..PREFIX + CHUNK])
                .await
                .map_err(crate::endings::upstream)?;
            if n == 0 {
                break;
            }
            let len = (n as u16).to_be_bytes();
            let header_end = PREFIX - TAG;
            let start = if first {
                first = false;
                let header = header_end - (11 + salt.len());
                let start = header - salt.len();
                wire[start..header].copy_from_slice(salt);
                wire[header] = 1;
                wire[header + 1..header + 9].copy_from_slice(&now()?.to_be_bytes());
                wire[header + 9..header_end - 2].copy_from_slice(&request_salt[..salt.len()]);
                wire[header_end - 2..header_end].copy_from_slice(&len);
                tx.seal(&mut wire[header..PREFIX])?;
                start
            } else {
                let start = header_end - 2;
                wire[start..header_end].copy_from_slice(&len);
                tx.seal(&mut wire[start..PREFIX])?;
                start
            };
            let end = PREFIX + n + TAG;
            tx.seal(&mut wire[PREFIX..end])?;
            cw.write_all(&wire[start..end])
                .await
                .map_err(crate::endings::client)?;
            mark();
        }
        cw.shutdown().await.map_err(crate::endings::client)
    };
    let expiry = async {
        loop {
            let elapsed = Duration::from_millis(
                (clock.elapsed().as_millis() as u64).saturating_sub(last.load(Relaxed)),
            );
            if elapsed >= idle {
                break;
            }
            sleep(idle - elapsed).await;
        }
    };
    tokio::select! {
        v=async{tokio::try_join!(send,receive)}=>v.map(|_|()),
        _=expiry=>Err(crate::stats::idle_expiry()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cipher_chunks_and_wrong_key() {
        for m in [Method::Aes128, Method::Aes256, Method::ChaCha20] {
            let len = m.len();
            let psk = vec![3; len];
            let salt = vec![4; len];
            let mut tx = Cipher::new(m, &psk, &salt).unwrap();
            let mut rx = Cipher::new(m, &psk, &salt).unwrap();
            let mut wire = Vec::new();
            for msg in [b"one".as_slice(), b"two"] {
                wire.clear();
                tx.seal_into(msg, &mut wire).unwrap();
                let mut wrong = Cipher::new(m, &vec![9; len], &salt).unwrap();
                assert!(wrong.open(&mut wire.clone()).is_err());
                rx.open(&mut wire).unwrap();
                assert_eq!(wire, msg);
            }
        }
    }
    #[tokio::test]
    async fn rejects_stale_corrupt_and_replayed_tcp_header() {
        let psk = Zeroizing::new(vec![7; 16]);
        let id: [u8; 16] = blake3::hash(&psk).as_bytes()[..16].try_into().unwrap();
        let server = Server {
            tag: "ss2022".to_owned(),
            method: Method::Aes128,
            ipsk: None,
            keys: vec![(UserKey { psk, id }, crate::users::Account::test())],
            seen: Arc::new(Mutex::new(Replay::default())),
        };
        fn frame(stamp: u64, salt: [u8; 16]) -> Vec<u8> {
            let mut wire = salt.to_vec();
            let mut tx = Cipher::new(Method::Aes128, &[7; 16], &salt).unwrap();
            let payload = b"\x01\x7f\0\0\x01\0\x35\0\0payload";
            let mut fixed = vec![0];
            fixed.extend_from_slice(&stamp.to_be_bytes());
            fixed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            tx.seal_into(&fixed, &mut wire).unwrap();
            tx.seal_into(payload, &mut wire).unwrap();
            wire
        }
        async fn check(server: &Server, wire: &[u8]) -> io::Result<Handshake> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, (mut incoming, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            )
            .unwrap();
            client.write_all(wire).await.unwrap();
            client.shutdown().await.unwrap();
            server.read_handshake(&mut incoming).await
        }
        let good = frame(now().unwrap(), [1; 16]);
        let ok = check(&server, &good).await.unwrap();
        assert_eq!(ok.payload, b"payload");
        assert!(check(&server, &good).await.is_err());
        assert!(check(&server, &frame(now().unwrap() - 90, [2; 16]))
            .await
            .is_err());
        let mut corrupted = frame(now().unwrap(), [3; 16]);
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(check(&server, &corrupted).await.is_err());
        assert!(check(&server, &frame(now().unwrap(), [3; 16]))
            .await
            .is_ok());
    }
    #[test]
    fn replay_expires_once() {
        let mut r = Replay::default();
        let now = Instant::now();
        let salt = [1; 32];
        assert!(r.insert(salt, now));
        assert!(!r.insert(salt, now + Duration::from_secs(59)));
        assert!(!r.insert(salt, now + Duration::from_secs(60)));
        assert!(r.insert(salt, now + Duration::from_secs(61)));
        assert!(!r.insert(salt, now + Duration::from_secs(61)));
    }
}
