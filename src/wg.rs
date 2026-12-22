//! Userspace WireGuard / Cloudflare WARP outbound (Noise_IKpsk2 + RFC 7693 BLAKE2s + smoltcp L3/L4 TCP/UDP).
use crate::{
    config::OutboundConfig,
    dns::{Resolver, Strategy},
    inbound::{authority, Outcome, Target},
    outbound::DirectOptions,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ipnet::IpNet;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address},
};
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::Notify,
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

const MSG_INIT: u8 = 1;
const MSG_RESP: u8 = 2;
const MSG_COOKIE: u8 = 3;
const MSG_DATA: u8 = 4;

const REKEY_AFTER_SECS: u64 = 120;
const REJECT_AFTER_SECS: u64 = 180;
const KEEPALIVE_SECS: u64 = 25;
const HANDSHAKE_RETRY_SECS: u64 = 5;
const MAX_DEV_QUEUE: usize = 512;
const TCP_RING_BYTES: usize = 65_536;
const UDP_META_SLOTS: usize = 128;
const UDP_PAYLOAD_BYTES: usize = 65_536;

// RFC 7693 BLAKE2s-256 constants
const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn b2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn b2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    let mut m = [0u32; 16];
    let (chunks, _) = block.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        m[idx] = u32::from_le_bytes(*chunk);
    }
    for s in &BLAKE2S_SIGMA {
        b2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

struct Blake2s {
    h: [u32; 8],
    buf: [u8; 64],
    fill: usize,
    t: u64,
    outlen: usize,
}

impl Blake2s {
    fn new(outlen: usize, key: &[u8]) -> Self {
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 | ((key.len() as u32) << 8) | (outlen as u32);
        let mut s = Self {
            h,
            buf: [0u8; 64],
            fill: 0,
            t: 0,
            outlen,
        };
        if !key.is_empty() {
            let mut key_block = [0u8; 64];
            key_block[..key.len().min(32)].copy_from_slice(&key[..key.len().min(32)]);
            s.update(&key_block);
        }
        s
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.fill == 64 {
                self.t = self.t.wrapping_add(64);
                let block = self.buf;
                b2s_compress(&mut self.h, &block, self.t, false);
                self.fill = 0;
            }
            let take = data.len().min(64 - self.fill);
            self.buf[self.fill..self.fill + take].copy_from_slice(&data[..take]);
            self.fill += take;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.fill as u64);
        self.buf[self.fill..].fill(0);
        let block = self.buf;
        b2s_compress(&mut self.h, &block, self.t, true);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        if self.outlen < 32 {
            out[self.outlen..].fill(0);
        }
        out
    }
}

fn b2s_hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut s = Blake2s::new(32, &[]);
    s.update(a);
    s.update(b);
    s.finalize()
}

fn b2s_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut s = Blake2s::new(16, key);
    s.update(data);
    let full = s.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn hmac_b2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    let k = if key.len() > 64 {
        b2s_hash2(key, &[]).to_vec()
    } else {
        key.to_vec()
    };
    for (i, &b) in k.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let inner = Zeroizing::new(b2s_hash2(&ipad[..], data));
    b2s_hash2(&opad[..], &inner[..])
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = Zeroizing::new(hmac_b2s(key, input));
    Zeroizing::new(hmac_b2s(&*prk, &[0x01]))
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let prk = Zeroizing::new(hmac_b2s(key, input));
    let t1 = Zeroizing::new(hmac_b2s(&*prk, &[0x01]));
    let mut m2 = Zeroizing::new([0u8; 33]);
    m2[..32].copy_from_slice(&*t1);
    m2[32] = 0x02;
    let t2 = Zeroizing::new(hmac_b2s(&*prk, &m2[..]));
    (t1, t2)
}

type Kdf3Keys = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
);

fn kdf3(key: &[u8; 32], input: &[u8]) -> Kdf3Keys {
    let prk = Zeroizing::new(hmac_b2s(key, input));
    let t1 = Zeroizing::new(hmac_b2s(&*prk, &[0x01]));
    let mut m = Zeroizing::new([0u8; 33]);
    m[..32].copy_from_slice(&*t1);
    m[32] = 0x02;
    let t2 = Zeroizing::new(hmac_b2s(&*prk, &m[..]));
    m[..32].copy_from_slice(&*t2);
    m[32] = 0x03;
    let t3 = Zeroizing::new(hmac_b2s(&*prk, &m[..]));
    (t1, t2, t3)
}

fn chacha_seal(key: &[u8; 32], counter: u64, aad: &[u8], plain: &[u8]) -> io::Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| io::Error::other("invalid WireGuard ChaCha20 key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    let mut out = plain.to_vec();
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut out,
    )
    .map_err(|_| io::Error::other("WireGuard ChaCha20 seal failed"))?;
    Ok(out)
}

fn chacha_open(key: &[u8; 32], counter: u64, aad: &[u8], cipher: &mut [u8]) -> io::Result<usize> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| io::Error::other("invalid WireGuard ChaCha20 key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    let plain = aead
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), cipher)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WireGuard AEAD open failed"))?;
    Ok(plain.len())
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut st = [0u32; 16];
    st[0..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for i in 0..8 {
        st[4 + i] =
            u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in 0..4 {
        st[12 + i] = u32::from_le_bytes([
            nonce16[4 * i],
            nonce16[4 * i + 1],
            nonce16[4 * i + 2],
            nonce16[4 * i + 3],
        ]);
    }
    let qr = |s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    };
    for _ in 0..10 {
        qr(&mut st, 0, 4, 8, 12);
        qr(&mut st, 1, 5, 9, 13);
        qr(&mut st, 2, 6, 10, 14);
        qr(&mut st, 3, 7, 11, 15);
        qr(&mut st, 0, 5, 10, 15);
        qr(&mut st, 1, 6, 11, 12);
        qr(&mut st, 2, 7, 8, 13);
        qr(&mut st, 3, 4, 9, 14);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, w) in st[0..4].iter().chain(st[12..16].iter()).enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn xchacha_open(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    aad: &[u8],
    cipher: &mut [u8],
) -> io::Result<usize> {
    let n16: [u8; 16] = nonce24[..16]
        .try_into()
        .map_err(|_| io::Error::other("bad nonce24"))?;
    let subkey = hchacha20(key, &n16);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*subkey)
        .map_err(|_| io::Error::other("invalid XChaCha key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut n12 = [0u8; 12];
    n12[4..].copy_from_slice(&nonce24[16..24]);
    let plain = aead
        .open_in_place(Nonce::assume_unique_for_key(n12), Aad::from(aad), cipher)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XChaCha AEAD failed"))?;
    Ok(plain.len())
}

fn tai64n_now() -> [u8; 12] {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = d.subsec_nanos() & !((1 << 24) - 1); // quantized cleanly per WG convention or raw
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

#[derive(Default)]
struct ReplayWindow {
    last: u64,
    bitmap: [u64; 32], // 2048-bit sliding window
    seen_zero: bool,
}

impl ReplayWindow {
    fn check_and_mark(&mut self, counter: u64) -> bool {
        if counter == 0 {
            if self.seen_zero || self.last >= 2048 {
                return false;
            }
            self.seen_zero = true;
            return true;
        }
        if counter > self.last {
            let diff = counter - self.last;
            if diff >= 2048 {
                self.bitmap.fill(0);
            } else {
                let word_shift = (diff / 64) as usize;
                let bit_shift = (diff % 64) as u32;
                let mut next = [0u64; 32];
                for (i, &lo) in self.bitmap.iter().enumerate() {
                    let src = i + word_shift;
                    if src < 32 {
                        next[src] |= lo << bit_shift;
                        if bit_shift > 0 && src + 1 < 32 {
                            next[src + 1] |= lo >> (64 - bit_shift);
                        }
                    }
                }
                self.bitmap = next;
                // Mark previous self.last
                if (diff as usize) < 2048 {
                    let wi = (diff as usize) / 64;
                    let bi = diff % 64;
                    if wi < 32 {
                        self.bitmap[wi] |= 1u64 << bi;
                    }
                }
            }
            self.last = counter;
            return true;
        }
        let back = self.last - counter;
        if back == 0 || back >= 2048 {
            return false;
        }
        let wi = (back as usize) / 64;
        let bi = back % 64;
        let mask = 1u64 << bi;
        if (self.bitmap[wi] & mask) != 0 {
            return false;
        }
        self.bitmap[wi] |= mask;
        true
    }
}

struct SessionKeys {
    local_idx: u32,
    remote_idx: u32,
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_counter: u64,
    replay: ReplayWindow,
    created: StdInstant,
}

struct PendingHandshake {
    sender_idx: u32,
    e_priv: StaticSecret,
    c: Zeroizing<[u8; 32]>,
    h: Zeroizing<[u8; 32]>,
    mac1: [u8; 16],
}

#[derive(Clone)]
pub struct WgConfig {
    pub tag: String,
    pub server: Target,
    pub private_key: Zeroizing<[u8; 32]>,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Zeroizing<[u8; 32]>,
    pub local_addrs: Vec<IpNet>,
    pub mtu: u16,
    pub reserved: [u8; 3],
    pub direct_opts: DirectOptions,
    pub strategy: Option<Strategy>,
}

fn bad_wg(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn decode_b64_32(raw: &str, label: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    let n = STANDARD
        .decode_slice(raw.trim().as_bytes(), &mut out[..])
        .map_err(|_| bad_wg(label))?;
    if n != 32 {
        return Err(bad_wg(label));
    }
    Ok(out)
}

pub fn parse_outbound(ob: &OutboundConfig) -> io::Result<WgConfig> {
    let server = ob
        .server
        .as_deref()
        .ok_or_else(|| bad_wg("wireguard outbound requires server endpoint"))
        .and_then(authority)?;

    let raw_priv = match (&ob.private_key_env, &ob.private_key) {
        (Some(_), Some(_)) => {
            return Err(bad_wg("choose either private-key or private-key-env"));
        }
        (Some(name), None) => Zeroizing::new(
            std::env::var(name).map_err(|_| bad_wg("missing wireguard private-key-env"))?,
        ),
        (None, Some(k)) => Zeroizing::new(k.clone()),
        (None, None) => return Err(bad_wg("wireguard outbound requires private-key")),
    };
    let private_key = decode_b64_32(&raw_priv, "invalid wireguard base64 private-key")?;

    let raw_peer = ob
        .peer_public_key
        .as_deref()
        .ok_or_else(|| bad_wg("wireguard outbound requires peer-public-key"))?;
    let peer_pub = decode_b64_32(raw_peer, "invalid wireguard peer-public-key")?;

    let raw_psk = match (&ob.preshared_key_env, &ob.preshared_key) {
        (Some(_), Some(_)) => {
            return Err(bad_wg("choose either preshared-key or preshared-key-env"));
        }
        (Some(name), None) => {
            Some(Zeroizing::new(std::env::var(name).map_err(|_| {
                bad_wg("missing wireguard preshared-key-env")
            })?))
        }
        (None, Some(k)) => Some(Zeroizing::new(k.clone())),
        (None, None) => None,
    };
    let preshared_key = match raw_psk {
        Some(raw) => decode_b64_32(&raw, "invalid wireguard preshared-key")?,
        None => Zeroizing::new([0u8; 32]),
    };

    if ob.local_address.is_empty() {
        return Err(bad_wg("wireguard outbound requires local-address"));
    }
    let mut local_addrs = Vec::with_capacity(ob.local_address.len());
    for raw_cidr in &ob.local_address {
        let net = raw_cidr
            .parse::<IpNet>()
            .map_err(|_| bad_wg("invalid wireguard local-address CIDR"))?;
        local_addrs.push(net);
    }

    let mtu = ob.mtu.unwrap_or(1280).clamp(576, 1420);
    let mut reserved = [0u8; 3];
    if !ob.reserved.is_empty() {
        if ob.reserved.len() != 3 {
            return Err(bad_wg("wireguard reserved must contain exactly 3 bytes"));
        }
        reserved.copy_from_slice(&ob.reserved);
    }

    let strategy = ob
        .domain_strategy
        .as_deref()
        .map(Strategy::parse)
        .transpose()?;

    Ok(WgConfig {
        tag: ob.tag.clone(),
        server,
        private_key,
        peer_public_key: *peer_pub,
        preshared_key,
        local_addrs,
        mtu,
        reserved,
        direct_opts: DirectOptions {
            bind_address: ob.bind_address,
            bind_addresses: ob.bind_addresses.clone(),
            egress_rr: Arc::new(AtomicUsize::new(0)),
            bind_interface: ob.bind_interface.clone(),
            routing_mark: ob.routing_mark,
            tcp_fast_open: ob.tcp_fast_open,
            domain_strategy: strategy,
        },
        strategy,
    })
}

struct WgCrypto {
    static_secret: StaticSecret,
    static_pub: [u8; 32],
    peer_pub: PublicKey,
    peer_pub_bytes: [u8; 32],
    psk: Zeroizing<[u8; 32]>,
    reserved: [u8; 3],
    rng: SystemRandom,
    cookie: Option<([u8; 16], StdInstant)>,
    pending: Option<PendingHandshake>,
    current: Option<SessionKeys>,
    previous: Option<SessionKeys>,
}

impl WgCrypto {
    fn new(cfg: &WgConfig) -> Self {
        let static_secret = StaticSecret::from(*cfg.private_key);
        let static_pub = PublicKey::from(&static_secret).to_bytes();
        Self {
            static_secret,
            static_pub,
            peer_pub: PublicKey::from(cfg.peer_public_key),
            peer_pub_bytes: cfg.peer_public_key,
            psk: cfg.preshared_key.clone(),
            reserved: cfg.reserved,
            rng: SystemRandom::new(),
            cookie: None,
            pending: None,
            current: None,
            previous: None,
        }
    }

    fn needs_rekey(&self) -> bool {
        match &self.current {
            None => true,
            Some(s) => {
                s.created.elapsed().as_secs() >= REKEY_AFTER_SECS || s.send_counter >= (1 << 50)
            }
        }
    }

    fn build_initiation(&mut self) -> io::Result<[u8; 148]> {
        let mut c = Zeroizing::new(b2s_hash2(WG_CONSTRUCTION, &[]));
        let mut h = Zeroizing::new(b2s_hash2(&*c, WG_IDENTIFIER));
        h = Zeroizing::new(b2s_hash2(&*h, &self.peer_pub_bytes));

        let mut e_bytes = Zeroizing::new([0u8; 32]);
        self.rng
            .fill(&mut e_bytes[..])
            .map_err(|_| io::Error::other("WG RNG failed"))?;
        let e_priv = StaticSecret::from(*e_bytes);
        let e_pub = PublicKey::from(&e_priv).to_bytes();

        let mut idx_bytes = [0u8; 4];
        self.rng
            .fill(&mut idx_bytes)
            .map_err(|_| io::Error::other("WG RNG failed"))?;
        let mut sender_idx = u32::from_le_bytes(idx_bytes);
        if sender_idx == 0 {
            sender_idx = 1;
        }

        h = Zeroizing::new(b2s_hash2(&*h, &e_pub));
        c = kdf1(&c, &e_pub);

        let ss_es = Zeroizing::new(e_priv.diffie_hellman(&self.peer_pub).to_bytes());
        let (c_next, k1) = kdf2(&c, &*ss_es);
        c = c_next;
        let enc_static = chacha_seal(&k1, 0, &*h, &self.static_pub)?;
        h = Zeroizing::new(b2s_hash2(&*h, &enc_static));

        let ss_ss = Zeroizing::new(self.static_secret.diffie_hellman(&self.peer_pub).to_bytes());
        let (c_next2, k2) = kdf2(&c, &*ss_ss);
        c = c_next2;
        let ts = tai64n_now();
        let enc_ts = chacha_seal(&k2, 0, &*h, &ts)?;
        h = Zeroizing::new(b2s_hash2(&*h, &enc_ts));

        let mut pkt = [0u8; 148];
        pkt[0] = MSG_INIT;
        pkt[1..4].copy_from_slice(&self.reserved);
        pkt[4..8].copy_from_slice(&sender_idx.to_le_bytes());
        pkt[8..40].copy_from_slice(&e_pub);
        pkt[40..88].copy_from_slice(&enc_static);
        pkt[88..116].copy_from_slice(&enc_ts);

        let mac1_key = b2s_hash2(LABEL_MAC1, &self.peer_pub_bytes);
        let mac1 = b2s_mac16(&mac1_key, &pkt[..116]);
        pkt[116..132].copy_from_slice(&mac1);

        if let Some((cookie, at)) = &self.cookie {
            if at.elapsed().as_secs() < 120 {
                let mac2 = b2s_mac16(cookie, &pkt[..132]);
                pkt[132..148].copy_from_slice(&mac2);
            }
        }

        self.pending = Some(PendingHandshake {
            sender_idx,
            e_priv,
            c,
            h,
            mac1,
        });
        Ok(pkt)
    }

    fn handle_response(&mut self, pkt: &[u8]) -> io::Result<bool> {
        if pkt.len() != 92 || pkt[0] != MSG_RESP {
            return Ok(false);
        }
        let Some(pending) = self.pending.as_ref() else {
            return Ok(false);
        };
        let remote_idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        let recv_idx = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
        if recv_idx != pending.sender_idx {
            return Ok(false);
        }
        let mut e_resp_bytes = [0u8; 32];
        e_resp_bytes.copy_from_slice(&pkt[12..44]);
        let e_resp = PublicKey::from(e_resp_bytes);

        let mut c = kdf1(&pending.c, &e_resp_bytes);
        let mut h = Zeroizing::new(b2s_hash2(&*pending.h, &e_resp_bytes));

        let dh_ee = Zeroizing::new(pending.e_priv.diffie_hellman(&e_resp).to_bytes());
        c = kdf1(&c, &*dh_ee);

        let dh_se = Zeroizing::new(self.static_secret.diffie_hellman(&e_resp).to_bytes());
        c = kdf1(&c, &*dh_se);

        let (c_final, tau, k) = kdf3(&c, &*self.psk);
        c = c_final;
        h = Zeroizing::new(b2s_hash2(&*h, &*tau));

        let mut enc_nothing = [0u8; 16];
        enc_nothing.copy_from_slice(&pkt[44..60]);
        let plain_len = chacha_open(&k, 0, &*h, &mut enc_nothing)?;
        if plain_len != 0 {
            return Err(bad_wg("non-empty encrypted nothing in WG response"));
        }

        let (send_key, recv_key) = kdf2(&c, &[]);
        let new_session = SessionKeys {
            local_idx: recv_idx,
            remote_idx,
            send_key,
            recv_key,
            send_counter: 0,
            replay: ReplayWindow::default(),
            created: StdInstant::now(),
        };
        self.previous = self.current.take();
        self.current = Some(new_session);
        self.pending = None;
        Ok(true)
    }

    fn handle_cookie(&mut self, pkt: &[u8]) {
        if pkt.len() != 64 || pkt[0] != MSG_COOKIE {
            return;
        }
        let Some(pending) = &self.pending else {
            return;
        };
        let recv_idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if recv_idx != pending.sender_idx {
            return;
        }
        let cookie_key = b2s_hash2(LABEL_COOKIE, &self.peer_pub_bytes);
        let Ok(nonce24): Result<[u8; 24], _> = pkt[8..32].try_into() else {
            return;
        };
        let mut cipher = [0u8; 32];
        cipher.copy_from_slice(&pkt[32..64]);
        if let Ok(n) = xchacha_open(&cookie_key, &nonce24, &pending.mac1, &mut cipher) {
            if n == 16 {
                let mut c = [0u8; 16];
                c.copy_from_slice(&cipher[..16]);
                self.cookie = Some((c, StdInstant::now()));
            }
        }
    }

    fn encrypt_transport(&mut self, ip_pkt: &[u8]) -> Option<Vec<u8>> {
        let s = self.current.as_mut()?;
        if s.created.elapsed().as_secs() >= REJECT_AFTER_SECS {
            return None;
        }
        let padded_len = (ip_pkt.len() + 15) & !15;
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(ip_pkt);
        padded.resize(padded_len, 0u8);

        let ctr = s.send_counter;
        s.send_counter = s.send_counter.checked_add(1)?;
        let cipher = chacha_seal(&s.send_key, ctr, &[], &padded).ok()?;
        let mut out = Vec::with_capacity(16 + cipher.len());
        out.push(MSG_DATA);
        out.extend_from_slice(&self.reserved);
        out.extend_from_slice(&s.remote_idx.to_le_bytes());
        out.extend_from_slice(&ctr.to_le_bytes());
        out.extend_from_slice(&cipher);
        Some(out)
    }

    fn decrypt_transport(&mut self, pkt: &mut [u8]) -> Option<Vec<u8>> {
        if pkt.len() < 32 || pkt[0] != MSG_DATA {
            return None;
        }
        let recv_idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        let ctr = u64::from_le_bytes([
            pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13], pkt[14], pkt[15],
        ]);
        let sess = if self.current.as_ref().is_some_and(|s| {
            s.local_idx == recv_idx && s.created.elapsed().as_secs() < REJECT_AFTER_SECS
        }) {
            self.current.as_mut()?
        } else if self.previous.as_ref().is_some_and(|s| {
            s.local_idx == recv_idx && s.created.elapsed().as_secs() < REJECT_AFTER_SECS
        }) {
            self.previous.as_mut()?
        } else {
            return None;
        };

        let plain_len = chacha_open(&sess.recv_key, ctr, &[], &mut pkt[16..]).ok()?;
        if !sess.replay.check_and_mark(ctr) {
            return None;
        }
        let plain = &pkt[16..16 + plain_len];
        if plain.is_empty() {
            return None; // keepalive
        }
        let ip_len = match plain[0] >> 4 {
            4 if plain.len() >= 20 => usize::from(u16::from_be_bytes([plain[2], plain[3]])),
            6 if plain.len() >= 40 => 40 + usize::from(u16::from_be_bytes([plain[4], plain[5]])),
            _ => return None,
        };
        if ip_len == 0 || ip_len > plain.len() {
            return None;
        }
        Some(plain[..ip_len].to_vec())
    }
}

struct WgDevice {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct WgRxToken(Vec<u8>);
impl RxToken for WgRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct WgTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for WgTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        if self.0.len() < MAX_DEV_QUEUE {
            self.0.push_back(buf);
        }
        r
    }
}

impl Device for WgDevice {
    type RxToken<'a> = WgRxToken;
    type TxToken<'a> = WgTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((WgRxToken(pkt), WgTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct TunnelState {
    iface: Interface,
    device: WgDevice,
    sockets: SocketSet<'static>,
    crypto: WgCrypto,
    has_v4: bool,
    has_v6: bool,
    ephemeral_seq: u16,
}

impl TunnelState {
    fn next_ephemeral_port(&mut self) -> u16 {
        let next = self.ephemeral_seq;
        self.ephemeral_seq = self.ephemeral_seq.wrapping_add(1);
        49152 + (next % 16383)
    }
}

pub struct WgTunnel {
    cfg: WgConfig,
    dns: Arc<Resolver>,
    state: Mutex<Option<Arc<RunningTunnel>>>,
}

impl Drop for WgTunnel {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(rt) = guard.take() {
                rt.shutdown.store(true, Relaxed);
                rt.notify.notify_waiters();
            }
        }
    }
}

struct RunningTunnel {
    inner: Mutex<TunnelState>,
    notify: Notify,
    ready: tokio::sync::watch::Sender<bool>,
    shutdown: AtomicBool,
    _wg_guard: crate::stats::CounterGuard,
}

impl WgTunnel {
    pub fn new(cfg: WgConfig, dns: Arc<Resolver>) -> Self {
        Self {
            cfg,
            dns,
            state: Mutex::new(None),
        }
    }

    pub fn tag(&self) -> &str {
        &self.cfg.tag
    }

    async fn ensure_running(&self) -> Result<Arc<RunningTunnel>, Outcome> {
        if let Ok(guard) = self.state.lock() {
            if let Some(rt) = &*guard {
                return Ok(rt.clone());
            }
        }
        let addrs =
            crate::outbound::resolve_target_ips(&self.cfg.server, &self.dns, self.cfg.strategy)
                .await?;
        let remote = addrs.into_iter().next().ok_or(Outcome::Unavailable)?;
        let bind_addr: SocketAddr = if remote.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr).map_err(|_| Outcome::Unavailable)?;
        std_sock
            .set_nonblocking(true)
            .map_err(|_| Outcome::Unavailable)?;
        let udp_sock = UdpSocket::from_std(std_sock).map_err(|_| Outcome::Unavailable)?;
        crate::outbound::apply_direct_udp_opts(&udp_sock, &self.cfg.direct_opts)
            .map_err(|_| Outcome::Unavailable)?;
        udp_sock
            .connect(SocketAddr::new(remote, self.cfg.server.port))
            .await
            .map_err(|_| Outcome::Unavailable)?;

        let mut device = WgDevice {
            mtu: usize::from(self.cfg.mtu),
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        let mut has_v4 = false;
        let mut has_v6 = false;
        iface.update_ip_addrs(|cidrs| {
            for net in &self.cfg.local_addrs {
                match net.addr() {
                    IpAddr::V4(v4) => {
                        has_v4 = true;
                        let _ = cidrs.push(IpCidr::new(IpAddress::Ipv4(v4), net.prefix_len()));
                    }
                    IpAddr::V6(v6) => {
                        has_v6 = true;
                        let _ = cidrs.push(IpCidr::new(IpAddress::Ipv6(v6), net.prefix_len()));
                    }
                }
            }
        });
        if has_v4 {
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::UNSPECIFIED);
        }
        if has_v6 {
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::UNSPECIFIED);
        }

        let mut crypto = WgCrypto::new(&self.cfg);
        let init_pkt = crypto
            .build_initiation()
            .map_err(|_| Outcome::Unavailable)?;
        let _ = udp_sock.send(&init_pkt).await;

        let rt = Arc::new(RunningTunnel {
            inner: Mutex::new(TunnelState {
                iface,
                device,
                sockets: SocketSet::new(vec![]),
                crypto,
                has_v4,
                has_v6,
                ephemeral_seq: 0,
            }),
            notify: Notify::new(),
            ready: tokio::sync::watch::channel(false).0,
            shutdown: AtomicBool::new(false),
            _wg_guard: crate::stats::CounterGuard::enter(&crate::stats::TABLE_WG_TUNNELS),
        });

        let spawned = {
            let mut guard = self.state.lock().map_err(|_| Outcome::Unavailable)?;
            if let Some(existing) = &*guard {
                existing.clone()
            } else {
                *guard = Some(rt.clone());
                let rt_bg = rt.clone();
                tokio::spawn(async move { run_reactor(rt_bg, udp_sock).await });
                rt
            }
        };
        Ok(spawned)
    }

    pub async fn connect_tcp(
        &self,
        t: &Target,
        dial_timeout: Duration,
    ) -> Result<(crate::outbound::Stream, SocketAddr), Outcome> {
        let rt = self.ensure_running().await?;
        let ips = crate::outbound::resolve_target_ips(t, &self.dns, self.cfg.strategy).await?;
        let dst_ip = {
            let guard = rt.inner.lock().map_err(|_| Outcome::Unavailable)?;
            ips.into_iter()
                .find(|ip| (ip.is_ipv4() && guard.has_v4) || (ip.is_ipv6() && guard.has_v6))
                .ok_or(Outcome::Unavailable)?
        };

        // Wait up to dial_timeout for initial WireGuard handshake if not yet established.
        let hs_wait = timeout(dial_timeout, rt.wait_ready()).await;
        if hs_wait.is_err() {
            return Err(Outcome::Unavailable);
        }

        let ring_permit = crate::tuning::reserve(2 * TCP_RING_BYTES).ok_or(Outcome::Unavailable)?;
        let handle = {
            let mut st = rt.inner.lock().map_err(|_| Outcome::Unavailable)?;
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RING_BYTES]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RING_BYTES]);
            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
            let local_port = st.next_ephemeral_port();
            let smol_ip: IpAddress = match dst_ip {
                IpAddr::V4(v4) => IpAddress::Ipv4(v4),
                IpAddr::V6(v6) => IpAddress::Ipv6(v6),
            };
            sock.set_nagle_enabled(false);
            let cx = st.iface.context();
            sock.connect(cx, (smol_ip, t.port), local_port)
                .map_err(|_| Outcome::Unavailable)?;
            st.sockets.add(sock)
        };
        rt.notify.notify_one();

        // Install the owner before the first suspension after SocketSet::add.
        let stream = WgTcpStream {
            rt: rt.clone(),
            handle,
            closed_write: false,
            _ring_permit: ring_permit,
        };
        timeout(dial_timeout, WaitTcpActive { rt, handle })
            .await
            .map_err(|_| Outcome::Unavailable)?
            .map_err(|_| Outcome::Unavailable)?;
        Ok((Box::new(stream), SocketAddr::new(dst_ip, 0)))
    }

    pub async fn connect_udp(&self, _bind_v6: bool) -> io::Result<WgUdpSocket> {
        let rt = self
            .ensure_running()
            .await
            .map_err(|_| io::Error::other("wireguard tunnel unavailable"))?;
        timeout(Duration::from_secs(8), rt.wait_ready())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wireguard handshake timeout"))?;

        let ring_permit = crate::tuning::reserve(2 * UDP_PAYLOAD_BYTES).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "wg udp buffer budget exhausted")
        })?;
        let handle = {
            let mut st = rt
                .inner
                .lock()
                .map_err(|_| io::Error::other("wg lock poisoned"))?;
            let rx_meta = vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS];
            let tx_meta = vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS];
            let rx_buf = udp::PacketBuffer::new(rx_meta, vec![0u8; UDP_PAYLOAD_BYTES]);
            let tx_buf = udp::PacketBuffer::new(tx_meta, vec![0u8; UDP_PAYLOAD_BYTES]);
            let mut sock = udp::Socket::new(rx_buf, tx_buf);
            let port = st.next_ephemeral_port();
            sock.bind(port)
                .map_err(|_| io::Error::other("wg udp bind failed"))?;
            st.sockets.add(sock)
        };
        Ok(WgUdpSocket {
            rt,
            handle,
            _ring_permit: ring_permit,
        })
    }
}

impl RunningTunnel {
    // A cancelled waiter drops its receiver and registration immediately.
    async fn wait_ready(&self) {
        let mut rx = self.ready.subscribe();
        let _ = rx.wait_for(|ready| *ready).await;
    }
}

struct WaitTcpActive {
    rt: Arc<RunningTunnel>,
    handle: SocketHandle,
}
impl std::future::Future for WaitTcpActive {
    type Output = io::Result<()>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Ok(mut st) = self.rt.inner.lock() else {
            return Poll::Ready(Err(io::Error::other("wg lock")));
        };
        let sock = st.sockets.get_mut::<tcp::Socket>(self.handle);
        if sock.may_send() {
            return Poll::Ready(Ok(()));
        }
        if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused)));
        }
        sock.register_send_waker(cx.waker());
        sock.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

async fn run_reactor(rt: Arc<RunningTunnel>, udp_sock: UdpSocket) {
    let _task = crate::stats::CounterGuard::enter(&crate::stats::ACTIVE_TASKS);
    let mut rx_buf = [0u8; 65_536];
    let mut last_hs_tx = StdInstant::now();
    let mut last_data_tx = StdInstant::now();

    loop {
        if rt.shutdown.load(Relaxed) {
            break;
        }
        let mut out_wire: Vec<Vec<u8>> = Vec::new();
        let wait_dur = {
            let Ok(mut st) = rt.inner.lock() else {
                break;
            };
            let TunnelState {
                iface,
                device,
                sockets,
                crypto,
                ..
            } = &mut *st;
            let now = SmolInstant::now();
            iface.poll(now, device, sockets);

            while let Some(ip_pkt) = device.tx.pop_front() {
                if let Some(wg_pkt) = crypto.encrypt_transport(&ip_pkt) {
                    out_wire.push(wg_pkt);
                    last_data_tx = StdInstant::now();
                }
            }

            if crypto.needs_rekey() && last_hs_tx.elapsed().as_secs() >= HANDSHAKE_RETRY_SECS {
                if let Ok(init) = crypto.build_initiation() {
                    out_wire.push(init.to_vec());
                    last_hs_tx = StdInstant::now();
                }
            } else if crypto.current.is_some()
                && last_data_tx.elapsed().as_secs() >= KEEPALIVE_SECS
                && sockets.iter().next().is_some()
            {
                // Persistent keepalive (empty encrypted packet) when sockets are active
                if let Some(ka) = crypto.encrypt_transport(&[]) {
                    out_wire.push(ka);
                    last_data_tx = StdInstant::now();
                }
            }

            iface
                .poll_delay(now, sockets)
                .map(|d| Duration::from_millis(d.total_millis().clamp(1, 1000)))
                .unwrap_or_else(|| Duration::from_secs(5))
        };

        for pkt in out_wire {
            let _ = udp_sock.send(&pkt).await;
        }

        tokio::select! {
            recv = udp_sock.recv(&mut rx_buf) => {
                if let Ok(n) = recv {
                    if n >= 4 {
                        let Ok(mut st) = rt.inner.lock() else { break; };
                        match rx_buf[0] {
                            MSG_RESP => {
                                if matches!(st.crypto.handle_response(&rx_buf[..n]), Ok(true)) {
                                    rt.ready.send_replace(true);
                                    // Flush any queued packets immediately after session becomes active
                                    last_data_tx = StdInstant::now();
                                }
                            }
                            MSG_COOKIE => st.crypto.handle_cookie(&rx_buf[..n]),
                            MSG_DATA => {
                                if let Some(ip_pkt) = st.crypto.decrypt_transport(&mut rx_buf[..n]) {
                                    if st.device.rx.len() < MAX_DEV_QUEUE {
                                        st.device.rx.push_back(ip_pkt);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ = rt.notify.notified() => {}
            _ = tokio::time::sleep(wait_dur) => {}
        }
    }
}

pub struct WgTcpStream {
    rt: Arc<RunningTunnel>,
    handle: SocketHandle,
    closed_write: bool,
    _ring_permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        if let Ok(mut st) = self.rt.inner.lock() {
            let sock = st.sockets.get_mut::<tcp::Socket>(self.handle);
            if sock.is_open() {
                sock.close();
            }
            st.sockets.remove(self.handle);
        }
        self.rt.notify.notify_one();
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Ok(mut st) = self.rt.inner.lock() else {
            return Poll::Ready(Err(io::Error::other("wg lock poisoned")));
        };
        let sock = st.sockets.get_mut::<tcp::Socket>(self.handle);
        if sock.can_recv() {
            let read = sock
                .recv(|data| {
                    let take = data.len().min(buf.remaining());
                    buf.put_slice(&data[..take]);
                    (take, take)
                })
                .unwrap_or(0);
            if read > 0 {
                self.rt.notify.notify_one();
                return Poll::Ready(Ok(()));
            }
        }
        if matches!(
            sock.state(),
            tcp::State::CloseWait
                | tcp::State::Closing
                | tcp::State::LastAck
                | tcp::State::TimeWait
                | tcp::State::Closed
        ) {
            return Poll::Ready(Ok(()));
        }
        sock.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed_write {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let Ok(mut st) = self.rt.inner.lock() else {
            return Poll::Ready(Err(io::Error::other("wg lock poisoned")));
        };
        let sock = st.sockets.get_mut::<tcp::Socket>(self.handle);
        if !sock.may_send() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if sock.can_send() {
            let written = sock.send_slice(buf).unwrap_or(0);
            if written > 0 {
                self.rt.notify.notify_one();
                return Poll::Ready(Ok(written));
            }
        }
        sock.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.rt.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed_write = true;
        if let Ok(mut st) = self.rt.inner.lock() {
            let sock = st.sockets.get_mut::<tcp::Socket>(self.handle);
            sock.close();
        }
        self.rt.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

pub struct WgUdpSocket {
    rt: Arc<RunningTunnel>,
    handle: SocketHandle,
    _ring_permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for WgUdpSocket {
    fn drop(&mut self) {
        if let Ok(mut st) = self.rt.inner.lock() {
            st.sockets.remove(self.handle);
        }
    }
}

impl WgUdpSocket {
    pub async fn send_to(&self, payload: &[u8], dst: SocketAddr) -> io::Result<()> {
        let ep_ip = match dst.ip() {
            IpAddr::V4(v4) => IpAddress::Ipv4(v4),
            IpAddr::V6(v6) => IpAddress::Ipv6(v6),
        };
        let mut st = self
            .rt
            .inner
            .lock()
            .map_err(|_| io::Error::other("wg lock poisoned"))?;
        let sock = st.sockets.get_mut::<udp::Socket>(self.handle);
        sock.send_slice(payload, (ep_ip, dst.port()))
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "wg udp buffer full"))?;
        drop(st);
        self.rt.notify.notify_one();
        Ok(())
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::poll_fn(|cx| self.poll_recv_from(cx, out)).await
    }
    pub(crate) fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let Ok(mut st) = self.rt.inner.lock() else {
            return Poll::Ready(Err(io::Error::other("wg lock poisoned")));
        };
        let sock = st.sockets.get_mut::<udp::Socket>(self.handle);
        if sock.can_recv() {
            if let Ok((data, meta)) = sock.recv() {
                let take = data.len().min(out.len());
                out[..take].copy_from_slice(&data[..take]);
                let ip = match meta.endpoint.addr {
                    IpAddress::Ipv4(v4) => IpAddr::V4(v4),
                    IpAddress::Ipv6(v6) => IpAddr::V6(v6),
                };
                return Poll::Ready(Ok((take, SocketAddr::new(ip, meta.endpoint.port))));
            }
        }
        sock.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

#[cfg(test)]
pub(crate) fn fuzz_packets(data: &[u8]) {
    let cfg = WgConfig {
        tag: "fuzz".into(),
        server: Target {
            host: "127.0.0.1".into(),
            port: 51820,
        },
        private_key: Zeroizing::new([0x11u8; 32]),
        peer_public_key: [0x22u8; 32],
        preshared_key: Zeroizing::new([0x33u8; 32]),
        local_addrs: vec![],
        mtu: 1280,
        reserved: [0, 0, 0],
        direct_opts: DirectOptions::default(),
        strategy: None,
    };
    let mut crypto = WgCrypto::new(&cfg);
    let _ = crypto.build_initiation();
    let _ = crypto.handle_response(data);
    crypto.handle_cookie(data);
    let mut mut_data = data.to_vec();
    let _ = crypto.decrypt_transport(&mut mut_data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn blake2s_matches_rfc7693_empty_and_abc() {
        // RFC 7693 Appendix B: BLAKE2s-256("") and BLAKE2s-256("abc")
        let empty = b2s_hash2(&[], &[]);
        assert_eq!(
            hex(&empty),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        let abc = b2s_hash2(b"abc", &[]);
        assert_eq!(
            hex(&abc),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn wireguard_replay_window_blocks_duplicates_and_stale() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_mark(0));
        assert!(!w.check_and_mark(0));
        assert!(w.check_and_mark(10));
        assert!(w.check_and_mark(5));
        assert!(!w.check_and_mark(5));
        assert!(w.check_and_mark(3000));
        assert!(!w.check_and_mark(10)); // > 2048 behind 3000
    }

    #[test]
    fn noise_ikpsk2_vector_and_reserved_bytes_preserved() {
        let priv_a = [0x11u8; 32];
        let priv_b = [0x22u8; 32];
        let pub_b = PublicKey::from(&StaticSecret::from(priv_b)).to_bytes();
        let cfg = WgConfig {
            tag: "warp".into(),
            server: Target {
                host: "127.0.0.1".into(),
                port: 2408,
            },
            private_key: Zeroizing::new(priv_a),
            peer_public_key: pub_b,
            preshared_key: Zeroizing::new([0u8; 32]),
            local_addrs: vec!["172.16.0.2/32".parse().unwrap()],
            mtu: 1280,
            reserved: [0xaa, 0xbb, 0xcc],
            direct_opts: DirectOptions::default(),
            strategy: None,
        };
        let mut c = WgCrypto::new(&cfg);
        let init = c.build_initiation().unwrap();
        assert_eq!(init[0], MSG_INIT);
        assert_eq!(&init[1..4], &[0xaa, 0xbb, 0xcc]);
        assert!(c.pending.is_some());
    }

    #[tokio::test]
    async fn wireguard_end_to_end_noise_ikpsk2_udp_loopback() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        let priv_a = [0x11u8; 32];
        let pub_a = PublicKey::from(&StaticSecret::from(priv_a)).to_bytes();
        let priv_b = [0x22u8; 32];
        let pub_b = PublicKey::from(&StaticSecret::from(priv_b)).to_bytes();
        let psk = [0x33u8; 32];

        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut tx_key: Option<LessSafeKey> = None;
            let mut rx_key: Option<LessSafeKey> = None;
            let mut client_idx = 0u32;
            let mut peer_addr_client = None;

            while let Ok((n, src)) = peer_sock.recv_from(&mut buf).await {
                if n == 148 && buf[0] == MSG_INIT {
                    peer_addr_client = Some(src);
                    client_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let e_i: [u8; 32] = buf[8..40].try_into().unwrap();
                    let enc_static = &buf[40..88];
                    let enc_ts = &buf[88..116];

                    let static_r = StaticSecret::from(priv_b);
                    let mut c = Zeroizing::new(b2s_hash2(WG_CONSTRUCTION, &[]));
                    let mut h = Zeroizing::new(b2s_hash2(&*c, WG_IDENTIFIER));
                    h = Zeroizing::new(b2s_hash2(&*h, &pub_b));
                    h = Zeroizing::new(b2s_hash2(&*h, &e_i));
                    c = kdf1(&c, &e_i);

                    let e_i_pub = PublicKey::from(e_i);
                    let ss_se = Zeroizing::new(static_r.diffie_hellman(&e_i_pub).to_bytes());
                    let (c1, k1) = kdf2(&c, &*ss_se);
                    c = c1;
                    let mut dec_buf = enc_static.to_vec();
                    let dec_len = chacha_open(&k1, 0, &*h, &mut dec_buf).unwrap();
                    assert_eq!(&dec_buf[..dec_len], &pub_a);
                    h = Zeroizing::new(b2s_hash2(&*h, enc_static));

                    let ss_ss =
                        Zeroizing::new(static_r.diffie_hellman(&PublicKey::from(pub_a)).to_bytes());
                    let (c2, k2) = kdf2(&c, &*ss_ss);
                    c = c2;
                    let mut ts_buf = enc_ts.to_vec();
                    let _ = chacha_open(&k2, 0, &*h, &mut ts_buf).unwrap();
                    h = Zeroizing::new(b2s_hash2(&*h, enc_ts));

                    // Build responder Msg2
                    let e_r_priv = StaticSecret::from([0x44u8; 32]);
                    let e_r_pub = PublicKey::from(&e_r_priv).to_bytes();
                    let resp_idx = 0x5566_7788u32;
                    h = Zeroizing::new(b2s_hash2(&*h, &e_r_pub));
                    c = kdf1(&c, &e_r_pub);

                    let ss_ee = Zeroizing::new(e_r_priv.diffie_hellman(&e_i_pub).to_bytes());
                    c = kdf1(&c, &*ss_ee);
                    let ss_es =
                        Zeroizing::new(e_r_priv.diffie_hellman(&PublicKey::from(pub_a)).to_bytes());
                    c = kdf1(&c, &*ss_es);
                    let (c_final, tau, k3) = kdf3(&c, &psk);
                    c = c_final;
                    h = Zeroizing::new(b2s_hash2(&*h, &*tau));
                    let enc_empty = chacha_seal(&k3, 0, &*h, &[]).unwrap();

                    let (k_rx, k_tx) = kdf2(&c, &[]);
                    rx_key = Some(LessSafeKey::new(
                        UnboundKey::new(&CHACHA20_POLY1305, &*k_rx).unwrap(),
                    ));
                    tx_key = Some(LessSafeKey::new(
                        UnboundKey::new(&CHACHA20_POLY1305, &*k_tx).unwrap(),
                    ));

                    let mut resp = [0u8; 92];
                    resp[0] = MSG_RESP;
                    resp[4..8].copy_from_slice(&resp_idx.to_le_bytes());
                    resp[8..12].copy_from_slice(&client_idx.to_le_bytes());
                    resp[12..44].copy_from_slice(&e_r_pub);
                    resp[44..60].copy_from_slice(&enc_empty);
                    let mac1_key = b2s_hash2(LABEL_MAC1, &pub_a);
                    let mac1 = b2s_mac16(&mac1_key, &resp[..60]);
                    resp[60..76].copy_from_slice(&mac1);
                    let _ = peer_sock.send_to(&resp, src).await;
                } else if n >= 32 && buf[0] == MSG_DATA {
                    let counter = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                    let mut nonce_bytes = [0u8; 12];
                    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
                    let mut ct = buf[16..n].to_vec();
                    let rk = rx_key.as_ref().unwrap();
                    let pt = rk
                        .open_in_place(
                            Nonce::assume_unique_for_key(nonce_bytes),
                            Aad::empty(),
                            &mut ct,
                        )
                        .unwrap();
                    // Check IPv4 UDP packet and reply with "wg-pong"
                    if pt.len() >= 28 && (pt[0] >> 4) == 4 && pt[9] == 17 {
                        let ip_len = usize::from(u16::from_be_bytes([pt[2], pt[3]]));
                        let ihl = ((pt[0] & 0x0f) * 4) as usize;
                        let src_ip = &pt[12..16];
                        let dst_ip = &pt[16..20];
                        let sport = &pt[ihl..ihl + 2];
                        let dport = &pt[ihl + 2..ihl + 4];
                        if ip_len <= pt.len() && &pt[ihl + 8..ip_len] == b"wg-ping" {
                            let body = b"wg-pong";
                            let udp_len = (8 + body.len()) as u16;
                            let total_len = 20 + udp_len;
                            let mut pkt = vec![0u8; total_len as usize];
                            pkt[0] = 0x45;
                            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
                            pkt[8] = 64;
                            pkt[9] = 17;
                            pkt[12..16].copy_from_slice(dst_ip);
                            pkt[16..20].copy_from_slice(src_ip);
                            // IPv4 header checksum
                            let mut sum: u32 = 0;
                            for c in pkt[..20].chunks(2) {
                                sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
                            }
                            while (sum >> 16) != 0 {
                                sum = (sum & 0xffff) + (sum >> 16);
                            }
                            pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                            pkt[20..22].copy_from_slice(dport);
                            pkt[22..24].copy_from_slice(sport);
                            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
                            pkt[28..].copy_from_slice(body);
                            // UDP checksum optional in IPv4 = 0
                            // Pad to 16-byte WireGuard boundary
                            while !pkt.len().is_multiple_of(16) {
                                pkt.push(0);
                            }
                            let tk = tx_key.as_ref().unwrap();
                            let mut nbytes = [0u8; 12];
                            nbytes[4..12].copy_from_slice(&0u64.to_le_bytes());
                            let mut enc = pkt;
                            tk.seal_in_place_append_tag(
                                Nonce::assume_unique_for_key(nbytes),
                                Aad::empty(),
                                &mut enc,
                            )
                            .unwrap();
                            let mut frame = Vec::with_capacity(16 + enc.len());
                            frame.push(MSG_DATA);
                            frame.extend_from_slice(&[0u8; 3]);
                            frame.extend_from_slice(&client_idx.to_le_bytes());
                            frame.extend_from_slice(&0u64.to_le_bytes());
                            frame.extend_from_slice(&enc);
                            let _ = peer_sock.send_to(&frame, peer_addr_client.unwrap()).await;
                        }
                    }
                }
            }
        });

        let dns = Arc::new(Resolver::from_config(None).unwrap());
        let cfg = WgConfig {
            tag: "test-wg".into(),
            server: Target {
                host: "127.0.0.1".into(),
                port: peer_addr.port(),
            },
            private_key: Zeroizing::new(priv_a),
            peer_public_key: pub_b,
            preshared_key: Zeroizing::new(psk),
            local_addrs: vec!["172.16.0.2/32".parse().unwrap()],
            mtu: 1280,
            reserved: [1, 2, 3],
            direct_opts: DirectOptions::default(),
            strategy: None,
        };
        let tunnel = WgTunnel::new(cfg, dns);
        let mut offline = tunnel.cfg.clone();
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        offline.server.port = sink.local_addr().unwrap().port();
        let off = WgTunnel::new(offline, tunnel.dns.clone());
        let r = off.ensure_running().await.unwrap();
        let dst_test = Target {
            host: "192.0.2.1".into(),
            port: 80,
        };
        for _ in 0..32 {
            assert!(off
                .connect_tcp(&dst_test, Duration::from_millis(3))
                .await
                .is_err());
        }
        println!(
            "32 handshake timeouts: waiters {}",
            r.ready.receiver_count()
        );
        assert_eq!(r.ready.receiver_count(), 0);
        let sock = tunnel.connect_udp(false).await.unwrap();
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        sock.send_to(b"wg-ping", dst).await.unwrap();
        let mut resp = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, dst);
        assert_eq!(&resp[..n], b"wg-pong");
        drop(sock);
        let rt = tunnel.ensure_running().await.unwrap();
        for _ in 0..16 {
            assert!(timeout(
                Duration::from_millis(10),
                tunnel.connect_tcp(&dst_test, Duration::from_secs(12))
            )
            .await
            .is_err());
        }
        println!(
            "16 cancelled: sockets {}",
            rt.inner.lock().unwrap().sockets.iter().count()
        );
        assert_eq!(rt.inner.lock().unwrap().sockets.iter().count(), 0);
    }
}
