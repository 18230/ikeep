//! Protocol outbound client implementations (Trojan, Shadowsocks 2022, VMess AEAD) + probing.
use crate::{
    fallback::tls_connector,
    inbound::{valid_host, Outcome, Target},
    outbound::{OutboundConnection, Stream},
};
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::Md5;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha224, Sha256};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128, Shake128Reader,
};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::rustls::pki_types::ServerName;
use zeroize::Zeroizing;

fn wall_secs() -> Result<u64, Outcome> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Outcome::Unavailable)
}

fn encode_socks_addr(t: &Target, out: &mut Vec<u8>) -> Result<(), Outcome> {
    if let Ok(ip) = t.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(1);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(4);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if !valid_host(&t.host) || t.host.len() > 255 {
            return Err(Outcome::Rejected);
        }
        out.push(3);
        out.push(t.host.len() as u8);
        out.extend_from_slice(t.host.as_bytes());
    }
    out.extend_from_slice(&t.port.to_be_bytes());
    Ok(())
}

#[derive(Clone)]
pub struct TrojanOptions {
    pub server: Target,
    pub digest_hex: Zeroizing<[u8; 56]>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub detour: Option<String>,
}

pub fn trojan_digest(password: &str) -> Zeroizing<[u8; 56]> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new([0u8; 56]);
    let d = Sha224::digest(password.as_bytes());
    for (i, b) in d.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 15) as usize];
    }
    out
}

pub async fn dial_trojan(
    conn: OutboundConnection,
    opts: &TrojanOptions,
    target: &Target,
) -> Result<OutboundConnection, Outcome> {
    let alpn_refs: Vec<&[u8]> = opts.alpn.iter().map(|s| s.as_bytes()).collect();
    let connector = tls_connector(opts.insecure, &alpn_refs).map_err(|_| Outcome::Unavailable)?;
    let sni_str = opts.sni.clone().unwrap_or_else(|| opts.server.host.clone());
    let sni = ServerName::try_from(sni_str).map_err(|_| Outcome::Unavailable)?;
    let mut tls = connector
        .connect(sni, conn.stream)
        .await
        .map_err(|_| Outcome::Unavailable)?;

    let mut hdr = Zeroizing::new(Vec::with_capacity(64 + target.host.len()));
    hdr.extend_from_slice(&*opts.digest_hex);
    hdr.extend_from_slice(b"\r\n\x01");
    encode_socks_addr(target, &mut hdr)?;
    hdr.extend_from_slice(b"\r\n");
    tls.write_all(&hdr)
        .await
        .map_err(|_| Outcome::Unavailable)?;
    Ok(OutboundConnection {
        stream: Box::new(tls),
        local: conn.local,
    })
}

#[derive(Clone, Copy)]
pub enum SsMethod {
    Aes128,
    Aes256,
    ChaCha20,
}

impl SsMethod {
    pub fn parse(s: &str) -> io::Result<Self> {
        match s {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256),
            "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha20),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported ss2022 outbound method",
            )),
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha20 => 32,
        }
    }
    fn algo(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha20 => &aead::CHACHA20_POLY1305,
        }
    }
}

#[derive(Clone)]
pub struct Ss2022Options {
    pub server: Target,
    pub method: SsMethod,
    pub psk: Zeroizing<Vec<u8>>,
    pub detour: Option<String>,
}

pub fn decode_ss2022_psk(method: SsMethod, raw: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let psk =
        Zeroizing::new(STANDARD.decode(raw.trim().as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid ss2022 base64 key")
        })?);
    if psk.len() != method.key_len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incorrect ss2022 key length",
        ));
    }
    Ok(psk)
}

fn ss_subkey(method: SsMethod, psk: &[u8], salt: &[u8]) -> Result<LessSafeKey, Outcome> {
    let mut mat = Zeroizing::new([0u8; 64]);
    let n = method.key_len();
    mat[..n].copy_from_slice(psk);
    mat[n..n + salt.len()].copy_from_slice(salt);
    let derived = Zeroizing::new(blake3::derive_key(
        "shadowsocks 2022 session subkey",
        &mat[..n + salt.len()],
    ));
    let k = UnboundKey::new(method.algo(), &derived[..n]).map_err(|_| Outcome::Unavailable)?;
    Ok(LessSafeKey::new(k))
}

struct SsStream {
    inner: Stream,
    method: SsMethod,
    psk: Zeroizing<Vec<u8>>,
    tx_key: LessSafeKey,
    tx_counter: u64,
    req_salt: Vec<u8>,
    rx_key: Option<LessSafeKey>,
    rx_counter: u64,
    rx_buf: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    rx_need_len: bool,
    rx_target: usize,
}

impl SsStream {
    fn next_nonce(counter: &mut u64) -> io::Result<Nonce> {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&counter.to_le_bytes());
        *counter += 1;
        Ok(Nonce::assume_unique_for_key(n))
    }

    fn seal_chunk(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let chunk = &data[..data.len().min(16384)];
        let mut out = Vec::with_capacity(2 + 16 + chunk.len() + 16);
        let len_start = out.len();
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        let n1 = Self::next_nonce(&mut self.tx_counter)?;
        let tag1 = self
            .tx_key
            .seal_in_place_separate_tag(n1, Aad::empty(), &mut out[len_start..])
            .map_err(|_| io::Error::other("ss2022 seal len failed"))?;
        out.extend_from_slice(tag1.as_ref());

        let pay_start = out.len();
        out.extend_from_slice(chunk);
        let n2 = Self::next_nonce(&mut self.tx_counter)?;
        let tag2 = self
            .tx_key
            .seal_in_place_separate_tag(n2, Aad::empty(), &mut out[pay_start..])
            .map_err(|_| io::Error::other("ss2022 seal payload failed"))?;
        out.extend_from_slice(tag2.as_ref());
        Ok(out)
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_pos < this.rx_plain.len() {
                let n = (this.rx_plain.len() - this.rx_pos).min(buf.remaining());
                buf.put_slice(&this.rx_plain[this.rx_pos..this.rx_pos + n]);
                this.rx_pos += n;
                if this.rx_pos == this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let sl = this.method.key_len();
            if this.rx_key.is_none() {
                let need = sl + 11 + sl + 16;
                while this.rx_buf.len() < need {
                    let mut tmp = [0u8; 512];
                    let mut rb = ReadBuf::new(&mut tmp[..need - this.rx_buf.len()]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            if rb.filled().is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            this.rx_buf.extend_from_slice(rb.filled());
                        }
                    }
                }
                let resp_salt = &this.rx_buf[..sl];
                let rx_key = ss_subkey(this.method, &this.psk, resp_salt)
                    .map_err(|_| io::Error::other("ss2022 resp key"))?;
                let mut hdr = this.rx_buf[sl..need].to_vec();
                let n = Self::next_nonce(&mut this.rx_counter)?;
                let plain = rx_key
                    .open_in_place(n, Aad::empty(), &mut hdr)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 resp auth"))?;
                if plain.len() != 11 + sl || plain[0] != 1 || plain[9..9 + sl] != this.req_salt[..]
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 resp header mismatch",
                    )));
                }
                let first_len = u16::from_be_bytes([plain[9 + sl], plain[10 + sl]]) as usize;
                this.rx_buf.drain(..need);
                this.rx_key = Some(rx_key);
                this.rx_need_len = false;
                this.rx_target = first_len + 16;
            }

            let need = if this.rx_need_len {
                2 + 16
            } else {
                this.rx_target
            };
            while this.rx_buf.len() < need {
                let mut tmp = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return if this.rx_buf.is_empty() && this.rx_need_len {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)))
                            };
                        }
                        this.rx_buf.extend_from_slice(rb.filled());
                    }
                }
            }
            let Some(rx_key) = this.rx_key.as_mut() else {
                return Poll::Ready(Err(io::Error::other("missing ss2022 rx key")));
            };
            let n = Self::next_nonce(&mut this.rx_counter)?;
            let mut chunk: Vec<u8> = this.rx_buf.drain(..need).collect();
            let plain = rx_key
                .open_in_place(n, Aad::empty(), &mut chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 decrypt error"))?;
            if this.rx_need_len {
                if plain.len() != 2 {
                    return Poll::Ready(Err(io::Error::other("bad ss2022 chunk len")));
                }
                let l = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                this.rx_need_len = false;
                this.rx_target = l + 16;
            } else {
                this.rx_plain.extend_from_slice(plain);
                this.rx_need_len = true;
                this.rx_target = 0;
            }
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16384);
        let wire = this.seal_chunk(&buf[..take])?;
        let mut off = 0usize;
        while off < wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &wire[off..]) {
                Poll::Pending if off == 0 => return Poll::Pending,
                Poll::Pending => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WouldBlock)))
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => off += n,
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub async fn dial_ss2022(
    mut conn: OutboundConnection,
    opts: &Ss2022Options,
    target: &Target,
) -> Result<OutboundConnection, Outcome> {
    let sl = opts.method.key_len();
    let mut salt = vec![0u8; sl];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| Outcome::Unavailable)?;
    let tx_key = ss_subkey(opts.method, &opts.psk, &salt)?;
    let mut tx_counter = 0u64;

    let mut payload = Vec::with_capacity(64 + target.host.len() + 16);
    encode_socks_addr(target, &mut payload)?;
    let pad_len = 16usize;
    payload.extend_from_slice(&(pad_len as u16).to_be_bytes());
    let start = payload.len();
    payload.resize(start + pad_len, 0);
    SystemRandom::new()
        .fill(&mut payload[start..])
        .map_err(|_| Outcome::Unavailable)?;

    let mut fixed = Vec::with_capacity(11 + 16);
    fixed.push(0); // client request
    fixed.extend_from_slice(&wall_secs()?.to_be_bytes());
    fixed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    let n0 = SsStream::next_nonce(&mut tx_counter).map_err(|_| Outcome::Unavailable)?;
    let t0 = tx_key
        .seal_in_place_separate_tag(n0, Aad::empty(), &mut fixed)
        .map_err(|_| Outcome::Unavailable)?;
    fixed.extend_from_slice(t0.as_ref());

    let n1 = SsStream::next_nonce(&mut tx_counter).map_err(|_| Outcome::Unavailable)?;
    let t1 = tx_key
        .seal_in_place_separate_tag(n1, Aad::empty(), &mut payload)
        .map_err(|_| Outcome::Unavailable)?;
    payload.extend_from_slice(t1.as_ref());

    let mut out = Vec::with_capacity(salt.len() + fixed.len() + payload.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&fixed);
    out.extend_from_slice(&payload);
    conn.stream
        .write_all(&out)
        .await
        .map_err(|_| Outcome::Unavailable)?;

    Ok(OutboundConnection {
        stream: Box::new(SsStream {
            inner: conn.stream,
            method: opts.method,
            psk: opts.psk.clone(),
            tx_key,
            tx_counter,
            req_salt: salt,
            rx_key: None,
            rx_counter: 0,
            rx_buf: Vec::new(),
            rx_plain: Vec::new(),
            rx_pos: 0,
            rx_need_len: true,
            rx_target: 0,
        }),
        local: conn.local,
    })
}

#[derive(Clone)]
pub struct VmessOutboundOptions {
    pub server: Target,
    pub uuid: Zeroizing<[u8; 16]>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub tls: bool,
    pub insecure: bool,
    pub detour: Option<String>,
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |v, x| {
        (v ^ u32::from(*x)).wrapping_mul(16_777_619)
    })
}

fn vmess_kdf(secret: &[u8], path: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    fn nested(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
        let Some((key, prev)) = keys.split_last() else {
            return Sha256::digest(data).into();
        };
        let mut mat = Zeroizing::new([0u8; 64]);
        if key.len() > 64 {
            mat[..32].copy_from_slice(&nested(prev, key));
        } else {
            mat[..key.len()].copy_from_slice(key);
        }
        let mut inner = Zeroizing::new(Vec::with_capacity(64 + data.len()));
        inner.extend(mat.iter().map(|v| v ^ 0x36));
        inner.extend_from_slice(data);
        let h = Zeroizing::new(nested(prev, &inner));
        let mut outer = Zeroizing::new(Vec::with_capacity(96));
        outer.extend(mat.iter().map(|v| v ^ 0x5c));
        outer.extend_from_slice(&*h);
        nested(prev, &outer)
    }
    let mut keys = Vec::with_capacity(path.len() + 1);
    keys.push(b"VMess AEAD KDF".as_slice());
    keys.extend_from_slice(path);
    Zeroizing::new(nested(&keys, secret))
}

fn aes128_aead(key: &[u8], nonce: &[u8]) -> Result<(LessSafeKey, Nonce), Outcome> {
    let u = UnboundKey::new(&aead::AES_128_GCM, &key[..16]).map_err(|_| Outcome::Unavailable)?;
    let mut n = [0u8; 12];
    n.copy_from_slice(&nonce[..12]);
    Ok((LessSafeKey::new(u), Nonce::assume_unique_for_key(n)))
}

struct VmessCodec {
    key: LessSafeKey,
    tail: [u8; 10],
    seq: u32,
    mask: Shake128Reader,
}

impl VmessCodec {
    fn new(key16: &[u8], iv16: &[u8]) -> Result<Self, Outcome> {
        let u = UnboundKey::new(&aead::AES_128_GCM, key16).map_err(|_| Outcome::Unavailable)?;
        let mut tail = [0u8; 10];
        tail.copy_from_slice(&iv16[2..12]);
        let mut shake = Shake128::default();
        Update::update(&mut shake, iv16);
        Ok(Self {
            key: LessSafeKey::new(u),
            tail,
            seq: 0,
            mask: shake.finalize_xof(),
        })
    }
    fn next_mask(&mut self) -> u16 {
        let mut tmp = [0u8; 2];
        XofReader::read(&mut self.mask, &mut tmp);
        u16::from_be_bytes(tmp)
    }
    fn next_nonce(&mut self) -> io::Result<Nonce> {
        let seq = u16::try_from(self.seq)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess outbound seq cap"))?;
        self.seq += 1;
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&seq.to_be_bytes());
        n[2..].copy_from_slice(&self.tail);
        Ok(Nonce::assume_unique_for_key(n))
    }
}

struct VmessClientStream {
    inner: Stream,
    tx: VmessCodec,
    rx: VmessCodec,
    rkey: Zeroizing<[u8; 32]>,
    riv: Zeroizing<[u8; 32]>,
    auth_byte: u8,
    got_resp_hdr: bool,
    in_raw: Vec<u8>,
    in_plain: Vec<u8>,
    in_pos: usize,
}

impl AsyncRead for VmessClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.in_pos < this.in_plain.len() {
                let n = (this.in_plain.len() - this.in_pos).min(buf.remaining());
                buf.put_slice(&this.in_plain[this.in_pos..this.in_pos + n]);
                this.in_pos += n;
                if this.in_pos == this.in_plain.len() {
                    this.in_plain.clear();
                    this.in_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.got_resp_hdr {
                while this.in_raw.len() < 18 {
                    let mut tmp = [0u8; 256];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            if rb.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            this.in_raw.extend_from_slice(rb.filled());
                        }
                    }
                }
                let lk = vmess_kdf(&this.rkey[..16], &[b"AEAD Resp Header Len Key"]);
                let ln = vmess_kdf(&this.riv[..16], &[b"AEAD Resp Header Len IV"]);
                let (laead, lnonce) =
                    aes128_aead(&*lk, &*ln).map_err(|_| io::Error::other("vmess resp len kdf"))?;
                let mut lbuf = this.in_raw[..18].to_vec();
                let lslice = laead
                    .open_in_place(lnonce, Aad::empty(), &mut lbuf)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess resp len"))?;
                let rlen = u16::from_be_bytes([lslice[0], lslice[1]]) as usize;
                let total = 18 + rlen + 16;
                while this.in_raw.len() < total {
                    let mut tmp = [0u8; 256];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            if rb.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            this.in_raw.extend_from_slice(rb.filled());
                        }
                    }
                }
                let bk = vmess_kdf(&this.rkey[..16], &[b"AEAD Resp Header Key"]);
                let bn = vmess_kdf(&this.riv[..16], &[b"AEAD Resp Header IV"]);
                let (baead, bnonce) =
                    aes128_aead(&*bk, &*bn).map_err(|_| io::Error::other("vmess resp body kdf"))?;
                let mut bbuf = this.in_raw[18..total].to_vec();
                let body = baead
                    .open_in_place(bnonce, Aad::empty(), &mut bbuf)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess resp body"))?;
                if body.is_empty() || body[0] != this.auth_byte {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vmess resp auth mismatch",
                    )));
                }
                this.in_raw.drain(..total);
                this.got_resp_hdr = true;
            }

            while this.in_raw.len() < 2 {
                let mut tmp = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        this.in_raw.extend_from_slice(rb.filled());
                    }
                }
            }
            let mask = this.rx.next_mask();
            let frame_len = (u16::from_be_bytes([this.in_raw[0], this.in_raw[1]]) ^ mask) as usize;
            if !(16..=16384).contains(&frame_len) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid VMess resp frame len",
                )));
            }
            while this.in_raw.len() < 2 + frame_len {
                let mut tmp = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                        }
                        this.in_raw.extend_from_slice(rb.filled());
                    }
                }
            }
            let mut cipher_chunk: Vec<u8> = this.in_raw.drain(..2 + frame_len).collect();
            let nonce = this.rx.next_nonce()?;
            let plain = this
                .rx
                .key
                .open_in_place(nonce, Aad::empty(), &mut cipher_chunk[2..])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess decrypt err"))?;
            if plain.is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.in_plain.extend_from_slice(plain);
        }
    }
}

impl AsyncWrite for VmessClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16384 - 16);
        let mask = this.tx.next_mask();
        let n_u16 = (take + 16) as u16;
        let mut wire = Vec::with_capacity(2 + take + 16);
        wire.extend_from_slice(&(n_u16 ^ mask).to_be_bytes());
        wire.extend_from_slice(&buf[..take]);
        let nonce = this.tx.next_nonce()?;
        let tag = this
            .tx
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut wire[2..])
            .map_err(|_| io::Error::other("vmess seal err"))?;
        wire.extend_from_slice(tag.as_ref());
        let mut off = 0usize;
        while off < wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &wire[off..]) {
                Poll::Pending if off == 0 => return Poll::Pending,
                Poll::Pending => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WouldBlock)))
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => off += n,
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mask = this.tx.next_mask();
        let n_u16 = 16u16;
        let mut wire = (n_u16 ^ mask).to_be_bytes().to_vec();
        let nonce = this.tx.next_nonce()?;
        let tag = this
            .tx
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut [])
            .map_err(|_| io::Error::other("vmess eof seal err"))?;
        wire.extend_from_slice(tag.as_ref());
        let _ = Pin::new(&mut this.inner).poll_write(cx, &wire);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub async fn dial_vmess(
    conn: OutboundConnection,
    opts: &VmessOutboundOptions,
    target: &Target,
) -> Result<OutboundConnection, Outcome> {
    let mut base: Stream = if opts.tls {
        let alpn_refs: Vec<&[u8]> = opts.alpn.iter().map(|s| s.as_bytes()).collect();
        let connector =
            tls_connector(opts.insecure, &alpn_refs).map_err(|_| Outcome::Unavailable)?;
        let sni_str = opts.sni.clone().unwrap_or_else(|| opts.server.host.clone());
        let sni = ServerName::try_from(sni_str).map_err(|_| Outcome::Unavailable)?;
        Box::new(
            connector
                .connect(sni, conn.stream)
                .await
                .map_err(|_| Outcome::Unavailable)?,
        )
    } else {
        conn.stream
    };

    let rng = SystemRandom::new();
    let mut key = Zeroizing::new([0u8; 16]);
    let mut iv = Zeroizing::new([0u8; 16]);
    let mut seed = [0u8; 8];
    let mut auth_rand = [0u8; 4];
    let mut auth_byte = [0u8; 1];
    rng.fill(&mut *key).map_err(|_| Outcome::Unavailable)?;
    rng.fill(&mut *iv).map_err(|_| Outcome::Unavailable)?;
    rng.fill(&mut seed).map_err(|_| Outcome::Unavailable)?;
    rng.fill(&mut auth_rand).map_err(|_| Outcome::Unavailable)?;
    rng.fill(&mut auth_byte).map_err(|_| Outcome::Unavailable)?;

    let mut d = Md5::new();
    Digest::update(&mut d, &opts.uuid[..]);
    Digest::update(&mut d, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let cmd_key = Zeroizing::new(<[u8; 16]>::from(d.finalize()));

    let mut auth_id = [0u8; 16];
    auth_id[..8].copy_from_slice(&wall_secs()?.to_be_bytes());
    auth_id[8..12].copy_from_slice(&auth_rand);
    let csum = crc32fast::hash(&auth_id[..12]);
    auth_id[12..16].copy_from_slice(&csum.to_be_bytes());
    let auth_aes_key = vmess_kdf(&*cmd_key, &[b"AES Auth ID Encryption"]);
    let aes_enc = Aes128::new_from_slice(&auth_aes_key[..16]).map_err(|_| Outcome::Unavailable)?;
    aes_enc.encrypt_block((&mut auth_id).into());

    let mut hdr = Vec::with_capacity(64 + target.host.len());
    hdr.push(1);
    hdr.extend_from_slice(&*iv);
    hdr.extend_from_slice(&*key);
    hdr.push(auth_byte[0]);
    hdr.push(1 | 4); // STREAM | MASK
    hdr.push(3); // AES-128-GCM
    hdr.push(0); // reserved
    hdr.push(1); // TCP
    hdr.extend_from_slice(&target.port.to_be_bytes());
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                hdr.push(1);
                hdr.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                hdr.push(3);
                hdr.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if !valid_host(&target.host) || target.host.len() > 255 {
            return Err(Outcome::Rejected);
        }
        hdr.push(2);
        hdr.push(target.host.len() as u8);
        hdr.extend_from_slice(target.host.as_bytes());
    }
    let f = fnv1a(&hdr);
    hdr.extend_from_slice(&f.to_be_bytes());

    let len_k = vmess_kdf(
        &*cmd_key,
        &[b"VMess Header AEAD Key_Length", &auth_id, &seed],
    );
    let len_n = vmess_kdf(
        &*cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &auth_id, &seed],
    );
    let (laead, lnonce) = aes128_aead(&*len_k, &*len_n)?;
    let mut len_wire = (hdr.len() as u16).to_be_bytes().to_vec();
    laead
        .seal_in_place_append_tag(lnonce, Aad::from(&auth_id), &mut len_wire)
        .map_err(|_| Outcome::Unavailable)?;

    let hdr_k = vmess_kdf(&*cmd_key, &[b"VMess Header AEAD Key", &auth_id, &seed]);
    let hdr_n = vmess_kdf(&*cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &seed]);
    let (haead, hnonce) = aes128_aead(&*hdr_k, &*hdr_n)?;
    haead
        .seal_in_place_append_tag(hnonce, Aad::from(&auth_id), &mut hdr)
        .map_err(|_| Outcome::Unavailable)?;

    let mut packet = Vec::with_capacity(16 + len_wire.len() + 8 + hdr.len());
    packet.extend_from_slice(&auth_id);
    packet.extend_from_slice(&len_wire);
    packet.extend_from_slice(&seed);
    packet.extend_from_slice(&hdr);
    base.write_all(&packet)
        .await
        .map_err(|_| Outcome::Unavailable)?;

    let rkey: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(*key).into());
    let riv: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(*iv).into());
    let tx = VmessCodec::new(&*key, &*iv)?;
    let rx = VmessCodec::new(&rkey[..16], &riv[..16])?;

    Ok(OutboundConnection {
        stream: Box::new(VmessClientStream {
            inner: base,
            tx,
            rx,
            rkey,
            riv,
            auth_byte: auth_byte[0],
            got_resp_hdr: false,
            in_raw: Vec::new(),
            in_plain: Vec::new(),
            in_pos: 0,
        }),
        local: conn.local,
    })
}
