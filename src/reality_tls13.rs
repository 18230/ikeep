//! Minimal RFC 8446 TLS 1.3 server handshake and record stream for REALITY.
//!
//! Mirrors the target destination's negotiated cipher suite, key-exchange group
//! (including post-quantum `X25519MLKEM768`), optional ChangeCipherSpec, exact
//! handshake encrypted-record length sequence (`0x17` record fragmentation +
//! RFC 8446 §5.4 inner zero padding), and `NewSessionTicket` record framing.

use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305},
    hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::Ed25519KeyPair,
};
use sha2::{Digest, Sha256, Sha384};
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, OnceLock,
    },
    task::{Context, Poll},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpStream,
    },
};
use tokio_rustls::rustls;
use zeroize::Zeroizing;

const MAX_PLAINTEXT_CHUNK: usize = 16_384;
const MAX_CIPHERTEXT_RECORD: usize = 16_384 + 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hkdf::HKDF_SHA256,
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        }
    }
}

pub struct AcceptParams<'a> {
    pub raw_client_hello: &'a [u8],
    pub legacy_session_id: &'a [u8],
    pub client_suites: &'a [u16],
    pub client_shares: &'a [(u16, Vec<u8>)],
    pub client_alpn: &'a [Vec<u8>],
    pub cert_der: &'a [u8],
    pub ed25519_pkcs8: &'a [u8],
    pub preferred_suite: Option<u16>,
    pub preferred_group: Option<u16>,
    pub preferred_alpn: Option<&'a [u8]>,
    pub has_ccs: bool,
    pub hs_record_lens: &'a [usize],
    pub ticket_lens: &'a [usize],
}

enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    fn new(suite: CipherSuite) -> Self {
        match suite {
            CipherSuite::Aes256GcmSha384 => Self::Sha384(Sha384::new()),
            CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
                Self::Sha256(Sha256::new())
            }
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn current(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }

    fn empty_hash(suite: CipherSuite) -> Vec<u8> {
        Self::new(suite).current()
    }
}

struct HkdfOutLen(usize);

impl hkdf::KeyType for HkdfOutLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn tls_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn hkdf_expand_label(
    secret_prk: &hkdf::Prk,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || context.len() > 255 {
        return Err(tls_err("HKDF label too long"));
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let info_slices = [info.as_slice()];
    let okm = secret_prk
        .expand(&info_slices, HkdfOutLen(out_len))
        .map_err(|_| tls_err("TLS 1.3 HKDF expand failed"))?;
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    okm.fill(&mut out)
        .map_err(|_| tls_err("TLS 1.3 HKDF fill failed"))?;
    Ok(out)
}

fn expand_raw_secret_label(
    alg: hkdf::Algorithm,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let prk = hkdf::Prk::new_less_safe(alg, secret);
    hkdf_expand_label(&prk, label, context, out_len)
}

struct TrafficState {
    suite: CipherSuite,
    secret: Zeroizing<Vec<u8>>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficState {
    fn from_secret(suite: CipherSuite, secret: Zeroizing<Vec<u8>>) -> io::Result<Self> {
        let alg = suite.hkdf_alg();
        let raw_key = expand_raw_secret_label(alg, &secret, b"key", b"", suite.key_len())?;
        let raw_iv = expand_raw_secret_label(alg, &secret, b"iv", b"", 12)?;
        let unbound = UnboundKey::new(suite.aead_alg(), &raw_key)
            .map_err(|_| tls_err("TLS 1.3 invalid AEAD key"))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&raw_iv);
        Ok(Self {
            suite,
            secret,
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        let mut n = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for (dst, src) in n[4..].iter_mut().zip(seq_be.iter()) {
            *dst ^= *src;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| tls_err("TLS 1.3 sequence overflow"))?;
        Ok(Nonce::assume_unique_for_key(n))
    }

    fn rotate(&mut self) -> io::Result<()> {
        let next_secret = expand_raw_secret_label(
            self.suite.hkdf_alg(),
            &self.secret,
            b"traffic upd",
            b"",
            self.suite.hash_len(),
        )?;
        *self = Self::from_secret(self.suite, next_secret)?;
        Ok(())
    }

    fn seal_record_into(
        &mut self,
        content_type: u8,
        payload: &[u8],
        pad_zeros: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let inner_len = payload
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(pad_zeros))
            .ok_or_else(|| tls_err("TLS 1.3 inner record size overflow"))?;
        let cipher_len = inner_len
            .checked_add(16)
            .ok_or_else(|| tls_err("TLS 1.3 cipher record size overflow"))?;
        if payload.len() > MAX_PLAINTEXT_CHUNK || cipher_len > MAX_CIPHERTEXT_RECORD {
            return Err(tls_err("TLS 1.3 record exceeds maximum length"));
        }
        let mut hdr = [0x17u8, 0x03, 0x03, 0, 0];
        hdr[3..5].copy_from_slice(&(cipher_len as u16).to_be_bytes());
        out.extend_from_slice(&hdr);

        let start = out.len();
        out.reserve(cipher_len);
        out.extend_from_slice(payload);
        out.push(content_type);
        out.resize(start + inner_len, 0u8);

        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(hdr), &mut out[start..start + inner_len])
            .map_err(|_| tls_err("TLS 1.3 AEAD seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open_record<'a>(&mut self, hdr: [u8; 5], body: &'a mut [u8]) -> io::Result<(u8, &'a [u8])> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(hdr), body)
            .map_err(|_| tls_err("TLS 1.3 record decryption failed"))?;
        let Some(pos) = plain.iter().rposition(|&b| b != 0) else {
            return Err(tls_err("TLS 1.3 inner plaintext missing content type"));
        };
        let inner_type = plain[pos];
        Ok((inner_type, &plain[..pos]))
    }
}

fn handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn select_cipher_suite(client_suites: &[u16], preferred: Option<u16>) -> Option<CipherSuite> {
    if let Some(pref) = preferred {
        if client_suites.contains(&pref) {
            if let Some(s) = CipherSuite::from_u16(pref) {
                return Some(s);
            }
        }
    }
    for &id in client_suites {
        if let Some(s) = CipherSuite::from_u16(id) {
            return Some(s);
        }
    }
    None
}

fn default_provider() -> &'static rustls::crypto::CryptoProvider {
    static PROVIDER: OnceLock<rustls::crypto::CryptoProvider> = OnceLock::new();
    PROVIDER.get_or_init(rustls::crypto::aws_lc_rs::default_provider)
}

fn select_and_complete_kx(
    client_shares: &[(u16, Vec<u8>)],
    preferred_group: Option<u16>,
) -> io::Result<rustls::crypto::CompletedKeyExchange> {
    let groups = &default_provider().kx_groups;
    let try_group =
        |target_gid: u16, peer_pub: &[u8]| -> Option<rustls::crypto::CompletedKeyExchange> {
            let kx = groups.iter().find(|g| u16::from(g.name()) == target_gid)?;
            kx.start_and_complete(peer_pub).ok()
        };

    if let Some(pref) = preferred_group {
        if let Some((_, peer_pub)) = client_shares.iter().find(|(g, _)| *g == pref) {
            if let Some(completed) = try_group(pref, peer_pub) {
                return Ok(completed);
            }
        }
    }
    for (gid, peer_pub) in client_shares {
        if let Some(completed) = try_group(*gid, peer_pub) {
            return Ok(completed);
        }
    }
    Err(tls_err("no compatible TLS 1.3 key_share offered by client"))
}

pub(crate) fn select_alpn<'a>(
    client_alpn: &'a [Vec<u8>],
    preferred: Option<&[u8]>,
) -> Option<&'a [u8]> {
    if client_alpn.is_empty() {
        return None;
    }
    if let Some(pref) = preferred {
        if let Some(found) = client_alpn.iter().find(|p| p.as_slice() == pref) {
            return Some(found.as_slice());
        }
    }
    for candidate in [b"h2".as_slice(), b"http/1.1".as_slice()] {
        if let Some(found) = client_alpn.iter().find(|p| p.as_slice() == candidate) {
            return Some(found.as_slice());
        }
    }
    Some(client_alpn[0].as_slice())
}

fn build_server_hello(
    random: &[u8; 32],
    legacy_session_id: &[u8],
    suite: CipherSuite,
    kx_group: u16,
    server_pub: &[u8],
) -> Vec<u8> {
    let mut ext = Vec::with_capacity(14 + server_pub.len());
    // supported_versions (0x002b) = 0x0304 (TLS 1.3)
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033)
    ext.extend_from_slice(&0x0033u16.to_be_bytes());
    ext.extend_from_slice(&((4 + server_pub.len()) as u16).to_be_bytes());
    ext.extend_from_slice(&kx_group.to_be_bytes());
    ext.extend_from_slice(&(server_pub.len() as u16).to_be_bytes());
    ext.extend_from_slice(server_pub);

    let mut body = Vec::with_capacity(40 + legacy_session_id.len() + ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(random);
    body.push(legacy_session_id.len() as u8);
    body.extend_from_slice(legacy_session_id);
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0x00); // legacy_compression_method
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    handshake_msg(0x02, &body)
}

fn build_encrypted_extensions(alpn: Option<&[u8]>) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(proto) = alpn.filter(|p| !p.is_empty() && p.len() <= 255) {
        let list_len = 1 + proto.len();
        let ext_len = 2 + list_len;
        ext.extend_from_slice(&0x0010u16.to_be_bytes());
        ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(proto.len() as u8);
        ext.extend_from_slice(proto);
    }
    let mut body = Vec::with_capacity(2 + ext.len());
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    handshake_msg(0x08, &body)
}

fn build_certificate(cert_der: &[u8]) -> Vec<u8> {
    let entry_len = 3 + cert_der.len() + 2;
    let mut body = Vec::with_capacity(4 + entry_len);
    body.push(0x00); // certificate_request_context len = 0
    body.push(((entry_len >> 16) & 0xff) as u8);
    body.push(((entry_len >> 8) & 0xff) as u8);
    body.push((entry_len & 0xff) as u8);
    body.push(((cert_der.len() >> 16) & 0xff) as u8);
    body.push(((cert_der.len() >> 8) & 0xff) as u8);
    body.push((cert_der.len() & 0xff) as u8);
    body.extend_from_slice(cert_der);
    body.extend_from_slice(&[0x00, 0x00]); // empty entry extensions
    handshake_msg(0x0b, &body)
}

fn build_certificate_verify(ed_key: &Ed25519KeyPair, transcript_hash: &[u8]) -> Vec<u8> {
    let mut signed_input = Vec::with_capacity(64 + 33 + 1 + transcript_hash.len());
    signed_input.resize(64, 0x20u8);
    signed_input.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed_input.push(0x00);
    signed_input.extend_from_slice(transcript_hash);
    let sig = ed_key.sign(&signed_input);
    let sig_bytes = sig.as_ref();

    let mut body = Vec::with_capacity(4 + sig_bytes.len());
    body.extend_from_slice(&0x0807u16.to_be_bytes()); // ed25519
    body.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sig_bytes);
    handshake_msg(0x0f, &body)
}

fn build_finished(
    suite: CipherSuite,
    base_secret: &[u8],
    transcript_hash: &[u8],
) -> io::Result<Vec<u8>> {
    let fk = expand_raw_secret_label(
        suite.hkdf_alg(),
        base_secret,
        b"finished",
        b"",
        suite.hash_len(),
    )?;
    let tag = hmac::sign(&hmac::Key::new(suite.hmac_alg(), &fk), transcript_hash);
    Ok(handshake_msg(0x14, tag.as_ref()))
}

/// Packs `flight` handshake bytes into encrypted `0x17` records whose lengths match
/// `target_lens` as closely as RFC 8446 permits (byte-for-byte identical whenever
/// `target_lens` has valid >= 18-byte records covering `flight.len()`).
fn seal_shaped_flight(
    state: &mut TrafficState,
    flight: &[u8],
    target_lens: &[usize],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let caps: Vec<usize> = target_lens
        .iter()
        .filter_map(|&r| {
            let cap = r.saturating_sub(17).min(MAX_PLAINTEXT_CHUNK);
            (cap >= 1).then_some(cap)
        })
        .collect();

    if caps.is_empty() || flight.is_empty() {
        return seal_default_chunks(state, flight, out);
    }

    let total_cap: usize = caps.iter().sum();
    let mut offset = 0usize;

    if total_cap >= flight.len() && flight.len() >= caps.len() {
        for (idx, &cap) in caps.iter().enumerate() {
            let rem_records = caps.len() - 1 - idx;
            let rem_bytes = flight.len() - offset;
            let take = rem_bytes.saturating_sub(rem_records).min(cap).max(1);
            let pad = cap - take;
            state.seal_record_into(0x16, &flight[offset..offset + take], pad, out)?;
            offset += take;
        }
        return Ok(());
    }

    // Fallback when target cert/flight was smaller than our flight (e.g. compressed ECDSA cert):
    // match prefix record lengths verbatim and flush remainder cleanly in valid chunks.
    for (idx, &cap) in caps.iter().enumerate() {
        if offset >= flight.len() {
            break;
        }
        let rem_records = caps.len() - 1 - idx;
        let rem_bytes = flight.len() - offset;
        if rem_records == 0 {
            return seal_default_chunks(state, &flight[offset..], out);
        }
        if rem_bytes <= rem_records {
            state.seal_record_into(0x16, &flight[offset..offset + 1], cap - 1, out)?;
            offset += 1;
        } else {
            let take = cap.min(rem_bytes - rem_records);
            let pad = cap - take;
            state.seal_record_into(0x16, &flight[offset..offset + take], pad, out)?;
            offset += take;
        }
    }
    if offset < flight.len() {
        seal_default_chunks(state, &flight[offset..], out)?;
    }
    Ok(())
}

fn seal_default_chunks(
    state: &mut TrafficState,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    while !data.is_empty() {
        let take = data.len().min(MAX_PLAINTEXT_CHUNK);
        state.seal_record_into(0x16, &data[..take], 0, out)?;
        data = &data[take..];
    }
    Ok(())
}

fn build_new_session_ticket_record(
    state: &mut TrafficState,
    rng: &SystemRandom,
    nonce_ctr: u64,
    target_record_len: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    // Min size with 32-byte ticket: 4 (hs) + 4 (lifetime) + 4 (age_add) + 1+8 (nonce) + 2+32 (ticket) + 2 (ext) = 57 content bytes.
    // +1 (content_type) +16 (tag) = 74 encrypted bytes.
    let ticket_len = target_record_len.saturating_sub(42).clamp(32, 2048);
    let mut age_add = [0u8; 4];
    rng.fill(&mut age_add)
        .map_err(|_| tls_err("RNG unavailable"))?;
    let mut ticket = vec![0u8; ticket_len];
    rng.fill(&mut ticket)
        .map_err(|_| tls_err("RNG unavailable"))?;

    let mut body = Vec::with_capacity(21 + ticket_len);
    body.extend_from_slice(&7200u32.to_be_bytes());
    body.extend_from_slice(&age_add);
    body.push(8); // ticket_nonce len
    body.extend_from_slice(&nonce_ctr.to_be_bytes());
    body.extend_from_slice(&(ticket_len as u16).to_be_bytes());
    body.extend_from_slice(&ticket);
    body.extend_from_slice(&[0x00, 0x00]); // empty extensions

    let msg = handshake_msg(0x04, &body);
    let min_rec = msg.len() + 17;
    let pad = if target_record_len > min_rec
        && msg.len() + (target_record_len - min_rec) <= MAX_PLAINTEXT_CHUNK
    {
        target_record_len - min_rec
    } else {
        0
    };
    state.seal_record_into(0x16, &msg, pad, out)
}

pub async fn accept(
    mut socket: TcpStream,
    params: AcceptParams<'_>,
) -> io::Result<Tls13Stream<TcpStream>> {
    if params.legacy_session_id.len() > 32 || params.cert_der.len() > 65_535 {
        return Err(tls_err(
            "invalid ClientHello legacy_session_id or cert length",
        ));
    }
    let suite = select_cipher_suite(params.client_suites, params.preferred_suite)
        .ok_or_else(|| tls_err("no supported TLS 1.3 cipher suite offered"))?;
    let kx = select_and_complete_kx(params.client_shares, params.preferred_group)?;
    if kx.pub_key.len() > 4096 {
        return Err(tls_err("TLS 1.3 key_share public key exceeds limit"));
    }
    let ed_key = Ed25519KeyPair::from_pkcs8(params.ed25519_pkcs8)
        .map_err(|_| tls_err("invalid Ed25519 PKCS#8 private key"))?;
    let alpn = select_alpn(params.client_alpn, params.preferred_alpn);

    let rng = SystemRandom::new();
    let mut server_random = [0u8; 32];
    rng.fill(&mut server_random)
        .map_err(|_| tls_err("TLS 1.3 RNG failure"))?;

    let mut transcript = Transcript::new(suite);
    transcript.update(params.raw_client_hello);

    let sh_msg = build_server_hello(
        &server_random,
        params.legacy_session_id,
        suite,
        u16::from(kx.group),
        &kx.pub_key,
    );
    transcript.update(&sh_msg);
    let ch_sh_hash = transcript.current();

    // Key schedule: Early -> Handshake -> {c, s}_hs_traffic -> Master
    let alg = suite.hkdf_alg();
    let hash_len = suite.hash_len();
    let zeros = [0u8; 48];
    let zero_hash = &zeros[..hash_len];
    let early_prk = hkdf::Salt::new(alg, zero_hash).extract(zero_hash);
    let empty_hash = Transcript::empty_hash(suite);
    let derived_early = hkdf_expand_label(&early_prk, b"derived", &empty_hash, hash_len)?;
    let hs_prk = hkdf::Salt::new(alg, &derived_early).extract(kx.secret.secret_bytes());
    let c_hs_secret = hkdf_expand_label(&hs_prk, b"c hs traffic", &ch_sh_hash, hash_len)?;
    let s_hs_secret = hkdf_expand_label(&hs_prk, b"s hs traffic", &ch_sh_hash, hash_len)?;
    let derived_hs = hkdf_expand_label(&hs_prk, b"derived", &empty_hash, hash_len)?;
    let master_prk = hkdf::Salt::new(alg, &derived_hs).extract(zero_hash);

    let mut s_hs_state = TrafficState::from_secret(suite, s_hs_secret.clone())?;
    let mut c_hs_state = TrafficState::from_secret(suite, c_hs_secret.clone())?;

    let ee_msg = build_encrypted_extensions(alpn);
    transcript.update(&ee_msg);
    let cert_msg = build_certificate(params.cert_der);
    transcript.update(&cert_msg);
    let cv_msg = build_certificate_verify(&ed_key, &transcript.current());
    transcript.update(&cv_msg);
    let sf_msg = build_finished(suite, &s_hs_secret, &transcript.current())?;
    transcript.update(&sf_msg);

    let ch_sf_hash = transcript.current();
    let c_ap_secret = hkdf_expand_label(&master_prk, b"c ap traffic", &ch_sf_hash, hash_len)?;
    let s_ap_secret = hkdf_expand_label(&master_prk, b"s ap traffic", &ch_sf_hash, hash_len)?;

    let mut wire_out = Vec::with_capacity(5 + sh_msg.len() + 6 + 4096);
    wire_out.extend_from_slice(&[0x16, 0x03, 0x03]);
    wire_out.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
    wire_out.extend_from_slice(&sh_msg);
    if params.has_ccs {
        wire_out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }

    let mut hs_flight =
        Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + sf_msg.len());
    hs_flight.extend_from_slice(&ee_msg);
    hs_flight.extend_from_slice(&cert_msg);
    hs_flight.extend_from_slice(&cv_msg);
    hs_flight.extend_from_slice(&sf_msg);
    seal_shaped_flight(
        &mut s_hs_state,
        &hs_flight,
        params.hs_record_lens,
        &mut wire_out,
    )?;

    socket.write_all(&wire_out).await?;
    socket.flush().await?;

    // Read ClientFinished (skip optional client middlebox CCS records).
    let mut ccs_seen = 0u8;
    let mut hs_records_seen = 0u8;
    let mut client_hs_buf = Vec::with_capacity(64);
    let mut rec_body = Vec::with_capacity(256);
    let verify_data = loop {
        hs_records_seen += 1;
        if hs_records_seen > 16 {
            return Err(tls_err("too many handshake records before ClientFinished"));
        }
        let mut hdr = [0u8; 5];
        socket.read_exact(&mut hdr).await?;
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if hdr[1] != 0x03 || rec_len > MAX_CIPHERTEXT_RECORD {
            return Err(tls_err("client handshake record overflow"));
        }
        rec_body.resize(rec_len, 0u8);
        socket.read_exact(&mut rec_body).await?;

        if hdr[0] == 0x14 {
            ccs_seen += 1;
            if ccs_seen > 4 || rec_len != 1 || rec_body[0] != 0x01 {
                return Err(tls_err("unexpected client ChangeCipherSpec"));
            }
            continue;
        }
        if hdr[0] == 0x15 {
            return Err(tls_err("client sent TLS alert during handshake"));
        }
        if hdr[0] != 0x17 || rec_len < 17 {
            return Err(tls_err("expected encrypted TLS 1.3 ClientFinished"));
        }
        let (inner_type, content) = c_hs_state.open_record(hdr, &mut rec_body)?;
        if inner_type == 0x15 {
            return Err(tls_err("client sent encrypted TLS alert during handshake"));
        }
        if inner_type != 0x16 || content.is_empty() {
            return Err(tls_err(
                "expected non-empty handshake message inside client record",
            ));
        }
        client_hs_buf.extend_from_slice(content);
        if client_hs_buf.len() > 2048 {
            return Err(tls_err("client handshake message too large"));
        }
        if client_hs_buf.len() >= 4 {
            let body_len = ((client_hs_buf[1] as usize) << 16)
                | ((client_hs_buf[2] as usize) << 8)
                | (client_hs_buf[3] as usize);
            if client_hs_buf[0] != 0x14 || body_len != hash_len {
                return Err(tls_err("expected TLS 1.3 ClientFinished"));
            }
            if client_hs_buf.len() > 4 + body_len {
                return Err(tls_err("unexpected trailing bytes in ClientFinished"));
            }
            if client_hs_buf.len() == 4 + body_len {
                break client_hs_buf[4..4 + body_len].to_vec();
            }
        }
    };

    let expected_cf = build_finished(suite, &c_hs_secret, &ch_sf_hash)?;
    if !bool::from(verify_data.ct_eq(&expected_cf[4..])) {
        return Err(tls_err("TLS 1.3 ClientFinished verification failed"));
    }

    let read_state = TrafficState::from_secret(suite, c_ap_secret)?;
    let mut write_state = TrafficState::from_secret(suite, s_ap_secret)?;

    if !params.ticket_lens.is_empty() {
        let mut ticket_wire = Vec::new();
        for (idx, &tlen) in params.ticket_lens.iter().take(4).enumerate() {
            build_new_session_ticket_record(
                &mut write_state,
                &rng,
                idx as u64,
                tlen,
                &mut ticket_wire,
            )?;
        }
        socket.write_all(&ticket_wire).await?;
        socket.flush().await?;
    }

    Ok(Tls13Stream::new(socket, read_state, write_state))
}

enum ReadFrameState {
    Header { pos: usize },
    Body { pos: usize, len: usize },
}

const MAX_PENDING_KEY_UPDATES: usize = 32;
const MAX_EMPTY_APP_RECORDS: u8 = 16;

struct ReadCore {
    state: TrafficState,
    frame_state: ReadFrameState,
    rec_hdr: [u8; 5],
    rec_body: Vec<u8>,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    direct: bool,
    empty_app_streak: u8,
    pending_key_updates: Arc<AtomicUsize>,
}

impl ReadCore {
    fn new(state: TrafficState, pending_key_updates: Arc<AtomicUsize>) -> Self {
        Self {
            state,
            frame_state: ReadFrameState::Header { pos: 0 },
            rec_hdr: [0u8; 5],
            rec_body: Vec::new(),
            plain_buf: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            direct: false,
            empty_app_streak: 0,
            pending_key_updates,
        }
    }

    fn enable_direct(&mut self) {
        self.direct = true;
        self.rec_body = Vec::new();
    }

    fn handle_post_handshake(&mut self, msg: &[u8]) -> io::Result<()> {
        let mut cursor = msg;
        while !cursor.is_empty() {
            if cursor.len() < 4 {
                return Err(tls_err("truncated TLS 1.3 post-handshake message"));
            }
            let msg_type = cursor[0];
            let body_len =
                ((cursor[1] as usize) << 16) | ((cursor[2] as usize) << 8) | (cursor[3] as usize);
            if cursor.len() < 4 + body_len {
                return Err(tls_err(
                    "fragmented or truncated TLS 1.3 post-handshake message",
                ));
            }
            let body = &cursor[4..4 + body_len];
            cursor = &cursor[4 + body_len..];
            if msg_type == 0x18 {
                if body.len() != 1 {
                    return Err(tls_err("invalid TLS 1.3 KeyUpdate"));
                }
                self.state.rotate()?;
                if body[0] == 1 {
                    let prev = self.pending_key_updates.fetch_add(1, Relaxed);
                    if prev >= MAX_PENDING_KEY_UPDATES {
                        return Err(tls_err("TLS 1.3 KeyUpdate flood rejected"));
                    }
                } else if body[0] != 0 {
                    return Err(tls_err("invalid KeyUpdate request_update"));
                }
            } else {
                return Err(tls_err(
                    "unexpected TLS 1.3 post-handshake message from client",
                ));
            }
        }
        Ok(())
    }

    fn poll_read_io<R: AsyncRead + Unpin>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.plain_pos < self.plain_buf.len() {
            let avail = self.plain_buf.len() - self.plain_pos;
            let take = avail.min(buf.remaining());
            buf.put_slice(&self.plain_buf[self.plain_pos..self.plain_pos + take]);
            self.plain_pos += take;
            if self.plain_pos == self.plain_buf.len() {
                self.plain_buf.clear();
                self.plain_pos = 0;
                if self.plain_buf.capacity() > 32_768 {
                    self.plain_buf.shrink_to(16_384);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.direct {
            return Pin::new(io).poll_read(cx, buf);
        }
        loop {
            if self.plain_pos < self.plain_buf.len() {
                let avail = self.plain_buf.len() - self.plain_pos;
                let take = avail.min(buf.remaining());
                buf.put_slice(&self.plain_buf[self.plain_pos..self.plain_pos + take]);
                self.plain_pos += take;
                if self.plain_pos == self.plain_buf.len() {
                    self.plain_buf.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }

            match self.frame_state {
                ReadFrameState::Header { ref mut pos } => {
                    let p = *pos;
                    let mut rb = ReadBuf::new(&mut self.rec_hdr[p..]);
                    match Pin::new(&mut *io).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                if p == 0 {
                                    self.read_eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            *pos += n;
                            if *pos == 5 {
                                let len =
                                    u16::from_be_bytes([self.rec_hdr[3], self.rec_hdr[4]]) as usize;
                                if self.rec_hdr[0] == 0x15 && self.rec_hdr[1] == 0x03 && len == 2 {
                                    self.read_eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                if self.rec_hdr[0] != 0x17 || self.rec_hdr[1] != 0x03 {
                                    return Poll::Ready(Err(tls_err(
                                        "unexpected TLS record type or version on app data stream",
                                    )));
                                }
                                if !(17..=MAX_CIPHERTEXT_RECORD).contains(&len) {
                                    return Poll::Ready(Err(tls_err("TLS 1.3 record size error")));
                                }
                                self.rec_body.resize(len, 0);
                                self.frame_state = ReadFrameState::Body { pos: 0, len };
                            }
                        }
                    }
                }
                ReadFrameState::Body { ref mut pos, len } => {
                    let p = *pos;
                    let mut rb = ReadBuf::new(&mut self.rec_body[p..len]);
                    match Pin::new(&mut *io).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            *pos += n;
                            if *pos == len {
                                self.frame_state = ReadFrameState::Header { pos: 0 };
                                let hdr = self.rec_hdr;
                                let (inner_type, content) =
                                    match self.state.open_record(hdr, &mut self.rec_body) {
                                        Ok(v) => v,
                                        Err(e) => return Poll::Ready(Err(e)),
                                    };
                                match inner_type {
                                    0x17 => {
                                        if content.is_empty() {
                                            self.empty_app_streak =
                                                self.empty_app_streak.saturating_add(1);
                                            if self.empty_app_streak > MAX_EMPTY_APP_RECORDS {
                                                return Poll::Ready(Err(tls_err(
                                                    "too many empty TLS 1.3 application records",
                                                )));
                                            }
                                        } else {
                                            self.empty_app_streak = 0;
                                            self.plain_buf.clear();
                                            self.plain_buf.extend_from_slice(content);
                                            self.plain_pos = 0;
                                        }
                                    }
                                    0x15 => {
                                        if content.len() >= 2 && content[1] == 0 {
                                            self.read_eof = true;
                                            return Poll::Ready(Ok(()));
                                        }
                                        return Poll::Ready(Err(crate::endings::tagged(
                                            crate::endings::Reason::TlsAlert,
                                            io::Error::new(
                                                io::ErrorKind::ConnectionReset,
                                                "TLS 1.3 fatal alert received",
                                            ),
                                        )));
                                    }
                                    0x16 => {
                                        if content.is_empty() {
                                            return Poll::Ready(Err(tls_err(
                                                "empty TLS 1.3 post-handshake fragment",
                                            )));
                                        }
                                        let copy = content.to_vec();
                                        if let Err(e) = self.handle_post_handshake(&copy) {
                                            return Poll::Ready(Err(e));
                                        }
                                    }
                                    _ => {
                                        return Poll::Ready(Err(tls_err(
                                            "unsupported TLS 1.3 inner content type",
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

struct WriteCore {
    state: TrafficState,
    pending_cipher: Vec<u8>,
    pending_pos: usize,
    shutdown_sent: bool,
    direct: bool,
    pending_key_updates: Arc<AtomicUsize>,
}

impl WriteCore {
    fn new(state: TrafficState, pending_key_updates: Arc<AtomicUsize>) -> Self {
        Self {
            state,
            pending_cipher: Vec::new(),
            pending_pos: 0,
            shutdown_sent: false,
            direct: false,
            pending_key_updates,
        }
    }

    fn enable_direct(&mut self) {
        self.direct = true;
        if self.pending_pos >= self.pending_cipher.len() {
            self.pending_cipher = Vec::new();
            self.pending_pos = 0;
        }
    }

    fn drain_key_updates(&mut self) -> io::Result<()> {
        let pending = self.pending_key_updates.swap(0, Relaxed);
        if pending > MAX_PENDING_KEY_UPDATES {
            return Err(tls_err("TLS 1.3 KeyUpdate flood rejected"));
        }
        for _ in 0..pending {
            let reply = handshake_msg(0x18, &[0]);
            self.state
                .seal_record_into(0x16, &reply, 0, &mut self.pending_cipher)?;
            self.state.rotate()?;
        }
        Ok(())
    }

    fn flush_pending<W: AsyncWrite + Unpin>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending_cipher.len() {
            match Pin::new(&mut *io).poll_write(cx, &self.pending_cipher[self.pending_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 1.3 underlying write returned zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_cipher.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_write_io<W: AsyncWrite + Unpin>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.direct {
            if self.shutdown_sent {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS 1.3 stream already shut down",
                )));
            }
            if let Err(e) = self.drain_key_updates() {
                return Poll::Ready(Err(e));
            }
        }
        match self.flush_pending(io, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if self.direct {
            return Pin::new(io).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_PLAINTEXT_CHUNK);
        if let Err(e) =
            self.state
                .seal_record_into(0x17, &buf[..chunk_len], 0, &mut self.pending_cipher)
        {
            return Poll::Ready(Err(e));
        }
        match self.flush_pending(io, cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush_io<W: AsyncWrite + Unpin>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.direct {
            if let Err(e) = self.drain_key_updates() {
                return Poll::Ready(Err(e));
            }
        }
        match self.flush_pending(io, cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown_io<W: AsyncWrite + Unpin>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct {
            match self.flush_pending(io, cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            match Pin::new(&mut *io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            return Pin::new(io).poll_shutdown(cx);
        }
        if !self.shutdown_sent {
            if let Err(e) = self.drain_key_updates() {
                return Poll::Ready(Err(e));
            }
            match self.flush_pending(io, cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            if let Err(e) =
                self.state
                    .seal_record_into(0x15, &[0x01, 0x00], 0, &mut self.pending_cipher)
            {
                return Poll::Ready(Err(e));
            }
            self.shutdown_sent = true;
        }
        match self.flush_pending(io, cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        match Pin::new(&mut *io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        Pin::new(io).poll_shutdown(cx)
    }
}

pub struct Tls13ReadHalf {
    io: OwnedReadHalf,
    core: ReadCore,
}

impl Tls13ReadHalf {
    pub fn enable_direct(&mut self) {
        self.core.enable_direct();
    }

    #[cfg(target_os = "linux")]
    pub fn drained_tcp(&self) -> Option<&TcpStream> {
        (self.core.direct && self.core.plain_pos >= self.core.plain_buf.len())
            .then(|| self.io.as_ref())
    }
}

impl AsyncRead for Tls13ReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.core.poll_read_io(&mut this.io, cx, buf)
    }
}

pub struct Tls13WriteHalf {
    io: OwnedWriteHalf,
    core: WriteCore,
}

impl Tls13WriteHalf {
    pub fn enable_direct(&mut self) {
        self.core.enable_direct();
    }

    #[cfg(target_os = "linux")]
    pub fn drained_tcp(&self) -> Option<&TcpStream> {
        (self.core.direct && self.core.pending_pos >= self.core.pending_cipher.len())
            .then(|| self.io.as_ref())
    }
}

impl AsyncWrite for Tls13WriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.core.poll_write_io(&mut this.io, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.core.poll_flush_io(&mut this.io, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.core.poll_shutdown_io(&mut this.io, cx)
    }
}

pub struct Tls13Stream<S> {
    io: S,
    read_core: ReadCore,
    write_core: WriteCore,
}

impl<S> Tls13Stream<S> {
    fn new(io: S, read_state: TrafficState, write_state: TrafficState) -> Self {
        let key_updates = Arc::new(AtomicUsize::new(0));
        Self {
            io,
            read_core: ReadCore::new(read_state, key_updates.clone()),
            write_core: WriteCore::new(write_state, key_updates),
        }
    }
}

impl Tls13Stream<TcpStream> {
    pub fn into_split_direct(self) -> (Tls13ReadHalf, Tls13WriteHalf) {
        let (r, w) = self.io.into_split();
        (
            Tls13ReadHalf {
                io: r,
                core: self.read_core,
            },
            Tls13WriteHalf {
                io: w,
                core: self.write_core,
            },
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tls13Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.read_core.poll_read_io(&mut this.io, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tls13Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.write_core.poll_write_io(&mut this.io, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_core.poll_flush_io(&mut this.io, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_core.poll_shutdown_io(&mut this.io, cx)
    }
}

#[cfg(test)]
pub(crate) fn fuzz_probe(data: &[u8]) {
    if data.len() >= 5 {
        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&data[..5]);
        let mut body = data[5..].to_vec();
        if let Ok(mut st) = TrafficState::from_secret(
            CipherSuite::Aes128GcmSha256,
            Zeroizing::new(vec![0x42u8; 32]),
        ) {
            let _ = st.open_record(hdr, &mut body);
            let mut rc = ReadCore::new(st, Arc::new(AtomicUsize::new(0)));
            let _ = rc.handle_post_handshake(data);
        }
    }
    if let Ok(mut st) = TrafficState::from_secret(
        CipherSuite::Aes128GcmSha256,
        Zeroizing::new(vec![0x43u8; 32]),
    ) {
        let lens: Vec<usize> = data.iter().take(8).map(|&b| usize::from(b) * 8).collect();
        let mut out = Vec::new();
        let _ = seal_shaped_flight(&mut st, data, &lens, &mut out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };

    #[derive(Debug)]
    struct AllowAnyCert;
    impl ServerCertVerifier for AllowAnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ED25519]
        }
    }

    struct SpyClientTcp {
        io: TcpStream,
        observed_0x17: Arc<Mutex<Vec<usize>>>,
        hdr: [u8; 5],
        hdr_pos: usize,
        rem: usize,
        cur_type: u8,
        cur_len: usize,
    }

    impl AsyncRead for SpyClientTcp {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            let before = buf.filled().len();
            let res = Pin::new(&mut this.io).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &res {
                let data = &buf.filled()[before..];
                let mut i = 0;
                while i < data.len() {
                    if this.rem > 0 {
                        let take = (data.len() - i).min(this.rem);
                        this.rem -= take;
                        i += take;
                        if this.rem == 0 && this.cur_type == 0x17 {
                            this.observed_0x17.lock().unwrap().push(this.cur_len);
                        }
                    } else {
                        let take = (5 - this.hdr_pos).min(data.len() - i);
                        this.hdr[this.hdr_pos..this.hdr_pos + take]
                            .copy_from_slice(&data[i..i + take]);
                        this.hdr_pos += take;
                        i += take;
                        if this.hdr_pos == 5 {
                            this.cur_type = this.hdr[0];
                            this.cur_len = u16::from_be_bytes([this.hdr[3], this.hdr[4]]) as usize;
                            this.rem = this.cur_len;
                            this.hdr_pos = 0;
                        }
                    }
                }
            }
            res
        }
    }

    impl AsyncWrite for SpyClientTcp {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    #[test]
    fn aes128_suite_lookup() {
        assert!(CipherSuite::from_u16(0x1301).is_some());
        assert!(CipherSuite::from_u16(0x1302).is_some());
        assert!(CipherSuite::from_u16(0x1303).is_some());
        assert!(CipherSuite::from_u16(0x9999).is_none());
    }

    async fn run_suite_and_kx_interop(
        cipher_id: u16,
        expected_group: rustls::NamedGroup,
        hs_lens: &[usize],
        ticket_lens: &[usize],
    ) {
        let params = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = params.self_signed(&key).unwrap().der().to_vec();
        let pkcs8 = key.serialize_der();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let hs_lens_owned = hs_lens.to_vec();
        let ticket_lens_owned = ticket_lens.to_vec();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut wire = Vec::new();
            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            let size = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            wire.extend_from_slice(&hdr);
            let mut raw = vec![0u8; size];
            sock.read_exact(&mut raw).await.unwrap();

            let parsed = crate::reality::parse_hello(&raw).unwrap();
            let mut tls = accept(
                sock,
                AcceptParams {
                    raw_client_hello: &raw,
                    legacy_session_id: &raw[39..71],
                    client_suites: &parsed.suites,
                    client_shares: &parsed.raw_shares,
                    client_alpn: &parsed.alpn,
                    cert_der: &cert,
                    ed25519_pkcs8: &pkcs8,
                    preferred_suite: Some(cipher_id),
                    preferred_group: Some(u16::from(expected_group)),
                    preferred_alpn: Some(b"h2"),
                    has_ccs: true,
                    hs_record_lens: &hs_lens_owned,
                    ticket_lens: &ticket_lens_owned,
                },
            )
            .await
            .unwrap();

            let mut buf = vec![0u8; 32 * 1024];
            let mut total = 0usize;
            while total < 24 * 1024 {
                let n = tls.read(&mut buf[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            tls.write_all(&buf[..total]).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .cipher_suites
            .retain(|c| u16::from(c.suite()) == cipher_id);
        provider.kx_groups.retain(|g| g.name() == expected_group);
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AllowAnyCert))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let observed = Arc::new(Mutex::new(Vec::<usize>::new()));
        let spy = SpyClientTcp {
            io: tcp,
            observed_0x17: observed.clone(),
            hdr: [0u8; 5],
            hdr_pos: 0,
            rem: 0,
            cur_type: 0,
            cur_len: 0,
        };
        let sni = rustls::pki_types::ServerName::try_from("example.com".to_owned()).unwrap();
        let mut client_tls = connector.connect(sni, spy).await.unwrap();

        let payload: Vec<u8> = (0..(24 * 1024)).map(|i| (i % 251) as u8).collect();
        client_tls.write_all(&payload).await.unwrap();
        client_tls.flush().await.unwrap();

        let mut echoed = Vec::new();
        client_tls.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);

        let (_, conn) = client_tls.get_ref();
        assert_eq!(
            u16::from(conn.negotiated_cipher_suite().unwrap().suite()),
            cipher_id
        );
        assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            expected_group
        );

        let wire_0x17 = observed.lock().unwrap().clone();
        let expected_prefix: Vec<usize> =
            hs_lens.iter().chain(ticket_lens.iter()).copied().collect();
        assert_eq!(&wire_0x17[..expected_prefix.len()], &expected_prefix[..]);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn interop_aes128_mlkem_exact_record_shapes_and_tickets() {
        run_suite_and_kx_interop(
            0x1301,
            rustls::NamedGroup::X25519MLKEM768,
            &[44, 380, 120, 62],
            &[98, 98],
        )
        .await;
    }

    #[tokio::test]
    async fn interop_aes256_x25519_and_chacha20() {
        run_suite_and_kx_interop(0x1302, rustls::NamedGroup::X25519, &[58, 700, 90], &[112]).await;
        run_suite_and_kx_interop(0x1303, rustls::NamedGroup::X25519, &[60, 600, 88], &[]).await;
    }

    #[tokio::test]
    async fn tls13_adversarial_frame_and_fuzz_bounds() {
        let mut ts =
            TrafficState::from_secret(CipherSuite::Aes128GcmSha256, Zeroizing::new(vec![1u8; 32]))
                .unwrap();
        // Verify nonce overflow returns clean error instead of wrapping or panicking.
        ts.seq = u64::MAX;
        assert!(ts.next_nonce().is_err());

        // Feed malformed frames (short len < 17, version != 0x03, overflow len > 16640, corrupted AEAD tag, KeyUpdate flood).
        let bad_frames: &[&[u8]] = &[
            &[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5], // < 17 bytes
            &[0x17, 0x02, 0x03, 0x00, 0x20],                // bad TLS legacy version
            &[0x17, 0x03, 0x03, 0xff, 0xff],                // oversized 65535
            &[0x16, 0x03, 0x03, 0x00, 0x20], // unexpected plaintext handshake on app stream
            &[
                0x17, 0x03, 0x03, 0x00, 0x15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0,
            ], // corrupt AEAD
        ];
        for frame in bad_frames {
            let rd = TrafficState::from_secret(
                CipherSuite::Aes128GcmSha256,
                Zeroizing::new(vec![2u8; 32]),
            )
            .unwrap();
            let wr = TrafficState::from_secret(
                CipherSuite::Aes128GcmSha256,
                Zeroizing::new(vec![3u8; 32]),
            )
            .unwrap();
            let mut stream = Tls13Stream::new(std::io::Cursor::new(*frame), rd, wr);
            let mut out = [0u8; 64];
            assert!(tokio::io::AsyncReadExt::read(&mut stream, &mut out)
                .await
                .is_err());
        }

        // Pseudo-random fuzz across ReadCore + handle_post_handshake with zero panics
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_b = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for i in 0..400usize {
            let len = (i * 17) % 256;
            let raw: Vec<u8> = (0..len).map(|_| next_b()).collect();
            let rd = TrafficState::from_secret(
                CipherSuite::Aes128GcmSha256,
                Zeroizing::new(vec![4u8; 32]),
            )
            .unwrap();
            let wr = TrafficState::from_secret(
                CipherSuite::Aes256GcmSha384,
                Zeroizing::new(vec![5u8; 48]),
            )
            .unwrap();
            let mut stream = Tls13Stream::new(std::io::Cursor::new(raw.clone()), rd, wr);
            let _ = stream.read_core.handle_post_handshake(&raw);
            let mut out = [0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut out).await;
        }
    }

    #[test]
    fn rfc8448_section3_exact_key_schedule_and_record_vectors() {
        fn unhex(s: &str) -> Vec<u8> {
            let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            (0..clean.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
                .collect()
        }

        let ch = unhex(
            "01 00 00 c0 03 03 cb 34 ec b1 e7 81 63 ba 1c 38 c6 da cb 19 6a 6d \
             ff a2 1a 8d 99 12 ec 18 a2 ef 62 83 02 4d ec e7 00 00 06 13 01 13 03 \
             13 02 01 00 00 91 00 00 00 0b 00 09 00 00 06 73 65 72 76 65 72 ff 01 \
             00 01 00 00 0a 00 14 00 12 00 1d 00 17 00 18 00 19 01 00 01 01 01 02 \
             01 03 01 04 00 23 00 00 00 33 00 26 00 24 00 1d 00 20 99 38 1d e5 60 \
             e4 bd 43 d2 3d 8e 43 5a 7d ba fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e \
             52 9a af 2c 00 2b 00 03 02 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03 \
             02 03 08 04 08 05 08 06 04 01 05 01 06 01 02 01 04 02 05 02 06 02 02 \
             02 00 2d 00 02 01 01 00 1c 00 02 40 01",
        );
        let sh = unhex(
            "02 00 00 56 03 03 a6 af 06 a4 12 18 60 dc 5e 6e 60 24 9c d3 4c 95 93 \
             0c 8a c5 cb 14 34 da c1 55 77 2e d3 e2 69 28 00 13 01 00 00 2e 00 33 \
             00 24 00 1d 00 20 c9 82 88 76 11 20 95 fe 66 76 2b db f7 c6 72 e1 56 \
             d6 cc 25 3b 83 3d f1 dd 69 b1 b0 4e 75 1f 0f 00 2b 00 02 03 04",
        );
        let ecdhe_shared = unhex(
            "8b d4 05 4f b5 5b 9d 63 fd fb ac f9 f0 4b 9f 0d \
             35 e6 d6 3f 53 75 63 ef d4 62 72 90 0f 89 49 2d",
        );

        let suite = CipherSuite::Aes128GcmSha256;
        let alg = suite.hkdf_alg();
        let zeros = [0u8; 32];
        let early_prk = hkdf::Salt::new(alg, &zeros).extract(&zeros);
        let empty_hash = Transcript::empty_hash(suite);
        let derived_early = hkdf_expand_label(&early_prk, b"derived", &empty_hash, 32).unwrap();
        assert_eq!(
            &*derived_early,
            &unhex("6f 26 15 a1 08 c7 02 c5 67 8f 54 fc 9d ba b6 97 16 c0 76 18 9c 48 25 0c eb ea c3 57 6c 36 11 ba")
        );

        let mut tr = Transcript::new(suite);
        tr.update(&ch);
        tr.update(&sh);
        let ch_sh_hash = tr.current();
        assert_eq!(
            ch_sh_hash,
            unhex("86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8")
        );

        let hs_prk = hkdf::Salt::new(alg, &derived_early).extract(&ecdhe_shared);
        let c_hs = hkdf_expand_label(&hs_prk, b"c hs traffic", &ch_sh_hash, 32).unwrap();
        let s_hs = hkdf_expand_label(&hs_prk, b"s hs traffic", &ch_sh_hash, 32).unwrap();
        assert_eq!(
            &*c_hs,
            &unhex("b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e 2d 8f 3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21")
        );
        assert_eq!(
            &*s_hs,
            &unhex("b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38")
        );

        let derived_hs = hkdf_expand_label(&hs_prk, b"derived", &empty_hash, 32).unwrap();
        assert_eq!(
            &*derived_hs,
            &unhex("43 de 77 e0 c7 77 13 85 9a 94 4d b9 db 25 90 b5 31 90 a6 5b 3e e2 e4 f1 2d d7 a0 bb 7c e2 54 b4")
        );
        let master_prk = hkdf::Salt::new(alg, &derived_hs).extract(&zeros);

        let ee = unhex(
            "08 00 00 24 00 22 00 0a 00 14 00 12 00 1d 00 17 00 18 00 19 01 00 01 \
             01 01 02 01 03 01 04 00 1c 00 02 40 01 00 00 00 00",
        );
        let cert = unhex(
            "0b 00 01 b9 00 00 01 b5 00 01 b0 30 82 01 ac 30 82 01 15 a0 03 02 01 \
             02 02 01 02 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00 30 0e 31 0c \
             30 0a 06 03 55 04 03 13 03 72 73 61 30 1e 17 0d 31 36 30 37 33 30 30 \
             31 32 33 35 39 5a 17 0d 32 36 30 37 33 30 30 31 32 33 35 39 5a 30 0e \
             31 0c 30 0a 06 03 55 04 03 13 03 72 73 61 30 81 9f 30 0d 06 09 2a 86 \
             48 86 f7 0d 01 01 01 05 00 03 81 8d 00 30 81 89 02 81 81 00 b4 bb 49 \
             8f 82 79 30 3d 98 08 36 39 9b 36 c6 98 8c 0c 68 de 55 e1 bd b8 26 d3 \
             90 1a 24 61 ea fd 2d e4 9a 91 d0 15 ab bc 9a 95 13 7a ce 6c 1a f1 9e \
             aa 6a f9 8c 7c ed 43 12 09 98 e1 87 a8 0e e0 cc b0 52 4b 1b 01 8c 3e \
             0b 63 26 4d 44 9a 6d 38 e2 2a 5f da 43 08 46 74 80 30 53 0e f0 46 1c \
             8c a9 d9 ef bf ae 8e a6 d1 d0 3e 2b d1 93 ef f0 ab 9a 80 02 c4 74 28 \
             a6 d3 5a 8d 88 d7 9f 7f 1e 3f 02 03 01 00 01 a3 1a 30 18 30 09 06 03 \
             55 1d 13 04 02 30 00 30 0b 06 03 55 1d 0f 04 04 03 02 05 a0 30 0d 06 \
             09 2a 86 48 86 f7 0d 01 01 0b 05 00 03 81 81 00 85 aa d2 a0 e5 b9 27 \
             6b 90 8c 65 f7 3a 72 67 17 06 18 a5 4c 5f 8a 7b 33 7d 2d f7 a5 94 36 \
             54 17 f2 ea e8 f8 a5 8c 8f 81 72 f9 31 9c f3 6b 7f d6 c5 5b 80 f2 1a \
             03 01 51 56 72 60 96 fd 33 5e 5e 67 f2 db f1 02 70 2e 60 8c ca e6 be \
             c1 fc 63 a4 2a 99 be 5c 3e b7 10 7c 3c 54 e9 b9 eb 2b d5 20 3b 1c 3b \
             84 e0 a8 b2 f7 59 40 9b a3 ea c9 d9 1d 40 2d cc 0c c8 f8 96 12 29 ac \
             91 87 b4 2b 4d e1 00 00",
        );
        let cv = unhex(
            "0f 00 00 84 08 04 00 80 5a 74 7c 5d 88 fa 9b d2 e5 5a b0 85 a6 10 15 \
             b7 21 1f 82 4c d4 84 14 5a b3 ff 52 f1 fd a8 47 7b 0b 7a bc 90 db 78 \
             e2 d3 3a 5c 14 1a 07 86 53 fa 6b ef 78 0c 5e a2 48 ee aa a7 85 c4 f3 \
             94 ca b6 d3 0b be 8d 48 59 ee 51 1f 60 29 57 b1 54 11 ac 02 76 71 45 \
             9e 46 44 5c 9e a5 8c 18 1e 81 8e 95 b8 c3 fb 0b f3 27 84 09 d3 be 15 \
             2a 3d a5 04 3e 06 3d da 65 cd f5 ae a2 0d 53 df ac d4 2f 74 f3",
        );
        tr.update(&ee);
        tr.update(&cert);
        tr.update(&cv);
        let sf = build_finished(suite, &s_hs, &tr.current()).unwrap();
        assert_eq!(
            sf,
            unhex("14 00 00 20 9b 9b 14 1d 90 63 37 fb d2 cb dc e7 1d f4 de da 4a b4 2c 30 95 72 cb 7f ff ee 54 54 b7 8f 07 18")
        );
        tr.update(&sf);

        let ap_hash = tr.current();
        assert_eq!(
            ap_hash,
            unhex("96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a 00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13")
        );
        let c_ap = hkdf_expand_label(&master_prk, b"c ap traffic", &ap_hash, 32).unwrap();
        let s_ap = hkdf_expand_label(&master_prk, b"s ap traffic", &ap_hash, 32).unwrap();
        assert_eq!(
            &*c_ap,
            &unhex("9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52 87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5")
        );
        assert_eq!(
            &*s_ap,
            &unhex("a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32 82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43")
        );

        let mut s_hs_state = TrafficState::from_secret(suite, s_hs).unwrap();
        assert_eq!(
            s_hs_state.iv,
            unhex("5d 31 3e b2 67 12 76 ee 13 00 0b 30").as_slice()
        );

        let mut flight = Vec::new();
        flight.extend_from_slice(&ee);
        flight.extend_from_slice(&cert);
        flight.extend_from_slice(&cv);
        flight.extend_from_slice(&sf);
        let mut out = Vec::new();
        s_hs_state
            .seal_record_into(0x16, &flight, 0, &mut out)
            .unwrap();
        let expected_record = unhex(
            "17 03 03 02 a2 d1 ff 33 4a 56 f5 bf f6 59 4a 07 cc 87 b5 80 23 3f 50 0f \
             45 e4 89 e7 f3 3a f3 5e df 78 69 fc f4 0a a4 0a a2 b8 ea 73 f8 48 a7 ca \
             07 61 2e f9 f9 45 cb 96 0b 40 68 90 51 23 ea 78 b1 11 b4 29 ba 91 91 cd \
             05 d2 a3 89 28 0f 52 61 34 aa dc 7f c7 8c 4b 72 9d f8 28 b5 ec f7 b1 3b \
             d9 ae fb 0e 57 f2 71 58 5b 8e a9 bb 35 5c 7c 79 02 07 16 cf b9 b1 18 3e \
             f3 ab 20 e3 7d 57 a6 b9 d7 47 76 09 ae e6 e1 22 a4 cf 51 42 73 25 25 0c \
             7d 0e 50 92 89 44 4c 9b 3a 64 8f 1d 71 03 5d 2e d6 5b 0e 3c dd 0c ba e8 \
             bf 2d 0b 22 78 12 cb b3 60 98 72 55 cc 74 41 10 c4 53 ba a4 fc d6 10 92 \
             8d 80 98 10 e4 b7 ed 1a 8f d9 91 f0 6a a6 24 82 04 79 7e 36 a6 a7 3b 70 \
             a2 55 9c 09 ea d6 86 94 5b a2 46 ab 66 e5 ed d8 04 4b 4c 6d e3 fc f2 a8 \
             94 41 ac 66 27 2f d8 fb 33 0e f8 19 05 79 b3 68 45 96 c9 60 bd 59 6e ea \
             52 0a 56 a8 d6 50 f5 63 aa d2 74 09 96 0d ca 63 d3 e6 88 61 1e a5 e2 2f \
             44 15 cf 95 38 d5 1a 20 0c 27 03 42 72 96 8a 26 4e d6 54 0c 84 83 8d 89 \
             f7 2c 24 46 1a ad 6d 26 f5 9e ca ba 9a cb bb 31 7b 66 d9 02 f4 f2 92 a3 \
             6a c1 b6 39 c6 37 ce 34 31 17 b6 59 62 22 45 31 7b 49 ee da 0c 62 58 f1 \
             00 d7 d9 61 ff b1 38 64 7e 92 ea 33 0f ae ea 6d fa 31 c7 a8 4d c3 bd 7e \
             1b 7a 6c 71 78 af 36 87 90 18 e3 f2 52 10 7f 24 3d 24 3d c7 33 9d 56 84 \
             c8 b0 37 8b f3 02 44 da 8c 87 c8 43 f5 e5 6e b4 c5 e8 28 0a 2b 48 05 2c \
             f9 3b 16 49 9a 66 db 7c ca 71 e4 59 94 26 f7 d4 61 e6 6f 99 88 2b d8 9f \
             c5 08 00 be cc a6 2d 6c 74 11 6d bd 29 72 fd a1 fa 80 f8 5d f8 81 ed be \
             5a 37 66 89 36 b3 35 58 3b 59 91 86 dc 5c 69 18 a3 96 fa 48 a1 81 d6 b6 \
             fa 4f 9d 62 d5 13 af bb 99 2f 2b 99 2f 67 f8 af e6 7f 76 91 3f a3 88 cb \
             56 30 c8 ca 01 e0 c6 5d 11 c6 6a 1e 2a c4 c8 59 77 b7 c7 a6 99 9b bf 10 \
             dc 35 ae 69 f5 51 56 14 63 6c 0b 9b 68 c1 9e d2 e3 1c 0b 3b 66 76 30 38 \
             eb ba 42 f3 b3 8e dc 03 99 f3 a9 f2 3f aa 63 97 8c 31 7f c9 fa 66 a7 3f \
             60 f0 50 4d e9 3b 5b 84 5e 27 55 92 c1 23 35 ee 34 0b bc 4f dd d5 02 78 \
             40 16 e4 b3 be 7e f0 4d da 49 f4 b4 40 a3 0c b5 d2 af 93 98 28 fd 4a e3 \
             79 4e 44 f9 4d f5 a6 31 ed e4 2c 17 19 bf da bf 02 53 fe 51 75 be 89 8e \
             75 0e dc 53 37 0d 2b",
        );
        assert_eq!(out, expected_record);

        // Verify multi-record sequence nonces (seq = 0, 1, 2) on s_ap and c_ap against RFC 8448 §3 verbatim wires!
        let mut s_ap_state = TrafficState::from_secret(suite, s_ap).unwrap();
        let nst_msg = unhex(
            "04 00 00 c9 00 00 00 1e fa d6 aa c5 02 00 00 00 b2 2c 03 5d 82 93 \
             59 ee 5f f7 af 4e c9 00 00 00 00 26 2a 64 94 dc 48 6d 2c 8a 34 cb \
             33 fa 90 bf 1b 00 70 ad 3c 49 88 83 c9 36 7c 09 a2 be 78 5a bc 55 \
             cd 22 60 97 a3 a9 82 11 72 83 f8 2a 03 a1 43 ef d3 ff 5d d3 6d 64 \
             e8 61 be 7f d6 1d 28 27 db 27 9c ce 14 50 77 d4 54 a3 66 4d 4e 6d \
             a4 d2 9e e0 37 25 a6 a4 da fc d0 fc 67 d2 ae a7 05 29 51 3e 3d a2 \
             67 7f a5 90 6c 5b 3f 7d 8f 92 f2 28 bd a4 0d da 72 14 70 f9 fb f2 \
             97 b5 ae a6 17 64 6f ac 5c 03 27 2e 97 07 27 c6 21 a7 91 41 ef 5f \
             7d e6 50 5e 5b fb c3 88 e9 33 43 69 40 93 93 4a e4 d3 57 00 08 00 \
             2a 00 04 00 00 04 00",
        );
        let mut nst_out = Vec::new();
        s_ap_state
            .seal_record_into(0x16, &nst_msg, 0, &mut nst_out)
            .unwrap();
        assert_eq!(
            nst_out,
            unhex(
                "17 03 03 00 de 3a 6b 8f 90 41 4a 97 d6 95 9c 34 87 68 0d e5 13 4a \
                 2b 24 0e 6c ff ac 11 6e 95 d4 1d 6a f8 f6 b5 80 dc f3 d1 1d 63 c7 \
                 58 db 28 9a 01 59 40 25 2f 55 71 3e 06 1d c1 3e 07 88 91 a3 8e fb \
                 cf 57 53 ad 8e f1 70 ad 3c 73 53 d1 6d 9d a7 73 b9 ca 7f 2b 9f a1 \
                 b6 c0 d4 a3 d0 3f 75 e0 9c 30 ba 1e 62 97 2a c4 6f 75 f7 b9 81 be \
                 63 43 9b 29 99 ce 13 06 46 15 13 98 91 d5 e4 c5 b4 06 f1 6e 3f c1 \
                 81 a7 7c a4 75 84 00 25 db 2f 0a 77 f8 1b 5a b0 5b 94 c0 13 46 75 \
                 5f 69 23 2c 86 51 9d 86 cb ee ac 87 aa c3 47 d1 43 f9 60 5d 64 f6 \
                 50 db 4d 02 3e 70 e9 52 ca 49 fe 51 37 12 1c 74 bc 26 97 68 7e 24 \
                 87 46 d6 df 35 30 05 f3 bc e1 86 96 12 9c 81 53 55 6b 3b 6c 67 79 \
                 b3 7b f1 59 85 68 4f"
            )
        );

        let app_msg = unhex(
            "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 \
             16 17 18 19 1a 1b 1c 1d 1e 1f 20 21 22 23 24 25 26 27 28 29 2a 2b \
             2c 2d 2e 2f 30 31",
        );
        let mut s_app_out = Vec::new();
        s_ap_state
            .seal_record_into(0x17, &app_msg, 0, &mut s_app_out)
            .unwrap();
        assert_eq!(
            s_app_out,
            unhex(
                "17 03 03 00 43 2e 93 7e 11 ef 4a c7 40 e5 38 ad 36 00 5f c4 a4 69 \
                 32 fc 32 25 d0 5f 82 aa 1b 36 e3 0e fa f9 7d 90 e6 df fc 60 2d cb \
                 50 1a 59 a8 fc c4 9c 4b f2 e5 f0 a2 1c 00 47 c2 ab f3 32 54 0d d0 \
                 32 e1 67 c2 95 5d"
            )
        );
        let mut s_alert_out = Vec::new();
        s_ap_state
            .seal_record_into(0x15, &[0x01, 0x00], 0, &mut s_alert_out)
            .unwrap();
        assert_eq!(
            s_alert_out,
            unhex("17 03 03 00 13 b5 8f d6 71 66 eb f5 99 d2 47 20 cf be 7e fa 7a 88 64 a9")
        );

        let mut c_ap_state = TrafficState::from_secret(suite, c_ap).unwrap();
        let mut c_app_wire = unhex(
            "17 03 03 00 43 a2 3f 70 54 b6 2c 94 d0 af fa fe 82 28 ba 55 cb ef \
             ac ea 42 f9 14 aa 66 bc ab 3f 2b 98 19 a8 a5 b4 6b 39 5b d5 4a 9a \
             20 44 1e 2b 62 97 4e 1f 5a 62 92 a2 97 70 14 bd 1e 3d ea e6 3a ee \
             bb 21 69 49 15 e4",
        );
        let c_hdr = [
            c_app_wire[0],
            c_app_wire[1],
            c_app_wire[2],
            c_app_wire[3],
            c_app_wire[4],
        ];
        let (ct, body) = c_ap_state.open_record(c_hdr, &mut c_app_wire[5..]).unwrap();
        assert_eq!((ct, body), (0x17, app_msg.as_slice()));

        let mut c_alert_wire =
            unhex("17 03 03 00 13 c9 87 27 60 65 56 66 b7 4d 7f f1 15 3e fd 6d b6 d0 b0 e3");
        let a_hdr = [
            c_alert_wire[0],
            c_alert_wire[1],
            c_alert_wire[2],
            c_alert_wire[3],
            c_alert_wire[4],
        ];
        let (act, abody) = c_ap_state
            .open_record(a_hdr, &mut c_alert_wire[5..])
            .unwrap();
        assert_eq!((act, abody), (0x15, [0x01u8, 0x00].as_slice()));
    }

    #[tokio::test]
    async fn key_update_interoperates_with_rustls_all_suites() {
        for cipher_id in [0x1301u16, 0x1302, 0x1303] {
            let params = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let cert = params.self_signed(&key).unwrap().der().to_vec();
            let pkcs8 = key.serialize_der();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut hdr = [0u8; 5];
                sock.read_exact(&mut hdr).await.unwrap();
                let size = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut raw = vec![0u8; size];
                sock.read_exact(&mut raw).await.unwrap();
                let parsed = crate::reality::parse_hello(&raw).unwrap();
                let mut tls = accept(
                    sock,
                    AcceptParams {
                        raw_client_hello: &raw,
                        legacy_session_id: &raw[39..71],
                        client_suites: &parsed.suites,
                        client_shares: &parsed.raw_shares,
                        client_alpn: &parsed.alpn,
                        cert_der: &cert,
                        ed25519_pkcs8: &pkcs8,
                        preferred_suite: Some(cipher_id),
                        preferred_group: Some(0x001d),
                        preferred_alpn: None,
                        has_ccs: false,
                        hs_record_lens: &[],
                        ticket_lens: &[],
                    },
                )
                .await
                .unwrap();
                let mut buf = [0u8; 64];
                tls.read_exact(&mut buf[..5]).await.unwrap();
                assert_eq!(&buf[..5], b"preKU");
                tls.write_all(b"ack-1").await.unwrap();
                tls.flush().await.unwrap();

                // Read post-KeyUpdate payload and trigger KeyUpdate reply on write!
                tls.read_exact(&mut buf[..6]).await.unwrap();
                assert_eq!(&buf[..6], b"postKU");
                tls.write_all(b"ack-2").await.unwrap();
                tls.shutdown().await.unwrap();
            });

            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider
                .cipher_suites
                .retain(|c| u16::from(c.suite()) == cipher_id);
            let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AllowAnyCert))
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = rustls::pki_types::ServerName::try_from("example.com".to_owned()).unwrap();
            let mut client_tls = connector
                .connect(sni, TcpStream::connect(addr).await.unwrap())
                .await
                .unwrap();

            client_tls.write_all(b"preKU").await.unwrap();
            client_tls.flush().await.unwrap();
            let mut ack = [0u8; 5];
            client_tls.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"ack-1");

            // Force rustls to emit TLS 1.3 KeyUpdate!
            client_tls.get_mut().1.refresh_traffic_keys().unwrap();
            client_tls.write_all(b"postKU").await.unwrap();
            client_tls.flush().await.unwrap();
            let mut rest = Vec::new();
            client_tls.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"ack-2");

            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn tls13_deep_boundary_and_5000_iter_fuzz() {
        // 1. KeyUpdate flood guard (> 32 updates without write drain rejected cleanly)
        let pending = Arc::new(AtomicUsize::new(0));
        let mut rd = ReadCore::new(
            TrafficState::from_secret(CipherSuite::Aes128GcmSha256, Zeroizing::new(vec![7u8; 32]))
                .unwrap(),
            pending,
        );
        let ku = handshake_msg(0x18, &[1]);
        for _ in 0..MAX_PENDING_KEY_UPDATES {
            assert!(rd.handle_post_handshake(&ku).is_ok());
        }
        assert!(rd.handle_post_handshake(&ku).is_err());

        // 2. seal_shaped_flight edge target lengths never panic or violate MAX_CIPHERTEXT_RECORD
        let flight = vec![0xab; 600];
        for lens in [
            vec![0usize, 1, 17],
            vec![18, 18, 18],
            vec![16_384, 16_640, 65_535, usize::MAX],
        ] {
            let mut st = TrafficState::from_secret(
                CipherSuite::ChaCha20Poly1305Sha256,
                Zeroizing::new(vec![9u8; 32]),
            )
            .unwrap();
            let mut out = Vec::new();
            seal_shaped_flight(&mut st, &flight, &lens, &mut out).unwrap();
            assert!(!out.is_empty());
        }

        // 3. 5,000 structure-mutated + 1..7-byte chunked ReadCore / post-handshake fuzz iterations
        let mut seed = 0xd1b5_4a32_d192_ed03u64;
        let mut next_b = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for i in 0..5000usize {
            let len = (i * 13) % 300;
            let mut raw: Vec<u8> = (0..len).map(|_| next_b()).collect();
            if i % 3 == 0 && raw.len() >= 5 {
                // Inject valid-looking 0x17 0x03 0x03 header with arbitrary small length
                raw[0] = 0x17;
                raw[1] = 0x03;
                raw[2] = 0x03;
                raw[3] = 0x00;
                raw[4] = (next_b() % 64).max(17);
            }
            let r_state = TrafficState::from_secret(
                CipherSuite::Aes256GcmSha384,
                Zeroizing::new(vec![(i & 0xff) as u8; 48]),
            )
            .unwrap();
            let w_state = TrafficState::from_secret(
                CipherSuite::ChaCha20Poly1305Sha256,
                Zeroizing::new(vec![((i + 1) & 0xff) as u8; 32]),
            )
            .unwrap();
            let mut stream = Tls13Stream::new(std::io::Cursor::new(raw.clone()), r_state, w_state);
            let _ = stream.read_core.handle_post_handshake(&raw);
            let mut out = [0u8; 7];
            for _ in 0..4 {
                if !matches!(tokio::io::AsyncReadExt::read(&mut stream, &mut out).await, Ok(n) if n > 0)
                {
                    break;
                }
            }
        }
    }
}
