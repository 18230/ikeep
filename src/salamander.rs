//! Hysteria2 Salamander UDP obfuscation and RFC 7693 BLAKE2b-256.
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fmt, io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use zeroize::Zeroizing;

const SALT_LEN: usize = 8;

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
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
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    let mut m = [0u64; 16];
    for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        m[i] = u64::from_le_bytes(*chunk);
    }
    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake2b_256_pair(first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut h = IV;
    h[0] ^= 0x0101_0020; // fanout=1, depth=1, outlen=32
    let mut block = [0u8; 128];
    let mut fill = 0usize;
    let mut t = 0u128;

    for slice in [first, second] {
        let mut src = slice;
        if fill > 0 {
            let take = (128 - fill).min(src.len());
            block[fill..fill + take].copy_from_slice(&src[..take]);
            fill += take;
            src = &src[take..];
            if fill == 128 && !src.is_empty() {
                t += 128;
                compress(&mut h, &block, t, false);
                fill = 0;
            }
        }
        while src.len() > 128 {
            let Some(chunk) = src.first_chunk::<128>() else {
                break;
            };
            if fill == 128 {
                t += 128;
                compress(&mut h, &block, t, false);
                fill = 0;
            }
            t += 128;
            compress(&mut h, chunk, t, false);
            src = &src[128..];
        }
        if !src.is_empty() {
            if fill == 128 {
                t += 128;
                compress(&mut h, &block, t, false);
                fill = 0;
            }
            block[fill..fill + src.len()].copy_from_slice(src);
            fill += src.len();
        }
    }
    block[fill..].fill(0);
    t += fill as u128;
    compress(&mut h, &block, t, true);
    let mut out = [0u8; 32];
    for (i, w) in h.iter().take(4).enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
pub fn blake2b_256(input: &[u8]) -> [u8; 32] {
    blake2b_256_pair(input, &[])
}

fn xor_keystream(psk: &[u8], salt: &[u8; SALT_LEN], data: &mut [u8]) {
    let key = blake2b_256_pair(psk, salt);
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i & 31];
    }
}

pub fn obfuscate(psk: &[u8], salt: [u8; SALT_LEN], plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SALT_LEN + plain.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(plain);
    xor_keystream(psk, &salt, &mut out[SALT_LEN..]);
    out
}

pub fn deobfuscate(psk: &[u8], packet: &mut [u8]) -> Option<usize> {
    if packet.len() <= SALT_LEN {
        return None;
    }
    let salt: [u8; SALT_LEN] = packet[..SALT_LEN].try_into().ok()?;
    xor_keystream(psk, &salt, &mut packet[SALT_LEN..]);
    let plain_len = packet.len() - SALT_LEN;
    packet.copy_within(SALT_LEN.., 0);
    Some(plain_len)
}

pub struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    key: Zeroizing<Vec<u8>>,
    rng: SystemRandom,
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket")
            .field("local_addr", &self.inner.local_addr())
            .finish()
    }
}

impl SalamanderSocket {
    pub fn wrap(socket: std::net::UdpSocket, key: Zeroizing<Vec<u8>>) -> io::Result<Arc<Self>> {
        let inner = TokioRuntime.wrap_udp_socket(socket)?;
        Ok(Arc::new(Self {
            inner,
            key,
            rng: SystemRandom::new(),
        }))
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut salt = [0u8; SALT_LEN];
        self.rng
            .fill(&mut salt)
            .map_err(|_| io::Error::other("random generator unavailable"))?;
        let plain = transmit.contents;
        let total = SALT_LEN + plain.len();
        if total <= 2048 {
            let mut stack_buf = [0u8; 2048];
            stack_buf[..SALT_LEN].copy_from_slice(&salt);
            stack_buf[SALT_LEN..total].copy_from_slice(plain);
            xor_keystream(&self.key, &salt, &mut stack_buf[SALT_LEN..total]);
            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &stack_buf[..total],
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        } else {
            let masked = obfuscate(&self.key, salt, plain);
            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &masked,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(count)) => {
                    let mut valid = 0usize;
                    for i in 0..count {
                        let len = meta[i].len;
                        if let Some(plain_len) = deobfuscate(&self.key, &mut bufs[i][..len]) {
                            meta[i].len = plain_len;
                            meta[i].stride = plain_len;
                            if valid != i {
                                // Swap valid buffer content and metadata forward.
                                let (left, right) = bufs.split_at_mut(i);
                                left[valid][..plain_len].copy_from_slice(&right[0][..plain_len]);
                                meta[valid] = meta[i];
                            }
                            valid += 1;
                        }
                    }
                    if valid > 0 {
                        return Poll::Ready(Ok(valid));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
pub(crate) fn fuzz_deobfuscate(data: &[u8]) {
    let mut buf = data.to_vec();
    let _ = deobfuscate(b"fuzz-key", &mut buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_256_matches_rfc7693_empty_vector() {
        let digest = blake2b_256(b"");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    #[test]
    fn salamander_roundtrip_and_short_drop() {
        let key = b"salamander-secret-key";
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut pkt = obfuscate(key, salt, b"quic initial payload");
        assert_eq!(pkt.len(), 8 + 20);
        assert_ne!(&pkt[8..], b"quic initial payload");
        let plain_len = deobfuscate(key, &mut pkt).unwrap();
        assert_eq!(&pkt[..plain_len], b"quic initial payload");
        assert!(deobfuscate(key, &mut [0u8; 8]).is_none());
    }
}
