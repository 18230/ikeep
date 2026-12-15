//! High-iteration deterministic & structure-aware fuzzing tests across all protocol parsers.
use crate::{
    anytls,
    config::{Action, Rule},
    dns, geo, h2, hysteria2, mux, reality, reality_tls13, salamander, sniff, ss2022, trojan, tuic,
    vmess, wg,
};
use std::io::Cursor;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next_u64() as u8;
        }
    }
    fn fuzz_bytes(&mut self, seed_corpus: &[&[u8]], max_len: usize) -> Vec<u8> {
        let pick = self.next_u64() as usize;
        if !seed_corpus.is_empty() && !pick.is_multiple_of(4) {
            let base = seed_corpus[pick % seed_corpus.len()];
            let mut v = base.to_vec();
            let mutations = 1 + ((self.next_u64() as usize) % 6);
            for _ in 0..mutations {
                if v.is_empty() {
                    let add = 1 + ((self.next_u64() as usize) % 32);
                    let mut tmp = vec![0u8; add];
                    self.fill(&mut tmp);
                    v.extend_from_slice(&tmp);
                    continue;
                }
                match (self.next_u64() as usize) % 4 {
                    0 => {
                        let idx = (self.next_u64() as usize) % v.len();
                        v[idx] ^= 1u8 << ((self.next_u64() as usize) % 8);
                    }
                    1 => {
                        let idx = (self.next_u64() as usize) % v.len();
                        v[idx] = self.next_u64() as u8;
                    }
                    2 => {
                        let new_len = (self.next_u64() as usize) % (v.len() + 1);
                        v.truncate(new_len);
                    }
                    _ => {
                        if v.len() < max_len {
                            let idx = (self.next_u64() as usize) % (v.len() + 1);
                            v.insert(idx, self.next_u64() as u8);
                        }
                    }
                }
            }
            v
        } else {
            let len = (self.next_u64() as usize) % max_len;
            let mut v = vec![0u8; len];
            self.fill(&mut v);
            v
        }
    }
}

#[tokio::test]
async fn fuzz_all_protocol_parsers_no_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);

    // Seed patterns for structure-aware mutations
    let tls_seed = [0x16u8, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c];
    let vmess_seed = [1u8; 48];
    let trojan_seed = [b'a'; 64];
    let dns_seed = [0x12u8, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    let geo_seed = [0x0au8, 0x06, 0x0a, 0x02, b'C', b'N', 0x12, 0x00];
    let wg_seed = [4u8; 64];
    let hpack_seed = [0x82u8, 0x84, 0x86, 0x41, 0x04, b't', b'e', b's', b't'];
    let hy2_seed = [
        0u8, 0, 0, 1, 0, 1, 0, 1, 11, b'1', b'.', b'1', b'.', b'1', b'.', b'1', b':', b'5', b'3',
    ];
    let tuic_seed = [5u8, 1, 0, 1, 0, 0, 1, 0, 0, 5, 0, 0];

    for _ in 0..2500 {
        let b1 = rng.fuzz_bytes(&[&tls_seed, b"\x17\x03\x03\x00\x20"], 512);
        reality::fuzz_vless(&b1).await;
        crate::xudp::fuzz_frames(&b1).await;
        reality_tls13::fuzz_probe(&b1);

        let b2 = rng.fuzz_bytes(&[&vmess_seed, &trojan_seed], 512);
        vmess::fuzz_parse(&b2);
        trojan::fuzz_parse(&b2).await;
        anytls::fuzz_parse(&b2).await;
        mux::fuzz_decode(&b2).await;
        ss2022::udp::fuzz_unpack(&b2).await;
        salamander::fuzz_deobfuscate(&b2);

        let b3 = rng.fuzz_bytes(
            &[
                &hy2_seed,
                &tuic_seed,
                &dns_seed,
                &hpack_seed,
                &geo_seed,
                &wg_seed,
            ],
            512,
        );
        hysteria2::udp::fuzz_parse(&b3);
        tuic::udp::fuzz_parse(&b3).await;
        h2::fuzz_decode(&b3);
        dns::fuzz_decode(&b3);
        wg::fuzz_packets(&b3);
        let _ = sniff::sniff_bytes(&b3);
        let _ = sniff::sniff_udp(53, &b3);
        let _ = Rule::parse(&String::from_utf8_lossy(&b3));
        let mut r1 = Cursor::new(&b3);
        let _ = geo::decode_geoip_reader(&mut r1, "CN", Action::Direct);
        let mut r2 = Cursor::new(&b3);
        let _ = geo::decode_geosite_reader(&mut r2, "CN", Action::Direct);
    }
}
