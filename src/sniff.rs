//! Lightweight protocol sniffing for TLS SNI, HTTP Host, and DNS packets.
use crate::inbound::valid_host;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::timeout,
};

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: Option<&'static str>,
    pub domain: Option<String>,
}

pub fn sniff_bytes(buf: &[u8]) -> Sniffed {
    if let Some(sni) = parse_tls_sni(buf) {
        return Sniffed {
            protocol: Some("tls"),
            domain: Some(sni),
        };
    }
    if buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && matches!(buf[2], 0x00..=0x04) {
        return Sniffed {
            protocol: Some("tls"),
            domain: None,
        };
    }
    if let Some((is_http, host)) = parse_http_host(buf) {
        if is_http {
            return Sniffed {
                protocol: Some("http"),
                domain: host,
            };
        }
    }
    Sniffed::default()
}

pub fn sniff_udp(port: u16, buf: &[u8]) -> Sniffed {
    if port == 53 && buf.len() >= 12 && (buf[2] & 0x80) == 0 {
        let qd = u16::from_be_bytes([buf[4], buf[5]]);
        if qd >= 1 {
            return Sniffed {
                protocol: Some("dns"),
                domain: None,
            };
        }
    }
    Sniffed::default()
}

pub async fn sniff_stream<R: AsyncRead + Unpin>(
    stream: &mut R,
    early: &[u8],
    max_wait: Duration,
) -> (Sniffed, Vec<u8>) {
    if !early.is_empty() {
        return (sniff_bytes(early), Vec::new());
    }
    let mut buf = vec![0u8; 2048];
    let mut filled = 0usize;
    let deadline = tokio::time::Instant::now() + max_wait;
    while filled < buf.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match timeout(rem, stream.read(&mut buf[filled..])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                filled += n;
                let s = sniff_bytes(&buf[..filled]);
                if s.domain.is_some()
                    || (s.protocol == Some("http")
                        && buf[..filled].windows(4).any(|w| w == b"\r\n\r\n"))
                {
                    buf.truncate(filled);
                    return (s, buf);
                }
                // Wait a little longer only if this looks like an incomplete TLS ClientHello or HTTP header.
                let maybe_more = (buf[0] == 0x16 && filled < 512)
                    || (buf[..filled]
                        .iter()
                        .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                        && !buf[..filled].windows(4).any(|w| w == b"\r\n\r\n"));
                if !maybe_more {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    buf.truncate(filled);
    (sniff_bytes(&buf), buf)
}

fn take<'a>(c: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if c.len() < n {
        return None;
    }
    let (head, rest) = c.split_at(n);
    *c = rest;
    Some(head)
}

fn u16_be(c: &mut &[u8]) -> Option<usize> {
    let b = take(c, 2)?;
    Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

fn parse_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let rec_end = (5 + rec_len).min(buf.len());
    let mut hs = &buf[5..rec_end];
    if *take(&mut hs, 1)?.first()? != 1 {
        return None;
    }
    let _hs_len = take(&mut hs, 3)?;
    let _version = take(&mut hs, 2)?;
    let _random = take(&mut hs, 32)?;
    let sid_len = usize::from(*take(&mut hs, 1)?.first()?);
    take(&mut hs, sid_len)?;
    let cs_len = u16_be(&mut hs)?;
    take(&mut hs, cs_len)?;
    let comp_len = usize::from(*take(&mut hs, 1)?.first()?);
    take(&mut hs, comp_len)?;
    let ext_len = u16_be(&mut hs)?;
    let avail = ext_len.min(hs.len());
    let mut exts = take(&mut hs, avail)?;
    while exts.len() >= 4 {
        let kind = u16_be(&mut exts)?;
        let len = u16_be(&mut exts)?;
        let mut body = take(&mut exts, len)?;
        if kind == 0 {
            let list_len = u16_be(&mut body)?;
            let mut list = take(&mut body, list_len)?;
            while list.len() >= 3 {
                let name_type = *take(&mut list, 1)?.first()?;
                let name_len = u16_be(&mut list)?;
                let name_bytes = take(&mut list, name_len)?;
                if name_type == 0 {
                    let s = std::str::from_utf8(name_bytes).ok()?;
                    if valid_host(s) {
                        return Some(s.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    None
}

fn parse_http_host(buf: &[u8]) -> Option<(bool, Option<String>)> {
    let methods = [
        b"GET ".as_slice(),
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !methods.iter().any(|m| buf.starts_with(m)) {
        return Some((false, None));
    }
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = if let Some(h) = raw.strip_prefix('[') {
                    h.split(']').next().unwrap_or(raw)
                } else {
                    raw.split(':').next().unwrap_or(raw)
                };
                if valid_host(host) {
                    return Some((true, Some(host.to_ascii_lowercase())));
                }
            }
        }
    }
    Some((true, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_http_host_and_tls_sni() {
        let http = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        assert_eq!(
            sniff_bytes(http),
            Sniffed {
                protocol: Some("http"),
                domain: Some("example.com".into()),
            }
        );

        // Minimal TLS ClientHello with SNI "sni.example.org"
        let host = b"sni.example.org";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes()); // extension type: server_name (0)
        sni_ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes()); // extension len
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes()); // list len
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // sid len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]); // comp
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = vec![1];
        let l = body.len();
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(
            sniff_bytes(&rec),
            Sniffed {
                protocol: Some("tls"),
                domain: Some("sni.example.org".into()),
            }
        );
    }
}
