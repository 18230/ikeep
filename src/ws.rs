//! RFC 6455 WebSocket server transport for VMess and Trojan.
use crate::trojan::TlsAcceptor;
use crate::{config::WsTransportConfig, outbound::Stream, trojan::make_tls};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER: usize = 8192;
const MAX_WS_FRAME: usize = 4 * 1024 * 1024;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Ws,
    HttpUpgrade,
}

#[derive(Clone)]
pub enum InboundTransport {
    Single(Config),
    Multi {
        tls: Option<TlsAcceptor>,
        mode: crate::h2::Mode,
    },
}

impl InboundTransport {
    pub fn is_h2(&self) -> bool {
        matches!(
            self,
            Self::Multi {
                mode: crate::h2::Mode::Grpc { .. } | crate::h2::Mode::Xhttp { .. },
                ..
            }
        )
    }

    pub fn from_transport(t: &WsTransportConfig) -> io::Result<Self> {
        let tls = if t.tls {
            let cert = t
                .certificate
                .as_deref()
                .ok_or_else(|| invalid("transport TLS requires certificate"))?;
            let key = t
                .private_key
                .as_deref()
                .ok_or_else(|| invalid("transport TLS requires private-key"))?;
            let alpn = if matches!(t.kind.as_str(), "grpc" | "xhttp") {
                vec!["h2".to_owned(), "http/1.1".to_owned()]
            } else {
                Vec::new()
            };
            Some(crate::trojan::make_tls_alpn(cert, key, &alpn)?)
        } else {
            None
        };
        match t.kind.as_str() {
            "ws" | "httpupgrade" => Ok(Self::Single(Config::from_transport(t)?)),
            "grpc" => {
                let svc = t
                    .service_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        let stripped = t.path.trim_matches('/');
                        if stripped.is_empty() {
                            "TunService".to_owned()
                        } else {
                            stripped.split('/').next().unwrap_or(stripped).to_owned()
                        }
                    });
                Ok(Self::Multi {
                    tls,
                    mode: crate::h2::Mode::Grpc { service_name: svc },
                })
            }
            "xhttp" => {
                if !t.path.starts_with('/') {
                    return Err(invalid("XHTTP path must start with '/'"));
                }
                Ok(Self::Multi {
                    tls,
                    mode: crate::h2::Mode::Xhttp {
                        path: t.path.clone(),
                        host: t.host.as_ref().map(|h| h.to_ascii_lowercase()),
                    },
                })
            }
            _ => Err(invalid(
                "unsupported transport type (expected ws, httpupgrade, grpc, or xhttp)",
            )),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub kind: TransportKind,
    pub path: String,
    pub host: Option<String>,
    pub tls: Option<TlsAcceptor>,
}

impl Config {
    pub fn from_transport(t: &WsTransportConfig) -> io::Result<Self> {
        let kind = match t.kind.as_str() {
            "ws" => TransportKind::Ws,
            "httpupgrade" => TransportKind::HttpUpgrade,
            _ => {
                return Err(invalid(
                    "unsupported transport type (expected ws or httpupgrade)",
                ))
            }
        };
        if !t.path.starts_with('/') {
            return Err(invalid("WebSocket path must start with '/'"));
        }
        let tls = if t.tls {
            let cert = t
                .certificate
                .as_deref()
                .ok_or_else(|| invalid("WebSocket TLS requires certificate"))?;
            let key = t
                .private_key
                .as_deref()
                .ok_or_else(|| invalid("WebSocket TLS requires private-key"))?;
            Some(make_tls(cert, key)?)
        } else {
            None
        };
        Ok(Self {
            kind,
            path: t.path.clone(),
            host: t.host.as_ref().map(|h| h.to_ascii_lowercase()),
            tls,
        })
    }
}

pub async fn accept(stream: Stream, cfg: &Config) -> io::Result<Stream> {
    let stream: Stream = match &cfg.tls {
        Some(tls) => Box::new(tls.accept(stream).await?),
        None => stream,
    };
    upgrade(stream, cfg).await
}

async fn upgrade(mut stream: Stream, cfg: &Config) -> io::Result<Stream> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEADER {
            return Err(invalid("WebSocket HTTP upgrade header too large"));
        }
    };
    let head =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| invalid("invalid HTTP UTF-8"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| invalid("missing request line"))?;
    let mut parts = req_line.split(' ');
    let (Some("GET"), Some(target), Some("HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return reject_http(&mut stream, "400 Bad Request").await;
    };
    let req_path = target.split('?').next().unwrap_or("");
    if req_path != cfg.path {
        return reject_http(&mut stream, "404 Not Found").await;
    }
    let mut ws_key = None;
    let mut upgrade_ws = false;
    let mut host_ok = cfg.host.is_none();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let val = val.trim();
        if name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(val.to_owned());
        } else if name.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
            upgrade_ws = true;
        } else if name.eq_ignore_ascii_case("host") {
            if let Some(expected) = &cfg.host {
                let h = val.split(':').next().unwrap_or(val);
                host_ok = h.eq_ignore_ascii_case(expected);
            }
        }
    }
    if !host_ok || !upgrade_ws {
        return reject_http(&mut stream, "404 Not Found").await;
    }
    if cfg.kind == TransportKind::HttpUpgrade {
        let resp =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;
        let leftover = buf.split_off(header_end);
        return Ok(Box::new(crate::fallback::Prefixed::new(stream, leftover)));
    }
    let Some(key) = ws_key else {
        return reject_http(&mut stream, "400 Bad Request").await;
    };
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let accept_val = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, &input).as_ref());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_val}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let leftover = buf.split_off(header_end);
    Ok(Box::new(WsStream::new(stream, leftover)))
}

async fn reject_http(stream: &mut Stream, status: &str) -> io::Result<Stream> {
    let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
    Err(invalid("WebSocket upgrade rejected"))
}

enum ReadState {
    Header {
        have: usize,
        buf: [u8; 14],
    },
    Payload {
        remaining: usize,
        mask: [u8; 4],
        mask_offset: usize,
        discard: bool,
        close_after: bool,
    },
    Eof,
}

pub struct WsStream<S> {
    inner: S,
    raw: Vec<u8>,
    raw_pos: usize,
    read_state: ReadState,
    write_buf: Vec<u8>,
    write_pos: usize,
    payload_written: usize,
}

impl<S> WsStream<S> {
    pub fn new(inner: S, initial: Vec<u8>) -> Self {
        Self {
            inner,
            raw: initial,
            raw_pos: 0,
            read_state: ReadState::Header {
                have: 0,
                buf: [0; 14],
            },
            write_buf: Vec::new(),
            write_pos: 0,
            payload_written: 0,
        }
    }

    fn pull_raw(raw: &mut Vec<u8>, raw_pos: &mut usize, dst: &mut [u8]) -> usize {
        let avail = raw.len() - *raw_pos;
        if avail == 0 {
            return 0;
        }
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&raw[*raw_pos..*raw_pos + take]);
        *raw_pos += take;
        if *raw_pos == raw.len() {
            raw.clear();
            *raw_pos = 0;
        }
        take
    }
}

fn header_needed(first2: [u8; 2]) -> usize {
    let masked = (first2[1] & 0x80) != 0;
    let len_code = first2[1] & 0x7f;
    let ext = match len_code {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + ext + if masked { 4 } else { 0 }
}

impl<S: AsyncRead + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Header { have, buf } => {
                    let target_len = if *have < 2 {
                        2
                    } else {
                        header_needed([buf[0], buf[1]])
                    };
                    while *have < target_len {
                        let copied = Self::pull_raw(
                            &mut this.raw,
                            &mut this.raw_pos,
                            &mut buf[*have..target_len],
                        );
                        if copied > 0 {
                            *have += copied;
                            continue;
                        }
                        let mut rb = ReadBuf::new(&mut buf[*have..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *have == 0 {
                                        this.read_state = ReadState::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                *have += n;
                            }
                        }
                    }
                    let needed = header_needed([buf[0], buf[1]]);
                    if *have < needed {
                        continue;
                    }
                    let opcode = buf[0] & 0x0f;
                    let masked = (buf[1] & 0x80) != 0;
                    if !masked {
                        return Poll::Ready(Err(invalid("unmasked client WebSocket frame")));
                    }
                    let len_code = buf[1] & 0x7f;
                    let (payload_len, mask_start) = match len_code {
                        126 => (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4),
                        127 => {
                            let raw_len = u64::from_be_bytes([
                                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
                            ]);
                            let len = usize::try_from(raw_len)
                                .map_err(|_| invalid("WebSocket frame too large"))?;
                            (len, 10)
                        }
                        n => (usize::from(n), 2),
                    };
                    if payload_len > MAX_WS_FRAME {
                        return Poll::Ready(Err(invalid("WebSocket frame exceeds limit")));
                    }
                    let mask = [
                        buf[mask_start],
                        buf[mask_start + 1],
                        buf[mask_start + 2],
                        buf[mask_start + 3],
                    ];
                    match opcode {
                        8 => {
                            if payload_len == 0 {
                                this.read_state = ReadState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            this.read_state = ReadState::Payload {
                                remaining: payload_len,
                                mask,
                                mask_offset: 0,
                                discard: true,
                                close_after: true,
                            };
                        }
                        9 | 10 => {
                            if payload_len == 0 {
                                this.read_state = ReadState::Header {
                                    have: 0,
                                    buf: [0; 14],
                                };
                            } else {
                                this.read_state = ReadState::Payload {
                                    remaining: payload_len,
                                    mask,
                                    mask_offset: 0,
                                    discard: true,
                                    close_after: false,
                                };
                            }
                        }
                        0..=2 => {
                            if payload_len == 0 {
                                this.read_state = ReadState::Header {
                                    have: 0,
                                    buf: [0; 14],
                                };
                            } else {
                                this.read_state = ReadState::Payload {
                                    remaining: payload_len,
                                    mask,
                                    mask_offset: 0,
                                    discard: false,
                                    close_after: false,
                                };
                            }
                        }
                        _ => return Poll::Ready(Err(invalid("unsupported WebSocket opcode"))),
                    }
                }
                ReadState::Payload {
                    remaining,
                    mask,
                    mask_offset,
                    discard,
                    close_after,
                } => {
                    if *remaining == 0 {
                        let eof = *close_after;
                        this.read_state = if eof {
                            ReadState::Eof
                        } else {
                            ReadState::Header {
                                have: 0,
                                buf: [0; 14],
                            }
                        };
                        continue;
                    }
                    if *discard {
                        let mut scratch = [0u8; 512];
                        let want = (*remaining).min(scratch.len());
                        let from_raw =
                            Self::pull_raw(&mut this.raw, &mut this.raw_pos, &mut scratch[..want]);
                        let n = if from_raw > 0 {
                            from_raw
                        } else {
                            let mut rb = ReadBuf::new(&mut scratch[..want]);
                            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(())) => {
                                    let n = rb.filled().len();
                                    if n == 0 {
                                        return Poll::Ready(Err(io::Error::from(
                                            io::ErrorKind::UnexpectedEof,
                                        )));
                                    }
                                    n
                                }
                            }
                        };
                        *remaining -= n;
                        continue;
                    }
                    if out.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let want = (*remaining).min(out.remaining());
                    let before = out.filled().len();
                    let n = {
                        let dst = &mut out.initialize_unfilled()[..want];
                        let from_raw = Self::pull_raw(&mut this.raw, &mut this.raw_pos, dst);
                        if from_raw > 0 {
                            from_raw
                        } else {
                            let mut sub = ReadBuf::new(dst);
                            match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(())) => {
                                    let filled = sub.filled().len();
                                    if filled == 0 {
                                        return Poll::Ready(Err(io::Error::from(
                                            io::ErrorKind::UnexpectedEof,
                                        )));
                                    }
                                    filled
                                }
                            }
                        }
                    };
                    out.advance(n);
                    let slice = &mut out.filled_mut()[before..before + n];
                    for b in slice {
                        *b ^= mask[*mask_offset & 3];
                        *mask_offset = (*mask_offset + 1) & 3;
                    }
                    *remaining -= n;
                    if *remaining == 0 {
                        this.read_state = ReadState::Header {
                            have: 0,
                            buf: [0; 14],
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_buf.is_empty() {
            let take = buf.len().min(65535);
            this.write_buf.clear();
            this.write_buf.push(0x82); // FIN + binary frame
            if take < 126 {
                this.write_buf.push(take as u8);
            } else {
                this.write_buf.push(126);
                this.write_buf
                    .extend_from_slice(&(take as u16).to_be_bytes());
            }
            this.write_buf.extend_from_slice(&buf[..take]);
            this.write_pos = 0;
            this.payload_written = take;
        }
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let n = this.payload_written;
        this.write_buf.clear();
        this.write_pos = 0;
        this.payload_written = 0;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)))
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        this.payload_written = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            match self.as_mut().poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut out = vec![0x80 | opcode];
        if payload.len() < 126 {
            out.push(0x80 | (payload.len() as u8));
        } else {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(*b ^ mask[i & 3]);
        }
        out
    }

    #[tokio::test]
    async fn upgrade_and_masked_binary_roundtrip() {
        let (mut client, server) = tokio::io::duplex(8192);
        let cfg = Config {
            kind: TransportKind::Ws,
            path: "/ws".into(),
            host: Some("ws.test".into()),
            tls: None,
        };
        let accept_task = tokio::spawn(async move {
            let mut ws = accept(Box::new(server), &cfg).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = ws.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello ws");
            ws.write_all(b"reply ws").await.unwrap();
            ws.flush().await.unwrap();
            assert_eq!(ws.read(&mut buf).await.unwrap(), 0);
        });
        let req = "GET /ws?v=1 HTTP/1.1\r\nHost: ws.test:443\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 512];
        let mut got = Vec::new();
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut resp).await.unwrap();
            got.extend_from_slice(&resp[..n]);
        }
        let text = std::str::from_utf8(&got).unwrap();
        assert!(text.starts_with("HTTP/1.1 101 "));
        assert!(text.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        client
            .write_all(&mask_frame(2, b"hello ws", [1, 2, 3, 4]))
            .await
            .unwrap();
        let mut hdr = [0u8; 2];
        client.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x82);
        let len = hdr[1] as usize;
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"reply ws");
        client
            .write_all(&mask_frame(8, &[], [5, 6, 7, 8]))
            .await
            .unwrap();
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn httpupgrade_passes_raw_payload_and_trailing_bytes() {
        let (mut client, server) = tokio::io::duplex(8192);
        let cfg = Config {
            kind: TransportKind::HttpUpgrade,
            path: "/up".into(),
            host: Some("cdn.example".into()),
            tls: None,
        };
        let accept_task = tokio::spawn(async move {
            let mut s = accept(Box::new(server), &cfg).await.unwrap();
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"early-data");
            s.write_all(b"pong").await.unwrap();
            s.flush().await.unwrap();
        });
        let req = "GET /up HTTP/1.1\r\nHost: cdn.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nearly-data";
        client.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let mut chunk = [0u8; 256];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut chunk).await.unwrap();
            got.extend_from_slice(&chunk[..n]);
        }
        let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = std::str::from_utf8(&got[..end]).unwrap();
        assert!(head.starts_with("HTTP/1.1 101 Switching Protocols"));
        let mut tail = got[end..].to_vec();
        while tail.len() < 4 {
            let n = client.read(&mut chunk).await.unwrap();
            tail.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(&tail, b"pong");
        accept_task.await.unwrap();
    }
}
