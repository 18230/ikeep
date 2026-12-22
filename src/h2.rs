//! HTTP/2 flow control and frame parsing are owned by h2, including across
//! worker completion and partial reads. HTTP/1 XHTTP shares the same listener.
use crate::outbound::Stream;
use ::h2::{Reason, RecvStream, SendStream};
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    task::JoinSet,
    time::timeout,
};

#[cfg(test)]
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
#[derive(Clone, Debug)]
pub enum Mode {
    Grpc { service_name: String },
    Xhttp { path: String, host: Option<String> },
    H2Mux,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Bytes {
    let len = payload.len();
    let mut out = BytesMut::with_capacity(9 + len);
    out.put_u8((len >> 16) as u8);
    out.put_u8((len >> 8) as u8);
    out.put_u8(len as u8);
    out.put_u8(frame_type);
    out.put_u8(flags);
    out.put_u32(stream_id & 0x7fff_ffff);
    out.extend_from_slice(payload);
    out.freeze()
}

#[derive(Default)]
struct ExtraBudget {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    bytes: usize,
}

impl ExtraBudget {
    fn set(&mut self, target_bytes: usize) -> io::Result<()> {
        if target_bytes == 0 {
            self.clear();
            return Ok(());
        }
        if target_bytes > self.bytes {
            let delta = target_bytes - self.bytes;
            let added =
                crate::tuning::reserve(delta).ok_or_else(|| bad("gRPC buffer budget exhausted"))?;
            match &mut self.permit {
                Some(p) => p.merge(added),
                None => self.permit = Some(added),
            }
            self.bytes = target_bytes;
        } else if target_bytes < self.bytes {
            let drop_n = self.bytes - target_bytes;
            if let Some(p) = &mut self.permit {
                let _ = p.split(drop_n);
            }
            self.bytes = target_bytes;
        }
        Ok(())
    }

    fn clear(&mut self) -> bool {
        if self.bytes == 0 && self.permit.is_none() {
            return false;
        }
        self.permit = None;
        self.bytes = 0;
        true
    }
}

fn rebalance_grpc_buffers(
    raw_in: &mut BytesMut,
    decoded_in: &mut BytesMut,
    extra: &mut ExtraBudget,
) {
    let raw_need = if raw_in.len() >= 5 {
        let len = u32::from_be_bytes([raw_in[1], raw_in[2], raw_in[3], raw_in[4]]) as usize;
        if (65537..=4 * 1024 * 1024).contains(&len) {
            2 * len
        } else {
            0
        }
    } else {
        0
    };
    let dec_need = if decoded_in.len() > 65536 {
        2 * decoded_in.len()
    } else {
        0
    };
    let target = raw_need.max(dec_need);
    if target < extra.bytes {
        let _ = extra.set(target);
    }
    if raw_need == 0 && raw_in.capacity() > 65536 && raw_in.len() <= 65536 {
        *raw_in = BytesMut::from(&raw_in[..]);
    }
    if dec_need == 0 && decoded_in.capacity() > 65536 && decoded_in.len() <= 65536 {
        *decoded_in = BytesMut::from(&decoded_in[..]);
    }
}

struct GrpcStream {
    reader: RecvStream,
    tx: SendStream<Bytes>,
    raw_in: BytesMut,
    decoded_in: BytesMut,
    grpc: bool,
    eof: bool,
    shutdown_sent: bool,
    pending: Bytes,
    extra: ExtraBudget,
}
fn decode_grpc_chunk(
    raw_in: &mut BytesMut,
    decoded_in: &mut BytesMut,
    extra: &mut ExtraBudget,
) -> io::Result<()> {
    let mut peak_need = extra.bytes;
    while raw_in.len() >= 5 {
        let compressed = raw_in[0];
        if compressed != 0 {
            return Err(bad("compressed gRPC messages unsupported"));
        }
        let msg_len = u32::from_be_bytes([raw_in[1], raw_in[2], raw_in[3], raw_in[4]]) as usize;
        if msg_len > 4 * 1024 * 1024 {
            return Err(bad("gRPC message too large"));
        }
        if msg_len > 65536 {
            peak_need = peak_need.max(2 * msg_len);
            extra.set(peak_need)?;
        }
        if raw_in.len() < 5 + msg_len {
            break;
        }
        let _ = raw_in.split_to(5);
        let mut body = raw_in.split_to(msg_len);
        // Parse Gun protobuf: field 1 (tag 0x0a), varint len, bytes.
        while !body.is_empty() {
            let tag = body[0];
            let _ = body.split_to(1);
            let mut val = 0usize;
            let mut shift = 0u32;
            loop {
                if body.is_empty() || shift > 28 {
                    return Err(bad("invalid gRPC protobuf varint"));
                }
                let b = body[0];
                let _ = body.split_to(1);
                val |= usize::from(b & 0x7f) << shift;
                if (b & 0x80) == 0 {
                    break;
                }
                shift += 7;
            }
            if val > body.len() {
                return Err(bad("truncated gRPC protobuf payload"));
            }
            let seg = body.split_to(val);
            if tag == 0x0a {
                decoded_in.extend_from_slice(&seg);
            }
        }
    }
    rebalance_grpc_buffers(raw_in, decoded_in, extra);
    Ok(())
}

fn stream_reset(result: Result<Reason, ::h2::Error>) -> io::Error {
    match result {
        Ok(reason) => crate::endings::tagged(
            crate::endings::Reason::H2Reset,
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("H2 stream reset: {reason:?}"),
            ),
        ),
        Err(e) => io::Error::other(e),
    }
}

impl GrpcStream {
    // Keep at most one encoded chunk while waiting for peer credit. Even a
    // one-byte peer window must make progress through the gRPC prefix.
    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            if let Poll::Ready(res) = self.tx.poll_reset(cx) {
                return Poll::Ready(Err(stream_reset(res)));
            }
            self.tx.reserve_capacity(self.pending.len());
            while self.tx.capacity() == 0 {
                if let Poll::Ready(res) = self.tx.poll_reset(cx) {
                    return Poll::Ready(Err(stream_reset(res)));
                }
                ready!(self.tx.poll_capacity(cx))
                    .ok_or(io::ErrorKind::BrokenPipe)?
                    .map_err(io::Error::other)?;
            }
            let n = self.pending.len().min(self.tx.capacity());
            self.tx
                .send_data(self.pending.split_to(n), false)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }

    fn process_grpc_bytes(&mut self) -> io::Result<()> {
        if !self.grpc {
            if !self.raw_in.is_empty() {
                self.decoded_in.extend_from_slice(&self.raw_in);
                self.raw_in.clear();
            }
            return Ok(());
        }
        decode_grpc_chunk(&mut self.raw_in, &mut self.decoded_in, &mut self.extra)
    }

    fn take_decoded(&mut self, buf: &mut ReadBuf<'_>) {
        let n = self.decoded_in.len().min(buf.remaining());
        buf.put_slice(&self.decoded_in[..n]);
        let _ = self.decoded_in.split_to(n);
        if self.grpc {
            rebalance_grpc_buffers(&mut self.raw_in, &mut self.decoded_in, &mut self.extra);
        }
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.decoded_in.is_empty() {
            this.take_decoded(buf);
            return Poll::Ready(Ok(()));
        }
        if this.raw_in.is_empty() && this.extra.clear() {
            this.raw_in = BytesMut::new();
            this.decoded_in = BytesMut::new();
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.reader.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    if !this.raw_in.is_empty() {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(result)) => {
                    let chunk = result.map_err(io::Error::other)?;
                    this.reader
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(io::Error::other)?;
                    this.raw_in.extend_from_slice(&chunk);
                    if let Err(e) = this.process_grpc_bytes() {
                        return Poll::Ready(Err(e));
                    }
                    if !this.decoded_in.is_empty() {
                        this.take_decoded(buf);
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.shutdown_sent {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        ready!(this.drain_pending(cx))?;
        let chunk = &buf[..buf.len().min(16000)];
        let data = if this.grpc {
            let mut varint = [0u8; 5];
            let mut vlen = 0usize;
            let mut n = chunk.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n > 0 {
                    byte |= 0x80;
                }
                varint[vlen] = byte;
                vlen += 1;
                if n == 0 {
                    break;
                }
            }
            let proto_len = 1 + vlen + chunk.len();
            let mut out = BytesMut::with_capacity(5 + proto_len);
            out.put_u8(0x00);
            out.put_u32(proto_len as u32);
            out.put_u8(0x0a);
            out.extend_from_slice(&varint[..vlen]);
            out.extend_from_slice(chunk);
            out.freeze()
        } else {
            Bytes::copy_from_slice(chunk)
        };

        this.pending = data;
        if let Poll::Ready(res) = this.drain_pending(cx) {
            res?;
        }
        Poll::Ready(Ok(chunk.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().drain_pending(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            ready!(this.drain_pending(cx))?;
            if this.grpc {
                let mut h = http::HeaderMap::new();
                h.insert("grpc-status", http::HeaderValue::from_static("0"));
                this.tx.send_trailers(h).map_err(io::Error::other)?;
            } else {
                this.tx
                    .send_data(Bytes::new(), true)
                    .map_err(io::Error::other)?;
            }
            this.shutdown_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

fn matches_request(mode: &Mode, req: &http::Request<RecvStream>) -> bool {
    let path = req.uri().path();
    let post = req.method() == http::Method::POST;
    match mode {
        Mode::H2Mux => post || req.method() == http::Method::CONNECT,
        Mode::Grpc { service_name } => post && path.starts_with(&format!("/{service_name}/")),
        Mode::Xhttp { path: prefix, host } => {
            post && path.starts_with(prefix)
                && host.as_ref().is_none_or(|want| {
                    req.uri()
                        .host()
                        .or_else(|| req.headers().get("host")?.to_str().ok()?.split(':').next())
                        .is_some_and(|h| h.eq_ignore_ascii_case(want))
                })
        }
    }
}

pub async fn serve_transport<F, Fut>(
    mut stream: Stream,
    mode: Mode,
    hs: Duration,
    idle: Duration,
    mut on_stream: F,
) -> io::Result<()>
where
    F: FnMut(Stream) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>> + Send + 'static,
{
    let mut lead = [0u8; 4];
    timeout(hs, stream.read_exact(&mut lead)).await??;
    if &lead != b"PRI " {
        if let Mode::Xhttp { path, host } = mode {
            let prefixed: Stream = Box::new(crate::fallback::Prefixed::new(stream, lead.to_vec()));
            let inner = timeout(hs, accept_http1_xhttp(prefixed, &path, host.as_deref())).await??;
            return on_stream(inner).await;
        }
        return Err(bad("expected HTTP/2 connection preface"));
    }

    let io = crate::fallback::Prefixed::new(stream, lead.to_vec());
    let win = crate::tuning::window().min(262_144);
    let budget = (win * 2).max(win);
    let _pool = crate::tuning::reserve(budget).ok_or_else(|| bad("H2 memory budget exhausted"))?;
    let mut conn = timeout(
        hs,
        ::h2::server::Builder::new()
            .initial_window_size(win as u32)
            .initial_connection_window_size(budget as u32)
            .max_concurrent_streams(128)
            .max_header_list_size(32768)
            .max_send_buffer_size(16384)
            .handshake::<_, Bytes>(io),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut workers = JoinSet::new();
    let grpc = matches!(mode, Mode::Grpc { .. });
    let mut first = true;
    loop {
        let wait = if first { hs } else { idle };
        let accepted = tokio::select! {
            v=conn.accept()=>v,
            _=workers.join_next(),if !workers.is_empty()=>continue,
            _=tokio::time::sleep(wait),if workers.is_empty()=>return Err(if first { io::ErrorKind::TimedOut.into() } else { crate::stats::idle_expiry() }),
        };
        let Some(result) = accepted else { break };
        let (req, mut respond) = match result {
            Ok(pair) => pair,
            Err(e) if e.is_reset() => continue,
            Err(e) if e.is_io() => break,
            Err(e) => return Err(io::Error::other(e)),
        };
        first = false;
        if !matches_request(&mode, &req) {
            let _ = respond.send_response(
                http::Response::builder()
                    .status(404)
                    .body(())
                    .map_err(io::Error::other)?,
                true,
            );
            continue;
        }
        let Some(slot) = crate::tuning::reserve(65536) else {
            respond.send_reset(Reason::REFUSED_STREAM);
            continue;
        };
        let mut response = http::Response::builder();
        if !matches!(mode, Mode::H2Mux) {
            response = response.header(
                "content-type",
                if grpc {
                    "application/grpc"
                } else {
                    "application/octet-stream"
                },
            );
        }
        let Ok(tx) = respond.send_response(response.body(()).map_err(io::Error::other)?, false)
        else {
            continue;
        };
        let fut = on_stream(Box::new(GrpcStream {
            reader: req.into_body(),
            tx,
            grpc,
            raw_in: BytesMut::new(),
            decoded_in: BytesMut::new(),
            eof: false,
            shutdown_sent: false,
            pending: Bytes::new(),
            extra: ExtraBudget::default(),
        }));
        workers.spawn(async move {
            let _slot = slot;
            fut.await
        });
    }
    Ok(())
}
fn parse_http1_xhttp_head(head: &str, expect_path: &str, expect_host: Option<&str>) -> bool {
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let req_path = target.split('?').next().unwrap_or(target);
    let mut host_ok = expect_host.is_none();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                if let Some(eh) = expect_host {
                    let h = v.trim().split(':').next().unwrap_or(v.trim());
                    host_ok = h.eq_ignore_ascii_case(eh);
                }
            }
        }
    }
    method == "POST" && host_ok && req_path.starts_with(expect_path)
}

async fn accept_http1_xhttp(
    mut stream: Stream,
    expect_path: &str,
    expect_host: Option<&str>,
) -> io::Result<Stream> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 8192 {
            return Err(bad("XHTTP header too large"));
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| bad("bad HTTP UTF-8"))?;
    if !parse_http1_xhttp_head(head, expect_path, expect_host) {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(bad("XHTTP request rejected"));
    }
    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n";
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let leftover = buf.split_off(head_end);
    Ok(Box::new(Http1ChunkedStream {
        inner: stream,
        in_raw: BytesMut::from(&leftover[..]),
        chunk_left: 0,
        skip_crlf: false,
        eof: false,
        write_frame: Vec::new(),
        write_off: 0,
        write_reported: 0,
        eof_sent: false,
    }))
}

struct Http1ChunkedStream {
    inner: Stream,
    in_raw: BytesMut,
    chunk_left: usize,
    skip_crlf: bool,
    eof: bool,
    write_frame: Vec<u8>,
    write_off: usize,
    write_reported: usize,
    eof_sent: bool,
}

impl Http1ChunkedStream {
    fn drain_write_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_off < self.write_frame.len() {
            let off = self.write_off;
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_frame[off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => self.write_off += n,
            }
        }
        self.write_frame.clear();
        self.write_off = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Http1ChunkedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.skip_crlf && this.in_raw.len() >= 2 {
                let _ = this.in_raw.split_to(2);
                this.skip_crlf = false;
            }
            if this.chunk_left > 0 && !this.in_raw.is_empty() {
                let n = this.chunk_left.min(this.in_raw.len()).min(buf.remaining());
                buf.put_slice(&this.in_raw[..n]);
                let _ = this.in_raw.split_to(n);
                this.chunk_left -= n;
                if this.chunk_left == 0 {
                    this.skip_crlf = true;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.skip_crlf && this.chunk_left == 0 {
                if let Some(pos) = this.in_raw.windows(2).position(|w| w == b"\r\n") {
                    let line = std::str::from_utf8(&this.in_raw[..pos])
                        .map_err(|_| bad("bad chunk line"))?;
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let sz = usize::from_str_radix(hex, 16).map_err(|_| bad("bad chunk hex"))?;
                    let _ = this.in_raw.split_to(pos + 2);
                    if sz == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.chunk_left = sz;
                    continue;
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.in_raw.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl AsyncWrite for Http1ChunkedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.write_frame.is_empty() {
            ready!(this.drain_write_frame(cx))?;
            let reported = this.write_reported;
            this.write_reported = 0;
            return Poll::Ready(Ok(reported));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.eof_sent {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let head = format!("{:x}\r\n", buf.len());
        this.write_frame.clear();
        this.write_frame.reserve(head.len() + buf.len() + 2);
        this.write_frame.extend_from_slice(head.as_bytes());
        this.write_frame.extend_from_slice(buf);
        this.write_frame.extend_from_slice(b"\r\n");
        this.write_off = 0;
        this.write_reported = buf.len();
        ready!(this.drain_write_frame(cx))?;
        let reported = this.write_reported;
        this.write_reported = 0;
        Poll::Ready(Ok(reported))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain_write_frame(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain_write_frame(cx))?;
        if !this.eof_sent {
            this.write_frame.extend_from_slice(b"0\r\n\r\n");
            this.write_off = 0;
            this.write_reported = 0;
            ready!(this.drain_write_frame(cx))?;
            this.eof_sent = true;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) fn fuzz_decode(data: &[u8]) {
    let mut raw = BytesMut::from(data);
    let mut dec = BytesMut::new();
    let mut extra = ExtraBudget::default();
    let _ = decode_grpc_chunk(&mut raw, &mut dec, &mut extra);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_http1_xhttp_head(text, "/xh", Some("example.com"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn h2_grpc_multiplexed_stream_roundtrip() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        let (mut client, server) = tokio::io::duplex(65536);
        let srv_task = tokio::spawn(async move {
            serve_transport(
                Box::new(server),
                Mode::Grpc {
                    service_name: "Gun".into(),
                },
                Duration::from_secs(2),
                Duration::from_secs(2),
                |mut s| async move {
                    let mut buf = [0u8; 64];
                    let n = s.read(&mut buf).await?;
                    assert_eq!(&buf[..n], b"ping-grpc");
                    s.write_all(b"pong-grpc").await?;
                    s.shutdown().await
                },
            )
            .await
        });

        client.write_all(H2_PREFACE).await.unwrap();
        client.write_all(&h2_frame(4, 0, 0, &[])).await.unwrap();
        // Send HEADERS on stream 1: :method POST, :path /Gun/Tun
        let mut hblock = vec![0x83, 0x87, 0x01, 1, b'a', 0x04, 8];
        hblock.extend_from_slice(b"/Gun/Tun");
        client
            .write_all(&h2_frame(1, 0x04, 1, &hblock))
            .await
            .unwrap();
        // Send Gun gRPC payload: compressed=0, len=11, 0x0a 0x09 "ping-grpc"
        let mut grpc_msg = vec![0x00, 0, 0, 0, 11, 0x0a, 9];
        grpc_msg.extend_from_slice(b"ping-grpc");
        client
            .write_all(&h2_frame(0, 0x01, 1, &grpc_msg))
            .await
            .unwrap();

        let mut got_pong = false;
        let mut hdr = [0u8; 9];
        for _ in 0..8 {
            if client.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let flen = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let mut body = vec![0u8; flen];
            if flen > 0 {
                client.read_exact(&mut body).await.unwrap();
            }
            if hdr[3] == 0 && body.windows(9).any(|w| w == b"pong-grpc") {
                got_pong = true;
                break;
            }
        }
        assert!(got_pong);
        drop(client);
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn h2_fragmented_frames_survive_stream_completion() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        for cut in 0..=9 {
            let (mut client, server) = tokio::io::duplex(65536);
            let srv = tokio::spawn(serve_transport(
                Box::new(server),
                Mode::Grpc {
                    service_name: "Gun".into(),
                },
                Duration::from_secs(2),
                Duration::from_secs(2),
                |_s| async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(())
                },
            ));
            client.write_all(H2_PREFACE).await.unwrap();
            client.write_all(&h2_frame(4, 0, 0, &[])).await.unwrap();
            let mut hblock = vec![0x83, 0x87, 0x01, 1, b'a', 0x04, 8];
            hblock.extend_from_slice(b"/Gun/Tun");
            client
                .write_all(&h2_frame(1, 0x05, 1, &hblock))
                .await
                .unwrap();

            let ping = h2_frame(6, 0, 0, b"12345678");
            client.write_all(&ping[..cut]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(45)).await;
            client.write_all(&ping[cut..]).await.unwrap();

            let want_ack = h2_frame(6, 1, 0, b"12345678");
            let mut data = Vec::new();
            let mut buf = [0u8; 512];
            let got_ack = timeout(Duration::from_millis(300), async {
                loop {
                    let n = client.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return false;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if data.windows(want_ack.len()).any(|w| w == &want_ack[..]) {
                        return true;
                    }
                }
            })
            .await
            .unwrap_or(false);
            assert!(got_ack, "missing PING ACK at split point {cut}");
            drop(client);
            let _ = srv.await;
        }
    }

    #[tokio::test]
    async fn h2_shutdown_waits_for_window_sends_end_stream_once_and_errors_on_reset() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        for use_grpc in [true, false] {
            let (client_io, server_io) = tokio::io::duplex(65536);
            let mode = if use_grpc {
                Mode::Grpc {
                    service_name: "Gun".into(),
                }
            } else {
                Mode::Xhttp {
                    path: "/xh".into(),
                    host: None,
                }
            };
            let payload = vec![0x5a; 320];
            let expected = payload.clone();
            let srv = tokio::spawn(serve_transport(
                Box::new(server_io),
                mode,
                Duration::from_secs(2),
                Duration::from_secs(2),
                move |mut s| {
                    let payload = payload.clone();
                    async move {
                        s.write_all(&payload).await?;
                        s.shutdown().await?;
                        // Second shutdown must remain idempotent and succeed once.
                        s.shutdown().await
                    }
                },
            ));

            let (mut send_req, conn) = ::h2::client::Builder::new()
                .initial_window_size(64)
                .handshake::<_, Bytes>(client_io)
                .await
                .unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let uri = if use_grpc {
                "https://example.com/Gun/Tun"
            } else {
                "https://example.com/xh"
            };
            let req = http::Request::builder()
                .method("POST")
                .uri(uri)
                .body(())
                .unwrap();
            let (resp_fut, mut req_tx) = send_req.send_request(req, false).unwrap();
            req_tx.send_data(Bytes::new(), true).unwrap();

            let resp = resp_fut.await.unwrap();
            let mut body = resp.into_body();
            let mut got = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                let len = chunk.len();
                got.extend_from_slice(&chunk);
                body.flow_control().release_capacity(len).unwrap();
            }
            if use_grpc {
                let trailers = body
                    .trailers()
                    .await
                    .unwrap()
                    .expect("expected grpc trailers");
                assert_eq!(trailers.get("grpc-status").unwrap(), "0");
                // Decode Gun frame: [0x00][u32 len][0x0a][varint len][payload]
                assert!(got.len() > 7);
                assert_eq!(got[0], 0);
                let mut pos = 5;
                assert_eq!(got[pos], 0x0a);
                pos += 1;
                let mut vlen = 0usize;
                let mut shift = 0;
                loop {
                    let b = got[pos];
                    pos += 1;
                    vlen |= usize::from(b & 0x7f) << shift;
                    if (b & 0x80) == 0 {
                        break;
                    }
                    shift += 7;
                }
                assert_eq!(vlen, expected.len());
                assert_eq!(&got[pos..pos + vlen], &expected[..]);
            } else {
                assert_eq!(got, expected);
            }
            drop(body);
            drop(send_req);
            conn_task.abort();
            let _ = conn_task.await;
            srv.await.unwrap().unwrap();
        }

        // Closed / reset peer stream must return an error on shutdown.
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (err_tx, err_rx) = tokio::sync::oneshot::channel();
        let err_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(err_tx)));
        let srv = tokio::spawn(serve_transport(
            Box::new(server_io),
            Mode::Xhttp {
                path: "/xh".into(),
                host: None,
            },
            Duration::from_secs(2),
            Duration::from_secs(2),
            move |mut s| {
                let err_tx = err_tx.clone();
                async move {
                    let _ = s.write_all(&vec![7u8; 512]).await;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let res = s.shutdown().await;
                    if let Some(tx) = err_tx.lock().unwrap().take() {
                        let _ = tx.send(res.is_err());
                    }
                    Ok(())
                }
            },
        ));
        let (mut send_req, conn) = ::h2::client::Builder::new()
            .initial_window_size(64)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("https://example.com/xh")
            .body(())
            .unwrap();
        let (resp_fut, mut req_tx) = send_req.send_request(req, false).unwrap();
        req_tx.send_data(Bytes::new(), true).unwrap();
        drop(req_tx);
        let resp = tokio::time::timeout(Duration::from_secs(2), resp_fut)
            .await
            .unwrap()
            .unwrap();
        // Reset only this stream while keeping the H2 connection open.
        drop(resp);
        assert!(tokio::time::timeout(Duration::from_secs(2), err_rx)
            .await
            .expect("err_rx timed out")
            .unwrap());
        drop(send_req);
        conn_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[test]
    fn grpc_budget_expands_when_larger_message_follows_smaller_one() {
        let mut raw = BytesMut::new();
        let mut decoded = BytesMut::new();
        let mut extra = ExtraBudget::default();

        // First message: 70 KB (70,000 payload + 4 Gun protobuf header = 70,004 -> 140,008 reserved).
        let msg1 = vec![0x11u8; 70_000];
        raw.put_u8(0);
        raw.put_u32(70_004);
        raw.put_u8(0x0a);
        // varint 70_000 = 0xf0 0xa2 0x04
        raw.extend_from_slice(&[0xf0, 0xa2, 0x04]);
        raw.extend_from_slice(&msg1);

        // Append second message header immediately before raw_in empties: 1 MiB (1,048,580 -> 2,097,160).
        raw.put_u8(0);
        raw.put_u32(1_048_580);
        raw.extend_from_slice(&[0x0a, 0x80, 0x80, 0x40]);

        decode_grpc_chunk(&mut raw, &mut decoded, &mut extra).unwrap();
        assert_eq!(decoded, msg1);
        assert_eq!(extra.bytes, 2 * 1_048_580);
        assert!(extra.clear());
        assert_eq!(extra.bytes, 0);

        // Sequential partial messages (split packets): reserve for 70,004, then expand and decode full 1 MiB.
        raw.clear();
        decoded.clear();
        raw.put_u8(0);
        raw.put_u32(70_004);
        decode_grpc_chunk(&mut raw, &mut decoded, &mut extra).unwrap();
        assert_eq!(extra.bytes, 2 * 70_004);

        raw.extend_from_slice(&[0x0a, 0xf0, 0xa2, 0x04]);
        raw.extend_from_slice(&msg1);
        raw.put_u8(0);
        raw.put_u32(1_048_580);
        decode_grpc_chunk(&mut raw, &mut decoded, &mut extra).unwrap();
        assert_eq!(decoded, msg1);
        assert_eq!(extra.bytes, 2 * 1_048_580);

        decoded.clear();
        let msg2 = vec![0x22u8; 1_048_576];
        let mut msg2_body = Vec::with_capacity(1_048_580);
        msg2_body.extend_from_slice(&[0x0a, 0x80, 0x80, 0x40]);
        msg2_body.extend_from_slice(&msg2);
        for chunk in msg2_body.chunks(16384) {
            raw.extend_from_slice(chunk);
            decode_grpc_chunk(&mut raw, &mut decoded, &mut extra).unwrap();
        }
        assert_eq!(decoded, msg2);
        // Decoded 1 MiB stays budgeted until caller reads decoded_in down.
        assert_eq!(extra.bytes, 2 * 1_048_576);
        assert!(raw.is_empty());

        // Trailing small messages that always leave a 3-byte partial header in raw_in
        // must release the 2 MiB budget immediately once decoded_in is drained.
        decoded.clear();
        rebalance_grpc_buffers(&mut raw, &mut decoded, &mut extra);
        assert_eq!(extra.bytes, 0);

        let small_payload = vec![0x33u8; 512];
        let mut small_frame = Vec::with_capacity(5 + 515);
        small_frame.push(0);
        small_frame.extend_from_slice(&515u32.to_be_bytes());
        small_frame.extend_from_slice(&[0x0a, 0x80, 0x04]);
        small_frame.extend_from_slice(&small_payload);
        raw.extend_from_slice(&small_frame[..3]);
        for _ in 0..32 {
            let cut = small_frame.len() - 3;
            raw.extend_from_slice(&small_frame[3..cut]);
            decode_grpc_chunk(&mut raw, &mut decoded, &mut extra).unwrap();
            assert_eq!(extra.bytes, 0);
            decoded.clear();
            raw.extend_from_slice(&small_frame[cut..]);
            // Pipeline 3 bytes of the next small message header so raw_in is never empty.
            raw.extend_from_slice(&small_frame[..3]);
            decode_grpc_chunk(&mut raw, &mut decoded, &mut extra).unwrap();
            assert_eq!(decoded, small_payload);
            assert_eq!(extra.bytes, 0);
            assert_eq!(raw.len(), 3);
            assert!(raw.capacity() <= 65536);
            assert!(decoded.capacity() <= 65536);
            decoded.clear();
        }
        raw.clear();
        assert!(!extra.clear());
        assert_eq!(extra.bytes, 0);
    }
}
