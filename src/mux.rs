//! Compatible `sing-mux` server implementation (`h2mux`, `smux`, and `yamux`)
//! triggered by the pseudo-destination `sp.mux.sing-box.arpa`.
use crate::endings::{mark, Endings, Stage};
use crate::{
    config::{Config, NetKind, RouteContext, Rule},
    fallback::Prefixed,
    inbound::{valid_host, Target},
    outbound::{self, prepare_udp, Stream},
    users::Account,
};
use bytes::{BufMut, Bytes, BytesMut};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    sync::{mpsc, Semaphore},
    task::JoinSet,
    time::timeout,
};

pub const MUX_HOST: &str = "sp.mux.sing-box.arpa";
const MAX_MUX_STREAMS: usize = 512;
const STREAM_QUEUE: usize = 64;
const PADDING_FIRST_CHUNKS: usize = 16;
const MAX_DATAGRAM: usize = 65507;

const PROTO_SMUX: u8 = 0;
const PROTO_YAMUX: u8 = 1;
const PROTO_H2MUX: u8 = 2;

const FLAG_UDP: u16 = 1;
const FLAG_ADDR: u16 = 2;
const STATUS_SUCCESS: u8 = 0;
const STATUS_ERROR: u8 = 1;

pub fn is_mux_target(host: &str) -> bool {
    host.eq_ignore_ascii_case(MUX_HOST)
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn pseudo_random_padding_len() -> usize {
    let mut b = [0u8; 2];
    let _ = SystemRandom::new().fill(&mut b);
    128 + (u16::from_be_bytes(b) as usize % 256)
}

/// Skip-and-frame `sing-mux` v1 padding wrapper (first 16 segments in each direction).
struct PaddingStream<S> {
    inner: S,
    read_chunks: usize,
    read_rem: usize,
    pad_rem: usize,
    hdr_buf: [u8; 4],
    hdr_filled: usize,
    write_chunks: usize,
    write_frame: Vec<u8>,
    write_pos: usize,
    write_reported: usize,
}

impl<S> PaddingStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            read_chunks: 0,
            read_rem: 0,
            pad_rem: 0,
            hdr_buf: [0u8; 4],
            hdr_filled: 0,
            write_chunks: 0,
            write_frame: Vec::new(),
            write_pos: 0,
            write_reported: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PaddingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_rem > 0 {
                let cap = buf.remaining().min(self.read_rem);
                let mut tmp = vec![0u8; cap];
                let mut sub = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = sub.filled().len();
                        if got == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        self.read_rem -= got;
                        buf.put_slice(sub.filled());
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            if self.pad_rem > 0 {
                let mut scratch = [0u8; 512];
                let want = scratch.len().min(self.pad_rem);
                let mut sub = ReadBuf::new(&mut scratch[..want]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = sub.filled().len();
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                        }
                        self.pad_rem -= got;
                        continue;
                    }
                }
            }
            if self.read_chunks >= PADDING_FIRST_CHUNKS {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            let this = &mut *self;
            while this.hdr_filled < 4 {
                let filled = this.hdr_filled;
                let mut sub = ReadBuf::new(&mut this.hdr_buf[filled..4]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = sub.filled().len();
                        if got == 0 {
                            if this.hdr_filled == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                        }
                        this.hdr_filled += got;
                    }
                }
            }
            let orig = u16::from_be_bytes([self.hdr_buf[0], self.hdr_buf[1]]) as usize;
            let pad = u16::from_be_bytes([self.hdr_buf[2], self.hdr_buf[3]]) as usize;
            self.hdr_filled = 0;
            self.read_chunks += 1;
            self.read_rem = orig;
            self.pad_rem = pad;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PaddingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_pos < this.write_frame.len() {
            while this.write_pos < this.write_frame.len() {
                let pos = this.write_pos;
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_frame[pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => this.write_pos += n,
                }
            }
            let reported = this.write_reported;
            this.write_frame.clear();
            this.write_pos = 0;
            this.write_reported = 0;
            return Poll::Ready(Ok(reported));
        }
        if this.write_chunks >= PADDING_FIRST_CHUNKS || data.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        let take_len = data.len().min(65535);
        let pad_len = pseudo_random_padding_len();
        this.write_frame.clear();
        this.write_frame.reserve(4 + take_len + pad_len);
        this.write_frame
            .extend_from_slice(&(take_len as u16).to_be_bytes());
        this.write_frame
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
        this.write_frame.extend_from_slice(&data[..take_len]);
        this.write_frame.resize(4 + take_len + pad_len, 0);
        this.write_chunks += 1;
        this.write_pos = 0;
        this.write_reported = take_len;
        while this.write_pos < this.write_frame.len() {
            let pos = this.write_pos;
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_frame[pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let reported = this.write_reported;
        this.write_frame.clear();
        this.write_pos = 0;
        this.write_reported = 0;
        Poll::Ready(Ok(reported))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.write_pos < this.write_frame.len() {
            let pos = this.write_pos;
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_frame[pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_frame.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serve a `sing-mux` session (`smux`, `yamux`, or `h2mux`) on `stream`.
pub async fn serve(
    counters: &'static Endings,
    mut stream: Stream,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    account: Account,
    inbound: String,
) -> io::Result<()> {
    let hs = Duration::from_secs(conf.handshake_timeout_seconds);
    let (protocol, padding) = timeout(hs, read_session_header(&mut stream)).await??;
    let stream: Stream = if padding {
        Box::new(PaddingStream::new(stream))
    } else {
        stream
    };
    match protocol {
        PROTO_H2MUX => {
            crate::h2::serve_transport(
                stream,
                crate::h2::Mode::H2Mux,
                hs,
                Duration::from_secs(conf.idle_timeout_seconds),
                move |sub| {
                    counters.observe(
                        Stage::Command,
                        handle_mux_stream(
                            sub,
                            conf.clone(),
                            rules.clone(),
                            account.clone(),
                            inbound.clone(),
                        ),
                    )
                },
            )
            .await
        }
        PROTO_SMUX => {
            serve_frame_mux(
                counters,
                FrameMuxKind::Smux,
                stream,
                conf,
                rules,
                account,
                inbound,
            )
            .await
        }
        PROTO_YAMUX => {
            serve_frame_mux(
                counters,
                FrameMuxKind::Yamux,
                stream,
                conf,
                rules,
                account,
                inbound,
            )
            .await
        }
        _ => Err(bad("unsupported sing-mux protocol")),
    }
}

async fn read_session_header(stream: &mut Stream) -> io::Result<(u8, bool)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let version = hdr[0];
    let protocol = hdr[1];
    if version > 1 {
        return Err(bad("unsupported sing-mux version"));
    }
    if protocol > PROTO_H2MUX {
        return Err(bad("unsupported sing-mux sub-protocol"));
    }
    let mut padding = false;
    if version == 1 {
        let pad_flag = stream.read_u8().await?;
        padding = pad_flag != 0;
        if padding {
            let pad_len = stream.read_u16().await? as usize;
            if pad_len > 0 {
                let mut skip = vec![0u8; pad_len];
                stream.read_exact(&mut skip).await?;
            }
        }
    }
    Ok((protocol, padding))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameMuxKind {
    Smux,
    Yamux,
}

struct MuxChunk {
    data: Bytes,
    _stream: tokio::sync::OwnedSemaphorePermit,
    _pool: crate::tuning::QueueCredit,
}
struct MuxInput {
    tx: mpsc::Sender<MuxChunk>,
    remaining: Arc<Semaphore>,
    abort: tokio::task::AbortHandle,
}
impl MuxInput {
    fn push(&self, data: Bytes, session: &Arc<Semaphore>) -> bool {
        let Ok(credit) = self
            .remaining
            .clone()
            .try_acquire_many_owned(data.len() as u32)
        else {
            return false;
        };
        let Some(pool) = crate::tuning::charge(session, data.len()) else {
            return false;
        };
        self.tx
            .try_send(MuxChunk {
                data,
                _stream: credit,
                _pool: pool,
            })
            .is_ok()
    }
}
async fn deliver(
    streams: &mut HashMap<u32, MuxInput>,
    session: &Arc<Semaphore>,
    sid: u32,
    data: Bytes,
    kind: FrameMuxKind,
    ver: u8,
    wtx: &mpsc::Sender<Bytes>,
) {
    let Some(input) = streams.get(&sid) else {
        return;
    };
    if input.tx.capacity() == 0 || input.remaining.available_permits() < data.len() {
        tokio::task::yield_now().await;
    }
    if !data.is_empty() && !input.push(data, session) {
        input.abort.abort();
        streams.remove(&sid);
        let end = match kind {
            FrameMuxKind::Smux => smux_frame(ver, 1, sid, &[]),
            FrameMuxKind::Yamux => yamux_frame(1, 8, sid, &[]),
        };
        let _ = wtx.send(end).await;
    }
}
// Distinguish clean EOF between frames from a truncated header. Keep one
// deadline for the entire header, including partial reads.
async fn read_mux_header(
    rd: &mut (impl AsyncRead + Unpin),
    hdr: &mut [u8],
    idle: Duration,
    empty: bool,
) -> io::Result<bool> {
    let mut received = 0;
    let result = timeout(idle, async {
        received = rd.read(hdr).await?;
        if received == 0 {
            return Ok(false);
        }
        rd.read_exact(&mut hdr[received..]).await?;
        Ok(true)
    })
    .await;
    match result {
        Ok(v) => v,
        Err(_) if empty && received == 0 => Err(crate::stats::idle_expiry()),
        Err(e) => Err(e.into()),
    }
}
async fn serve_frame_mux(
    counters: &'static Endings,
    kind: FrameMuxKind,
    stream: Stream,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    account: Account,
    inbound: String,
) -> io::Result<()> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let idle = Duration::from_secs(conf.idle_timeout_seconds);
    let session = Arc::new(Semaphore::new(crate::tuning::session().max(1024 * 1024)));
    let slots = (crate::tuning::window() / 16384).clamp(8, 32);
    let _outbound = crate::tuning::reserve(slots * (16384 + 12))
        .ok_or_else(|| bad("mux output budget exhausted"))?;
    let (wtx, mut wrx) = mpsc::channel::<Bytes>(slots);
    let rd_eof = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rd_eof_wr = rd_eof.clone();
    let tolerate_disconnect =
        |res: Result<io::Result<()>, tokio::time::error::Elapsed>| -> io::Result<bool> {
            match res {
                Ok(Ok(())) => Ok(false),
                Ok(Err(e))
                    if rd_eof_wr.load(std::sync::atomic::Ordering::Acquire)
                        && matches!(
                            e.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                        ) =>
                {
                    Ok(true)
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
            }
        };
    let writer = async move {
        while let Some(frame) = wrx.recv().await {
            if tolerate_disconnect(timeout(idle, wr.write_all(&frame)).await)? {
                return Ok(());
            }
            if wrx.is_empty() && tolerate_disconnect(timeout(idle, wr.flush()).await)? {
                return Ok(());
            }
        }
        let _ = tolerate_disconnect(timeout(idle, wr.shutdown()).await)?;
        Ok(())
    };
    let reader = async move {
        let quota = Arc::new(Semaphore::new(MAX_MUX_STREAMS));
        let mut streams: HashMap<u32, MuxInput> = HashMap::new();
        let mut workers = JoinSet::new();
        let res: io::Result<()> = loop {
            if workers.try_join_next().is_some() {
                while workers.try_join_next().is_some() {}
                streams.retain(|_, v| !v.tx.is_closed());
            }
            match kind {
                FrameMuxKind::Smux => {
                    let mut hdr = [0u8; 8];
                    match read_mux_header(&mut rd, &mut hdr, idle, workers.is_empty()).await {
                        Ok(true) => {}
                        Ok(false) => break Ok(()),
                        Err(e) => break Err(e),
                    }
                    let ver = hdr[0];
                    let cmd = hdr[1];
                    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                    let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                    if ver != 1 && ver != 2 {
                        break Err(bad("unsupported smux version"));
                    }
                    let mut payload = vec![0u8; len];
                    if len > 0 {
                        timeout(idle, rd.read_exact(&mut payload)).await??;
                    }
                    match cmd {
                        0 => {
                            // cmdSYN
                            if streams.contains_key(&sid) {
                                continue;
                            }
                            let opened = open_mux_substream(
                                counters,
                                kind,
                                ver,
                                sid,
                                &quota,
                                &mut streams,
                                &wtx,
                                &mut workers,
                                &conf,
                                &rules,
                                &account,
                                &inbound,
                                &session,
                                None,
                            )
                            .await;
                            if !opened {
                                let _ = wtx.send(smux_frame(ver, 1, sid, &[])).await;
                            }
                        }
                        1 => {
                            // cmdFIN
                            streams.remove(&sid);
                        }
                        2 => {
                            // cmdPSH
                            deliver(
                                &mut streams,
                                &session,
                                sid,
                                Bytes::from(payload),
                                kind,
                                ver,
                                &wtx,
                            )
                            .await;
                        }
                        3 | 4 => {
                            // cmdNOP / cmdUPD (credit consumed by peer)
                        }
                        _ => break Err(bad("unknown smux command")),
                    }
                }
                FrameMuxKind::Yamux => {
                    let mut hdr = [0u8; 12];
                    match read_mux_header(&mut rd, &mut hdr, idle, workers.is_empty()).await {
                        Ok(true) => {}
                        Ok(false) => break Ok(()),
                        Err(e) => break Err(e),
                    }
                    let ver = hdr[0];
                    let ftype = hdr[1];
                    let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                    let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                    if ver != 0 {
                        break Err(bad("unsupported yamux version"));
                    }
                    let body = if ftype == 0 && len > 0 {
                        if len > 1024 * 1024 {
                            break Err(bad("oversized yamux frame"));
                        }
                        let mut buf = vec![0u8; len as usize];
                        timeout(idle, rd.read_exact(&mut buf)).await??;
                        Some(Bytes::from(buf))
                    } else {
                        None
                    };
                    match ftype {
                        0 | 1 => {
                            // Data (0) / WindowUpdate (1)
                            if (flags & 0x01) != 0 && sid > 0 && !streams.contains_key(&sid) {
                                // SYN
                                let _ = wtx.send(yamux_frame(1, 0x02, sid, &[])).await;
                                let opened = open_mux_substream(
                                    counters,
                                    kind,
                                    0,
                                    sid,
                                    &quota,
                                    &mut streams,
                                    &wtx,
                                    &mut workers,
                                    &conf,
                                    &rules,
                                    &account,
                                    &inbound,
                                    &session,
                                    body,
                                )
                                .await;
                                if !opened {
                                    let _ = wtx.send(yamux_frame(1, 0x08, sid, &[])).await;
                                }
                            } else if ftype == 0 {
                                if let Some(data) = body {
                                    deliver(&mut streams, &session, sid, data, kind, ver, &wtx)
                                        .await;
                                }
                            }
                            if (flags & (0x04 | 0x08)) != 0 {
                                // FIN or RST
                                if let Some(input) = streams.remove(&sid) {
                                    if flags & 8 != 0 {
                                        input.abort.abort();
                                    }
                                }
                            }
                        }
                        2 => {
                            // Ping
                            if (flags & 0x01) != 0 {
                                let mut f = BytesMut::with_capacity(12);
                                f.put_u8(0);
                                f.put_u8(2);
                                f.put_u16(0x02);
                                f.put_u32(0);
                                f.put_u32(len);
                                let _ = wtx.send(f.freeze()).await;
                            }
                        }
                        3 => break Ok(()), // GoAway
                        _ => break Err(bad("unknown yamux frame type")),
                    }
                }
            }
        };

        rd_eof.store(true, std::sync::atomic::Ordering::Release);
        drop(streams);
        let _ = timeout(idle.min(Duration::from_secs(2)), async {
            while workers.join_next().await.is_some() {}
        })
        .await;
        drop(wtx);
        res
    };
    tokio::try_join!(reader, writer).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
async fn open_mux_substream(
    counters: &'static Endings,
    kind: FrameMuxKind,
    ver: u8,
    sid: u32,
    quota: &Arc<Semaphore>,
    streams: &mut HashMap<u32, MuxInput>,
    wtx: &mpsc::Sender<Bytes>,
    workers: &mut JoinSet<io::Result<()>>,
    conf: &Arc<Config>,
    rules: &Arc<Vec<Rule>>,
    account: &Account,
    inbound: &str,
    session: &Arc<Semaphore>,
    initial: Option<Bytes>,
) -> bool {
    let Ok(permit) = quota.clone().try_acquire_owned() else {
        return false;
    };
    let size = crate::tuning::buffer(0);
    let Some(base) = crate::tuning::reserve(2 * size + 16384) else {
        return false;
    };
    let (stx, mut srx) = mpsc::channel::<MuxChunk>(STREAM_QUEUE);
    let (app_side, wire_side) = tokio::io::duplex(size);
    let (mut wire_rd, mut wire_wr) = tokio::io::split(wire_side);
    let wtx_in = wtx.clone();
    let wtx_out = wtx.clone();
    let conf_c = conf.clone();
    let rules_c = rules.clone();
    let acc_c = account.clone();
    let inb = inbound.to_owned();

    let idle = Duration::from_secs(conf.idle_timeout_seconds);
    let abort = workers.spawn(counters.observe(Stage::Command, async move {
        let _base = base;
        let _permit = permit;
        let to_app = async {
            let mut consumed: u32 = 0;
            while let Some(chunk) = srx.recv().await {
                let len = chunk.data.len() as u32;
                timeout(idle, wire_wr.write_all(&chunk.data)).await??;
                consumed = consumed.saturating_add(len);
                if consumed >= 65536 {
                    match kind {
                        FrameMuxKind::Smux if ver == 2 => {
                            let mut upd = [0u8; 8];
                            upd[..4].copy_from_slice(&consumed.to_le_bytes());
                            upd[4..8].copy_from_slice(&(262144u32).to_le_bytes());
                            let _ = wtx_in.send(smux_frame(2, 4, sid, &upd)).await;
                        }
                        FrameMuxKind::Yamux => {
                            let mut f = BytesMut::with_capacity(12);
                            f.put_u8(0);
                            f.put_u8(1);
                            f.put_u16(0);
                            f.put_u32(sid);
                            f.put_u32(consumed);
                            let _ = wtx_in.send(f.freeze()).await;
                        }
                        _ => {}
                    }
                    consumed = 0;
                }
            }
            let _ = wire_wr.shutdown().await;
            Ok::<(), io::Error>(())
        };
        let from_app = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let n = wire_rd.read(&mut buf).await?;
                if n == 0 {
                    let fin = match kind {
                        FrameMuxKind::Smux => smux_frame(ver.max(1), 1, sid, &[]),
                        FrameMuxKind::Yamux => yamux_frame(1, 0x04, sid, &[]),
                    };
                    let _ = wtx_out.send(fin).await;
                    return Ok::<(), io::Error>(());
                }
                let frame = match kind {
                    FrameMuxKind::Smux => smux_frame(ver.max(1), 2, sid, &buf[..n]),
                    FrameMuxKind::Yamux => yamux_frame(0, 0, sid, &buf[..n]),
                };
                if wtx_out.send(frame).await.is_err() {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            }
        };
        let app_task = handle_mux_stream(Box::new(app_side), conf_c, rules_c, acc_c, inb);
        // FIN closes only one direction. Keep the other two tasks running concurrently
        // on half-close (both upload-FIN and reverse download-FIN) with bounded drain.
        tokio::pin!(app_task, to_app, from_app);
        let app_result = tokio::select! {
            result = &mut app_task => result,
            result = &mut to_app => {
                result?;
                return tokio::select! {
                    r = &mut app_task => {
                        timeout(idle, from_app).await??;
                        r
                    }
                    r = &mut from_app => {
                        r?;
                        app_task.await
                    }
                };
            }
            result = &mut from_app => {
                result?;
                return tokio::select! {
                    r = &mut app_task => r,
                    r = &mut to_app => {
                        r?;
                        app_task.await
                    }
                };
            }
        };
        timeout(idle, from_app).await??;
        app_result
    }));
    let input = MuxInput {
        tx: stx,
        remaining: Arc::new(Semaphore::new(1024 * 1024)),
        abort,
    };
    if let Some(data) = initial {
        if !input.push(data, session) {
            input.abort.abort();
            return false;
        }
    }
    streams.insert(sid, input);
    true
}

fn smux_frame(ver: u8, cmd: u8, sid: u32, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(8 + payload.len());
    b.put_u8(ver);
    b.put_u8(cmd);
    b.put_u16_le(payload.len() as u16);
    b.put_u32_le(sid);
    b.extend_from_slice(payload);
    b.freeze()
}

fn yamux_frame(ftype: u8, flags: u16, sid: u32, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(12 + payload.len());
    b.put_u8(0);
    b.put_u8(ftype);
    b.put_u16(flags);
    b.put_u32(sid);
    b.put_u32(payload.len() as u32);
    b.extend_from_slice(payload);
    b.freeze()
}

async fn read_socksaddr<R: AsyncRead + Unpin>(r: &mut R, allow_empty: bool) -> io::Result<Target> {
    let atyp = r.read_u8().await?;
    let host = match atyp {
        0 if allow_empty => String::new(),
        1 => IpAddr::V4(Ipv4Addr::from(r.read_u32().await?)).to_string(),
        3 => {
            let len = r.read_u8().await? as usize;
            if len == 0 && allow_empty {
                String::new()
            } else {
                let mut buf = [0u8; 255];
                r.read_exact(&mut buf[..len]).await?;
                let host = std::str::from_utf8(&buf[..len]).map_err(|_| bad("bad mux host"))?;
                if !valid_host(host) {
                    return Err(bad("invalid mux destination hostname"));
                }
                host.to_owned()
            }
        }
        4 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => return Err(bad("unsupported mux address family")),
    };
    let port = r.read_u16().await?;
    if !allow_empty && port == 0 {
        return Err(bad("invalid mux destination port"));
    }
    Ok(Target { host, port })
}

fn encode_socksaddr(addr: SocketAddr, out: &mut Vec<u8>) {
    match addr {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

fn encode_stream_error(msg: &str) -> Vec<u8> {
    let bytes = msg.as_bytes();
    let mut out = Vec::with_capacity(6 + bytes.len());
    out.push(STATUS_ERROR);
    let mut v = bytes.len() as u64;
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out.extend_from_slice(bytes);
    out
}

async fn handle_mux_stream(
    mut stream: Stream,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    account: Account,
    inbound: String,
) -> io::Result<()> {
    let hs = Duration::from_secs(conf.handshake_timeout_seconds);
    let (flags, mut target) = timeout(hs, async {
        let flags = stream.read_u16().await?;
        let target = read_socksaddr(&mut stream, (flags & FLAG_ADDR) != 0).await?;
        Ok::<_, io::Error>((flags, target))
    })
    .await??;

    if (flags & FLAG_UDP) == 0 {
        let (stream, sniffed) = if conf.sniff {
            let (s, extra) =
                crate::sniff::sniff_stream(&mut stream, &[], Duration::from_millis(80)).await;
            let wrapped: Stream = if extra.is_empty() {
                stream
            } else {
                Box::new(Prefixed::new(stream, extra))
            };
            (wrapped, s)
        } else {
            (stream, crate::sniff::Sniffed::default())
        };
        if target.host.parse::<IpAddr>().is_ok() {
            if let Some(domain) = sniffed.domain {
                target.host = domain;
            }
        }
        let ctx = RouteContext {
            port: target.port,
            network: Some(NetKind::Tcp),
            inbound: Some(&inbound),
            user: Some(account.name()),
            protocol: sniffed.protocol,
        };
        let dial = Duration::from_secs(conf.connect_timeout_seconds);
        mark(Stage::Dial);
        let conn = match timeout(dial, outbound::connect_for(&target, &conf, &rules, &ctx))
            .await
            .map_err(io::Error::from)
            .and_then(|v| v.map_err(outbound::dial_error))
        {
            Ok(c) => c,
            Err(e) => {
                let mut s = stream;
                let _ = s
                    .write_all(&encode_stream_error("destination unavailable or denied"))
                    .await;
                return Err(e);
            }
        };
        let mut s = stream;
        mark(Stage::Reply);
        s.write_all(&[STATUS_SUCCESS]).await?;
        mark(Stage::Relay);
        crate::transfer_sized(
            s,
            account.meter(conn.stream),
            Duration::from_secs(conf.idle_timeout_seconds),
            conf.relay_buffer_bytes,
        )
        .await
    } else {
        mux_udp(
            stream,
            target,
            (flags & FLAG_ADDR) != 0,
            &conf,
            &rules,
            &account,
            &inbound,
        )
        .await
    }
}

async fn mux_udp(
    mut stream: Stream,
    fixed_target: Target,
    packet_addr: bool,
    conf: &Config,
    rules: &[Rule],
    account: &Account,
    inbound: &str,
) -> io::Result<()> {
    let dial = Duration::from_secs(conf.connect_timeout_seconds);
    let mut fixed_peer: Option<SocketAddr> = None;
    let mut sock_v4: Option<UdpSocket> = None;
    let mut sock_v6: Option<UdpSocket> = None;

    if !packet_addr {
        let ctx = RouteContext {
            port: fixed_target.port,
            network: Some(NetKind::Udp),
            inbound: Some(inbound),
            user: Some(account.name()),
            protocol: None,
        };
        mark(Stage::Dial);
        let addrs = match timeout(
            dial,
            outbound::permitted_for(&fixed_target, conf, rules, &ctx),
        )
        .await
        .map_err(io::Error::from)
        .and_then(|v| v.map_err(outbound::dial_error))
        {
            Ok(v) => v,
            Err(e) => {
                let _ = stream
                    .write_all(&encode_stream_error("udp target unavailable or denied"))
                    .await;
                return Err(e);
            }
        };
        let Some(first) = addrs.into_iter().next() else {
            let _ = stream
                .write_all(&encode_stream_error("no UDP address"))
                .await;
            return Err(io::Error::other("no UDP address"));
        };
        let bind = if first.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let sock = prepare_udp(UdpSocket::bind(bind).await?)?;
        if first.is_ipv4() {
            sock_v4 = Some(sock);
        } else {
            sock_v6 = Some(sock);
        }
        fixed_peer = Some(first);
    }

    let idle = Duration::from_secs(conf.idle_timeout_seconds);
    mark(Stage::Udp);
    let mut status_sent = false;
    let mut pkt_buf_v4 = vec![0u8; MAX_DATAGRAM];
    let mut pkt_buf_v6 = vec![0u8; MAX_DATAGRAM];
    let mut out_frame = Vec::with_capacity(2048);
    let mut allowed_peers: HashSet<SocketAddr> = HashSet::new();
    let mut route_cache: HashMap<(String, u16), SocketAddr> = HashMap::new();
    let mut body = vec![0u8; MAX_DATAGRAM];

    loop {
        let read_client = timeout(idle, async {
            let dst = if packet_addr {
                Some(read_socksaddr(&mut stream, false).await?)
            } else {
                None
            };
            let len = stream.read_u16().await? as usize;
            if len > MAX_DATAGRAM {
                return Err(bad("oversized mux UDP packet"));
            }
            stream.read_exact(&mut body[..len]).await?;
            Ok::<_, io::Error>((dst, len))
        });

        let recv_v4 = async {
            match &sock_v4 {
                Some(s) => s.recv_from(&mut pkt_buf_v4).await,
                None => std::future::pending().await,
            }
        };
        let recv_v6 = async {
            match &sock_v6 {
                Some(s) => s.recv_from(&mut pkt_buf_v6).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            got = read_client => {
                match got {
                    Err(_) => return Err(crate::stats::idle_expiry()),
                    Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                    Ok(Err(e)) => return Err(crate::endings::client(e)),
                    Ok(Ok((dst_opt, len))) => {
                        let peer = if let Some(fixed) = fixed_peer {
                            fixed
                        } else if let Some(dst) = dst_opt {
                            let key = (dst.host.clone(), dst.port);
                            if let Some(&cached) = route_cache.get(&key) {
                                cached
                            } else {
                                let ctx = RouteContext {
                                    port: dst.port,
                                    network: Some(NetKind::Udp),
                                    inbound: Some(inbound),
                                    user: Some(account.name()),
                                    protocol: None,
                                };
                                let Ok(Ok(addrs)) = timeout(dial, outbound::permitted_for(&dst, conf, rules, &ctx)).await else {
                                    continue;
                                };
                                let Some(addr) = addrs.into_iter().next() else {
                                    continue;
                                };
                                if route_cache.len() >= 128 {
                                    route_cache.clear();
                                    allowed_peers.clear();
                                }
                                allowed_peers.insert(addr);
                                route_cache.insert(key, addr);
                                addr
                            }
                        } else {
                            continue;
                        };
                        let sock = if peer.is_ipv4() {
                            if sock_v4.is_none() {
                                sock_v4 = Some(prepare_udp(UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?)?);
                            }
                            sock_v4.as_ref()
                        } else {
                            if sock_v6.is_none() {
                                sock_v6 = Some(prepare_udp(UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).await?)?);
                            }
                            sock_v6.as_ref()
                        };
                        if let Some(s) = sock {
                            account.upload(len);
                            let _ = s.send_to(&body[..len], peer).await;
                        }
                    }
                }
            }
            got = recv_v4 => {
                let (n, from) = got.map_err(crate::endings::upstream)?;
                if packet_addr && !allowed_peers.contains(&from) {
                    continue;
                }
                if !packet_addr && fixed_peer.is_some_and(|p| p != from) {
                    continue;
                }
                out_frame.clear();
                if !status_sent {
                    out_frame.push(STATUS_SUCCESS);
                    status_sent = true;
                }
                if packet_addr {
                    encode_socksaddr(from, &mut out_frame);
                }
                out_frame.extend_from_slice(&(n as u16).to_be_bytes());
                out_frame.extend_from_slice(&pkt_buf_v4[..n]);
                account.download(n);
                stream.write_all(&out_frame).await.map_err(crate::endings::client)?;
            }
            got = recv_v6 => {
                let (n, from) = got.map_err(crate::endings::upstream)?;
                if packet_addr && !allowed_peers.contains(&from) {
                    continue;
                }
                if !packet_addr && fixed_peer.is_some_and(|p| p != from) {
                    continue;
                }
                out_frame.clear();
                if !status_sent {
                    out_frame.push(STATUS_SUCCESS);
                    status_sent = true;
                }
                if packet_addr {
                    encode_socksaddr(from, &mut out_frame);
                }
                out_frame.extend_from_slice(&(n as u16).to_be_bytes());
                out_frame.extend_from_slice(&pkt_buf_v6[..n]);
                account.download(n);
                stream.write_all(&out_frame).await.map_err(crate::endings::client)?;
            }
        }
    }
}

#[cfg(test)]
pub(crate) async fn fuzz_decode(data: &[u8]) {
    let mut r = std::io::Cursor::new(data);
    let _ = read_socksaddr(&mut r, true).await;
    let mut s: Stream = Box::new(std::io::Cursor::new(data.to_vec()));
    let _ = read_session_header(&mut s).await;
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn header_eof_truncation_and_idle_are_distinct() {
        let mut header = [0; 8];
        let idle = Duration::from_millis(10);
        assert!(!read_mux_header(&mut &[][..], &mut header, idle, true)
            .await
            .unwrap());
        assert_eq!(
            read_mux_header(&mut &[1][..], &mut header, idle, true)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        let (mut tx, mut rx) = tokio::io::duplex(16);
        assert!(crate::stats::is_idle(
            &read_mux_header(&mut rx, &mut header, idle, true)
                .await
                .unwrap_err()
        ));
        tx.write_all(&[1]).await.unwrap();
        let error = read_mux_header(&mut rx, &mut header, idle, true)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!crate::stats::is_idle(&error));
    }
    static TEST_COUNTS: super::Endings = super::Endings::new();
    use super::*;
    use crate::users::Account;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn padding_stream_handles_more_than_16_chunks() {
        let (a, b) = tokio::io::duplex(65536);
        let mut pa = PaddingStream::new(a);
        let srv = tokio::spawn(async move {
            let mut pb = PaddingStream::new(b);
            for i in 0..20usize {
                let mut msg = [0u8; 8];
                pb.read_exact(&mut msg).await.unwrap();
                assert_eq!(&msg, format!("msg-{i:04}").as_bytes());
                pb.write_all(&msg).await.unwrap();
            }
            let mut tail = [0u8; 5];
            assert!(pb.read_exact(&mut tail).await.is_err());
        });
        for i in 0..20usize {
            let payload = format!("msg-{i:04}");
            pa.write_all(payload.as_bytes()).await.unwrap();
            let mut back = [0u8; 8];
            pa.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, payload.as_bytes());
        }
        drop(pa);
        srv.await.unwrap();
    }

    async fn spawn_echo_servers() -> (SocketAddr, SocketAddr) {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = tcp_echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok((n, from)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], from).await;
            }
        });
        (tcp_addr, udp_addr)
    }

    #[tokio::test]
    async fn smux_concurrent_tcp_and_udp_roundtrip() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        let (tcp_addr, udp_addr) = spawn_echo_servers().await;
        let conf = Arc::new(Config::default());
        let rules = Arc::new(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
        let account = Account::test();

        let (mut client, server) = tokio::io::duplex(65536);
        let srv = tokio::spawn(serve(
            &TEST_COUNTS,
            Box::new(server),
            conf,
            rules,
            account,
            "test-in".into(),
        ));
        client.write_all(&[1, PROTO_SMUX, 0]).await.unwrap();
        client.write_all(&smux_frame(2, 0, 1, &[])).await.unwrap();
        let mut req1 = Vec::new();
        req1.extend_from_slice(&0u16.to_be_bytes());
        encode_socksaddr(tcp_addr, &mut req1);
        req1.extend_from_slice(b"hello-smux");
        client.write_all(&smux_frame(2, 2, 1, &req1)).await.unwrap();
        client.write_all(&smux_frame(2, 0, 3, &[])).await.unwrap();
        let mut req3 = Vec::new();
        req3.extend_from_slice(&(FLAG_UDP | FLAG_ADDR).to_be_bytes());
        req3.extend_from_slice(&[3, 0, 0, 0]);
        encode_socksaddr(udp_addr, &mut req3);
        req3.extend_from_slice(&(4u16).to_be_bytes());
        req3.extend_from_slice(b"pong");
        client.write_all(&smux_frame(2, 2, 3, &req3)).await.unwrap();

        let mut tcp_buf = Vec::new();
        let mut got_udp = false;
        timeout(Duration::from_secs(2), async {
            while tcp_buf != b"\x00hello-smux" || !got_udp {
                let mut h = [0u8; 8];
                client.read_exact(&mut h).await.unwrap();
                let cmd = h[1];
                let len = u16::from_le_bytes([h[2], h[3]]) as usize;
                let sid = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
                let mut p = vec![0u8; len];
                client.read_exact(&mut p).await.unwrap();
                if cmd == 2 && sid == 1 {
                    tcp_buf.extend_from_slice(&p);
                } else if cmd == 2 && sid == 3 {
                    assert_eq!(p[0], STATUS_SUCCESS);
                    assert!(p.ends_with(b"pong"));
                    got_udp = true;
                }
            }
        })
        .await
        .expect("smux roundtrip timeout");
        drop(client);
        timeout(Duration::from_secs(2), srv)
            .await
            .expect("smux shutdown timeout")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn yamux_concurrent_tcp_roundtrip() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        let (tcp_addr, _) = spawn_echo_servers().await;
        let conf = Arc::new(Config::default());
        let rules = Arc::new(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
        let account = Account::test();

        let (mut yclient, yserver) = tokio::io::duplex(65536);
        let ysrv = tokio::spawn(serve(
            &TEST_COUNTS,
            Box::new(yserver),
            conf,
            rules,
            account,
            "test-in".into(),
        ));
        yclient.write_all(&[0, PROTO_YAMUX]).await.unwrap();
        yclient
            .write_all(&yamux_frame(1, 0x01, 1, &[]))
            .await
            .unwrap();
        let mut yreq = Vec::new();
        yreq.extend_from_slice(&0u16.to_be_bytes());
        encode_socksaddr(tcp_addr, &mut yreq);
        yreq.extend_from_slice(b"hi-yamux");
        yclient
            .write_all(&yamux_frame(0, 0, 1, &yreq))
            .await
            .unwrap();
        let mut acked = false;
        let mut y_buf = Vec::new();
        timeout(Duration::from_secs(2), async {
            while y_buf != b"\x00hi-yamux" {
                let mut h = [0u8; 12];
                yclient.read_exact(&mut h).await.unwrap();
                let ft = h[1];
                let flags = u16::from_be_bytes([h[2], h[3]]);
                let len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]) as usize;
                if ft == 1 && (flags & 0x02) != 0 {
                    acked = true;
                    continue;
                }
                if ft == 0 {
                    let mut p = vec![0u8; len];
                    yclient.read_exact(&mut p).await.unwrap();
                    y_buf.extend_from_slice(&p);
                }
            }
        })
        .await
        .expect("yamux roundtrip timeout");
        assert!(acked);
        drop(yclient);
        timeout(Duration::from_secs(2), ysrv)
            .await
            .expect("yamux shutdown timeout")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn h2mux_concurrent_tcp_roundtrip() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        let (tcp_addr, _) = spawn_echo_servers().await;
        let conf = Arc::new(Config::default());
        let rules = Arc::new(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
        let account = Account::test();

        let (mut hclient, hserver) = tokio::io::duplex(65536);
        let hsrv = tokio::spawn(serve(
            &TEST_COUNTS,
            Box::new(hserver),
            conf,
            rules,
            account,
            "test-in".into(),
        ));
        hclient.write_all(&[0, PROTO_H2MUX]).await.unwrap();
        hclient
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        let mut hpack = Vec::new();
        hpack.push(0x00);
        hpack.push(7);
        hpack.extend_from_slice(b":method");
        hpack.push(7);
        hpack.extend_from_slice(b"CONNECT");
        hpack.extend_from_slice(&[1, 1, b'a']);
        let mut hdr = Vec::with_capacity(9 + hpack.len());
        hdr.extend_from_slice(&(hpack.len() as u32).to_be_bytes()[1..4]);
        hdr.push(1);
        hdr.push(0x04);
        hdr.extend_from_slice(&1u32.to_be_bytes());
        hdr.extend_from_slice(&hpack);
        hclient.write_all(&hdr).await.unwrap();
        let mut hreq = Vec::new();
        hreq.extend_from_slice(&0u16.to_be_bytes());
        encode_socksaddr(tcp_addr, &mut hreq);
        hreq.extend_from_slice(b"hi-h2mux");
        let mut dframe = Vec::with_capacity(9 + hreq.len());
        dframe.extend_from_slice(&(hreq.len() as u32).to_be_bytes()[1..4]);
        dframe.push(0);
        dframe.push(0);
        dframe.extend_from_slice(&1u32.to_be_bytes());
        dframe.extend_from_slice(&hreq);
        hclient.write_all(&dframe).await.unwrap();

        let mut h_buf = Vec::new();
        timeout(Duration::from_secs(2), async {
            while h_buf != b"\x00hi-h2mux" {
                let mut fh = [0u8; 9];
                hclient.read_exact(&mut fh).await.unwrap();
                let flen = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
                let mut fp = vec![0u8; flen];
                if flen > 0 {
                    hclient.read_exact(&mut fp).await.unwrap();
                }
                if fh[3] == 0 {
                    h_buf.extend_from_slice(&fp);
                }
            }
        })
        .await
        .expect("h2mux roundtrip timeout");
        drop(hclient);
        timeout(Duration::from_secs(2), hsrv)
            .await
            .expect("h2mux shutdown timeout")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn mux_parser_fuzz_resistance() {
        let mut seed = 0xfeed_face_dead_beefu64;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        let conf = Arc::new(Config {
            handshake_timeout_seconds: 1,
            idle_timeout_seconds: 1,
            ..Config::default()
        });
        let rules = Arc::new(vec![Rule::parse("MATCH,REJECT").unwrap()]);
        let acc = Account::test();
        for iter in 0..500usize {
            let len = (iter * 17) % 384;
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let mut cur: Stream = Box::new(std::io::Cursor::new(buf.clone()));
            let _ = read_session_header(&mut cur).await;
            let mut cur2 = std::io::Cursor::new(buf.clone());
            let _ = read_socksaddr(&mut cur2, (iter & 1) == 0).await;
            let mut ps = PaddingStream::new(std::io::Cursor::new(buf));
            let mut out = [0u8; 64];
            let _ = ps.read(&mut out).await;
        }
        // Feed corrupted truncated frames into serve() (rejects immediately without panic)
        let (mut cw, sr) = tokio::io::duplex(4096);
        cw.write_all(&[1, PROTO_SMUX, 1, 0, 8, 1, 2, 3])
            .await
            .unwrap();
        drop(cw);
        let _ = serve(&TEST_COUNTS, Box::new(sr), conf, rules, acc, "fuzz".into()).await;
    }

    #[tokio::test]
    async fn smux_and_yamux_large_response_after_client_half_close_fin() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        const RESP_LEN: usize = 256 * 1024;
        let expected: Vec<u8> = (0..RESP_LEN).map(|i| (i % 251) as u8).collect();

        for proto in [PROTO_SMUX, PROTO_YAMUX] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = listener.local_addr().unwrap();
            let payload = expected.clone();
            let origin = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                s.read_to_end(&mut req).await.unwrap();
                assert_eq!(req, b"get-256k");
                s.write_all(&payload).await.unwrap();
                s.shutdown().await.unwrap();
            });

            let conf = Arc::new(Config::default());
            let rules = Arc::new(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
            let account = Account::test();
            let (mut client, server) = tokio::io::duplex(65536);
            let srv = tokio::spawn(serve(
                &TEST_COUNTS,
                Box::new(server),
                conf,
                rules,
                account,
                "test-in".into(),
            ));

            let mut req = Vec::new();
            req.extend_from_slice(&0u16.to_be_bytes());
            encode_socksaddr(origin_addr, &mut req);
            req.extend_from_slice(b"get-256k");

            if proto == PROTO_SMUX {
                client.write_all(&[1, PROTO_SMUX, 0]).await.unwrap();
                client.write_all(&smux_frame(2, 0, 1, &[])).await.unwrap();
                client.write_all(&smux_frame(2, 2, 1, &req)).await.unwrap();
                // Client half-closes upload side before reading the 256 KiB download.
                client.write_all(&smux_frame(2, 1, 1, &[])).await.unwrap();
            } else {
                client.write_all(&[0, PROTO_YAMUX]).await.unwrap();
                client
                    .write_all(&yamux_frame(1, 0x01, 1, &[]))
                    .await
                    .unwrap();
                client.write_all(&yamux_frame(0, 0, 1, &req)).await.unwrap();
                client
                    .write_all(&yamux_frame(0, 0x04, 1, &[]))
                    .await
                    .unwrap();
            }

            let got = timeout(Duration::from_secs(3), async {
                let mut out = Vec::with_capacity(RESP_LEN + 1);
                loop {
                    if proto == PROTO_SMUX {
                        let mut h = [0u8; 8];
                        client.read_exact(&mut h).await.unwrap();
                        let cmd = h[1];
                        let len = u16::from_le_bytes([h[2], h[3]]) as usize;
                        let mut p = vec![0u8; len];
                        if len > 0 {
                            client.read_exact(&mut p).await.unwrap();
                        }
                        if cmd == 2 {
                            out.extend_from_slice(&p);
                        } else if cmd == 1 {
                            break out;
                        }
                    } else {
                        let mut h = [0u8; 12];
                        client.read_exact(&mut h).await.unwrap();
                        let ft = h[1];
                        let flags = u16::from_be_bytes([h[2], h[3]]);
                        let len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]) as usize;
                        if ft == 0 {
                            let mut p = vec![0u8; len];
                            if len > 0 {
                                client.read_exact(&mut p).await.unwrap();
                            }
                            out.extend_from_slice(&p);
                        }
                        if (flags & 0x04) != 0 {
                            break out;
                        }
                    }
                }
            })
            .await
            .expect("mux large half-close download timed out");

            assert!(!got.is_empty());
            assert_eq!(got[0], STATUS_SUCCESS);
            assert_eq!(&got[1..], &expected[..]);
            drop(client);
            origin.await.unwrap();
            let _ = timeout(Duration::from_secs(2), srv).await;
        }
    }

    #[tokio::test]
    async fn smux_and_yamux_reverse_half_close_large_upload() {
        let _memory = crate::tuning::TEST_MEM_LOCK.lock().await;
        const UPLOAD_LEN: usize = 96 * 1024;
        let expected: Vec<u8> = (0..UPLOAD_LEN).map(|i| (i % 241) as u8).collect();

        for proto in [PROTO_SMUX, PROTO_YAMUX] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = listener.local_addr().unwrap();
            let want = expected.clone();
            let origin = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut head = [0u8; 5];
                s.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"start");
                // Origin half-closes download side early before reading the 96 KiB upload.
                s.write_all(b"done").await.unwrap();
                s.shutdown().await.unwrap();
                let mut rest = Vec::new();
                s.read_to_end(&mut rest).await.unwrap();
                assert_eq!(rest, want);
            });

            let conf = Arc::new(Config::default());
            let rules = Arc::new(vec![Rule::parse("MATCH,DIRECT").unwrap()]);
            let account = Account::test();
            let (mut client, server) = tokio::io::duplex(65536);
            let srv = tokio::spawn(serve(
                &TEST_COUNTS,
                Box::new(server),
                conf,
                rules,
                account,
                "test-in".into(),
            ));

            let mut init = Vec::new();
            init.extend_from_slice(&0u16.to_be_bytes());
            encode_socksaddr(origin_addr, &mut init);
            init.extend_from_slice(b"start");

            if proto == PROTO_SMUX {
                client.write_all(&[1, PROTO_SMUX, 0]).await.unwrap();
                client.write_all(&smux_frame(2, 0, 1, &[])).await.unwrap();
                client.write_all(&smux_frame(2, 2, 1, &init)).await.unwrap();
            } else {
                client.write_all(&[0, PROTO_YAMUX]).await.unwrap();
                client
                    .write_all(&yamux_frame(1, 0x01, 1, &[]))
                    .await
                    .unwrap();
                client
                    .write_all(&yamux_frame(0, 0, 1, &init))
                    .await
                    .unwrap();
            }

            // Wait until server's download FIN arrives (triggering from_app completion).
            let got = timeout(Duration::from_secs(2), async {
                let mut out = Vec::new();
                loop {
                    if proto == PROTO_SMUX {
                        let mut h = [0u8; 8];
                        client.read_exact(&mut h).await.unwrap();
                        let len = u16::from_le_bytes([h[2], h[3]]) as usize;
                        let mut p = vec![0u8; len];
                        if len > 0 {
                            client.read_exact(&mut p).await.unwrap();
                        }
                        if h[1] == 2 {
                            out.extend_from_slice(&p);
                        } else if h[1] == 1 {
                            break out;
                        }
                    } else {
                        let mut h = [0u8; 12];
                        client.read_exact(&mut h).await.unwrap();
                        let flags = u16::from_be_bytes([h[2], h[3]]);
                        let len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]) as usize;
                        if h[1] == 0 {
                            let mut p = vec![0u8; len];
                            if len > 0 {
                                client.read_exact(&mut p).await.unwrap();
                            }
                            out.extend_from_slice(&p);
                        }
                        if (flags & 0x04) != 0 {
                            break out;
                        }
                    }
                }
            })
            .await
            .expect("reverse half-close download FIN timed out");
            assert_eq!(got, b"\x00done");

            // Continue sending >32 KiB upload after download FIN, then close upload.
            for chunk in expected.chunks(16384) {
                let frame = if proto == PROTO_SMUX {
                    smux_frame(2, 2, 1, chunk)
                } else {
                    yamux_frame(0, 0, 1, chunk)
                };
                client.write_all(&frame).await.unwrap();
            }
            let fin = if proto == PROTO_SMUX {
                smux_frame(2, 1, 1, &[])
            } else {
                yamux_frame(0, 0x04, 1, &[])
            };
            client.write_all(&fin).await.unwrap();

            timeout(Duration::from_secs(3), origin)
                .await
                .expect("reverse half-close upload timed out")
                .unwrap();
            drop(client);
            let _ = timeout(Duration::from_secs(2), srv).await;
        }
    }
}
