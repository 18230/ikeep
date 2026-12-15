//! AnyTLS v1/v2 TCP streams over standard server TLS, with UoT v2, fallback, and padding scheme.
use crate::endings::{mark, Stage};
use crate::{
    config::{AnyTlsConfig, Config, NetKind, RouteContext, Rule},
    fallback::Prefixed,
    inbound::{read_target, Target},
    outbound::connect_for,
    trojan::make_tls_alpn,
};
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;
use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};

use crate::trojan::TlsAcceptor;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::{AbortHandle, JoinSet},
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

const WASTE: u8 = 0;
const SYN: u8 = 1;
const PSH: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const UPDATE_PADDING_SCHEME: u8 = 6;
const SYNACK: u8 = 7;
const PING: u8 = 8;
const PONG: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const STREAM_LIMIT: usize = 24;
const FRAME_QUEUE: usize = 16;
// Bound both tiny-frame bursts and buffered bytes per stream.
const STREAM_QUEUE: usize = 128;
const STREAM_BYTES: usize = 512 * 1024;
const SETTINGS_LIMIT: usize = 4096;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
pub struct Server {
    tag: String,
    tls: TlsAcceptor,
    digest: crate::users::List<Zeroizing<[u8; 32]>>,
    streams: Arc<Semaphore>,
    fallback: Option<Target>,
    fallback_pp: u8,
    padding_scheme: Option<(String, String)>,
}
impl Server {
    pub fn new(
        users: &mut crate::users::Builder<'_>,
        opts: &AnyTlsConfig,
        max: usize,
    ) -> io::Result<Self> {
        if opts.listen.port() == 0 {
            return Err(invalid("AnyTLS needs a nonzero listen port"));
        }
        let fallback = crate::fallback::parse(&opts.fallback)?;
        let padding_scheme = opts
            .padding_scheme
            .as_ref()
            .filter(|lines| !lines.is_empty())
            .map(|lines| {
                let scheme = lines.join("\n");
                let digest = Md5::digest(scheme.as_bytes());
                let hex = digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                (scheme, hex)
            });
        let digest = users.build(
            format!("anytls@{}", opts.listen),
            &opts.users,
            [
                (&opts.password_env, opts.password.as_deref()),
                ("", None),
                ("", None),
            ],
            [true, false, false],
            |user| {
                Ok(Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
                    user.password()?.as_bytes(),
                ))))
            },
            |v| &v[..],
        )?;
        let tls = make_tls_alpn(&opts.certificate, &opts.private_key, &opts.alpn)?;
        Ok(Self {
            tag: opts.tag.clone().unwrap_or_else(|| "anytls".to_owned()),
            tls,
            digest,
            streams: Arc::new(Semaphore::new(max.min(512))),
            fallback,
            fallback_pp: opts.fallback_proxy_protocol,
            padding_scheme,
        })
    }
    pub async fn serve(
        &self,
        sock: TcpStream,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
    ) -> io::Result<()> {
        sock.set_nodelay(true)?;
        let peer = sock.peer_addr().ok();
        let local = sock.local_addr().ok();
        let hs = Duration::from_secs(conf.handshake_timeout_seconds);
        if let Some(fb) = &self.fallback {
            let mut lead = [0u8; 1];
            if timeout(hs, sock.peek(&mut lead)).await?? == 1 && lead[0] != 22 {
                mark(Stage::Fallback);
                return crate::fallback::forward_with(
                    sock,
                    fb,
                    &conf,
                    peer,
                    local,
                    self.fallback_pp,
                )
                .await;
            }
        }
        mark(Stage::Tls);
        let mut stream = timeout(hs, self.tls.accept(sock)).await??;
        mark(Stage::Auth);
        let mut captured = Vec::new();
        let (first, lease) = if self.fallback.is_some() {
            let res = timeout(hs, async {
                let lease =
                    authenticate_capturing(&mut stream, &self.digest, &mut captured).await?;
                let first = loop {
                    let f = Frame::read(&mut stream)
                        .await?
                        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                    if f.kind != WASTE {
                        break f;
                    }
                };
                Ok::<_, io::Error>((first, lease))
            })
            .await;
            match res.map_err(io::Error::from).and_then(|v| v) {
                Ok(pair) => pair,
                Err(e) => {
                    if let Some(fb) = &self.fallback {
                        if !captured.is_empty() {
                            mark(Stage::Fallback);
                            return crate::fallback::forward_with(
                                Prefixed::new(stream, captured),
                                fb,
                                &conf,
                                peer,
                                local,
                                self.fallback_pp,
                            )
                            .await;
                        }
                    }
                    return Err(e);
                }
            }
        } else {
            timeout(hs, async {
                let lease = authenticate(&mut stream, &self.digest).await?;
                let first = loop {
                    let f = Frame::read(&mut stream)
                        .await?
                        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                    if f.kind != WASTE {
                        break f;
                    }
                };
                Ok::<_, io::Error>((first, lease))
            })
            .await??
        };
        let (version, client_padding_md5) = if first.kind == SETTINGS && first.id == 0 {
            client_settings(&first.data)
        } else {
            (None, None)
        };
        let Some(version) = version else {
            let mut buf = Vec::new();
            let frame = Frame::with(ALERT, 0, b"valid settings required".to_vec());
            let _ = timeout(hs, frame.write(&mut stream, &mut buf)).await;
            return Err(invalid("AnyTLS settings invalid"));
        };
        let send_padding = match (&self.padding_scheme, client_padding_md5) {
            (Some((scheme, md5_hex)), Some(client_md5)) if client_md5 != *md5_hex => {
                Some(scheme.clone())
            }
            (Some((scheme, _)), None) if version >= 2 => Some(scheme.clone()),
            _ => None,
        };
        mark(Stage::Session);
        session(
            stream,
            version,
            send_padding,
            self.tag.clone(),
            self.streams.clone(),
            conf,
            rules,
            lease.0.clone(),
        )
        .await
    }
}
async fn authenticate_capturing<S: AsyncRead + Unpin>(
    stream: &mut S,
    digest: &crate::users::List<Zeroizing<[u8; 32]>>,
    captured: &mut Vec<u8>,
) -> io::Result<crate::users::Lease> {
    let mut got = Zeroizing::new([0; 32]);
    let mut read = 0;
    while read < 32 {
        let n = stream.read(&mut got[read..]).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        captured.extend_from_slice(&got[read..read + n]);
        read += n;
        if captured.windows(2).any(|w| w == b"\r\n") && read < 32 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let lease = crate::users::authenticate(digest, &got[..])?;
    let n = stream.read_u16().await? as usize;
    let mut waste = [0u8; 512];
    let mut to_skip = n;
    while to_skip > 0 {
        let take = to_skip.min(waste.len());
        stream.read_exact(&mut waste[..take]).await?;
        to_skip -= take;
    }
    Ok(lease)
}
async fn authenticate<S: AsyncRead + Unpin>(
    stream: &mut S,
    digest: &crate::users::List<Zeroizing<[u8; 32]>>,
) -> io::Result<crate::users::Lease> {
    let mut got = Zeroizing::new([0; 32]);
    stream.read_exact(&mut got[..]).await?;
    let lease = crate::users::authenticate(digest, &got[..])?;
    let n = stream.read_u16().await? as usize;
    let mut waste = [0u8; 512];
    let mut to_skip = n;
    while to_skip > 0 {
        let take = to_skip.min(waste.len());
        stream.read_exact(&mut waste[..take]).await?;
        to_skip -= take;
    }
    Ok(lease)
}
fn client_settings(settings: &[u8]) -> (Option<u8>, Option<String>) {
    if settings.len() > SETTINGS_LIMIT {
        return (None, None);
    }
    let Ok(data) = std::str::from_utf8(settings) else {
        return (None, None);
    };
    let mut values = data.lines().filter_map(|line| line.strip_prefix("v="));
    let Some(version) = values.next().and_then(|v| v.parse::<u8>().ok()) else {
        return (None, None);
    };
    if version == 0 || values.next().is_some() {
        return (None, None);
    }
    let md5 = data
        .lines()
        .find_map(|line| line.strip_prefix("padding-md5="))
        .map(str::to_owned);
    (Some(version.min(2)), md5)
}
#[cfg(test)]
fn client_version(settings: &[u8]) -> Option<u8> {
    client_settings(settings).0
}
struct Frame {
    kind: u8,
    id: u32,
    data: Vec<u8>,
}
impl Frame {
    fn with(kind: u8, id: u32, data: Vec<u8>) -> Self {
        Self { kind, id, data }
    }
    fn empty(kind: u8, id: u32) -> Self {
        Self::with(kind, id, Vec::new())
    }
    async fn read<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<Option<Self>> {
        let mut header = [0; 7];
        if s.read(&mut header[..1]).await? == 0 {
            return Ok(None);
        }
        s.read_exact(&mut header[1..]).await?;
        let id = u32::from_be_bytes(
            header[1..5]
                .try_into()
                .map_err(|_| invalid("invalid AnyTLS header"))?,
        );
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut data = vec![0; len];
        s.read_exact(&mut data).await?;
        Ok(Some(Self {
            kind: header[0],
            id,
            data,
        }))
    }
    async fn write<S: AsyncWrite + Unpin>(&self, s: &mut S, buf: &mut Vec<u8>) -> io::Result<()> {
        let len = u16::try_from(self.data.len())
            .map_err(|_| invalid("AnyTLS frame exceeds length field"))?;
        buf.clear();
        buf.push(self.kind);
        buf.extend_from_slice(&self.id.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&self.data);
        s.write_all(buf).await?;
        s.flush().await
    }
}
struct Counter {
    clock: Instant,
    last: AtomicU64,
}
impl Counter {
    fn new() -> Self {
        Self {
            clock: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
    fn touch(&self) {
        self.last
            .fetch_max(self.clock.elapsed().as_millis() as u64, Relaxed);
    }
    async fn idle(&self, d: Duration) {
        loop {
            let idle = Duration::from_millis(
                (self.clock.elapsed().as_millis() as u64).saturating_sub(self.last.load(Relaxed)),
            );
            if idle >= d {
                break;
            }
            sleep(d - idle).await;
        }
    }
}
struct StreamInput(mpsc::Receiver<(Vec<u8>, OwnedSemaphorePermit, crate::tuning::QueueCredit)>);
impl StreamInput {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.0.recv().await.map(|(v, _, _)| v)
    }
}
struct StreamQueue {
    tx: mpsc::Sender<(Vec<u8>, OwnedSemaphorePermit, crate::tuning::QueueCredit)>,
    bytes: Arc<Semaphore>,
    session: Arc<Semaphore>,
}
impl StreamQueue {
    #[cfg(test)]
    fn new() -> (Self, StreamInput) {
        Self::with_session(Arc::new(Semaphore::new(STREAM_BYTES)))
    }
    fn with_session(session: Arc<Semaphore>) -> (Self, StreamInput) {
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        (
            Self {
                tx,
                session,
                bytes: Arc::new(Semaphore::new(STREAM_BYTES)),
            },
            StreamInput(rx),
        )
    }
    // Never wait for a slow upstream in the shared frame reader.
    fn push(&self, data: Vec<u8>) -> bool {
        let Ok(credit) = self.bytes.clone().try_acquire_many_owned(data.len() as u32) else {
            return false;
        };
        let Some(pool) = crate::tuning::charge(&self.session, data.len()) else {
            return false;
        };
        self.tx.try_send((data, credit, pool)).is_ok()
    }
}
struct StreamSlot {
    input: StreamQueue,
    abort: AbortHandle,
}
struct Session {
    tag: String,
    account: crate::users::Account,
    version: u8,
    quota: Arc<Semaphore>,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    clock: Arc<Counter>,
}
#[allow(clippy::too_many_arguments)]
async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    version: u8,
    padding_scheme: Option<String>,
    tag: String,
    quota: Arc<Semaphore>,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    account: crate::users::Account,
) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let (tx, mut queue) = mpsc::channel::<Frame>(FRAME_QUEUE);
    let shared = Arc::new(Session {
        tag,
        account,
        version,
        quota,
        conf,
        rules,
        clock: Arc::new(Counter::new()),
    });
    let clock = shared.clock.clone();
    let idle = Duration::from_secs(shared.conf.idle_timeout_seconds);
    let io = async {
        let driver = drive(&mut read, shared, padding_scheme, tx);
        let writer = async {
            let mut workspace = Vec::new();
            let mut alerted = false;
            while let Some(f) = queue.recv().await {
                f.write(&mut write, &mut workspace).await?;
                alerted |= f.kind == ALERT;
                if f.kind == PSH && !f.data.is_empty() {
                    clock.touch();
                }
            }
            write.shutdown().await?;
            if alerted {
                Err(invalid("AnyTLS unsupported or out-of-order frame"))
            } else {
                Ok(())
            }
        };
        tokio::try_join!(driver, writer)
            .map(|_| ())
            .map_err(crate::endings::client)
    };
    tokio::select! {
        r=io=>r,
        _=clock.idle(idle)=>Err(crate::stats::idle_expiry()),
    }
}
async fn output(tx: &mpsc::Sender<Frame>, frame: Frame) -> io::Result<()> {
    tx.send(frame)
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}
async fn deny(tx: &mpsc::Sender<Frame>, ver: u8, id: u32, reason: &str) -> io::Result<()> {
    if ver >= 2 {
        output(tx, Frame::with(SYNACK, id, reason.as_bytes().to_vec())).await
    } else {
        output(tx, Frame::empty(FIN, id)).await
    }
}
async fn drive<R: AsyncRead + Unpin>(
    read: &mut R,
    shared: Arc<Session>,
    padding_scheme: Option<String>,
    tx: mpsc::Sender<Frame>,
) -> io::Result<()> {
    if shared.version >= 2 {
        output(&tx, Frame::with(SERVER_SETTINGS, 0, b"v=2".to_vec())).await?;
        if let Some(scheme) = padding_scheme {
            output(
                &tx,
                Frame::with(UPDATE_PADDING_SCHEME, 0, scheme.into_bytes()),
            )
            .await?;
        }
    }
    let mut active = HashMap::<u32, StreamSlot>::new();
    let mut workers = JoinSet::new();
    let mut highest = 0;
    let session = Arc::new(Semaphore::new(crate::tuning::session()));
    loop {
        // Frame::read may already own a partial header or payload when a worker exits.
        let next = Frame::read(read);
        tokio::pin!(next);
        let frame = loop {
            tokio::select! {
                res = &mut next => break res?,
                Some(_) = workers.join_next(), if !workers.is_empty() => {
                    while workers.try_join_next().is_some() {}
                    active.retain(|_, s| !s.input.tx.is_closed());
                }
            }
        };
        let Some(f) = frame else { break };
        while workers.try_join_next().is_some() {}
        match f.kind {
            WASTE => {}
            SYN if f.data.is_empty() && f.id > highest => {
                active.retain(|_, s| !s.input.tx.is_closed());
                highest = f.id;
                let permit = shared.quota.clone().try_acquire_owned();
                if let (true, Ok(permit)) = (active.len() < STREAM_LIMIT, permit) {
                    let (input, rx) = StreamQueue::with_session(session.clone());
                    let abort = workers.spawn(crate::stats::ANY.stream.observe(
                        Stage::Command,
                        stream_worker(shared.clone(), f.id, rx, tx.clone(), permit),
                    ));
                    active.insert(f.id, StreamSlot { input, abort });
                    shared.clock.touch();
                } else {
                    crate::stats::inc(&crate::stats::ANY.capacity);
                    deny(&tx, shared.version, f.id, "stream capacity reached").await?;
                }
            }
            PSH if f.id <= highest && f.id > 0 => {
                if let Some(slot) = active.get(&f.id) {
                    // Give a runnable consumer a scheduling turn before cutting
                    // off a burst, without waiting for a blocked socket.
                    if slot.input.tx.capacity() == 0
                        || slot.input.bytes.available_permits() < f.data.len()
                    {
                        tokio::task::yield_now().await;
                    }
                    if !slot.input.push(f.data) {
                        if slot.input.tx.is_closed() {
                            active.remove(&f.id);
                            continue;
                        }
                        crate::stats::inc(&crate::stats::ANY.capacity);
                        if let Some(slot) = active.remove(&f.id) {
                            slot.abort.abort();
                        }
                        output(&tx, Frame::empty(FIN, f.id)).await?;
                    } else {
                        shared.clock.touch();
                    }
                }
            }
            FIN if f.data.is_empty() && f.id > 0 => {
                // Drop the stream input sender so the worker drains buffered data and half-closes upstream write.
                active.remove(&f.id);
            }
            PING if f.data.is_empty() && shared.version >= 2 => {
                output(&tx, Frame::empty(PONG, f.id)).await?
            }
            PONG if f.data.is_empty() && shared.version >= 2 => {}
            _ => {
                output(
                    &tx,
                    Frame::with(ALERT, 0, b"unsupported or out-of-order frame".to_vec()),
                )
                .await?;
                break;
            }
        }
    }
    drop(workers);
    Ok(())
}
async fn read_destination(input: &mut StreamInput) -> io::Result<(Target, Vec<u8>)> {
    let mut buf = Vec::new();
    loop {
        if let Some(&kind) = buf.first() {
            let need = match kind {
                1 => 7,
                4 => 19,
                3 if buf.len() < 2 => 2,
                3 => 4 + usize::from(buf[1]),
                _ => return Err(invalid("invalid AnyTLS target")),
            };
            if buf.len() >= need && !(kind == 3 && need == 2) {
                let mut h = &buf[1..need];
                let target = read_target(&mut h, kind, true).await?;
                if target.port == 0 && !target.host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa")
                {
                    return Err(invalid("invalid AnyTLS destination port"));
                }
                let early = buf.split_off(need);
                return Ok((target, early));
            }
        }
        let bytes = input
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        buf.extend_from_slice(&bytes);
    }
}
async fn stream_worker(
    shared: Arc<Session>,
    id: u32,
    mut input: StreamInput,
    tx: mpsc::Sender<Frame>,
    _permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let hs = Duration::from_secs(shared.conf.handshake_timeout_seconds);
    let (mut target, early) = match timeout(hs, read_destination(&mut input))
        .await
        .map_err(io::Error::from)
        .and_then(|v| v)
    {
        Ok(v) => v,
        Err(e) => {
            let _ = deny(&tx, shared.version, id, "invalid or incomplete destination").await;
            return Err(e);
        }
    };
    if target.host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa")
        || crate::mux::is_mux_target(&target.host)
    {
        mark(Stage::Reply);
        if shared.version >= 2 {
            output(&tx, Frame::empty(SYNACK, id)).await?;
        }
        return bridge_virtual(
            shared,
            id,
            input,
            tx,
            early,
            crate::mux::is_mux_target(&target.host),
        )
        .await;
    }
    let sniffed = if shared.conf.sniff && !early.is_empty() {
        crate::sniff::sniff_bytes(&early)
    } else {
        crate::sniff::Sniffed::default()
    };
    if target.host.parse::<std::net::IpAddr>().is_ok() {
        if let Some(domain) = sniffed.domain {
            target.host = domain;
        }
    }
    let ctx = RouteContext {
        port: target.port,
        network: Some(NetKind::Tcp),
        inbound: Some(&shared.tag),
        user: Some(shared.account.name()),
        protocol: sniffed.protocol,
    };
    let dial = Duration::from_secs(shared.conf.connect_timeout_seconds);
    mark(Stage::Dial);
    let upstream = match timeout(
        dial,
        connect_for(&target, &shared.conf, &shared.rules, &ctx),
    )
    .await
    .map_err(io::Error::from)
    .and_then(|v| v.map_err(crate::outbound::dial_error))
    {
        Ok(v) => v,
        Err(e) => {
            let _ = deny(&tx, shared.version, id, "destination unavailable or denied").await;
            return Err(e);
        }
    };
    mark(Stage::Reply);
    if shared.version >= 2 {
        output(&tx, Frame::empty(SYNACK, id)).await?;
    }
    mark(Stage::Relay);
    let (mut read, mut write) = tokio::io::split(shared.account.meter(upstream.stream));
    let clock = Counter::new();
    let fin_sent = AtomicBool::new(false);
    let a = async {
        if !early.is_empty() {
            write
                .write_all(&early)
                .await
                .map_err(crate::endings::upstream)?;
            clock.touch();
        }
        while let Some(data) = input.recv().await {
            write
                .write_all(&data)
                .await
                .map_err(crate::endings::upstream)?;
            if !data.is_empty() {
                clock.touch();
            }
        }
        write.shutdown().await.map_err(crate::endings::upstream)
    };
    let b = async {
        let mut data =
            vec![0u8; crate::tuning::buffer(shared.conf.relay_buffer_bytes).min(u16::MAX as usize)];
        loop {
            let n = read
                .read(&mut data)
                .await
                .map_err(crate::endings::upstream)?;
            if n == 0 {
                if !fin_sent.swap(true, Relaxed) {
                    let _ = output(&tx, Frame::empty(FIN, id)).await;
                }
                return Ok::<_, io::Error>(());
            }
            output(&tx, Frame::with(PSH, id, data[..n].to_vec())).await?;
            clock.touch();
        }
    };
    let result = tokio::select! {
       r = async { tokio::try_join!(a, b) } => r.map(|_| ()),
       _ = clock.idle(Duration::from_secs(shared.conf.idle_timeout_seconds)) => Err(crate::stats::idle_expiry()),
    };
    if result.is_err() && !fin_sent.swap(true, Relaxed) {
        let _ = output(&tx, Frame::empty(FIN, id)).await;
    }
    result
}
async fn bridge_virtual(
    shared: Arc<Session>,
    id: u32,
    mut input: StreamInput,
    tx: mpsc::Sender<Frame>,
    early: Vec<u8>,
    is_mux: bool,
) -> io::Result<()> {
    mark(if is_mux { Stage::Mux } else { Stage::Udp });
    let (relay, bridge) = tokio::io::duplex(32768);
    let (mut from_relay, mut to_relay) = tokio::io::split(bridge);
    let send = async {
        if !early.is_empty() {
            to_relay.write_all(&early).await?;
        }
        while let Some(data) = input.recv().await {
            to_relay.write_all(&data).await?;
        }
        to_relay.shutdown().await
    };
    let receive = async {
        let mut data = vec![0; 8192];
        loop {
            let n = from_relay.read(&mut data).await?;
            if n == 0 {
                return Ok::<_, io::Error>(());
            }
            output(&tx, Frame::with(PSH, id, data[..n].to_vec())).await?;
        }
    };
    let result = if is_mux {
        tokio::select! {
            r = crate::mux::serve(&crate::stats::ANY.mux_stream,Box::new(relay), shared.conf.clone(), shared.rules.clone(), shared.account.clone(), shared.tag.clone()) => r,
            r = async { tokio::try_join!(send, receive) } => r.map(|_|()),
        }
    } else {
        tokio::select! {
            r = crate::trojan_udp::relay_uot(relay, &shared.conf, &shared.rules, &shared.account, Some(&shared.tag)) => r,
            r = async { tokio::try_join!(send, receive) } => r.map(|_|()),
        }
    };
    let _ = output(&tx, Frame::empty(FIN, id)).await;
    result
}
#[cfg(test)]
pub(crate) async fn fuzz_parse(data: &[u8]) {
    let list = crate::users::List::new();
    let mut cur = std::io::Cursor::new(data);
    let _ = authenticate(&mut cur, &list).await;
    let mut fcur = std::io::Cursor::new(data);
    let _ = Frame::read(&mut fcur).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stalled_stream_cannot_consume_another_streams_budget() {
        let (slow, mut a) = StreamQueue::new();
        let (fast, mut b) = StreamQueue::new();
        for _ in 0..16 {
            assert!(slow.push(vec![1; 32768]));
        }
        assert!(!slow.push(vec![2]));
        assert!(fast.push(vec![3]));
        assert_eq!(b.recv().await.unwrap(), vec![3]);
        a.recv().await.unwrap();
        assert!(slow.push(vec![4; 32768]));
    }
    #[test]
    fn settings_are_validated() {
        assert_eq!(client_version(b"v=2\nclient=test"), Some(2));
        assert_eq!(client_version(b"v=1"), Some(1));
        assert_eq!(client_version(b"v=2\nv=1"), None);
        assert_eq!(client_version(b"client=test"), None);
    }
    #[tokio::test]
    async fn destination_can_span_frames() {
        let (tx, mut input) = StreamQueue::new();
        assert!(tx.push(vec![1, 127]));
        assert!(tx.push(vec![0, 0, 1, 0, 80, 42]));
        let (target, early) = read_destination(&mut input).await.unwrap();
        assert_eq!((target.host.as_str(), target.port), ("127.0.0.1", 80));
        assert_eq!(early, vec![42]);
    }

    #[tokio::test]
    async fn half_close_fin_preserves_reverse_stream() {
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"ping");
            s.write_all(b"pong").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (client_io, server_io) = tokio::io::duplex(8192);
        let (mut cr, mut cw) = tokio::io::split(client_io);
        let rules = Arc::new(vec![Rule::parse("IP-CIDR,127.0.0.1/32,DIRECT").unwrap()]);
        let sess_task = tokio::spawn(session(
            server_io,
            2,
            None,
            "anytls".to_owned(),
            Arc::new(Semaphore::new(8)),
            Arc::new(Config::default()),
            rules,
            crate::users::Account::test(),
        ));

        let mut buf = Vec::new();
        let server_settings = Frame::read(&mut cr).await.unwrap().unwrap();
        assert_eq!(server_settings.kind, SERVER_SETTINGS);

        // Open stream 1 to origin_addr
        Frame::empty(SYN, 1).write(&mut cw, &mut buf).await.unwrap();
        let mut dest = vec![1];
        dest.extend_from_slice(&[127, 0, 0, 1]);
        dest.extend_from_slice(&origin_addr.port().to_be_bytes());
        dest.extend_from_slice(b"ping");
        Frame::with(PSH, 1, dest)
            .write(&mut cw, &mut buf)
            .await
            .unwrap();
        // Client half-closes stream 1 before reading origin's reply
        Frame::empty(FIN, 1).write(&mut cw, &mut buf).await.unwrap();

        let synack = Frame::read(&mut cr).await.unwrap().unwrap();
        assert_eq!((synack.kind, synack.id), (SYNACK, 1));
        let mut got = Vec::new();
        loop {
            let f = Frame::read(&mut cr).await.unwrap().unwrap();
            assert_eq!(f.id, 1);
            if f.kind == PSH {
                got.extend_from_slice(&f.data);
            } else if f.kind == FIN {
                break;
            } else {
                panic!("unexpected frame kind {}", f.kind);
            }
        }
        assert_eq!(got, b"pong");
        drop(cw);
        drop(cr);
        origin_task.await.unwrap();
        sess_task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn partial_frame_survives_worker_exit() {
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"ping");
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(b"pong").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (client_io, server_io) = tokio::io::duplex(8192);
        let (mut cr, mut cw) = tokio::io::split(client_io);
        let rules = Arc::new(vec![Rule::parse("IP-CIDR,127.0.0.1/32,DIRECT").unwrap()]);
        let sess_task = tokio::spawn(session(
            server_io,
            2,
            None,
            "anytls".to_owned(),
            Arc::new(Semaphore::new(8)),
            Arc::new(Config::default()),
            rules,
            crate::users::Account::test(),
        ));

        let mut buf = Vec::new();
        let server_settings = Frame::read(&mut cr).await.unwrap().unwrap();
        assert_eq!(server_settings.kind, SERVER_SETTINGS);

        // Open stream 1 to origin_addr
        Frame::empty(SYN, 1).write(&mut cw, &mut buf).await.unwrap();
        let mut dest = vec![1];
        dest.extend_from_slice(&[127, 0, 0, 1]);
        dest.extend_from_slice(&origin_addr.port().to_be_bytes());
        dest.extend_from_slice(b"ping");
        Frame::with(PSH, 1, dest)
            .write(&mut cw, &mut buf)
            .await
            .unwrap();
        // Client half-closes stream 1 before reading origin's reply
        Frame::empty(FIN, 1).write(&mut cw, &mut buf).await.unwrap();

        let synack = Frame::read(&mut cr).await.unwrap().unwrap();
        assert_eq!((synack.kind, synack.id), (SYNACK, 1));
        let mut ping = Vec::new();
        Frame::empty(PING, 9)
            .write(&mut ping, &mut buf)
            .await
            .unwrap();
        cw.write_all(&ping[..4]).await.unwrap();
        let mut got = Vec::new();
        loop {
            let f = Frame::read(&mut cr).await.unwrap().unwrap();
            assert_eq!(f.id, 1);
            if f.kind == PSH {
                got.extend_from_slice(&f.data);
            } else if f.kind == FIN {
                break;
            } else {
                panic!("unexpected frame kind {}", f.kind);
            }
        }
        assert_eq!(got, b"pong");
        tokio::time::sleep(Duration::from_millis(20)).await;
        cw.write_all(&ping[4..]).await.unwrap();
        let ans = timeout(Duration::from_millis(100), Frame::read(&mut cr)).await;
        assert!(matches!(ans, Ok(Ok(Some(Frame { kind: PONG, .. })))));
        origin_task.await.unwrap();
        sess_task.abort();
    }

    #[tokio::test]
    async fn interleaved_multi_stream_close_preserves_partial_header_and_payload() {
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = origin_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    s.read_to_end(&mut req).await.unwrap();
                    if req == b"fast" {
                        s.write_all(b"fast-ok").await.unwrap();
                    } else {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        s.write_all(&req).await.unwrap();
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let (client_io, server_io) = tokio::io::duplex(32768);
        let (mut cr, mut cw) = tokio::io::split(client_io);
        let rules = Arc::new(vec![Rule::parse("IP-CIDR,127.0.0.1/32,DIRECT").unwrap()]);
        let sess_task = tokio::spawn(session(
            server_io,
            2,
            None,
            "anytls".to_owned(),
            Arc::new(Semaphore::new(8)),
            Arc::new(Config::default()),
            rules,
            crate::users::Account::test(),
        ));

        let mut buf = Vec::new();
        assert_eq!(
            Frame::read(&mut cr).await.unwrap().unwrap().kind,
            SERVER_SETTINGS
        );

        let dest_hdr = |extra: &[u8]| {
            let mut d = vec![1];
            d.extend_from_slice(&[127, 0, 0, 1]);
            d.extend_from_slice(&origin_addr.port().to_be_bytes());
            d.extend_from_slice(extra);
            d
        };

        // Open stream 1 (completes quickly) and stream 2 (partial payload + split header)
        Frame::empty(SYN, 1).write(&mut cw, &mut buf).await.unwrap();
        Frame::with(PSH, 1, dest_hdr(b"fast"))
            .write(&mut cw, &mut buf)
            .await
            .unwrap();
        Frame::empty(FIN, 1).write(&mut cw, &mut buf).await.unwrap();

        Frame::empty(SYN, 2).write(&mut cw, &mut buf).await.unwrap();
        Frame::with(PSH, 2, dest_hdr(b"head-"))
            .write(&mut cw, &mut buf)
            .await
            .unwrap();

        // Drain SYNACKs and start splitting stream 2's next PSH frame mid-header and mid-payload
        let mut psh2 = Vec::new();
        Frame::with(PSH, 2, b"tail-payload".to_vec())
            .write(&mut psh2, &mut buf)
            .await
            .unwrap();
        cw.write_all(&psh2[..3]).await.unwrap();

        // Wait until stream 1 finishes and exits its worker task while header bytes [..3] are buffered
        let mut s1_got = Vec::new();
        let mut s1_done = false;
        let mut seen_synack = 0usize;
        while !s1_done {
            let f = Frame::read(&mut cr).await.unwrap().unwrap();
            match (f.kind, f.id) {
                (SYNACK, 1 | 2) => seen_synack += 1,
                (PSH, 1) => s1_got.extend_from_slice(&f.data),
                (FIN, 1) => s1_done = true,
                other => panic!("unexpected frame during stream 1 close: {:?}", other),
            }
        }
        assert_eq!(seen_synack, 2);
        assert_eq!(s1_got, b"fast-ok");

        // Send rest of header + half of payload, then send a split PING mid-header after closing stream 2
        cw.write_all(&psh2[3..10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        cw.write_all(&psh2[10..]).await.unwrap();
        Frame::empty(FIN, 2).write(&mut cw, &mut buf).await.unwrap();

        let mut ping = Vec::new();
        Frame::empty(PING, 11)
            .write(&mut ping, &mut buf)
            .await
            .unwrap();
        cw.write_all(&ping[..5]).await.unwrap();

        let mut s2_got = Vec::new();
        loop {
            let f = Frame::read(&mut cr).await.unwrap().unwrap();
            assert_eq!(f.id, 2);
            if f.kind == PSH {
                s2_got.extend_from_slice(&f.data);
            } else if f.kind == FIN {
                break;
            } else {
                panic!("unexpected frame on stream 2: {}", f.kind);
            }
        }
        assert_eq!(s2_got, b"head-tail-payload");

        tokio::time::sleep(Duration::from_millis(20)).await;
        cw.write_all(&ping[5..]).await.unwrap();
        let pong = timeout(Duration::from_millis(200), Frame::read(&mut cr))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((pong.kind, pong.id), (PONG, 11));
        origin_task.await.unwrap();
        sess_task.abort();
    }

    #[tokio::test]
    async fn relay_buffer_65536_chunks_within_u16_frame_limit() {
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let total = 131_072usize;
        let expected = vec![0xab; total];
        let payload = expected.clone();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (client_io, server_io) = tokio::io::duplex(262_144);
        let (mut cr, mut cw) = tokio::io::split(client_io);
        let rules = Arc::new(vec![Rule::parse("IP-CIDR,127.0.0.1/32,DIRECT").unwrap()]);
        let conf = Arc::new(Config {
            relay_buffer_bytes: 65536,
            ..Config::default()
        });
        let sess_task = tokio::spawn(session(
            server_io,
            2,
            None,
            "anytls".to_owned(),
            Arc::new(Semaphore::new(8)),
            conf,
            rules,
            crate::users::Account::test(),
        ));

        let mut buf = Vec::new();
        assert_eq!(
            Frame::read(&mut cr).await.unwrap().unwrap().kind,
            SERVER_SETTINGS
        );
        Frame::empty(SYN, 1).write(&mut cw, &mut buf).await.unwrap();
        let mut dest = vec![1];
        dest.extend_from_slice(&[127, 0, 0, 1]);
        dest.extend_from_slice(&origin_addr.port().to_be_bytes());
        Frame::with(PSH, 1, dest)
            .write(&mut cw, &mut buf)
            .await
            .unwrap();
        Frame::empty(FIN, 1).write(&mut cw, &mut buf).await.unwrap();

        let synack = Frame::read(&mut cr).await.unwrap().unwrap();
        assert_eq!((synack.kind, synack.id), (SYNACK, 1));

        let mut got = Vec::with_capacity(total);
        loop {
            let f = Frame::read(&mut cr).await.unwrap().unwrap();
            assert_eq!(f.id, 1);
            if f.kind == PSH {
                assert!(f.data.len() <= u16::MAX as usize);
                got.extend_from_slice(&f.data);
            } else if f.kind == FIN {
                break;
            } else {
                panic!("unexpected frame kind {}", f.kind);
            }
        }
        assert_eq!(got, expected);
        drop(cw);
        drop(cr);
        origin_task.await.unwrap();
        sess_task.await.unwrap().unwrap();
    }
}
