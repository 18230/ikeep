use crate::{
    config::{Config, NetKind, RouteContext, Rule},
    inbound::{read_target, valid_host, Target},
    outbound::permitted_for,
};
use bytes::{Buf, BufMut, BytesMut};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    time::{sleep_until, timeout, Instant},
};

// Cap a session to two ephemeral sockets (one per address family), a bounded
// recent-destination table and one partial TLS frame plus one buffered read.
const MAX_DATAGRAM: usize = 65507;
const MAX_ROUTES: usize = 64;
const READ_CHUNK: usize = 4096;

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Trojan UDP frame")
}

#[derive(Default)]
enum Format {
    #[default]
    Trojan,
    Uot(Option<Target>),
}

fn decode(wire: &mut BytesMut, format: &Format) -> io::Result<Option<(Target, BytesMut)>> {
    if let Format::Uot(Some(target)) = format {
        if wire.len() < 2 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        if len > MAX_DATAGRAM {
            return Err(malformed());
        }
        if wire.len() < 2 + len {
            return Ok(None);
        }
        wire.advance(2);
        return Ok(Some((target.clone(), wire.split_to(len))));
    }
    let Some(&raw_kind) = wire.first() else {
        return Ok(None);
    };
    let trojan = matches!(format, Format::Trojan);
    let kind = if trojan {
        raw_kind
    } else {
        match raw_kind {
            0 => 1,
            1 => 4,
            2 => 3,
            _ => return Err(malformed()),
        }
    };
    let addr_end = match kind {
        1 => 5,
        4 => 17,
        3 => match wire.get(1) {
            None => return Ok(None),
            Some(0) => return Err(malformed()),
            Some(n) => 2 + usize::from(*n),
        },
        _ => return Err(malformed()),
    };
    let hdr = addr_end + if trojan { 6 } else { 4 };
    if wire.len() < hdr {
        return Ok(None);
    }
    let port = u16::from_be_bytes([wire[addr_end], wire[addr_end + 1]]);
    let len = u16::from_be_bytes([wire[addr_end + 2], wire[addr_end + 3]]) as usize;
    if port == 0 || len > MAX_DATAGRAM || (trojan && &wire[hdr - 2..hdr] != b"\r\n") {
        return Err(malformed());
    }
    if wire.len() < hdr + len {
        return Ok(None);
    }
    let host = match kind {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(&wire[1..5]).map_err(|_| malformed())?).to_string(),
        4 => {
            Ipv6Addr::from(<[u8; 16]>::try_from(&wire[1..17]).map_err(|_| malformed())?).to_string()
        }
        _ => {
            let name = std::str::from_utf8(&wire[2..addr_end]).map_err(|_| malformed())?;
            if !valid_host(name) {
                return Err(malformed());
            }
            name.to_owned()
        }
    };
    wire.advance(hdr);
    Ok(Some((Target { host, port }, wire.split_to(len))))
}

fn encode(output: &mut Vec<u8>, source: SocketAddr, payload: &[u8], format: &Format) {
    output.clear();
    let trojan = matches!(format, Format::Trojan);
    if !matches!(format, Format::Uot(Some(_))) {
        match source.ip() {
            IpAddr::V4(ip) => {
                output.put_u8(if trojan { 1 } else { 0 });
                output.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                output.put_u8(if trojan { 4 } else { 1 });
                output.extend_from_slice(&ip.octets());
            }
        }
        output.put_u16(source.port());
    }
    output.put_u16(payload.len() as u16);
    if trojan {
        output.extend_from_slice(b"\r\n");
    }
    output.extend_from_slice(payload);
}

struct PeerTable {
    recent: HashMap<SocketAddr, Instant>,
}
impl PeerTable {
    fn new() -> Self {
        Self {
            recent: HashMap::new(),
        }
    }
    fn room_for(&mut self, peer: SocketAddr) -> bool {
        if self.recent.len() < MAX_ROUTES || self.recent.contains_key(&peer) {
            return true;
        }
        let now = Instant::now();
        self.recent.retain(|_, until| *until > now);
        self.recent.len() < MAX_ROUTES
    }
    fn add(&mut self, peer: SocketAddr, ttl: Duration) {
        self.recent.insert(peer, Instant::now() + ttl);
    }
    fn accepts(&self, peer: SocketAddr) -> bool {
        self.recent
            .get(&peer)
            .is_some_and(|until| *until > Instant::now())
    }
}

async fn readable(slot: &Option<UdpSocket>) -> io::Result<&UdpSocket> {
    if let Some(sock) = slot {
        sock.readable().await?;
        Ok(sock)
    } else {
        std::future::pending().await
    }
}
async fn send(
    slot: &mut Option<UdpSocket>,
    destination: SocketAddr,
    payload: &[u8],
    deadline: Duration,
) -> io::Result<()> {
    if slot.is_none() {
        let bind = if destination.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        *slot = Some(crate::outbound::prepare_udp(UdpSocket::bind(bind).await?)?);
    }
    let sock = slot
        .as_ref()
        .ok_or_else(|| io::Error::other("UDP bind failed"))?;
    let sent = timeout(deadline, sock.send_to(payload, destination)).await??;
    if sent != payload.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

pub async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    tls: S,
    conf: &Config,
    rules: &[Rule],
    account: &crate::users::Account,
    inbound: Option<&str>,
) -> io::Result<()> {
    relay_format(tls, conf, rules, account, inbound, Format::Trojan).await
}

pub async fn relay_uot<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    conf: &Config,
    rules: &[Rule],
    account: &crate::users::Account,
    inbound: Option<&str>,
) -> io::Result<()> {
    let connected = timeout(Duration::from_secs(conf.handshake_timeout_seconds), async {
        let connect = match stream.read_u8().await? {
            0 => false,
            1 => true,
            _ => return Err(malformed()),
        };
        let atyp = stream.read_u8().await?;
        let dst = read_target(&mut stream, atyp, !connect).await?;
        Ok::<_, io::Error>(connect.then_some(dst))
    })
    .await??;
    relay_format(
        stream,
        conf,
        rules,
        account,
        inbound,
        Format::Uot(connected),
    )
    .await
}

async fn relay_format<S: AsyncRead + AsyncWrite + Unpin>(
    mut tls: S,
    conf: &Config,
    rules: &[Rule],
    account: &crate::users::Account,
    inbound: Option<&str>,
    format: Format,
) -> io::Result<()> {
    let idle = Duration::from_secs(conf.idle_timeout_seconds);
    let dial = Duration::from_secs(conf.connect_timeout_seconds).min(idle);
    let stats = match format {
        Format::Trojan => &crate::stats::TROJAN,
        Format::Uot(_) => &crate::stats::ANY,
    };
    let reply_window = idle.min(Duration::from_secs(60));
    let mut deadline = Instant::now() + idle;
    let mut peers = PeerTable::new();
    let mut v4 = None;
    let mut v6 = None;
    let mut response = Vec::new();
    let mut encoded = Vec::new();
    let mut chunk = [0; READ_CHUNK];
    let mut input = BytesMut::with_capacity(READ_CHUNK);

    loop {
        if Instant::now() >= deadline {
            return Err(crate::stats::idle_expiry());
        }
        // Pull complete frames before waiting, preserving partial frames across I/O readiness.
        while let Some((target, packet)) = decode(&mut input, &format)? {
            if Instant::now() >= deadline {
                return Err(crate::stats::idle_expiry());
            }
            let sniffed = if conf.sniff {
                crate::sniff::sniff_udp(target.port, &packet)
            } else {
                crate::sniff::Sniffed::default()
            };
            let ctx = RouteContext {
                port: target.port,
                network: Some(NetKind::Udp),
                inbound,
                user: Some(account.name()),
                protocol: sniffed.protocol,
            };
            let Ok(Ok(destinations)) =
                timeout(dial, permitted_for(&target, conf, rules, &ctx)).await
            else {
                crate::stats::inc(&stats.route);
                continue;
            };
            let mut sent = false;
            for addr in destinations {
                // Canonicalize IPv4-mapped IPv6 for the socket family/source check. Keep scoped IPv6.
                let addr = if let SocketAddr::V6(v6) = addr {
                    v6.ip()
                        .to_ipv4_mapped()
                        .map_or(addr, |v4| SocketAddr::from((v4, v6.port())))
                } else {
                    addr
                };
                if !peers.room_for(addr) {
                    continue;
                }
                let slot = if addr.is_ipv4() { &mut v4 } else { &mut v6 };
                if send(slot, addr, &packet, dial).await.is_ok() {
                    account.upload(packet.len());
                    // A single buffer serves both socket families. +1 detects truncation.
                    if response.is_empty() {
                        response.resize(MAX_DATAGRAM + 1, 0);
                    }
                    sent = true;
                    peers.add(addr, reply_window);
                    deadline = Instant::now() + idle;
                    break;
                } else if slot.is_some() && response.is_empty() {
                    // Do not poll before the receive buffer is available.
                    *slot = None;
                }
            }
            if !sent {
                crate::stats::inc(&stats.send);
            }
        }
        let socket = tokio::select! {
            got = tls.read(&mut chunk) => {
                let n = got.map_err(crate::endings::client)?;
                if n == 0 {
                    return if input.is_empty() { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
                }
                input.extend_from_slice(&chunk[..n]);
                continue;
            }
            socket = readable(&v4) => socket.map_err(crate::endings::upstream)?,
            socket = readable(&v6) => socket.map_err(crate::endings::upstream)?,
            _ = sleep_until(deadline) => return Err(crate::stats::idle_expiry()),
        };
        let (n, src) = match socket.try_recv_from(&mut response) {
            Ok(packet) => packet,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(crate::endings::upstream(e)),
        };
        if n <= MAX_DATAGRAM && peers.accepts(src) {
            account.download(n);
            encode(&mut encoded, src, &response[..n], &format);
            timeout(idle, tls.write_all(&encoded))
                .await?
                .map_err(crate::endings::client)?;
            timeout(idle, tls.flush())
                .await?
                .map_err(crate::endings::client)?;
            deadline = Instant::now() + idle;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_and_coalesced_frames() {
        let addr: SocketAddr = "[::1]:12345".parse().unwrap();
        let mut bytes = Vec::new();
        encode(&mut bytes, addr, b"hi", &Format::Trojan);
        let mut wire = BytesMut::new();
        for byte in &bytes[..bytes.len() - 1] {
            wire.put_u8(*byte);
            assert!(decode(&mut wire, &Format::Trojan).unwrap().is_none());
        }
        wire.put_u8(*bytes.last().unwrap());
        wire.extend_from_slice(b"\x03\x09localhost\x00\x35\x00\x00\r\n");
        let (target, payload) = decode(&mut wire, &Format::Trojan).unwrap().unwrap();
        assert_eq!(
            (target.host.as_str(), target.port, &payload[..]),
            ("::1", 12345, b"hi".as_slice())
        );
        let (target, payload) = decode(&mut wire, &Format::Trojan).unwrap().unwrap();
        assert_eq!(
            (target.host.as_str(), target.port, payload.len()),
            ("localhost", 53, 0)
        );
        assert!(wire.is_empty());
    }
    #[test]
    fn rejects_bad_delimiters_sizes_and_address_types() {
        for frame in [
            b"\x01\x7f\x00\x00\x01\x00\x35\x00\x00xx".as_slice(),
            b"\x01\x7f\x00\x00\x01\x00\x35\xff\xff\r\n",
            b"\x01\x7f\x00\x00\x01\x00\x00\x00\x00\r\n",
            b"\x07",
            b"\x03\x00",
        ] {
            assert!(decode(&mut BytesMut::from(frame), &Format::Trojan).is_err());
        }
    }
    #[test]
    fn restricts_and_expires_replies() {
        let mut table = PeerTable::new();
        for i in 1..=MAX_ROUTES {
            let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, i as u16));
            assert!(table.room_for(peer));
            table.add(peer, Duration::from_secs(1));
            assert!(table.accepts(peer));
        }
        assert!(!table.room_for("127.0.0.1:5555".parse().unwrap()));
        let peer = "127.0.0.1:1".parse().unwrap();
        table.add(peer, Duration::ZERO);
        assert!(!table.accepts(peer));
        assert!(table.room_for("127.0.0.1:5555".parse().unwrap()));
    }
}
