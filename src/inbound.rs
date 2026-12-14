use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

#[derive(Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
}
pub enum Protocol {
    Http,
    Socks,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid proxy request")
}
pub fn valid_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || (!host.is_empty()
            && host.len() <= 253
            && host.strip_suffix('.').unwrap_or(host).split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && s.as_bytes().first() != Some(&b'-')
                    && s.as_bytes().last() != Some(&b'-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}
pub(crate) fn authority(s: &str) -> io::Result<Target> {
    let (host, port) = s.rsplit_once(':').ok_or_else(invalid)?;
    let host = if let Some(s) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        s.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        s
    } else {
        if host.contains(':') {
            return Err(invalid());
        }
        host
    };
    let port: u16 = port.parse().map_err(|_| invalid())?;
    if port == 0 || !valid_host(host) {
        return Err(invalid());
    }
    Ok(Target {
        host: host.to_owned(),
        port,
    })
}
impl Protocol {
    pub async fn reply(&self, stream: &mut TcpStream, result: Outcome) -> io::Result<()> {
        let http = match result {
            Outcome::Ok(_) => "HTTP/1.1 200 Connection Established\r\n\r\n",
            Outcome::Rejected => {
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Outcome::Unavailable => {
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        };
        match self {
            Self::Http => stream.write_all(http.as_bytes()).await,
            Self::Socks => {
                if let Outcome::Ok(addr) = result {
                    let mut reply = [0u8; 22];
                    reply[0] = 5;
                    let len = match addr {
                        SocketAddr::V4(v4) => {
                            reply[3] = 1;
                            reply[4..8].copy_from_slice(&v4.ip().octets());
                            8
                        }
                        SocketAddr::V6(v6) => {
                            reply[3] = 4;
                            reply[4..20].copy_from_slice(&v6.ip().octets());
                            20
                        }
                    };
                    reply[len..len + 2].copy_from_slice(&addr.port().to_be_bytes());
                    return stream.write_all(&reply[..len + 2]).await;
                }
                socks_reply(
                    stream,
                    match result {
                        Outcome::Ok(_) => unreachable!(),
                        Outcome::Rejected => 2,
                        Outcome::Unavailable => 4,
                    },
                )
                .await
            }
        }
    }
}
async fn socks_reply(s: &mut TcpStream, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
#[derive(Debug)]
pub enum Outcome {
    Ok(SocketAddr),
    Rejected,
    Unavailable,
}
pub async fn accept(stream: &mut TcpStream) -> io::Result<(Protocol, Target, Vec<u8>)> {
    let first = stream.read_u8().await?;
    if first == 5 {
        return socks(stream)
            .await
            .map(|t| (Protocol::Socks, t, Vec::new()));
    }
    let mut buf = Vec::with_capacity(1024);
    buf.push(first);
    loop {
        let mut part = [0; 1024];
        let n = stream.read(&mut part).await?;
        if n == 0 {
            return Err(invalid());
        }
        buf.extend_from_slice(&part[..n]);
        if let Some(i) = buf.windows(4).position(|b| b == b"\r\n\r\n") {
            let end = i + 4;
            if end > 8192 {
                return Err(invalid());
            }
            let line_end = buf
                .windows(2)
                .position(|b| b == b"\r\n")
                .ok_or_else(invalid)?;
            let line = std::str::from_utf8(&buf[..line_end]).map_err(|_| invalid())?;
            let mut x = line.split(' ');
            let (m, h, v) = (x.next(), x.next(), x.next());
            if !matches!(v, Some("HTTP/1.0" | "HTTP/1.1")) || x.next().is_some() {
                return Err(invalid());
            }
            if m != Some("CONNECT") {
                stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                return Err(invalid());
            }
            let t = authority(h.ok_or_else(invalid)?)?;
            return Ok((Protocol::Http, t, buf.split_off(end)));
        }
        if buf.len() >= 8192 {
            return Err(invalid());
        }
    }
}
async fn socks(s: &mut TcpStream) -> io::Result<Target> {
    let count = s.read_u8().await? as usize;
    let mut methods = [0u8; 255];
    s.read_exact(&mut methods[..count]).await?;
    if !methods[..count].contains(&0) {
        s.write_all(&[5, 255]).await?;
        return Err(invalid());
    }
    s.write_all(&[5, 0]).await?;
    let mut hdr = [0; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 || hdr[2] != 0 {
        return Err(invalid());
    }
    if hdr[1] != 1 {
        socks_reply(s, 7).await?;
        return Err(invalid());
    }
    if !matches!(hdr[3], 1 | 3 | 4) {
        socks_reply(s, 8).await?;
        return Err(invalid());
    }
    read_target(s, hdr[3], false).await
}
pub async fn read_target<R: AsyncRead + Unpin>(
    s: &mut R,
    atyp: u8,
    allow_zero: bool,
) -> io::Result<Target> {
    let host = match atyp {
        1 => {
            let mut bytes = [0; 4];
            s.read_exact(&mut bytes).await?;
            Ipv4Addr::from(bytes).to_string()
        }
        4 => {
            let mut bytes = [0; 16];
            s.read_exact(&mut bytes).await?;
            Ipv6Addr::from(bytes).to_string()
        }
        3 => {
            let n = s.read_u8().await? as usize;
            let mut b = [0; 255];
            s.read_exact(&mut b[..n]).await?;
            let name = std::str::from_utf8(&b[..n]).map_err(|_| invalid())?;
            if !valid_host(name) {
                return Err(invalid());
            }
            name.into()
        }
        _ => return Err(invalid()),
    };
    let port = s.read_u16().await?;
    if port == 0 && !allow_zero {
        return Err(invalid());
    }
    Ok(Target { host, port })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_parsing() {
        assert_eq!(authority("[::1]:443").unwrap().host, "::1");
        assert_eq!(authority("a.local:80").unwrap().port, 80);
        for s in [
            "[127.0.0.1]:80",
            "::1:80",
            "localhost:0",
            "u@host:80",
            "%20:80",
            "a..b:80",
        ] {
            assert!(authority(s).is_err(), "{s}");
        }
    }
}
