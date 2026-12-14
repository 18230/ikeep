//! Test-only local TLS/QUIC handshake probe. Does not run a proxy.
use quinn::{crypto::rustls::QuicClientConfig, ClientConfig, Endpoint};
use std::{
    fs::File,
    io::{self, BufReader},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio_rustls::rustls;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let addr: SocketAddr = args.next().ok_or("provide a loopback address")?.parse()?;
    if !addr.ip().is_loopback() {
        return Err("loopback only".into());
    }
    let name = args.next().ok_or("provide the certificate host name")?;
    let ca = args.next().ok_or("provide CA PEM")?;
    let tcp_target = args.next();
    let udp_target = args.next();
    let mut trust = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut BufReader::new(File::open(ca)?)) {
        trust.add(cert?)?;
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(trust)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = Endpoint::client("127.0.0.1:0".parse()?)?;
    ep.set_default_client_config(ClientConfig::new(Arc::new(QuicClientConfig::try_from(
        tls,
    )?)));
    let addr_check = ep.connect(addr, &name)?;
    let conn = tokio::time::timeout(Duration::from_secs(6), addr_check).await??;
    println!("QUIC TLS with verified certificate connected");
    if let Ok(proof) = std::env::var("IKEEP_TEST_HY2_PASSWORD") {
        let (mut state, mut client) =
            h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
        let driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| state.poll_close(cx)).await });
        let request = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", proof)
            .header("hysteria-cc-rx", "0")
            .body(())?;
        let mut stream =
            tokio::time::timeout(Duration::from_secs(4), client.send_request(request)).await??;
        stream.finish().await?;
        let response =
            tokio::time::timeout(Duration::from_secs(4), stream.recv_response()).await??;
        if response.status().as_u16() != 233 {
            return Err(io::Error::other(format!("auth status {}", response.status())).into());
        }
        println!("HTTP/3 auth accepted");
        if let Some(target) = tcp_target {
            let target: SocketAddr = target.parse()?;
            if !target.ip().is_loopback() {
                return Err("non-loopback origin refused".into());
            }
            let (mut tx, mut rx) = conn.open_bi().await?;
            let address = target.to_string();
            let mut request = vec![0x44, 1, address.len() as u8];
            request.extend_from_slice(address.as_bytes());
            request.push(0);
            let data = b"ikeep QUIC TCP fixture";
            request.extend_from_slice(data);
            tx.write_all(&request).await?;
            tx.finish()?;
            let response =
                tokio::time::timeout(Duration::from_secs(4), rx.read_to_end(4096)).await??;
            if response != [b"\0\0\0".as_slice(), data].concat() {
                return Err("Hysteria TCP fixture body mismatch".into());
            }
            println!("Hysteria2 TCP round trip verified");
        }
        if let Some(target) = udp_target {
            let target: SocketAddr = target.parse()?;
            if !target.ip().is_loopback() {
                return Err("non-loopback origin refused".into());
            }
            let dst = target.to_string();
            let small = b"ikeep UDP fixture";
            for (message, part, count) in [
                (small.as_slice(), 0, 1),
                (b"tail".as_slice(), 1, 2),
                (b"head".as_slice(), 0, 2),
            ] {
                let mut wire = vec![
                    0,
                    0,
                    0,
                    9,
                    0,
                    if count == 2 { 15 } else { 14 },
                    part,
                    count,
                    dst.len() as u8,
                ];
                wire.extend_from_slice(dst.as_bytes());
                wire.extend_from_slice(message);
                conn.send_datagram(wire.into())?;
                if count == 2 && part == 1 {
                    continue;
                }
                let response =
                    tokio::time::timeout(Duration::from_secs(4), conn.read_datagram()).await??;
                let n = usize::from(response[8]);
                let expect = if count == 2 {
                    b"headtail".as_slice()
                } else {
                    small.as_slice()
                };
                if response[..4] != [0, 0, 0, 9]
                    || response[7] != 1
                    || &response[9..9 + n] != dst.as_bytes()
                    || &response[9 + n..] != expect
                {
                    return Err("Hysteria UDP fixture datagram mismatch".into());
                }
            }
            let mut payload = vec![0x2a; 2048];
            payload[1024..].fill(0x57);
            for part in [1u8, 0] {
                let mut wire = vec![0, 0, 0, 9, 0, 16, part, 2, dst.len() as u8];
                wire.extend_from_slice(dst.as_bytes());
                let from = usize::from(part) * 1024;
                wire.extend_from_slice(&payload[from..from + 1024]);
                conn.send_datagram(wire.into())?;
            }
            let mut chunks = Vec::new();
            let mut packet_id = None;
            loop {
                let reply =
                    tokio::time::timeout(Duration::from_secs(4), conn.read_datagram()).await??;
                let n = usize::from(reply[8]);
                let part = usize::from(reply[6]);
                let count = usize::from(reply[7]);
                if count == 0
                    || count > 64
                    || part >= count
                    || reply[..4] != [0, 0, 0, 9]
                    || &reply[9..9 + n] != dst.as_bytes()
                {
                    return Err("Hysteria large UDP response malformed".into());
                }
                if chunks.is_empty() {
                    chunks.resize(count, None);
                    packet_id = Some([reply[4], reply[5]]);
                }
                if count != chunks.len() || packet_id != Some([reply[4], reply[5]]) {
                    return Err("Hysteria UDP fragments mismatched".into());
                }
                chunks[part] = Some(reply[9 + n..].to_vec());
                if chunks.iter().all(Option::is_some) {
                    break;
                }
            }
            let joined: Vec<u8> = chunks.into_iter().flatten().flatten().collect();
            if joined != payload {
                return Err("Hysteria large UDP body incorrect".into());
            }
            println!("Hysteria2 UDP, 2 KiB and out-of-order fragments verified");
        }
        driver.abort();
    }
    conn.close(0u32.into(), b"local probe ended");
    Ok(())
}
