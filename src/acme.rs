//! Built-in RFC 8555 ACME v2 HTTP-01 & DNS-01 automated TLS certificate provisioning & renewal.
use crate::config::{AcmeConfig, AcmeDns01Config};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::{
    digest::{digest, SHA256},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};
use tokio_rustls::rustls::pki_types::ServerName;

pub const DEFAULT_LETSENCRYPT_DIR: &str = "https://acme-v02.api.letsencrypt.org/directory";

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(Deserialize)]
struct OrderResp {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Deserialize)]
struct AuthzIdentifier {
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct AuthzResp {
    status: String,
    #[serde(default)]
    identifier: Option<AuthzIdentifier>,
    #[serde(default)]
    challenges: Vec<Challenge>,
}

#[derive(Deserialize)]
struct Challenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
    #[serde(default)]
    status: String,
}

struct Jwk {
    crv: &'static str,
    kty: &'static str,
    x: String,
    y: String,
}

fn jwk_from_pair(pair: &EcdsaKeyPair) -> io::Result<Jwk> {
    let pub_bytes = pair.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(bad("unexpected P-256 uncompressed public key"));
    }
    Ok(Jwk {
        crv: "P-256",
        kty: "EC",
        x: URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
        y: URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
    })
}

fn jwk_thumbprint(jwk: &Jwk) -> String {
    // RFC 7638 canonical JSON key order: crv, kty, x, y with zero whitespace.
    let canon = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk.crv, jwk.kty, jwk.x, jwk.y
    );
    URL_SAFE_NO_PAD.encode(digest(&SHA256, canon.as_bytes()).as_ref())
}

fn jstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_http_url(url: &str) -> io::Result<(bool, String, u16, String)> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(bad("ACME URL must be http:// or https://"));
    };
    let (auth, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = if let Some(h) = auth.strip_prefix('[') {
        let (ip, tail) = h.split_once(']').ok_or_else(|| bad("bad IPv6 host"))?;
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(if tls { 443 } else { 80 });
        (ip.to_owned(), p)
    } else if let Some((h, p_str)) = auth.split_once(':') {
        let p = p_str.parse::<u16>().map_err(|_| bad("bad port in URL"))?;
        (h.to_owned(), p)
    } else {
        (auth.to_owned(), if tls { 443 } else { 80 })
    };
    Ok((tls, host, port, path))
}

async fn http_call_with_headers(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<HttpResp> {
    let (tls, host, port, path) = parse_http_url(url)?;
    let default_port = if tls { 443 } else { 80 };
    let host_hdr = if port == default_port {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: ikeep/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in extra_headers {
        if !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("content-length")
        {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    let tcp = timeout(
        Duration::from_secs(15),
        TcpStream::connect((host.as_str(), port)),
    )
    .await??;
    let raw = if tls {
        let conn = crate::fallback::tls_connector(false, &[b"http/1.1"])?;
        let sni = ServerName::try_from(host).map_err(|_| bad("invalid TLS SNI host"))?;
        let mut s = timeout(Duration::from_secs(15), conn.connect(sni, tcp)).await??;
        s.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            s.write_all(body).await?;
        }
        s.flush().await?;
        read_http_response(&mut s, method == "HEAD").await?
    } else {
        let mut s = tcp;
        s.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            s.write_all(body).await?;
        }
        s.flush().await?;
        read_http_response(&mut s, method == "HEAD").await?
    };
    Ok(raw)
}

async fn http_call(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> io::Result<HttpResp> {
    match content_type {
        Some(ct) => http_call_with_headers(method, url, &[("Content-Type", ct)], body).await,
        None => http_call_with_headers(method, url, &[], body).await,
    }
}

async fn read_http_response<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    head_only: bool,
) -> io::Result<HttpResp> {
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = timeout(Duration::from_secs(15), s.read(&mut buf)).await??;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if raw.len() > 64 * 1024 {
            return Err(bad("ACME HTTP header too large"));
        }
    };
    let head_str = std::str::from_utf8(&raw[..head_end]).map_err(|_| bad("bad HTTP header"))?;
    let mut lines = head_str.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| bad("malformed HTTP status"))?;
    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kt = k.trim().to_owned();
            let vt = v.trim().to_owned();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse().ok();
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((kt, vt));
        }
    }
    if head_only {
        return Ok(HttpResp {
            status,
            headers,
            body: Vec::new(),
        });
    }
    let mut body = raw.split_off(head_end + 4);
    const MAX_BODY: usize = 2 * 1024 * 1024;
    if let Some(len) = content_len {
        if len > MAX_BODY {
            return Err(bad("ACME body too large"));
        }
        while body.len() < len {
            let n = timeout(Duration::from_secs(15), s.read(&mut buf)).await??;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(len);
        return Ok(HttpResp {
            status,
            headers,
            body,
        });
    }
    while body.len() <= MAX_BODY {
        let n = timeout(Duration::from_secs(15), s.read(&mut buf)).await??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    if chunked {
        let mut out = Vec::with_capacity(body.len());
        let mut cur = body.as_slice();
        while let Some(crlf) = cur.windows(2).position(|w| w == b"\r\n") {
            let line = std::str::from_utf8(&cur[..crlf])
                .ok()
                .and_then(|s| s.split(';').next())
                .unwrap_or("")
                .trim();
            let sz = usize::from_str_radix(line, 16).map_err(|_| bad("bad ACME chunk size"))?;
            cur = &cur[crlf + 2..];
            if sz == 0 || cur.len() < sz + 2 {
                break;
            }
            out.extend_from_slice(&cur[..sz]);
            cur = &cur[sz + 2..];
        }
        body = out;
    }
    Ok(HttpResp {
        status,
        headers,
        body,
    })
}

fn load_or_create_account_key(path: Option<&Path>) -> io::Result<EcdsaKeyPair> {
    let rng = SystemRandom::new();
    if let Some(p) = path {
        if p.exists() {
            let pem = std::fs::read(p)?;
            if let Ok(Some(der)) = rustls_pemfile::private_key(&mut pem.as_slice()) {
                return EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    der.secret_der(),
                    &rng,
                )
                .map_err(|_| bad("invalid ACME ECDSA account private key"));
            }
            return EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pem, &rng)
                .map_err(|_| bad("unrecognized ACME account key file"));
        }
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| bad("ACME keygen failed"))?;
        write_secret_file(p, doc.as_ref())?;
        return EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
            .map_err(|_| bad("ACME key load failed"));
    }
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| bad("ACME ephemeral keygen failed"))?;
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
        .map_err(|_| bad("ACME ephemeral key load failed"))
}

fn write_secret_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
}

struct AcmeSession {
    key: EcdsaKeyPair,
    jwk: Jwk,
    kid: Option<String>,
    nonce: Option<String>,
    new_nonce_url: String,
    rng: SystemRandom,
}

impl AcmeSession {
    async fn ensure_nonce(&mut self) -> io::Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = http_call("HEAD", &self.new_nonce_url, None, &[]).await?;
        resp.header("replay-nonce")
            .map(|s| s.to_owned())
            .ok_or_else(|| bad("ACME directory did not return Replay-Nonce"))
    }

    async fn signed_post(&mut self, url: &str, payload: &str) -> io::Result<HttpResp> {
        for attempt in 0..3 {
            let nonce = self.ensure_nonce().await?;
            let prot_json = if let Some(kid) = &self.kid {
                format!(
                    r#"{{"alg":"ES256","kid":{},"nonce":{},"url":{}}}"#,
                    jstr(kid),
                    jstr(&nonce),
                    jstr(url)
                )
            } else {
                format!(
                    r#"{{"alg":"ES256","jwk":{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}},"nonce":{},"url":{}}}"#,
                    self.jwk.crv,
                    self.jwk.kty,
                    self.jwk.x,
                    self.jwk.y,
                    jstr(&nonce),
                    jstr(url)
                )
            };
            let prot_b64 = URL_SAFE_NO_PAD.encode(prot_json.as_bytes());
            let pay_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
            let signing_input = format!("{prot_b64}.{pay_b64}");
            let sig = self
                .key
                .sign(&self.rng, signing_input.as_bytes())
                .map_err(|_| bad("ACME JWS sign failed"))?;
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
            let body = format!(
                r#"{{"protected":"{prot_b64}","payload":"{pay_b64}","signature":"{sig_b64}"}}"#
            );
            let resp =
                http_call("POST", url, Some("application/jose+json"), body.as_bytes()).await?;
            if let Some(next_nonce) = resp.header("replay-nonce") {
                self.nonce = Some(next_nonce.to_owned());
            }
            if resp.status == 400
                && std::str::from_utf8(&resp.body).is_ok_and(|b| b.contains("badNonce"))
                && attempt < 2
            {
                continue;
            }
            return Ok(resp);
        }
        Err(bad("ACME badNonce retry exhausted"))
    }
}

async fn start_challenge_server(
    listen: SocketAddr,
    tokens: Arc<RwLock<HashMap<String, String>>>,
) -> io::Result<(SocketAddr, oneshot::Sender<()>)> {
    let listener = TcpListener::bind(listen).await?;
    let bound = listener.local_addr()?;
    let (tx, mut rx) = oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut s, _)) = accepted else { break };
                    let tokens = tokens.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let Ok(Ok(n)) = timeout(Duration::from_secs(5), s.read(&mut buf)).await else { return };
                        let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                        let token = path.strip_prefix("/.well-known/acme-challenge/");
                        let val = token.and_then(|t| tokens.read().ok().and_then(|m| m.get(t).cloned()));
                        let resp = match val {
                            Some(v) => format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                v.len(),
                                v
                            ),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });
    Ok((bound, tx))
}

fn resolve_cred(direct: Option<&str>, env_name: Option<&str>, field: &str) -> io::Result<String> {
    match (direct, env_name) {
        (Some(_), Some(_)) => Err(bad(&format!(
            "ACME dns01: choose {field} or {field}-env, not both"
        ))),
        (Some(v), None) => {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                Err(bad(&format!("ACME dns01: empty {field}")))
            } else {
                Ok(trimmed.to_owned())
            }
        }
        (None, Some(env)) => {
            let s = crate::users::secret(env)?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err(bad(&format!("ACME dns01: empty env {env}")))
            } else {
                Ok(trimmed.to_owned())
            }
        }
        (None, None) => Err(bad(&format!("ACME dns01: missing {field} or {field}-env"))),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn rfc3986_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn civil_from_epoch(secs: u64) -> (i64, u32, u32, u64, u64, u64) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, min, sec)
}

fn format_utc_iso(secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil_from_epoch(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn format_utc_date(secs: u64) -> String {
    let (y, m, d, _, _, _) = civil_from_epoch(secs);
    format!("{y:04}-{m:02}-{d:02}")
}

fn candidate_zones(base_domain: &str) -> Vec<String> {
    let labels: Vec<&str> = base_domain.split('.').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    if labels.len() >= 2 {
        for i in 0..=labels.len() - 2 {
            out.push(labels[i..].join("."));
        }
    } else if !base_domain.is_empty() {
        out.push(base_domain.to_owned());
    }
    out
}

fn split_subdomain_fallback(fqdn: &str, base_domain: &str) -> (String, String) {
    let labels: Vec<&str> = base_domain.split('.').filter(|s| !s.is_empty()).collect();
    let zone = if labels.len() >= 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        base_domain.to_owned()
    };
    let sub = fqdn
        .strip_suffix(&format!(".{zone}"))
        .unwrap_or("_acme-challenge")
        .to_owned();
    (zone, sub)
}

fn alidns_sign(secret: &str, params: &[(&str, String)]) -> String {
    let mut pairs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
    pairs.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let canonical: String = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", rfc3986_encode(k), rfc3986_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let to_sign = format!("POST&%2F&{}", rfc3986_encode(&canonical));
    let key_bytes = format!("{secret}&");
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key_bytes.as_bytes());
    let sig = hmac::sign(&key, to_sign.as_bytes());
    use base64::engine::general_purpose::STANDARD;
    STANDARD.encode(sig.as_ref())
}

fn dnspod_tc3_auth(
    secret_id: &str,
    secret_key: &str,
    host: &str,
    timestamp: u64,
    payload: &str,
) -> (String, String) {
    let date = format_utc_date(timestamp);
    let payload_hash = hex_lower(digest(&SHA256, payload.as_bytes()).as_ref());
    let canonical = format!(
        "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\n\ncontent-type;host\n{payload_hash}"
    );
    let scope = format!("{date}/dnspod/tc3_request");
    let canon_hash = hex_lower(digest(&SHA256, canonical.as_bytes()).as_ref());
    let string_to_sign = format!("TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{canon_hash}");

    let k_date = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, format!("TC3{secret_key}").as_bytes()),
        date.as_bytes(),
    );
    let k_service = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_date.as_ref()),
        b"dnspod",
    );
    let k_signing = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_service.as_ref()),
        b"tc3_request",
    );
    let sig = hex_lower(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, k_signing.as_ref()),
            string_to_sign.as_bytes(),
        )
        .as_ref(),
    );
    let auth = format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders=content-type;host, Signature={sig}"
    );
    (auth, timestamp.to_string())
}

enum Dns01Kind {
    Cloudflare {
        token: String,
        zone_id: Option<String>,
        base_url: String,
    },
    AliDns {
        key_id: String,
        key_secret: String,
        endpoint: String,
    },
    Dnspod {
        secret_id: String,
        secret_key: String,
        endpoint: String,
    },
    Webhook {
        endpoint: String,
        cleanup_endpoint: String,
        auth_header: Option<String>,
    },
}

struct Dns01Client {
    kind: Dns01Kind,
    propagation: Duration,
}

struct Dns01Record {
    fqdn: String,
    base_domain: String,
    value: String,
    zone_or_domain: String,
    record_id: String,
}

pub fn validate_dns01_config(cfg: &AcmeDns01Config) -> io::Result<()> {
    let _ = Dns01Client::from_config(cfg)?;
    Ok(())
}

impl Dns01Client {
    fn from_config(cfg: &AcmeDns01Config) -> io::Result<Self> {
        let secs = cfg.propagation_seconds.unwrap_or(15).min(300);
        let propagation = Duration::from_secs(secs);
        let kind = match cfg.provider.trim().to_ascii_lowercase().as_str() {
            "cloudflare" | "cf" => {
                let token = resolve_cred(
                    cfg.api_token.as_deref(),
                    cfg.api_token_env.as_deref(),
                    "api-token",
                )?;
                let base_url = cfg
                    .endpoint
                    .as_deref()
                    .unwrap_or("https://api.cloudflare.com/client/v4")
                    .trim_end_matches('/')
                    .to_owned();
                let _ = parse_http_url(&base_url)?;
                Dns01Kind::Cloudflare {
                    token,
                    zone_id: cfg.zone_id.clone(),
                    base_url,
                }
            }
            "alidns" | "aliyun" => {
                let key_id = resolve_cred(
                    cfg.access_key_id.as_deref(),
                    cfg.access_key_id_env.as_deref(),
                    "access-key-id",
                )?;
                let key_secret = resolve_cred(
                    cfg.access_key_secret.as_deref(),
                    cfg.access_key_secret_env.as_deref(),
                    "access-key-secret",
                )?;
                let endpoint = cfg
                    .endpoint
                    .as_deref()
                    .unwrap_or("https://alidns.aliyuncs.com")
                    .trim_end_matches('/')
                    .to_owned();
                let _ = parse_http_url(&endpoint)?;
                Dns01Kind::AliDns {
                    key_id,
                    key_secret,
                    endpoint,
                }
            }
            "dnspod" | "tencent" => {
                let sid = resolve_cred(
                    cfg.secret_id.as_deref().or(cfg.access_key_id.as_deref()),
                    cfg.secret_id_env
                        .as_deref()
                        .or(cfg.access_key_id_env.as_deref()),
                    "secret-id",
                )?;
                let skey = resolve_cred(
                    cfg.secret_key
                        .as_deref()
                        .or(cfg.access_key_secret.as_deref()),
                    cfg.secret_key_env
                        .as_deref()
                        .or(cfg.access_key_secret_env.as_deref()),
                    "secret-key",
                )?;
                let endpoint = cfg
                    .endpoint
                    .as_deref()
                    .unwrap_or("https://dnspod.tencentcloudapi.com")
                    .trim_end_matches('/')
                    .to_owned();
                let _ = parse_http_url(&endpoint)?;
                Dns01Kind::Dnspod {
                    secret_id: sid,
                    secret_key: skey,
                    endpoint,
                }
            }
            "webhook" => {
                let endpoint = cfg
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| bad("ACME dns01 webhook requires endpoint"))?
                    .to_owned();
                let _ = parse_http_url(&endpoint)?;
                let cleanup_endpoint = cfg
                    .cleanup_endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&endpoint)
                    .to_owned();
                let _ = parse_http_url(&cleanup_endpoint)?;
                let auth_header = match (&cfg.auth_header, &cfg.auth_header_env) {
                    (Some(_), Some(_)) => {
                        return Err(bad(
                            "ACME dns01 webhook: choose auth-header or auth-header-env",
                        ))
                    }
                    (Some(v), None) => Some(v.clone()),
                    (None, Some(env)) => Some(crate::users::secret(env)?.trim().to_owned()),
                    (None, None) => None,
                };
                Dns01Kind::Webhook {
                    endpoint,
                    cleanup_endpoint,
                    auth_header,
                }
            }
            other => {
                return Err(bad(&format!(
                    "unsupported ACME dns01 provider '{other}' (expected cloudflare, alidns, dnspod, or webhook)"
                )))
            }
        };
        Ok(Self { kind, propagation })
    }

    async fn alidns_request(
        endpoint: &str,
        key_id: &str,
        key_secret: &str,
        action: &str,
        extra: &[(&str, &str)],
    ) -> io::Result<HttpResp> {
        let mut nonce_bytes = [0u8; 8];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| bad("AliDNS nonce RNG failed"))?;
        let nonce = hex_lower(&nonce_bytes);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ts = format_utc_iso(now_secs);
        let mut params = vec![
            ("AccessKeyId", key_id.to_owned()),
            ("Action", action.to_owned()),
            ("Format", "JSON".to_owned()),
            ("SignatureMethod", "HMAC-SHA1".to_owned()),
            ("SignatureNonce", nonce),
            ("SignatureVersion", "1.0".to_owned()),
            ("Timestamp", ts),
            ("Version", "2015-01-09".to_owned()),
        ];
        for (k, v) in extra {
            params.push((*k, (*v).to_owned()));
        }
        let sig = alidns_sign(key_secret, &params);
        params.push(("Signature", sig));
        let form: String = params
            .iter()
            .map(|(k, v)| format!("{}={}", rfc3986_encode(k), rfc3986_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let url = format!("{endpoint}/");
        http_call_with_headers(
            "POST",
            &url,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
        )
        .await
    }

    async fn dnspod_request(
        endpoint: &str,
        secret_id: &str,
        secret_key: &str,
        action: &str,
        payload: &str,
    ) -> io::Result<HttpResp> {
        let (tls, host, port, _) = parse_http_url(endpoint)?;
        let default_port = if tls { 443 } else { 80 };
        let host_hdr = if port == default_port {
            host.clone()
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (auth, ts) = dnspod_tc3_auth(secret_id, secret_key, &host_hdr, now_secs, payload);
        let url = format!("{endpoint}/");
        http_call_with_headers(
            "POST",
            &url,
            &[
                ("Content-Type", "application/json; charset=utf-8"),
                ("Authorization", &auth),
                ("X-TC-Action", action),
                ("X-TC-Version", "2021-03-23"),
                ("X-TC-Timestamp", &ts),
            ],
            payload.as_bytes(),
        )
        .await
    }

    async fn present_txt(
        &self,
        fqdn: &str,
        base_domain: &str,
        value: &str,
    ) -> io::Result<Dns01Record> {
        match &self.kind {
            Dns01Kind::Cloudflare {
                token,
                zone_id,
                base_url,
            } => {
                #[derive(Deserialize)]
                struct ZoneItem {
                    id: String,
                }
                #[derive(Deserialize)]
                struct ZonesResp {
                    #[serde(default)]
                    success: bool,
                    #[serde(default)]
                    result: Vec<ZoneItem>,
                }
                #[derive(Deserialize)]
                struct RecId {
                    id: String,
                }
                #[derive(Deserialize)]
                struct CreateResp {
                    #[serde(default)]
                    success: bool,
                    result: Option<RecId>,
                }
                let auth = format!("Bearer {token}");
                let resolved_zone = if let Some(z) = zone_id {
                    z.clone()
                } else {
                    let mut found = None;
                    for cand in candidate_zones(base_domain) {
                        let url = format!("{base_url}/zones?name={cand}&status=active");
                        let resp =
                            http_call_with_headers("GET", &url, &[("Authorization", &auth)], &[])
                                .await?;
                        if (200..300).contains(&resp.status) {
                            if let Ok(parsed) = serde_yaml_ng::from_slice::<ZonesResp>(&resp.body) {
                                if parsed.success {
                                    if let Some(first) = parsed.result.first() {
                                        found = Some(first.id.clone());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    found.ok_or_else(|| {
                        bad(&format!(
                            "Cloudflare DNS-01: unable to locate active zone for {base_domain}"
                        ))
                    })?
                };
                let url = format!("{base_url}/zones/{resolved_zone}/dns_records");
                let payload = format!(
                    r#"{{"type":"TXT","name":{},"content":{},"ttl":60}}"#,
                    jstr(fqdn),
                    jstr(value)
                );
                let resp = http_call_with_headers(
                    "POST",
                    &url,
                    &[
                        ("Authorization", &auth),
                        ("Content-Type", "application/json"),
                    ],
                    payload.as_bytes(),
                )
                .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!(
                        "Cloudflare create TXT HTTP {}: {}",
                        resp.status,
                        String::from_utf8_lossy(&resp.body)
                    )));
                }
                let parsed: CreateResp = serde_yaml_ng::from_slice(&resp.body)
                    .map_err(|e| bad(&format!("Cloudflare create TXT parse error: {e}")))?;
                let rec_id = parsed
                    .result
                    .filter(|_| parsed.success)
                    .map(|r| r.id)
                    .ok_or_else(|| bad("Cloudflare create TXT returned unsuccessful status"))?;
                Ok(Dns01Record {
                    fqdn: fqdn.to_owned(),
                    base_domain: base_domain.to_owned(),
                    value: value.to_owned(),
                    zone_or_domain: resolved_zone,
                    record_id: rec_id,
                })
            }
            Dns01Kind::AliDns {
                key_id,
                key_secret,
                endpoint,
            } => {
                #[derive(Deserialize)]
                struct MainDomResp {
                    #[serde(rename = "DomainName")]
                    domain_name: Option<String>,
                    #[serde(rename = "RR")]
                    rr: Option<String>,
                }
                #[derive(Deserialize)]
                struct AddResp {
                    #[serde(rename = "RecordId")]
                    record_id: Option<String>,
                }
                let main_resp = Self::alidns_request(
                    endpoint,
                    key_id,
                    key_secret,
                    "GetMainDomainName",
                    &[("InputString", fqdn)],
                )
                .await?;
                let (domain_name, rr) = if (200..300).contains(&main_resp.status) {
                    if let Ok(parsed) = serde_yaml_ng::from_slice::<MainDomResp>(&main_resp.body) {
                        if let (Some(d), Some(r)) = (parsed.domain_name, parsed.rr) {
                            (d, r)
                        } else {
                            split_subdomain_fallback(fqdn, base_domain)
                        }
                    } else {
                        split_subdomain_fallback(fqdn, base_domain)
                    }
                } else {
                    split_subdomain_fallback(fqdn, base_domain)
                };
                let add_resp = Self::alidns_request(
                    endpoint,
                    key_id,
                    key_secret,
                    "AddDomainRecord",
                    &[
                        ("DomainName", &domain_name),
                        ("RR", &rr),
                        ("Type", "TXT"),
                        ("Value", value),
                        ("TTL", "600"),
                    ],
                )
                .await?;
                if !(200..300).contains(&add_resp.status) {
                    return Err(bad(&format!(
                        "AliDNS AddDomainRecord HTTP {}: {}",
                        add_resp.status,
                        String::from_utf8_lossy(&add_resp.body)
                    )));
                }
                let parsed: AddResp = serde_yaml_ng::from_slice(&add_resp.body)
                    .map_err(|e| bad(&format!("AliDNS AddDomainRecord parse error: {e}")))?;
                let rec_id = parsed
                    .record_id
                    .ok_or_else(|| bad("AliDNS AddDomainRecord missing RecordId"))?;
                Ok(Dns01Record {
                    fqdn: fqdn.to_owned(),
                    base_domain: base_domain.to_owned(),
                    value: value.to_owned(),
                    zone_or_domain: domain_name,
                    record_id: rec_id,
                })
            }
            Dns01Kind::Dnspod {
                secret_id,
                secret_key,
                endpoint,
            } => {
                #[derive(Deserialize)]
                struct TcErr {
                    #[serde(rename = "Message")]
                    message: Option<String>,
                }
                #[derive(Deserialize)]
                struct DescInner {
                    #[serde(rename = "Error")]
                    error: Option<TcErr>,
                }
                #[derive(Deserialize)]
                struct DescResp {
                    #[serde(rename = "Response")]
                    response: Option<DescInner>,
                }
                #[derive(Deserialize)]
                struct CreateInner {
                    #[serde(rename = "RecordId")]
                    record_id: Option<u64>,
                    #[serde(rename = "Error")]
                    error: Option<TcErr>,
                }
                #[derive(Deserialize)]
                struct CreateResp {
                    #[serde(rename = "Response")]
                    response: Option<CreateInner>,
                }
                let mut chosen = None;
                for cand in candidate_zones(base_domain) {
                    let body = format!(r#"{{"Domain":{}}}"#, jstr(&cand));
                    let resp = Self::dnspod_request(
                        endpoint,
                        secret_id,
                        secret_key,
                        "DescribeDomain",
                        &body,
                    )
                    .await?;
                    if (200..300).contains(&resp.status) {
                        if let Ok(parsed) = serde_yaml_ng::from_slice::<DescResp>(&resp.body) {
                            if parsed.response.is_some_and(|r| r.error.is_none()) {
                                let sub = fqdn
                                    .strip_suffix(&format!(".{cand}"))
                                    .unwrap_or("_acme-challenge")
                                    .to_owned();
                                chosen = Some((cand, sub));
                                break;
                            }
                        }
                    }
                }
                let (domain_name, sub_domain) =
                    chosen.unwrap_or_else(|| split_subdomain_fallback(fqdn, base_domain));
                let payload = format!(
                    r#"{{"Domain":{},"SubDomain":{},"RecordType":"TXT","RecordLine":"默认","Value":{},"TTL":600}}"#,
                    jstr(&domain_name),
                    jstr(&sub_domain),
                    jstr(value)
                );
                let resp =
                    Self::dnspod_request(endpoint, secret_id, secret_key, "CreateRecord", &payload)
                        .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!(
                        "DNSPod CreateRecord HTTP {}: {}",
                        resp.status,
                        String::from_utf8_lossy(&resp.body)
                    )));
                }
                let parsed: CreateResp = serde_yaml_ng::from_slice(&resp.body)
                    .map_err(|e| bad(&format!("DNSPod CreateRecord parse error: {e}")))?;
                let inner = parsed
                    .response
                    .ok_or_else(|| bad("DNSPod CreateRecord missing Response"))?;
                if let Some(err) = inner.error {
                    return Err(bad(&format!(
                        "DNSPod CreateRecord error: {}",
                        err.message.as_deref().unwrap_or("unknown")
                    )));
                }
                let rec_id = inner
                    .record_id
                    .ok_or_else(|| bad("DNSPod CreateRecord missing RecordId"))?;
                Ok(Dns01Record {
                    fqdn: fqdn.to_owned(),
                    base_domain: base_domain.to_owned(),
                    value: value.to_owned(),
                    zone_or_domain: domain_name,
                    record_id: rec_id.to_string(),
                })
            }
            Dns01Kind::Webhook {
                endpoint,
                auth_header,
                ..
            } => {
                #[derive(Deserialize)]
                struct HookResp {
                    #[serde(default)]
                    id: Option<String>,
                }
                let payload = format!(
                    r#"{{"action":"present","fqdn":{},"domain":{},"value":{}}}"#,
                    jstr(fqdn),
                    jstr(base_domain),
                    jstr(value)
                );
                let mut hdrs = vec![("Content-Type", "application/json")];
                if let Some(a) = auth_header {
                    hdrs.push(("Authorization", a.as_str()));
                }
                let resp =
                    http_call_with_headers("POST", endpoint, &hdrs, payload.as_bytes()).await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!("DNS-01 webhook present HTTP {}", resp.status)));
                }
                let rec_id = serde_yaml_ng::from_slice::<HookResp>(&resp.body)
                    .ok()
                    .and_then(|r| r.id)
                    .unwrap_or_default();
                Ok(Dns01Record {
                    fqdn: fqdn.to_owned(),
                    base_domain: base_domain.to_owned(),
                    value: value.to_owned(),
                    zone_or_domain: String::new(),
                    record_id: rec_id,
                })
            }
        }
    }

    async fn cleanup_txt(&self, rec: &Dns01Record) -> io::Result<()> {
        match &self.kind {
            Dns01Kind::Cloudflare {
                token, base_url, ..
            } => {
                let auth = format!("Bearer {token}");
                let url = format!(
                    "{base_url}/zones/{}/dns_records/{}",
                    rec.zone_or_domain, rec.record_id
                );
                let resp = http_call_with_headers("DELETE", &url, &[("Authorization", &auth)], &[])
                    .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!("Cloudflare delete TXT HTTP {}", resp.status)));
                }
                Ok(())
            }
            Dns01Kind::AliDns {
                key_id,
                key_secret,
                endpoint,
            } => {
                let resp = Self::alidns_request(
                    endpoint,
                    key_id,
                    key_secret,
                    "DeleteDomainRecord",
                    &[("RecordId", &rec.record_id)],
                )
                .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!(
                        "AliDNS DeleteDomainRecord HTTP {}",
                        resp.status
                    )));
                }
                Ok(())
            }
            Dns01Kind::Dnspod {
                secret_id,
                secret_key,
                endpoint,
            } => {
                let id_num: u64 = rec
                    .record_id
                    .parse()
                    .map_err(|_| bad("invalid DNSPod RecordId"))?;
                let payload = format!(
                    r#"{{"Domain":{},"RecordId":{id_num}}}"#,
                    jstr(&rec.zone_or_domain)
                );
                let resp =
                    Self::dnspod_request(endpoint, secret_id, secret_key, "DeleteRecord", &payload)
                        .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!("DNSPod DeleteRecord HTTP {}", resp.status)));
                }
                Ok(())
            }
            Dns01Kind::Webhook {
                cleanup_endpoint,
                auth_header,
                ..
            } => {
                let id_part = if rec.record_id.is_empty() {
                    String::new()
                } else {
                    format!(r#","id":{}"#, jstr(&rec.record_id))
                };
                let payload = format!(
                    r#"{{"action":"cleanup","fqdn":{},"domain":{},"value":{}{id_part}}}"#,
                    jstr(&rec.fqdn),
                    jstr(&rec.base_domain),
                    jstr(&rec.value)
                );
                let mut hdrs = vec![("Content-Type", "application/json")];
                if let Some(a) = auth_header {
                    hdrs.push(("Authorization", a.as_str()));
                }
                let resp =
                    http_call_with_headers("POST", cleanup_endpoint, &hdrs, payload.as_bytes())
                        .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(bad(&format!("DNS-01 webhook cleanup HTTP {}", resp.status)));
                }
                Ok(())
            }
        }
    }
}

/// Issue or renew a certificate via ACME HTTP-01 or DNS-01 and write PEM files atomically.
pub async fn obtain_certificate(cfg: &AcmeConfig) -> io::Result<()> {
    if cfg.domains.is_empty() {
        return Err(bad("ACME requires at least one domain"));
    }
    let dns_client = cfg
        .dns01
        .as_ref()
        .map(Dns01Client::from_config)
        .transpose()?;
    if dns_client.is_some() && (cfg.webroot.is_some() || cfg.http_listen.is_some()) {
        return Err(bad("ACME cannot combine dns01 with webroot or http-listen"));
    }
    let dir_url = cfg.directory.as_deref().unwrap_or(DEFAULT_LETSENCRYPT_DIR);
    let dir_resp = http_call("GET", dir_url, None, &[]).await?;
    if dir_resp.status != 200 {
        return Err(bad(&format!("ACME directory HTTP {}", dir_resp.status)));
    }
    let dir: Directory = serde_yaml_ng::from_slice(&dir_resp.body)
        .map_err(|e| bad(&format!("ACME directory parse error: {e}")))?;

    let key = load_or_create_account_key(cfg.account_key.as_deref())?;
    let jwk = jwk_from_pair(&key)?;
    let thumb = jwk_thumbprint(&jwk);

    let tokens = Arc::new(RwLock::new(HashMap::new()));
    let shutdown_http = if dns_client.is_some() || cfg.webroot.is_some() {
        None
    } else {
        let listen: SocketAddr = cfg
            .http_listen
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 80)));
        let (_bound, tx) = start_challenge_server(listen, tokens.clone()).await?;
        Some(tx)
    };

    let mut written_challenges = Vec::new();
    let res = run_acme_order(
        cfg,
        &dir,
        key,
        jwk,
        &thumb,
        &tokens,
        &mut written_challenges,
        dns_client.as_ref(),
    )
    .await;
    for p in written_challenges {
        let _ = std::fs::remove_file(p);
    }
    if let Some(tx) = shutdown_http {
        let _ = tx.send(());
    }
    res
}

async fn poll_authz_until_valid(
    session: &mut AcmeSession,
    authz_url: &str,
    chall_url: &str,
    kind: &str,
) -> io::Result<()> {
    let c_resp = session.signed_post(chall_url, "{}").await?;
    if !(200..300).contains(&c_resp.status) {
        return Err(bad(&format!(
            "ACME challenge respond HTTP {}",
            c_resp.status
        )));
    }
    for _ in 0..30 {
        let p_resp = session.signed_post(authz_url, "").await?;
        let polled: AuthzResp = serde_yaml_ng::from_slice(&p_resp.body)
            .map_err(|e| bad(&format!("ACME authz poll error: {e}")))?;
        if polled.status == "valid" {
            return Ok(());
        }
        if polled.status == "invalid" {
            return Err(bad(&format!("ACME {kind} challenge validation failed")));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(bad(&format!("ACME {kind} authorization poll timeout")))
}

#[allow(clippy::too_many_arguments)]
async fn run_acme_order(
    cfg: &AcmeConfig,
    dir: &Directory,
    key: EcdsaKeyPair,
    jwk: Jwk,
    thumb: &str,
    tokens: &Arc<RwLock<HashMap<String, String>>>,
    written_challenges: &mut Vec<std::path::PathBuf>,
    dns_client: Option<&Dns01Client>,
) -> io::Result<()> {
    let mut session = AcmeSession {
        key,
        jwk,
        kid: None,
        nonce: None,
        new_nonce_url: dir.new_nonce.clone(),
        rng: SystemRandom::new(),
    };

    // 1. Create or retrieve ACME account (sets `kid`).
    let acct_payload = format!(
        r#"{{"termsOfServiceAgreed":true,"contact":["mailto:{}"]}}"#,
        cfg.email
    );
    let acct_resp = session.signed_post(&dir.new_account, &acct_payload).await?;
    if !(200..300).contains(&acct_resp.status) {
        return Err(bad(&format!(
            "ACME newAccount failed: HTTP {}",
            acct_resp.status
        )));
    }
    let kid = acct_resp
        .header("location")
        .ok_or_else(|| bad("ACME newAccount missing Location header"))?
        .to_owned();
    session.kid = Some(kid);

    // 2. Submit newOrder.
    let ids: String = cfg
        .domains
        .iter()
        .map(|d| format!(r#"{{"type":"dns","value":{}}}"#, jstr(d)))
        .collect::<Vec<_>>()
        .join(",");
    let order_payload = format!(r#"{{"identifiers":[{ids}]}}"#);
    let order_resp = session.signed_post(&dir.new_order, &order_payload).await?;
    if !(200..300).contains(&order_resp.status) {
        return Err(bad(&format!(
            "ACME newOrder failed: HTTP {}",
            order_resp.status
        )));
    }
    let order_url = order_resp
        .header("location")
        .unwrap_or(&dir.new_order)
        .to_owned();
    let order: OrderResp = serde_yaml_ng::from_slice(&order_resp.body)
        .map_err(|e| bad(&format!("ACME order JSON error: {e}")))?;

    // 3. Satisfy HTTP-01 or DNS-01 challenges for each authorization.
    for (idx, authz_url) in order.authorizations.iter().enumerate() {
        let a_resp = session.signed_post(authz_url, "").await?;
        let authz: AuthzResp = serde_yaml_ng::from_slice(&a_resp.body)
            .map_err(|e| bad(&format!("ACME authz JSON error: {e}")))?;
        if authz.status == "valid" {
            continue;
        }
        let want_kind = if dns_client.is_some() {
            "dns-01"
        } else {
            "http-01"
        };
        let chall = authz
            .challenges
            .iter()
            .find(|c| c.kind == want_kind)
            .ok_or_else(|| bad(&format!("ACME authorization lacks {want_kind} challenge")))?;
        if chall.status != "valid" {
            if chall.token.is_empty()
                || !chall
                    .token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(bad("unsafe ACME challenge token"));
            }
            let key_auth = format!("{}.{}", chall.token, thumb);
            if let Some(client) = dns_client {
                let raw_domain = authz
                    .identifier
                    .as_ref()
                    .map(|id| id.value.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| cfg.domains.get(idx).map(String::as_str))
                    .or_else(|| cfg.domains.first().map(String::as_str))
                    .ok_or_else(|| bad("ACME authorization missing identifier"))?;
                let trimmed = raw_domain.trim().trim_end_matches('.');
                let base_domain = trimmed.strip_prefix("*.").unwrap_or(trimmed);
                let fqdn = format!("_acme-challenge.{base_domain}");
                let txt_value =
                    URL_SAFE_NO_PAD.encode(digest(&SHA256, key_auth.as_bytes()).as_ref());
                let rec = client.present_txt(&fqdn, base_domain, &txt_value).await?;
                let verify_res: io::Result<()> = async {
                    if !client.propagation.is_zero() {
                        tokio::time::sleep(client.propagation).await;
                    }
                    poll_authz_until_valid(&mut session, authz_url, &chall.url, "DNS-01").await
                }
                .await;
                let cleanup_res = client.cleanup_txt(&rec).await;
                verify_res?;
                cleanup_res?;
                continue;
            }
            if let Some(root) = &cfg.webroot {
                let chall_dir = root.join(".well-known").join("acme-challenge");
                std::fs::create_dir_all(&chall_dir)?;
                let file_path = chall_dir.join(&chall.token);
                std::fs::write(&file_path, key_auth.as_bytes())?;
                written_challenges.push(file_path);
            } else if let Ok(mut guard) = tokens.write() {
                guard.insert(chall.token.clone(), key_auth);
            }
            poll_authz_until_valid(&mut session, authz_url, &chall.url, "HTTP-01").await?;
        }
    }

    // 4. Generate leaf keypair + CSR and finalize order.
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| bad("leaf keypair generation failed"))?;
    let params =
        CertificateParams::new(cfg.domains.clone()).map_err(|_| bad("invalid ACME SAN list"))?;
    let csr = params
        .serialize_request(&leaf_kp)
        .map_err(|_| bad("CSR generation failed"))?;
    let csr_b64 = URL_SAFE_NO_PAD.encode(csr.der());
    let fin_resp = session
        .signed_post(&order.finalize, &format!(r#"{{"csr":"{csr_b64}"}}"#))
        .await?;
    if !(200..300).contains(&fin_resp.status) {
        return Err(bad(&format!(
            "ACME finalize failed: HTTP {}",
            fin_resp.status
        )));
    }
    let mut fin_order: OrderResp = serde_yaml_ng::from_slice(&fin_resp.body)
        .map_err(|e| bad(&format!("ACME finalize order parse error: {e}")))?;
    if fin_order.status != "valid" || fin_order.certificate.is_none() {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let p = session.signed_post(&order_url, "").await?;
            fin_order = serde_yaml_ng::from_slice(&p.body)
                .map_err(|e| bad(&format!("ACME order poll parse error: {e}")))?;
            if fin_order.status == "valid" && fin_order.certificate.is_some() {
                break;
            }
            if fin_order.status == "invalid" {
                return Err(bad("ACME order became invalid"));
            }
        }
    }
    let cert_url = fin_order
        .certificate
        .ok_or_else(|| bad("ACME order completed without certificate URL"))?;
    let cert_resp = session.signed_post(&cert_url, "").await?;
    if !(200..300).contains(&cert_resp.status) || cert_resp.body.is_empty() {
        return Err(bad("ACME certificate download failed"));
    }

    if let Some(parent) = cfg.certificate.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_cert = cfg.certificate.with_extension("tmp");
    std::fs::write(&tmp_cert, &cert_resp.body)?;
    std::fs::rename(&tmp_cert, &cfg.certificate)?;
    write_secret_file(
        &cfg.private_key,
        encode_pem("PRIVATE KEY", &leaf_kp.serialize_der()).as_bytes(),
    )?;
    Ok(())
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Inspect certificate PEM file `notAfter` field to determine whether provisioning or renewal is needed.
pub fn cert_needs_renewal(cert_path: &Path, renew_before_days: u64) -> bool {
    let Ok(bytes) = std::fs::read(cert_path) else {
        return true;
    };
    let mut slice = bytes.as_slice();
    let Some(Ok(cert)) = rustls_pemfile::certs(&mut slice).next() else {
        return true;
    };
    let Some(exp_epoch) = parse_x509_not_after_epoch(cert.as_ref()) else {
        return true;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now + renew_before_days * 86400 >= exp_epoch
}

fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    if *pos >= buf.len() {
        return None;
    }
    let tag = buf[*pos];
    *pos += 1;
    if *pos >= buf.len() {
        return None;
    }
    let b = buf[*pos];
    *pos += 1;
    let len = if (b & 0x80) == 0 {
        b as usize
    } else {
        let count = (b & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..count {
            l = (l << 8) | (buf[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > buf.len() {
        return None;
    }
    let val = &buf[*pos..*pos + len];
    *pos += len;
    Some((tag, val))
}

fn parse_x509_not_after_epoch(der: &[u8]) -> Option<u64> {
    let mut p = 0;
    let (t_cert, cert) = read_der_tlv(der, &mut p)?;
    if t_cert != 0x30 {
        return None;
    }
    let mut cp = 0;
    let (t_tbs, tbs) = read_der_tlv(cert, &mut cp)?;
    if t_tbs != 0x30 {
        return None;
    }
    let mut tp = 0;
    let (t0, _) = read_der_tlv(tbs, &mut tp)?;
    if t0 == 0xa0 {
        // Explicit version [0], skip Serial next
        let _serial = read_der_tlv(tbs, &mut tp)?;
    }
    // sigAlg, issuer, validity
    let _sig = read_der_tlv(tbs, &mut tp)?;
    let _issuer = read_der_tlv(tbs, &mut tp)?;
    let (t_val, validity) = read_der_tlv(tbs, &mut tp)?;
    if t_val != 0x30 {
        return None;
    }
    let mut vp = 0;
    let _not_before = read_der_tlv(validity, &mut vp)?;
    let (tag_na, na) = read_der_tlv(validity, &mut vp)?;
    let s = std::str::from_utf8(na).ok()?;
    let (year, rest) = if tag_na == 0x17 && s.len() >= 13 {
        let y2: u32 = s[0..2].parse().ok()?;
        let y = if y2 >= 50 { 1900 + y2 } else { 2000 + y2 };
        (y, &s[2..])
    } else if tag_na == 0x18 && s.len() >= 15 {
        let y: u32 = s[0..4].parse().ok()?;
        (y, &s[4..])
    } else {
        return None;
    };
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: u64 = rest[4..6].parse().ok()?;
    let min: u64 = rest[6..8].parse().ok()?;
    let sec: u64 = rest[8..10].parse().ok()?;
    let days = days_from_civil(year as i64, month, day)?;
    if days < 0 {
        return Some(0);
    }
    Some((days as u64) * 86400 + hour * 3600 + min * 60 + sec)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u32;
    let doy = (153 * (m + if m > 2 { 0 } else { 12 } - 3) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + i64::from(doe) - 719468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    #[tokio::test]
    async fn acme_http01_full_issuance_and_expiry_parse() {
        let dir = std::env::temp_dir().join(format!(
            "ikeep_acme_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let acct_path = dir.join("account.key");

        let chall_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        // Start a mock RFC 8555 ACME CA over plain HTTP
        let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ca_addr = ca_listener.local_addr().unwrap();
        let ca_base = format!("http://{ca_addr}");
        let verified_challenge = Arc::new(AtomicBool::new(false));
        let vc_clone = verified_challenge.clone();

        let ca_cert = rcgen::generate_simple_self_signed(["mock.ca".to_owned()]).unwrap();
        let leaf_pem = encode_pem("CERTIFICATE", ca_cert.cert.der().as_ref());

        let ca_task = tokio::spawn(async move {
            let mut nonce_n = 0u64;
            loop {
                let Ok((mut s, _)) = ca_listener.accept().await else {
                    break;
                };
                let ca_base = ca_base.clone();
                let leaf_pem = leaf_pem.clone();
                let vc = vc_clone.clone();
                nonce_n += 1;
                let cur_nonce = format!("nonce-{nonce_n}");
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let mut lines = req.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let (status, extra_hdr, body) = match (method, path) {
                        ("GET", "/directory") => (
                            "200 OK",
                            String::new(),
                            format!(
                                r#"{{"newNonce":"{ca_base}/new-nonce","newAccount":"{ca_base}/new-acct","newOrder":"{ca_base}/new-order"}}"#
                            ),
                        ),
                        ("HEAD", "/new-nonce") => ("200 OK", String::new(), String::new()),
                        ("POST", "/new-acct") => (
                            "201 Created",
                            format!("Location: {ca_base}/acct/1\r\n"),
                            r#"{"status":"valid"}"#.to_owned(),
                        ),
                        ("POST", "/new-order") => (
                            "201 Created",
                            format!("Location: {ca_base}/order/1\r\n"),
                            format!(
                                r#"{{"status":"pending","authorizations":["{ca_base}/authz/1"],"finalize":"{ca_base}/finalize/1"}}"#
                            ),
                        ),
                        ("POST", "/authz/1") => {
                            let st = if vc.load(Relaxed) { "valid" } else { "pending" };
                            (
                                "200 OK",
                                String::new(),
                                format!(
                                    r#"{{"status":"{st}","challenges":[{{"type":"http-01","url":"{ca_base}/chall/1","token":"tok123","status":"{st}"}}]}}"#
                                ),
                            )
                        }
                        ("POST", "/chall/1") => {
                            // Verify HTTP-01 challenge server responds on chall_port!
                            if let Ok(mut c) = TcpStream::connect(("127.0.0.1", chall_port)).await {
                                let _ = c
                                    .write_all(b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                                    .await;
                                let mut resp = String::new();
                                let _ = c.read_to_string(&mut resp).await;
                                if resp.contains("200 OK") && resp.contains("tok123.") {
                                    vc.store(true, Relaxed);
                                }
                            }
                            (
                                "200 OK",
                                String::new(),
                                format!(
                                    r#"{{"type":"http-01","url":"{ca_base}/chall/1","token":"tok123","status":"valid"}}"#
                                ),
                            )
                        }
                        ("POST", "/finalize/1") => (
                            "200 OK",
                            String::new(),
                            format!(
                                r#"{{"status":"valid","authorizations":[],"finalize":"{ca_base}/finalize/1","certificate":"{ca_base}/cert/1"}}"#
                            ),
                        ),
                        ("POST", "/cert/1") => ("200 OK", String::new(), leaf_pem),
                        _ => ("404 Not Found", String::new(), String::new()),
                    };
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nReplay-Nonce: {cur_nonce}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                });
            }
        });

        let cfg = AcmeConfig {
            domains: vec!["example.test".into()],
            email: "admin@example.test".into(),
            directory: Some(format!("http://{ca_addr}/directory")),
            certificate: cert_path.clone(),
            private_key: key_path.clone(),
            account_key: Some(acct_path.clone()),
            http_listen: Some(SocketAddr::from(([127, 0, 0, 1], chall_port))),
            webroot: None,
            dns01: None,
            renew_before_days: Some(30),
            check_interval_seconds: Some(3600),
        };
        obtain_certificate(&cfg).await.unwrap();
        assert!(verified_challenge.load(Relaxed));
        assert!(cert_path.exists());
        assert!(key_path.exists());
        assert!(!cert_needs_renewal(&cert_path, 30));
        // Default rcgen cert expiry is far in the future (~year 4096).
        assert!(cert_needs_renewal(&cert_path, 365 * 3000));

        // Verify webroot mode writes and cleans up challenge file without binding port 80.
        let web_dir = dir.join("www");
        let cfg_web = AcmeConfig {
            domains: vec!["example.test".into()],
            email: "admin@example.test".into(),
            directory: Some(format!("http://{ca_addr}/directory")),
            certificate: dir.join("cert_web.pem"),
            private_key: dir.join("key_web.pem"),
            account_key: Some(acct_path),
            http_listen: None,
            webroot: Some(web_dir.clone()),
            dns01: None,
            renew_before_days: Some(30),
            check_interval_seconds: Some(3600),
        };
        obtain_certificate(&cfg_web).await.unwrap();
        assert!(dir.join("cert_web.pem").exists());
        assert!(!web_dir.join(".well-known/acme-challenge/tok123").exists());

        ca_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_x509_and_url_parser_fuzz_resistance() {
        let mut seed = 0xabcd_ef01_2345_6789u64;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for iter in 0..1500usize {
            let len = (iter * 13) % 512;
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let _ = parse_x509_not_after_epoch(&buf);
            if let Ok(s) = std::str::from_utf8(&buf) {
                let _ = parse_http_url(s);
            }
        }
    }

    fn base_dns01(provider: &str) -> AcmeDns01Config {
        AcmeDns01Config {
            provider: provider.into(),
            api_token: None,
            api_token_env: None,
            zone_id: None,
            access_key_id: None,
            access_key_id_env: None,
            access_key_secret: None,
            access_key_secret_env: None,
            secret_id: None,
            secret_id_env: None,
            secret_key: None,
            secret_key_env: None,
            endpoint: None,
            cleanup_endpoint: None,
            auth_header: None,
            auth_header_env: None,
            propagation_seconds: Some(0),
        }
    }

    #[test]
    fn dns01_signatures_and_config_validation() {
        for ts in [951_782_400u64, 1_709_164_800, 1_797_206_400, 1_797_254_600] {
            let (y, m, d, _, _, _) = civil_from_epoch(ts);
            let days = days_from_civil(y, m, d).unwrap() as u64;
            assert_eq!(days, ts / 86400);
        }
        assert_eq!(rfc3986_encode("a b~c/d"), "a%20b~c%2Fd");

        let sig = alidns_sign(
            "testsecret",
            &[
                ("Format", "JSON".into()),
                ("Action", "DescribeDomains".into()),
                ("SignatureNonce", "nonce123".into()),
            ],
        );
        assert!(!sig.is_empty());

        let (auth, ts_str) = dnspod_tc3_auth(
            "AKIDtest",
            "SecretKeyTest",
            "dnspod.tencentcloudapi.com",
            1_700_000_000,
            r#"{"Domain":"example.test"}"#,
        );
        assert_eq!(ts_str, "1700000000");
        assert!(auth.starts_with(
            "TC3-HMAC-SHA256 Credential=AKIDtest/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host, Signature="
        ));

        assert!(validate_dns01_config(&base_dns01("unknown")).is_err());
        assert!(validate_dns01_config(&base_dns01("cloudflare")).is_err());
        let mut cf = base_dns01("cf");
        cf.api_token = Some("tok".into());
        assert!(validate_dns01_config(&cf).is_ok());

        let mut ali = base_dns01("alidns");
        ali.access_key_id = Some("ak".into());
        ali.access_key_secret = Some("sk".into());
        assert!(validate_dns01_config(&ali).is_ok());

        let mut dp = base_dns01("dnspod");
        dp.secret_id = Some("sid".into());
        dp.secret_key = Some("skey".into());
        assert!(validate_dns01_config(&dp).is_ok());

        let mut wh = base_dns01("webhook");
        wh.endpoint = Some("https://hook.example.test/dns".into());
        assert!(validate_dns01_config(&wh).is_ok());
    }

    #[tokio::test]
    async fn acme_dns01_wildcard_issuance_and_cleanup_for_all_providers() {
        use std::collections::BTreeMap;
        let dir = std::env::temp_dir().join(format!(
            "ikeep_dns01_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let acct_path = dir.join("account.key");

        let dns_records = Arc::new(RwLock::new(BTreeMap::<String, (String, String)>::new()));
        let dns_next_id = Arc::new(std::sync::atomic::AtomicU64::new(100));
        let dns_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_listener.local_addr().unwrap();
        let dns_records_srv = dns_records.clone();
        let dns_next_srv = dns_next_id.clone();
        let dns_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = dns_listener.accept().await else {
                    break;
                };
                let records = dns_records_srv.clone();
                let next_id = dns_next_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..head_end])
                        .unwrap_or("")
                        .to_owned();
                    let clen = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + clen {
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body =
                        String::from_utf8_lossy(&buf[head_end..buf.len().min(head_end + clen)])
                            .into_owned();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let tc_action = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("x-tc-action")
                            .then(|| v.trim().to_owned())
                    });

                    let (status, resp_body) = match (method, path) {
                        ("GET", p) if p.starts_with("/zones?") => {
                            if p.contains("name=example.test") {
                                (
                                    "200 OK",
                                    r#"{"success":true,"result":[{"id":"zone1"}]}"#.to_owned(),
                                )
                            } else {
                                ("200 OK", r#"{"success":true,"result":[]}"#.to_owned())
                            }
                        }
                        ("POST", "/zones/zone1/dns_records") => {
                            #[derive(Deserialize)]
                            struct CfCreate {
                                name: String,
                                content: String,
                            }
                            let parsed: CfCreate = serde_yaml_ng::from_str(&body).unwrap();
                            let id = format!("cf{}", next_id.fetch_add(1, Relaxed));
                            records
                                .write()
                                .unwrap()
                                .insert(id.clone(), (parsed.name, parsed.content));
                            (
                                "200 OK",
                                format!(r#"{{"success":true,"result":{{"id":"{id}"}}}}"#),
                            )
                        }
                        ("DELETE", p) if p.starts_with("/zones/zone1/dns_records/") => {
                            let id = p.trim_start_matches("/zones/zone1/dns_records/");
                            records.write().unwrap().remove(id);
                            ("200 OK", r#"{"success":true}"#.to_owned())
                        }
                        ("POST", "/") if tc_action.as_deref() == Some("DescribeDomain") => {
                            if body.contains(r#""example.test""#) {
                                (
                                    "200 OK",
                                    r#"{"Response":{"DomainInfo":{"Domain":"example.test"}}}"#
                                        .to_owned(),
                                )
                            } else {
                                (
                                    "200 OK",
                                    r#"{"Response":{"Error":{"Message":"not found"}}}"#.to_owned(),
                                )
                            }
                        }
                        ("POST", "/") if tc_action.as_deref() == Some("CreateRecord") => {
                            #[derive(Deserialize)]
                            struct DpCreate {
                                #[serde(rename = "Domain")]
                                domain: String,
                                #[serde(rename = "SubDomain")]
                                sub_domain: String,
                                #[serde(rename = "Value")]
                                value: String,
                            }
                            let parsed: DpCreate = serde_yaml_ng::from_str(&body).unwrap();
                            let id = next_id.fetch_add(1, Relaxed);
                            let fqdn = format!("{}.{}", parsed.sub_domain, parsed.domain);
                            records
                                .write()
                                .unwrap()
                                .insert(id.to_string(), (fqdn, parsed.value));
                            ("200 OK", format!(r#"{{"Response":{{"RecordId":{id}}}}}"#))
                        }
                        ("POST", "/") if tc_action.as_deref() == Some("DeleteRecord") => {
                            #[derive(Deserialize)]
                            struct DpDel {
                                #[serde(rename = "RecordId")]
                                record_id: u64,
                            }
                            let parsed: DpDel = serde_yaml_ng::from_str(&body).unwrap();
                            records
                                .write()
                                .unwrap()
                                .remove(&parsed.record_id.to_string());
                            ("200 OK", r#"{"Response":{"RequestId":"ok"}}"#.to_owned())
                        }
                        ("POST", "/") if body.contains("Action=GetMainDomainName") => (
                            "200 OK",
                            r#"{"DomainName":"example.test","RR":"_acme-challenge"}"#.to_owned(),
                        ),
                        ("POST", "/") if body.contains("Action=AddDomainRecord") => {
                            let val = body
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("Value="))
                                .unwrap_or("")
                                .replace("%2B", "+")
                                .replace("%2F", "/");
                            let id = format!("ali{}", next_id.fetch_add(1, Relaxed));
                            records
                                .write()
                                .unwrap()
                                .insert(id.clone(), ("_acme-challenge.example.test".into(), val));
                            ("200 OK", format!(r#"{{"RecordId":"{id}"}}"#))
                        }
                        ("POST", "/") if body.contains("Action=DeleteDomainRecord") => {
                            let id = body
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("RecordId="))
                                .unwrap_or("");
                            records.write().unwrap().remove(id);
                            ("200 OK", r#"{"RecordId":"deleted"}"#.to_owned())
                        }
                        ("POST", "/webhook") => {
                            #[derive(Deserialize)]
                            struct Hook {
                                action: String,
                                #[serde(default)]
                                fqdn: String,
                                #[serde(default)]
                                value: String,
                                #[serde(default)]
                                id: String,
                            }
                            let parsed: Hook = serde_yaml_ng::from_str(&body).unwrap();
                            if parsed.action == "present" {
                                let id = format!("wh{}", next_id.fetch_add(1, Relaxed));
                                records
                                    .write()
                                    .unwrap()
                                    .insert(id.clone(), (parsed.fqdn, parsed.value));
                                ("200 OK", format!(r#"{{"id":"{id}"}}"#))
                            } else {
                                records.write().unwrap().remove(&parsed.id);
                                ("200 OK", r#"{"ok":true}"#.to_owned())
                            }
                        }
                        _ => ("404 Not Found", String::new()),
                    };
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                });
            }
        });

        let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ca_addr = ca_listener.local_addr().unwrap();
        let ca_base = format!("http://{ca_addr}");
        let ca_cert = rcgen::generate_simple_self_signed([
            "example.test".to_owned(),
            "*.example.test".into(),
        ])
        .unwrap();
        let leaf_pem = encode_pem("CERTIFICATE", ca_cert.cert.der().as_ref());
        let txt_observed = Arc::new(AtomicBool::new(false));
        let txt_obs_srv = txt_observed.clone();
        let dns_records_ca = dns_records.clone();
        let valid_1 = Arc::new(AtomicBool::new(false));
        let valid_2 = Arc::new(AtomicBool::new(false));

        let ca_task = tokio::spawn(async move {
            let mut nonce_n = 0u64;
            loop {
                let Ok((mut s, _)) = ca_listener.accept().await else {
                    break;
                };
                let ca_base = ca_base.clone();
                let leaf_pem = leaf_pem.clone();
                let records = dns_records_ca.clone();
                let obs = txt_obs_srv.clone();
                let v1 = valid_1.clone();
                let v2 = valid_2.clone();
                nonce_n += 1;
                let cur_nonce = format!("dnonce-{nonce_n}");
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let (status, extra_hdr, body) = match (method, path) {
                        ("GET", "/directory") => (
                            "200 OK",
                            String::new(),
                            format!(
                                r#"{{"newNonce":"{ca_base}/new-nonce","newAccount":"{ca_base}/new-acct","newOrder":"{ca_base}/new-order"}}"#
                            ),
                        ),
                        ("HEAD", "/new-nonce") => ("200 OK", String::new(), String::new()),
                        ("POST", "/new-acct") => (
                            "201 Created",
                            format!("Location: {ca_base}/acct/1\r\n"),
                            r#"{"status":"valid"}"#.to_owned(),
                        ),
                        ("POST", "/new-order") => {
                            v1.store(false, Relaxed);
                            v2.store(false, Relaxed);
                            (
                                "201 Created",
                                format!("Location: {ca_base}/order/1\r\n"),
                                format!(
                                    r#"{{"status":"pending","authorizations":["{ca_base}/authz/1","{ca_base}/authz/2"],"finalize":"{ca_base}/finalize/1"}}"#
                                ),
                            )
                        }
                        ("POST", "/authz/1") => {
                            let st = if v1.load(Relaxed) { "valid" } else { "pending" };
                            (
                                "200 OK",
                                String::new(),
                                format!(
                                    r#"{{"status":"{st}","identifier":{{"type":"dns","value":"example.test"}},"challenges":[{{"type":"dns-01","url":"{ca_base}/chall/1","token":"dnstok1","status":"{st}"}}]}}"#
                                ),
                            )
                        }
                        ("POST", "/authz/2") => {
                            let st = if v2.load(Relaxed) { "valid" } else { "pending" };
                            (
                                "200 OK",
                                String::new(),
                                format!(
                                    r#"{{"status":"{st}","identifier":{{"type":"dns","value":"*.example.test"}},"challenges":[{{"type":"dns-01","url":"{ca_base}/chall/2","token":"dnstok2","status":"{st}"}}]}}"#
                                ),
                            )
                        }
                        ("POST", "/chall/1") => {
                            let has = records.read().unwrap().values().any(|(fqdn, val)| {
                                fqdn == "_acme-challenge.example.test" && val.len() == 43
                            });
                            if has {
                                obs.store(true, Relaxed);
                                v1.store(true, Relaxed);
                            }
                            (
                                "200 OK",
                                String::new(),
                                format!(
                                    r#"{{"type":"dns-01","url":"{ca_base}/chall/1","token":"dnstok1","status":"valid"}}"#
                                ),
                            )
                        }
                        ("POST", "/chall/2") => {
                            let has = records.read().unwrap().values().any(|(fqdn, val)| {
                                fqdn == "_acme-challenge.example.test" && val.len() == 43
                            });
                            if has {
                                obs.store(true, Relaxed);
                                v2.store(true, Relaxed);
                            }
                            (
                                "200 OK",
                                String::new(),
                                format!(
                                    r#"{{"type":"dns-01","url":"{ca_base}/chall/2","token":"dnstok2","status":"valid"}}"#
                                ),
                            )
                        }
                        ("POST", "/finalize/1") => (
                            "200 OK",
                            String::new(),
                            format!(
                                r#"{{"status":"valid","authorizations":[],"finalize":"{ca_base}/finalize/1","certificate":"{ca_base}/cert/1"}}"#
                            ),
                        ),
                        ("POST", "/cert/1") => ("200 OK", String::new(), leaf_pem),
                        _ => ("404 Not Found", String::new(), String::new()),
                    };
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nReplay-Nonce: {cur_nonce}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                });
            }
        });

        let mut cf_cfg = base_dns01("cloudflare");
        cf_cfg.api_token = Some("cf-tok".into());
        cf_cfg.endpoint = Some(format!("http://{dns_addr}"));

        let mut ali_cfg = base_dns01("alidns");
        ali_cfg.access_key_id = Some("ali-id".into());
        ali_cfg.access_key_secret = Some("ali-sec".into());
        ali_cfg.endpoint = Some(format!("http://{dns_addr}"));

        let mut dp_cfg = base_dns01("dnspod");
        dp_cfg.secret_id = Some("dp-id".into());
        dp_cfg.secret_key = Some("dp-key".into());
        dp_cfg.endpoint = Some(format!("http://{dns_addr}"));

        let mut wh_cfg = base_dns01("webhook");
        wh_cfg.endpoint = Some(format!("http://{dns_addr}/webhook"));

        for (tag, dns01_cfg) in [
            ("cf", cf_cfg),
            ("ali", ali_cfg),
            ("dp", dp_cfg),
            ("wh", wh_cfg),
        ] {
            txt_observed.store(false, Relaxed);
            let cert_p = dir.join(format!("cert_{tag}.pem"));
            let key_p = dir.join(format!("key_{tag}.pem"));
            let cfg = AcmeConfig {
                domains: vec!["example.test".into(), "*.example.test".into()],
                email: "admin@example.test".into(),
                directory: Some(format!("http://{ca_addr}/directory")),
                certificate: cert_p.clone(),
                private_key: key_p.clone(),
                account_key: Some(acct_path.clone()),
                http_listen: None,
                webroot: None,
                dns01: Some(dns01_cfg),
                renew_before_days: Some(30),
                check_interval_seconds: Some(3600),
            };
            obtain_certificate(&cfg).await.unwrap();
            assert!(txt_observed.load(Relaxed), "{tag} TXT record not observed");
            assert!(cert_p.exists());
            assert!(key_p.exists());
            assert!(
                dns_records.read().unwrap().is_empty(),
                "{tag} leaked TXT record after completion"
            );
        }

        ca_task.abort();
        dns_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
