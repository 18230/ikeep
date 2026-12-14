//! Built-in RFC 8555 ACME v2 HTTP-01 automated TLS certificate provisioning & renewal.
use crate::config::AcmeConfig;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::{
    digest::{digest, SHA256},
    rand::SystemRandom,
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
struct AuthzResp {
    status: String,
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

async fn http_call(
    method: &str,
    url: &str,
    content_type: Option<&str>,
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
    if !body.is_empty() || method == "POST" {
        if let Some(ct) = content_type {
            req.push_str(&format!("Content-Type: {ct}\r\n"));
        }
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

/// Issue or renew a certificate via ACME HTTP-01 and write PEM files atomically.
pub async fn obtain_certificate(cfg: &AcmeConfig) -> io::Result<()> {
    if cfg.domains.is_empty() {
        return Err(bad("ACME requires at least one domain"));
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
    let shutdown_http = if cfg.webroot.is_some() {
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

async fn run_acme_order(
    cfg: &AcmeConfig,
    dir: &Directory,
    key: EcdsaKeyPair,
    jwk: Jwk,
    thumb: &str,
    tokens: &Arc<RwLock<HashMap<String, String>>>,
    written_challenges: &mut Vec<std::path::PathBuf>,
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

    // 3. Satisfy HTTP-01 challenges for each authorization.
    for authz_url in &order.authorizations {
        let a_resp = session.signed_post(authz_url, "").await?;
        let authz: AuthzResp = serde_yaml_ng::from_slice(&a_resp.body)
            .map_err(|e| bad(&format!("ACME authz JSON error: {e}")))?;
        if authz.status == "valid" {
            continue;
        }
        let chall = authz
            .challenges
            .iter()
            .find(|c| c.kind == "http-01")
            .ok_or_else(|| bad("ACME authorization lacks http-01 challenge"))?;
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
            if let Some(root) = &cfg.webroot {
                let chall_dir = root.join(".well-known").join("acme-challenge");
                std::fs::create_dir_all(&chall_dir)?;
                let file_path = chall_dir.join(&chall.token);
                std::fs::write(&file_path, key_auth.as_bytes())?;
                written_challenges.push(file_path);
            } else if let Ok(mut guard) = tokens.write() {
                guard.insert(chall.token.clone(), key_auth);
            }
            let c_resp = session.signed_post(&chall.url, "{}").await?;
            if !(200..300).contains(&c_resp.status) {
                return Err(bad(&format!(
                    "ACME challenge respond HTTP {}",
                    c_resp.status
                )));
            }
            let mut valid = false;
            for _ in 0..30 {
                let p_resp = session.signed_post(authz_url, "").await?;
                let polled: AuthzResp = serde_yaml_ng::from_slice(&p_resp.body)
                    .map_err(|e| bad(&format!("ACME authz poll error: {e}")))?;
                if polled.status == "valid" {
                    valid = true;
                    break;
                }
                if polled.status == "invalid" {
                    return Err(bad("ACME HTTP-01 challenge validation failed"));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            if !valid {
                return Err(bad("ACME authorization poll timeout"));
            }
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
}
