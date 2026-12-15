# ikeep 0.9.3

ikeep is a lightweight, high-performance proxy server written in Rust and Tokio. It is designed for production node deployments and supports clients compatible with **mihomo (Clash.Meta)**, **Xray-core**, **shadowsocks-rust**, **Hysteria2**, **AnyTLS**, and **TUIC**.

For client half-close compatibility patches, see [compat/README.md](compat/README.md).

## Features

- **Inbounds (TCP + UDP)**
  - **VLESS REALITY**: X25519 auth, multiple Short IDs/SNIs, XTLS Vision, live TLS record mirroring, fallback support, and optional `PROXY Protocol v1/v2`.
  - **Trojan**: Standard TLS, multi-user, TCP/UDP, WebSocket, gRPC, XHTTP (`stream-one`), HTTPUpgrade, fallback, and PROXY Protocol v1/v2.
  - **Hysteria2**: QUIC / HTTP/3, Salamander obfuscation, Brutal congestion control, and 3-mode masquerade (`status/body`, `file`, `http(s)://` proxy).
  - **TUIC v5**: Native Datagram and QUIC Stream UDP modes, custom ALPN, Brutal / BBR / Cubic congestion control.
  - **AnyTLS**: TLS stream multiplexing (v1/v2), heartbeat, UoT v2, and slow-stream backpressure isolation.
  - **Shadowsocks 2022**: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` (TCP + UDP with replay protection).
  - **VMess AEAD**: AES-128-GCM / ChaCha20-Poly1305, TCP/UDP, TLS, WebSocket, gRPC, XHTTP, and HTTPUpgrade.
- **Multiplexing**: **sing-mux** (`sp.mux.sing-box.arpa`: `smux`, `yamux`, `h2mux`, padding, PacketAddr UDP).
- **Routing & DNS**: Fast `IpSet` CIDR matching, `geoip.dat` / `geosite.dat` decoding, `AND`/`OR`/`NOT` rules, remote `rule-files` auto-reload, and built-in UDP/TCP/DoT/DoH/DoQ resolver with connection reuse and caching.
- **Outbounds & Strategy Groups**: `direct`, `reject`, `socks5`, `http`, `trojan`, `ss2022`, `vmess`, `wireguard`, multi-hop `detour`, `selector` / `urltest` / `fallback`, multi-IP egress binding, `routing-mark`, and TCP Fast Open.
- **ACME v2 & API**: Built-in RFC 8555 automated certificates via HTTP-01 (`http-listen`, `webroot`) or **DNS-01** (`cloudflare`, `alidns`, `dnspod`, `webhook`, wildcard-capable) with zero-downtime `SIGHUP` reload; Clash-compatible HTTP/WebSocket API (`/memory`, `/debug/stats`, `/metrics`, `/connections`, `/proxies`, `/rules`).
- **Low Footprint**: Static Linux x86-64 musl binary (~8.8 MB), low RSS with adaptive per-direction relay buffers, Linux `splice`, and dynamic memory budgeting.

## Build & Test

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked            # 106 unit tests
cargo build --locked --release --bin ikeep --example quic_probe
./target/qa/cross              # Linux x86_64 musl static build
```

## Run

```sh
ikeep --check /etc/ikeep/config.yaml
ikeep /etc/ikeep/config.yaml
```

- Send `SIGHUP` to hot-reload configuration without dropping active listeners on failure.
- Send `SIGUSR1` to print user/protocol counters.
- [Termination counters for all seven protocols](docs/protocol-endings.md) separate completed connections, idle expiry, interruptions, denials and failures.

## Example Config

```yaml
mixed-listen: 127.0.0.1
mixed-port: 7890
tcp-fast-open: true
sniff: true
geoip-path: geoip.dat
geosite-path: geosite.dat

acme:
  domains:
    - node.example.com
    - "*.example.com"
  email: admin@example.com
  dns01:
    provider: cloudflare   # cloudflare | alidns | dnspod | webhook
    api-token-env: CF_API_TOKEN
  certificate: certs/fullchain.pem
  private-key: certs/privkey.pem
  account-key: certs/account.key
  renew-before-days: 30

api:
  listen: 127.0.0.1:9090
  secret-env: IKEEP_API_SECRET

dns:
  servers:
    - https://dns.google/dns-query#8.8.8.8
    - tls://1.1.1.1:853#cloudflare-dns.com
  strategy: prefer-ipv4

outbounds:
  - tag: relay-ss
    type: ss2022
    server: 198.51.100.10:8388
    method: 2022-blake3-aes-256-gcm
    key-env: IKEEP_OUT_SS_KEY

rules:
  - "AND,((DOMAIN-SUFFIX,ads.example),(DST-PORT,443)),REJECT"
  - "GEOSITE,category-ads-all,REJECT"
  - "GEOIP,CN,DIRECT"
  - "MATCH,DIRECT"

reality:
  - tag: reality-in
    listen: 0.0.0.0:443
    uuid-env: IKEEP_UUID
    private-key-env: IKEEP_REALITY_KEY
    server-name: www.microsoft.com
    short-ids: ["01020304"]
    fallback: www.microsoft.com:443

hysteria2:
  - tag: hy2-in
    listen: 0.0.0.0:8443
    password-env: IKEEP_HY2_PW
    certificate: certs/fullchain.pem
    private-key: certs/privkey.pem
    up-mbps: 200
    down-mbps: 500
    obfs:
      type: salamander
      password-env: IKEEP_HY2_OBFS
```

## License

```
Copyright (C) 2026 by Devkeep <devkeep@163.com>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```

See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full terms.
