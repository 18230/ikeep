# ikeep 0.9.8

ikeep is a lightweight, high-performance proxy server written in Rust and Tokio. It is designed for production node deployments and supports clients compatible with **mihomo (Clash.Meta)**, **Xray-core**, **shadowsocks-rust**, **Hysteria2**, **AnyTLS**, and **TUIC**.

For client half-close compatibility patches, see [compat/README.md](compat/README.md).

## Features

- **Inbounds (TCP + UDP)**
  - **VLESS REALITY**: X25519 auth, multiple Short IDs/SNIs, XTLS Vision, native UDP, XUDP and PacketAddr, live TLS record mirroring, fallback support, and optional `PROXY Protocol v1/v2`.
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
cargo test --locked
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

## Congestion control

All settings are optional. Omitting a setting has the same effect as `auto`, which selects the existing default at configuration time. It does not switch algorithms during a connection.

| Setting | Default behavior | Explicit choices |
|---|---|---|
| Top-level `tcp-congestion-control` | Keep the kernel default | Linux only, `bbr`, `cubic`, `reno` |
| Hysteria2 listener `congestion-control` | BBR until authentication, then Brutal for a positive client receive rate, otherwise BBR | `cubic`, `bbr`, `new-reno`, `brutal` |
| TUIC listener `congestion-control` | CUBIC | `cubic`, `bbr`, `new-reno`, `brutal` |

An explicit QUIC algorithm takes precedence over bandwidth-based selection. Both protocols also accept `new_reno`. Explicit Brutal requires positive `down-mbps`. With a different algorithm this value still informs QUIC window sizing.

Hysteria2 rates use the client perspective. `up-mbps` advertises server receive capacity (0 means unlimited). In auto mode, `down-mbps` caps the requested send rate for each connection. An absent or zero client rate selects BBR. With `ignore-client-bandwidth: true`, auto mode keeps BBR and advertises `auto`. Explicit congestion controllers retain their configured behavior. The congestion target is not a hard traffic quota.

TCP selection applies to new accepted proxy sockets and TCP dials, including the outbound TCP leg of a QUIC stream. It leaves host settings and other programs unchanged. Check explicit TCP modes on the destination host under the service account with `ikeep --check config.yaml`. Unavailable algorithms cause configuration validation to fail. If a later socket cannot apply the setting, iKeep retains the kernel setting and logs a warning once per configuration.

After a successful SIGHUP reload, new TCP sockets and new QUIC connections use the new settings. Existing QUIC connections keep their controller, including for new streams. Reconnect the client to test a change immediately.

## QUIC and UDP idle timeouts

Each Hysteria2 or TUIC listener can set `quic-idle-timeout-seconds` (2–86400) and `udp-idle-timeout-seconds` (1–86400) independently. Omitted values inherit the global `idle-timeout-seconds`, with a minimum of two seconds for QUIC. QUIC peers can negotiate a shorter timeout. Expiring a UDP session leaves its parent connection open. Closing the connection releases all its sessions.

## REALITY flow policy

Set `flow: xtls-rprx-vision` on a direct TCP REALITY listener to require Vision, or `flow: none` (also `flow: ""`) to require plain VLESS. A `users` entry can override the listener's setting. If both omit the field, either mode is accepted where the transport supports it. A mismatched flow is rejected before opening the destination.

## REALITY UDP compatibility

The VLESS inbound detects the packet format automatically. Mihomo clients can keep their default XUDP setting or select `packet-encoding: packetaddr`. Both work with Vision on a direct TCP transport. Native VLESS UDP uses a fixed destination without Vision.

- XUDP supports Mux.Cool UDP sessions, per-packet targets, and optional 8-byte global IDs. A detached socket can be reused for the same account, listener and destination for up to 60 seconds, subject to the configured idle timeout and a 128-socket cache limit. This handler only accepts UDP sessions within Mux.Cool.
- PacketAddr supports IPv4 and IPv6 addresses. Both encodings use the configured UDP routing policy. The server limits each connection to 64 multiplexed sessions and 64 cached destinations, evicting the least recently active destination when needed.
- Run `python3 tests/reality_packets.py --mihomo /path/to/mihomo --xray /path/to/xray` after building the release binary. This test uses loopback addresses and temporary credentials.

## Example Config

```yaml
mixed-listen: 127.0.0.1
mixed-port: 7890
tcp-fast-open: true
tcp-congestion-control: auto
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
    congestion-control: auto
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
