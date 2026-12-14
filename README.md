# ikeep 0.9.3

ikeep 是独立实现的 Rust / Tokio 高性能轻量级代理服务端，面向生产节点后端设计，兼容 **mihomo (Clash.Meta)**、**Xray-core**、**shadowsocks-rust**、**Hysteria2**、**AnyTLS** 与 **TUIC** 官方客户端生态，不依赖或复用 mihomo / sing-box 源码。

客户端兼容补丁见 [compat/README.md](compat/README.md)。

## 核心特性（0.9.3）

- **七大主流协议入站（TCP + UDP）**
  - **VLESS REALITY**：X25519 认证、多 Short ID / SNI、**XTLS Vision**（含内层 TLS/HTTP2 `0x02` 裸直通旁路），每连接实时 `MirrorConn` + 单次无感直通回落 + RFC 8446 逐记录长度序列伪装（密钥推导与记录加解密已过 RFC 8448 测试向量校验）与 `NewSessionTicket` 镜像、启动预探 + 失败退避重试 + 每 3 小时后台刷新；支持 `PROXY Protocol v1/v2` 回落，非回环监听默认强制要求 `fallback`（或显式 `allow-no-fallback: true`）。
  - **Trojan**：标准 TLS + 多/单用户、TCP/UDP、WebSocket、gRPC、XHTTP (`stream-one`)、HTTPUpgrade，支持 H2/HTTPS 分流 `fallback` 与 HAProxy PROXY Protocol v1/v2。
  - **Hysteria2**：QUIC / HTTP/3 认证、**Salamander** UDP 混淆、**Brutal** 拥塞控制、4 MiB socket 缓冲 + Linux GSO、三模式伪装（`status/body`、`file`、`http(s)://` 反代，默认未认证流量返回类 `nginx` 404 伪装响应）。
  - **TUIC v5**：Native Datagram / QUIC Stream 双 UDP 模式、自定义 ALPN、**Brutal** 与 BBR/Cubic 拥塞控制、有界重组与快速回收。
  - **AnyTLS**：标准 TLS、v1/v2 逻辑流复用、v2 心跳、UoT v2 与慢流背压隔离。
  - **Shadowsocks 2022（SIP022 / SIP023）**：支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`，完整 TCP/UDP 抗重放窗口与多用户支持。
  - **VMess AEAD**：AES-128-GCM / ChaCha20-Poly1305、TCP/UDP（固定目标 + `mux` 多目标），兼容 TLS、WebSocket、gRPC、XHTTP、HTTPUpgrade，非回环启用 TLS 时默认校验 `fallback`。
- **多路复用与传输层**：兼容 **sing-mux**（`sp.mux.sing-box.arpa`，支持 `smux` / `yamux` / `h2mux`、v1 头部及前 16 段随机 Padding、PacketAddr 全锥型 UDP），统一支持 **WebSocket**、**gRPC**、**XHTTP**、**HTTPUpgrade**。
- **路由、DNS 与规则引擎**：
  - `O(1)` `FastRuleSet`、原生零依赖解码 V2Ray/Xray `geoip.dat` & `geosite.dat`；
  - 逻辑组合规则 `AND`、`OR`、`NOT`，支持 `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN-REGEX` / `IP-CIDR` / `IP-CIDR6` / `DST-PORT` / `NETWORK` / `INBOUND` / `USER` / `PROTOCOL`；
  - 远程 `rule-files` 后台定时热更新并支持本地缓存；
  - 内置 DNS 解析支持 UDP、TCP (`tcp://`)、DoT (`tls://`)、DoH (`https://`)、DoQ (`quic://`)，TTL 缓存与 Singleflight 并发请求合并。
- **全协议出站与策略组**：支持 `direct`、`reject`、`socks5`、`http`、`trojan`、`ss2022`、`vmess` 出站，`detour` 多跳链式代理（自动成环检测），`selector` / `urltest` / `fallback` 策略组与后台延迟探测；支持多出口 IP 轮询（`bind-addresses`）、`routing-mark`、`bind-interface` 与 Linux `tcp-fast-open`。
- **内置 ACME v2 与 Clash API**：
  - RFC 8555 自动证书申请与续期（ES256 JWS），支持独立 HTTP-01、`webroot` 静态目录以及 **内置 DNS-01**（原生支持 **Cloudflare**、**阿里云 AliDNS**、**腾讯云 DNSPod** 与通用 **Webhook**，无需占用 80/443 端口、支持泛域名证书），续期后自动热重载配置；
  - Clash REST/WebSocket API：`/version`、`/configs` (`GET`/`PATCH`)、`/proxies` (`GET`/`PUT` 切换策略组)、`/rules`、`/memory`、`/traffic`、`/connections` (`GET`/`DELETE`)、`/users`、`/metrics`（Prometheus）。
- **低内存与高可靠**：Release Linux x86-64 static-pie 裁剪二进制约 **11 MB**（macOS release 约 10 MB）；全 8 监听器 + API 运行态空闲 RSS 约 **7.4 MiB**，内置 glibc `malloc_trim` 定时/重载归还内存；全仓非测试生产代码零 `.unwrap()` / `.expect()` / `panic!()`。

## 编译与验证

```sh
# 1. 代码检查与全套单元测试（106 项含 RFC 8448 测试向量、5000 轮模糊抗毁、HTTP/2 流控、DNS 复用、ACME DNS-01 与审计回归）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 2. 本地 Release 构建
cargo build --locked --release --bin ikeep --example quic_probe

# 3. 交叉编译 Linux x86_64 musl 静态二进制
./target/qa/cross
```

## 完整示例配置

```yaml
mixed-listen: 127.0.0.1
mixed-port: 7890
tcp-fast-open: true
sniff: true
geoip-path: geoip.dat
geosite-path: geosite.dat

# 完全无需占用 80/443 端口，通过 DNS-01 自动签发含泛域名证书（另支持 webroot 与 http-listen）
acme:
  domains:
    - node.example.com
    - "*.example.com"
  email: admin@example.com
  dns01:
    provider: cloudflare   # 可选 cloudflare | alidns | dnspod | webhook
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
  strategy: prefer_ipv4

rule-files:
  - path: cache/reject.txt
    url: https://example.com/reject-list.txt
    update-interval-seconds: 3600
    type: domain
    action: REJECT

outbounds:
  - tag: relay-ss
    type: ss2022
    server: 198.51.100.10:8388
    method: 2022-blake3-aes-256-gcm
    key-env: IKEEP_OUT_SS_KEY
  - tag: upstream-tr
    type: trojan
    server: 198.51.100.20:443
    password-env: IKEEP_OUT_TR_PW
    sni: cdn.example.com
    detour: relay-ss
  - tag: auto-select
    type: urltest
    outbounds: [DIRECT, upstream-tr]
    url: https://www.gstatic.com/generate_204
    interval-seconds: 300
    tolerance-ms: 80

rules:
  - "AND,((DOMAIN-SUFFIX,ads.example),(DST-PORT,443)),REJECT"
  - "GEOSITE,category-ads-all,REJECT"
  - "GEOIP,CN,DIRECT"
  - "MATCH,auto-select"

reality:
  - tag: reality-in
    listen: 0.0.0.0:443
    uuid-env: IKEEP_UUID
    private-key-env: IKEEP_REALITY_KEY
    server-name: www.microsoft.com
    short-ids: ["01020304"]
    fallback: www.microsoft.com:443
    transport:
      type: xhttp
      path: /xh

hysteria2:
  - tag: hy2-in
    listen: 0.0.0.0:443
    password-env: IKEEP_HY2_PW
    certificate: certs/fullchain.pem
    private-key: certs/privkey.pem
    up-mbps: 200
    down-mbps: 500
    obfs:
      type: salamander
      password-env: IKEEP_HY2_OBFS
    masquerade:
      type: proxy
      url: https://www.microsoft.com
```

```sh
# 校验配置
./target/release/ikeep --check /etc/ikeep/config.yaml
# 启动服务（支持 SIGHUP 热重载、SIGUSR1 输出用户流量指标）
./target/release/ikeep /etc/ikeep/config.yaml
```
