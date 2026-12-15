# 七个入站协议的结束统计

新程序启动后默认约每分钟输出累计汇总。无需开启访问日志。统计采用固定标签，新增日志不包含地址、用户标识、原始错误文本或流量内容。没有事件的作用域不会输出。进程重启后重新累计，比较同一进程、同一协议和作用域的相邻快照即可得到区间增量。

## 如何判断异常

|分类|含义|排查方法|
|---|---|---|
|normal|处理完成，包括成功回落、显式解除 UDP 关联和收到正常 QUIC 关闭码|结合流量判断业务是否成功|
|idle|程序明确触发空闲回收，或已认证的 QUIC 会话触发空闲超时|检查空闲时间和客户端保活，QUIC 也可能因网络中断而超时|
|interrupted|重置、断管、读取中途 EOF 或任务被取消|检查是否伴随外层连接结束，单凭此项无法判断责任方|
|denied|认证被拒、规则拒绝、权限不足或已进入 QUIC 处理后的容量拒绝|按原因区分 auth_denied、policy_denied、permission_denied 和 capacity|
|failed|握手或拨号超时、目标不可用、无效数据、UDP 工作任务提前结束等|优先查看 stage 和 reason，外部网络或客户端输入也可能触发此类事件|

同一行中的阶段细项和五类合计描述同一批事件。比如 relay_complete=1 和 normal=1 可能来自同一条连接。旧版 errors 仍保留，各协议沿用原有统计入口，明确标记的空闲回收已排除。旧 errors 可能包含拒绝和中断，部分子流也有独立统计入口。告警建议按新分类设置。

## 各协议记录范围

|协议|connection|stream|udp_session|
|---|---|---|---|
|REALITY|外层 TCP、TLS、VLESS、Vision 或回落|HTTP/2 等传输回调|封装在连接或流内|
|Trojan|TLS、请求、转发或回落|HTTP/2 等传输回调|封装在连接或流内|
|VMess|明文或 TLS 请求与转发|HTTP/2 等传输回调|封装在连接或流内|
|SS2022|TCP 认证和转发|无独立传输流|原生 UDP 会话|
|AnyTLS|TLS、认证、会话或回落|每个已启动的逻辑流|封装在流内|
|Hysteria2、TUIC|QUIC 握手、认证、已认证会话|已启动的 TCP 转发流|原生 UDP 关联|

REALITY、Trojan、VMess、SS2022 和 AnyTLS 进入 sing-mux 后，使用独立的 mux_stream 记录 smux、yamux、h2mux 子流。外层连接、传输流、复用子流、UDP 会话各自计数，不宜相加计算用户数或失败率。UDP 单包路由失败、发送失败和队列丢包仍查看原事件计数。SS2022 原生 UDP 会话闲置 61 秒后由每 5 秒运行的清理任务回收。

已启动的受监测任务被取消会记为 interrupted / cancelled。例如客户端收到回包后直接退出，AnyTLS 外层可正常结束，仍在等待半关闭的子流可能被取消。父会话结束时尚未解除的 UDP 关联也可能被取消。尚未进入处理器的容量拒绝、未调度的任务、强制结束进程以及底层已吞掉的错误无法保证有结束记录。REALITY 外层和传输回调沿用原先的返回结果计数。底层只返回 unavailable 时，无法区分 DNS 和具体拨号原因。

### 七个协议的连接重置和流中断

日志字段由阶段和原因组成。先看 `protocol` 和 `scope`，再看具体字段。例如 `fallback_client_reset` 表示回落时客户端侧出现重置，`vision_upstream_reset` 表示 Vision 转发时出站侧出现重置。前者应与回落流量比较，后者应与 Vision 流量比较。两者都计入 `interrupted`。

|原因|服务端观察到的事件|
|---|---|
|client_reset|入站侧读写返回重置，或 QUIC 客户端重置发送方向|
|upstream_reset|出站侧读写返回重置，包括回落目标和出站代理|
|reset|现有信息无法确认重置来源|
|h2_reset|HTTP/2 流被重置，底层连接可能仍在服务其他流|
|tls_alert|REALITY 的 TLS 1.3 处理收到关闭通知以外的告警|
|client_stopped|QUIC 客户端要求服务端停止向它发送数据|
|quic_reset|Quinn 报告外层 QUIC 会话被重置|
|quic_connection_lost|读写子流时发现底层 QUIC 连接已结束，需结合外层会话统计判断原因|
|zero_rtt_rejected|Quinn 报告 0-RTT 被拒绝。当前 Quinn 只在客户端产生该错误，入站服务预期不会出现|

客户端侧和出站侧只标明程序在哪一侧观察到重置。单凭这一项无法判断是应用主动关闭、链路中间设备干预，还是其他原因。转发时只记录最终返回的错误。若父任务先取消子流，仍记为 `cancelled`。单次外层断连可能影响多个子流。UDP 封装在流内时，承载流的重置与 UDP 单包失败分开统计。

旧版 `relay_reset`、`fallback_reset` 等累计值无法追溯拆分。面板只筛选 `reason="reset"` 会漏掉细分项。下列查询按协议、作用域和阶段查看最近五分钟内的重置。

```promql
sum by (protocol, scope, stage, reason) (
  increase(ikeep_protocol_endings_total{reason=~"reset|client_reset|upstream_reset|h2_reset|quic_reset"}[5m])
)
```

若要同时查看停止接收、底层连接结束、TLS 告警、取消和断管，可将筛选条件换成 `class="interrupted"`。原有 `errors` 仍可能包含中断，不能直接当作请求失败数。

### REALITY 的 UDP 统计

原生固定目标 UDP 使用 `stage="udp"`。XUDP 和 PacketAddr 分别使用 `stage="xudp"` 与 `stage="packetaddr"`。例如 `xudp_complete=1` 表示一条承载 XUDP 的连接或传输流正常结束。内部数据包和 Mux.Cool 会话不重复累计。被规则拒绝或无法建立路由的包计入 `udp_route_failed`，其余目标仍可继续转发。

## Prometheus

若已配置 Prometheus，可从原有 /metrics 获取 ikeep_protocol_endings_total。以下查询按协议、作用域、阶段和原因计算五分钟故障增量。非零序列首次出现后需要足够采样点。

```promql
sum by (protocol, scope, stage, reason) (
  increase(ikeep_protocol_endings_total{class="failed"}[5m])
)
```

原 ikeep_reality_endings_total 保留，与新指标中的 REALITY 数据重合。[REALITY 历史排查](reality-endings.md)记录了旧日志的限制。新分类无法追溯历史 3,814 次事件。

## 本机验证

使用本机回环地址和临时证书。第一组使用 sing-box 1.14.9，覆盖六个协议、Trojan smux、策略拒绝、SS2022 与两种 QUIC 协议的 UDP 回显。第二组使用 Xray，覆盖 REALITY 正常断开、空闲回收、握手超时和策略拒绝。两组都在完成双向数据交换后触发目标端重置，检查对应作用域的上游重置计数。REALITY 分别验证普通转发和 Vision。

```sh
cargo test --locked endings::
cargo build --release --locked
python3 tests/protocol_endings.py --sing-box /path/to/sing-box --wait-ss-idle
python3 tests/reality_endings.py --xray /path/to/xray
```
