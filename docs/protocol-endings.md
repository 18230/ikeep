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

使用本机回环地址和临时证书。第一组使用 sing-box 1.14.9，覆盖六个协议、Trojan smux、策略拒绝、SS2022 与两种 QUIC 协议的 UDP 回显。第二组使用 Xray，覆盖 REALITY 正常断开、空闲回收、握手超时和策略拒绝。

```sh
cargo build --release --locked
python3 tests/protocol_endings.py --sing-box /path/to/sing-box --wait-ss-idle
python3 tests/reality_endings.py --xray /path/to/xray
```
