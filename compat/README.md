# SOCKS5 半关闭兼容补丁

本目录针对 Linux 回环验证中使用的两个 Go 客户端。ikeep 0.9.2 的服务端协议和配置保持不变。补丁只在本地编译后的客户端生效，不会改变客户设备上原有的 App。

| 补丁 | 作用范围 |
|---|---|
| [Xray 26.11.9](xray-26.11.9.patch) | 给原始 TCP 的 SOCKS 回复写端增加只执行一次的 CloseWrite。VMess 下行收到结束帧时，本地应用能读到 EOF，并保留上传方向。其他使用同一 SOCKS TCP 入站并显式关闭输出的出站也可能受影响。 |
| [Hysteria app/v2.14.0](hysteria-2.14.0.patch) | 在 SOCKS 端口复用层透传 CloseWrite，QUIC 只结束发送方向。双向转发在正常 EOF 后继续等待反向流，出错则结束。剩余方向连续 5 分钟无写入进度即退出。 |

正常的 TCP 半关闭允许一方发送 FIN 后继续接收响应。客户端若把两端都关闭，服务端无法恢复已经关闭的本地套接字。现有的应用、客户端、服务端和源站各自的超时依然有效。例如 Xray 的 uplinkOnly 和 downlinkOnly 设置需要覆盖应用等待反向数据的时间。本次只验原始 TCP SOCKS5 入站，无额外统计包装。

## 构建

执行环境需要 Go 1.27、bash、curl、patch、tar 和 SHA-256 命令。脚本获取两个固定标签的源码并校验归档 SHA-256，在临时目录应用补丁。保留上游原版本号的 Xray 请按文件名及哈希区分。本地编译产物与官方发行文件不同。

```sh
bash compat/build.sh
# 在 Mac 上交叉编译 Linux ARM64
GOOS=linux GOARCH=arm64 bash compat/build.sh target/linux-arm64-clients
```

## 验收

在目标系统上使用对应平台的可执行文件。这里展示本机原生构建及每种 FIN 顺序各 512 次预热、1000 次正式传输的回归命令。

```sh
cargo build --release --locked
python3 tests/half_close_matrix.py --ikeep target/release/ikeep \
  --xray target/half-close/xray-hc --hysteria target/half-close/hysteria-patched
```

也可换成未打补丁的原版客户端执行对照。脚本会在任一场景失败时返回非零。两个补丁都不自动覆盖原客户端，回退时切回原程序。

上游源码为 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/v26.11.9) 和 [Hysteria app/v2.14.0](https://github.com/apernet/hysteria/tree/app/v2.14.0)。修改后的相关源文件保留对应上游许可，详见 [Xray MPL 2.0](Xray-LICENSE) 及 [Hysteria 许可](Hysteria-LICENSE.md)。
