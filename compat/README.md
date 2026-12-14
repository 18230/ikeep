# Client Half-Close Patches

Patches for local Go client interoperability testing against `ikeep` over SOCKS5:

| Patch | Scope |
|---|---|
| [Xray 26.11.9](xray-26.11.9.patch) | Calls `CloseWrite` once on the SOCKS TCP reply writer when VMess receives a downstream close frame, preserving the upload direction. |
| [Hysteria app/v2.14.0](hysteria-2.14.0.patch) | Propagates `CloseWrite` on the SOCKS proxy handler so QUIC only closes its send side while continuing to wait for the reverse stream. |

## Build

Requires Go 1.27, `bash`, `curl`, `patch`, `tar`, and SHA-256 tools:

```sh
bash compat/build.sh
# Cross-compile Linux ARM64 clients on macOS
GOOS=linux GOARCH=arm64 bash compat/build.sh target/linux-arm64-clients
```

## Verify

```sh
cargo build --release --locked
python3 tests/half_close_matrix.py --ikeep target/release/ikeep \
  --xray target/half-close/xray-hc --hysteria target/half-close/hysteria-patched
```

Upstream sources: [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/v26.11.9) ([MPL 2.0](Xray-LICENSE)) and [Hysteria app/v2.14.0](https://github.com/apernet/hysteria/tree/app/v2.14.0) ([MIT](Hysteria-LICENSE.md)).
