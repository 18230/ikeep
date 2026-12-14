#!/usr/bin/env bash
# Build separate, locally patched SOCKS clients. No installation or global config.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/../target/half-close}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export CGO_ENABLED=0
fetch() {
    curl --fail --location --retry 2 --proto '=https' --proto-redir '=https' "$1" -o "$2"
    if command -v sha256sum >/dev/null; then
        echo "$3  $2" | sha256sum -c -
    else
        echo "$3  $2" | shasum -a256 -c -
    fi
    tar -xzf "$2"
}
fetch https://codeload.github.com/XTLS/Xray-core/tar.gz/refs/tags/v26.11.9 xray.tar.gz d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d
fetch https://codeload.github.com/apernet/hysteria/tar.gz/refs/tags/app/v2.14.0 hysteria.tar.gz 2808da83ef2f4f76be91f7ae0df7518f1cc185d5410cd6d174e738527cf5545e
(
    cd Xray-core-26.11.9
    patch -p1 <"$here/xray-26.11.9.patch"
    go build -p 3 -o "$out/xray-hc" ./main
)
(
    cd hysteria-app-v2.14.0
    patch -p1 <"$here/hysteria-2.14.0.patch"
    cd app
    go build -p 3 -ldflags '-X github.com/apernet/hysteria/app/v2/cmd.appVersion=v2.14.0-ikeep-hc' -o "$out/hysteria-patched" .
)
