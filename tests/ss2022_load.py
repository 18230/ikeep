#!/usr/bin/env python3
"""Run an offline SS2022 TCP load test through stock shadowsocks-rust."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace

import soak
from ss2022_interop import KEY_ENV, METHODS, config, test_key
from trojan_interop import HOST, executable, file_hash, ports, process, ready


def run(args):
    ikeep = executable(args.ikeep)
    sslocal = executable(args.sslocal)
    soak.CASES = ("socks5/client-fin", "socks5/origin-fin")
    with tempfile.TemporaryDirectory(prefix="ikeep-ss2022-load-") as directory:
        path = Path(directory)
        service, mixed, socks = ports(3)
        secret = test_key(METHODS[args.method])
        server_conf, client_conf = path / "server.yaml", path / "client.json"
        server_conf.write_text(config(service, mixed, args.method, False), encoding="utf8")
        client_conf.write_text(json.dumps({
            "server": HOST, "server_port": service, "local_address": HOST,
            "local_port": socks, "method": args.method, "password": secret,
            "mode": "tcp_only", "timeout": 8,
        }), encoding="utf8")
        with process([ikeep, str(server_conf)], path, "ikeep", {**os.environ, KEY_ENV: secret}) as (server, _):
            ready(server, service)
            with process([sslocal, "-c", str(client_conf)], path, "sslocal") as (client, _):
                ready(client, socks)
                result = asyncio.run(soak.run(SimpleNamespace(
                    port=socks, requests=None, seconds=args.seconds, concurrency=args.concurrency,
                    size=16384, warmup=1024, timeout=8, check_bound=False,
                    pid=server.pid if Path("/proc/self/stat").exists() else None, settle=args.settle, rate=args.rate, max_fd_growth=0, max_rss_growth_kib=None,
                )))
    return dict(result, method=args.method, target_connections_per_second=args.rate, server_sha256=file_hash(ikeep), client_sha256=file_hash(sslocal))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", required=True)
    cli.add_argument("--sslocal", required=True)
    cli.add_argument("--method", choices=METHODS, default="2022-blake3-aes-128-gcm")
    cli.add_argument("--seconds", type=float, default=30)
    cli.add_argument("--concurrency", type=int, default=32, choices=range(1, 129))
    cli.add_argument("--rate", type=int, help="space out connection starts (per second)")
    cli.add_argument("--settle", type=float, default=1.5, help="idle observation period after each phase")
    args = cli.parse_args()
    if args.rate is not None and not 1 <= args.rate <= 2000:
        cli.error("--rate must be 1..2000")
    if not 0.1 <= args.settle <= 120:
        cli.error("--settle must be 0.1..120")
    if not 1 <= args.seconds <= 86400:
        cli.error("--seconds must be between 1 and 86400")
    result = run(args)
    print(json.dumps(result, indent=2))
    raise SystemExit(int(bool(result["checks_failed"])))
