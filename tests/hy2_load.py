#!/usr/bin/env python3
"""Loopback Hysteria 2 TCP load test through an installed official client."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from types import SimpleNamespace

import soak
from hy2_interop import ENV, client, profile, write_config
from trojan_interop import executable, file_hash, issue_cert, ports, process, ready


def run(args):
    ikeep, hy=executable(args.ikeep), executable(args.client)
    with tempfile.TemporaryDirectory(prefix="ikeep-hy2-load-") as directory:
        tmp=Path(directory)
        cert,key,ca=issue_cert(tmp)
        mixed,service,socks=ports(3)
        secret=secrets.token_hex(24)
        cfg=write_config(tmp,cert,key,mixed,service,"allow")
        with process([ikeep,str(cfg)],tmp,"ikeep",{**os.environ,ENV:secret}) as (server,_):
            time.sleep(0.15)
            with client(tmp,hy,profile(service,socks,secret,ca),"client") as (child,_):
                ready(child,socks)
                soak.CASES=("socks5/origin-fin",) if args.origin_first else ("socks5/client-fin",)
                data=asyncio.run(soak.run(SimpleNamespace(
                    port=socks,requests=None,rate=args.rate,seconds=args.seconds,concurrency=32,size=16384,
                    warmup=512,timeout=8,check_bound=False,pid=server.pid if Path("/proc/self/stat").exists() else None,settle=1.5,
                    max_fd_growth=0,max_rss_growth_kib=None
                )))
    data.update(target_connections_per_second=args.rate,server_sha256=file_hash(ikeep),client_sha256=file_hash(hy),
                client_version=subprocess.check_output([hy,"version"], text=True).split("Version:")[-1].splitlines()[0].strip())
    return data


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep",required=True)
    cli.add_argument("--client",required=True)
    cli.add_argument("--seconds",type=float,default=15)
    cli.add_argument("--origin-first",action="store_true")
    cli.add_argument("--rate",type=int)
    args=cli.parse_args()
    if args.rate is not None and not 1 <= args.rate <= 2000:
        cli.error("rate out of range")
    if not 1 <= args.seconds <= 86400:
        cli.error("seconds out of range")
    data=run(args)
    print(json.dumps(data,indent=2))
    raise SystemExit(int(bool(data["checks_failed"])))
