#!/usr/bin/env python3
"""30-second VMess baseline through an installed Xray client, loopback only."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import uuid

import soak
from trojan_interop import executable, file_hash, ports, process, ready
from vmess_interop import config, profile


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", required=True)
    cli.add_argument("--xray", required=True)
    cli.add_argument("--rate",type=int,help="limit measured starts per second")
    cli.add_argument("--seconds", type=float, default=30)
    cli.add_argument("--origin-first", action="store_true", help="run the separate origin-first half-close check")
    cli.add_argument("--direct-control",action="store_true",help="use Xray freedom to isolate SOCKS half-close behavior")
    args=cli.parse_args()
    if args.rate is not None and not 1 <= args.rate <= 2000:
        cli.error("rate out of range")
    if not 1 <= args.seconds <= 86400:
        cli.error("seconds out of range")
    ikeep,xray=executable(args.ikeep),executable(args.xray)
    with tempfile.TemporaryDirectory(prefix="ikeep-vmess-load-") as raw:
        path=Path(raw)
        server,mixed,socks=ports(3)
        test_id=str(uuid.uuid4())
        sp,cp=path/"service.yaml",path/"client.json"
        sp.write_text(config(server,mixed,"allow"),encoding="utf-8")
        cfg=profile(socks,server,test_id,"aes-128-gcm",False)
        if args.direct_control:
            cfg["outbounds"]=[{"protocol":"freedom"}]
        cp.write_text(json.dumps(cfg),encoding="utf-8")
        with process([ikeep,str(sp)],path,"ikeep",{**os.environ,"IKEEP_TEST_VMESS_UUID":test_id}) as (p,_):
            ready(p,server)
            with process([xray,"run","-c",str(cp)],path,"xray") as (c,_):
                ready(c,socks)
                soak.CASES=("socks5/origin-fin",) if args.origin_first else ("socks5/client-fin",)
                data=asyncio.run(soak.run(SimpleNamespace(
                    port=socks,requests=None,rate=args.rate,seconds=args.seconds,concurrency=32,size=16384,
                    warmup=512,timeout=8,check_bound=False,pid=p.pid if Path("/proc/self/stat").exists() else None,settle=1.5,
                    max_fd_growth=0,max_rss_growth_kib=None
                )))
    data.update(target_connections_per_second=args.rate,direct_control=args.direct_control,server_sha256=None if args.direct_control else file_hash(ikeep),client_sha256=file_hash(xray))
    print(json.dumps(data,indent=2))
    raise SystemExit(int(bool(data["checks_failed"])))
