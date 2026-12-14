"""TCP round-trip workload; unlike hy2_load.py, does not test half-close."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import tempfile
import time

from hy2_interop import ENV, client, profile, write_config
from trojan_interop import exchange, executable, file_hash, issue_cert, local_origin, ports, process, ready
from trojan_load import stats


def run(args):
    ikeep,hy=executable(args.ikeep),executable(args.client)
    with tempfile.TemporaryDirectory(prefix="ikeep-hy2-roundtrip-") as directory,local_origin() as origin:
        tmp=Path(directory)
        cert,key,ca=issue_cert(tmp)
        mixed,service,socks=ports(3)
        secret=secrets.token_hex(24)
        cfg=write_config(tmp,cert,key,mixed,service,"allow")
        with process([ikeep,str(cfg)],tmp,"ikeep",{**os.environ,ENV:secret}) as (server,_):
            time.sleep(0.15)
            with client(tmp,hy,profile(service,socks,secret,ca),"client") as (child,_):
                ready(child,socks)
                with ThreadPoolExecutor(max_workers=32) as pool:
                    def req(_):
                        t=time.monotonic()
                        result=exchange(socks,origin.server_address[1],False,16384)
                        return result,time.monotonic()-t
                    assert all(status=="verified" for status,_ in pool.map(req,range(128)))
                    time.sleep(.4)
                    before=stats(server.pid)
                    start=time.monotonic()
                    data=list(pool.map(req,range(args.count)))
                    duration=time.monotonic()-start
                    time.sleep(.5)
                    after=stats(server.pid)
        durations=sorted(s for result,s in data if result=="verified")
        failures=len(data)-len(durations)
        return {"server_sha256":file_hash(ikeep),"client_sha256":file_hash(hy),"count":len(data),
                "verified":len(durations),"failed":failures,"concurrency":32,
                "duration_seconds":round(duration,3),
                "p95_ms":round(1000*durations[min(len(durations)-1,(95*len(durations)+99)//100-1)],2) if durations else None,
                "idle_before":before,"idle_after":after,"passed":failures==0}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep",required=True)
    cli.add_argument("--client",required=True)
    cli.add_argument("--count",type=int,default=3000)
    args=cli.parse_args()
    if not 1 <= args.count <= 100000:cli.error("count out of range")
    report=run(args)
    print(json.dumps(report,indent=2))
    raise SystemExit(int(not report["passed"]))
