"""VLESS REALITY TCP round-trip baseline through stock Xray on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import time
import uuid

from reality_interop import KEY_ENV, UUID_ENV, config, keypair, profile
from trojan_interop import exchange, executable, file_hash, local_origin, ports, process, ready
from trojan_load import stats


def run(args):
    server,xray=executable(args.ikeep),executable(args.xray)
    with tempfile.TemporaryDirectory(prefix="ikeep-reality-load-") as d,local_origin() as origin:
        p=Path(d)
        service,mixed,socks=ports(3)
        sid=os.urandom(8).hex()
        uid=str(uuid.uuid4())
        priv,pub=keypair(xray)
        sp,cp=p/"server.yaml",p/"client.json"
        sp.write_text(config(service,mixed,"allow",sid),encoding="utf-8")
        cp.write_text(json.dumps(profile(socks,service,uid,pub,sid,False)),encoding="utf-8")
        with process([server,str(sp)],p,"ikeep",{**os.environ,UUID_ENV:uid,KEY_ENV:priv}) as (daemon,_):
            ready(daemon,service)
            with process([xray,"run","-c",str(cp)],p,"xray") as (client,_):
                ready(client,socks)
                with ThreadPoolExecutor(max_workers=32) as workers:
                    def req(_):
                        t=time.monotonic()
                        result=exchange(socks,origin.server_address[1],False,16384)
                        return result,time.monotonic()-t
                    assert all(result=="verified" for result,_ in workers.map(req,range(128)))
                    time.sleep(.4)
                    before=stats(daemon.pid)
                    start=time.monotonic()
                    data=list(workers.map(req,range(args.count)))
                    duration=time.monotonic()-start
                    time.sleep(1)
                    after=stats(daemon.pid)
    times=sorted(t for result,t in data if result=="verified")
    return {"server_sha256":file_hash(server),"client_sha256":file_hash(xray),"count":len(data),
            "verified":len(times),"failed":len(data)-len(times),"concurrency":32,"duration_seconds":round(duration,3),
            "p95_ms":round(1000*times[min(len(times)-1,(95*len(times)+99)//100-1)],2) if times else None,
            "idle_before":before,"idle_after":after,"passed":len(times)==len(data)}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep",required=True)
    p.add_argument("--xray",required=True)
    p.add_argument("--count",type=int,default=1500)
    args=p.parse_args()
    if not 1<=args.count<=100000:p.error("count out of range")
    report=run(args)
    print(json.dumps(report,indent=2))
    raise SystemExit(int(not report["passed"]))
