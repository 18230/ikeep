"""TCP round trips through the official TUIC client, loopback only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import uuid

from trojan_interop import exchange, executable, file_hash, issue_cert, local_origin, ports, process, ready
from trojan_load import stats
from tuic_interop import PASS_ENV, UUID_ENV, config, profile


def run(args):
    ikeep, client=executable(args.ikeep),executable(args.client)
    with tempfile.TemporaryDirectory(prefix="ikeep-tuic-load-") as directory,local_origin() as origin:
        tmp=Path(directory)
        cert,key,ca=issue_cert(tmp)
        mixed,service,socks=ports(3)
        uid,password=str(uuid.uuid4()),secrets.token_hex(24)
        server_path=config(tmp,"allow",mixed,service,cert,key)
        client_path=tmp/"client.json"
        client_path.write_text(json.dumps(profile(service,socks,uid,password,ca,"native")))
        with process([ikeep,str(server_path)],tmp,"ikeep",{**os.environ,UUID_ENV:uid,PASS_ENV:password}) as (server,_):
            time.sleep(.15)
            with process([client,"-c",str(client_path)],tmp,"tuic") as (cli,_):
                ready(cli,socks)
                with ThreadPoolExecutor(max_workers=32) as pool:
                    def req(_):
                        t=time.monotonic()
                        result=exchange(socks,origin.server_address[1],False,16384)
                        return result,time.monotonic()-t
                    assert all(result=="verified" for result,_ in pool.map(req,range(128)))
                    time.sleep(.4)
                    before=stats(server.pid)
                    start=time.monotonic()
                    data=list(pool.map(req,range(args.count)))
                    duration=time.monotonic()-start
                    time.sleep(1)
                    after=stats(server.pid)
    times=sorted(t for result,t in data if result=="verified")
    return {"server_sha256":file_hash(ikeep),"client_sha256":file_hash(client),"count":len(data),
            "verified":len(times),"failed":len(data)-len(times),"concurrency":32,"duration_seconds":round(duration,3),
            "p95_ms":round(1000*times[min(len(times)-1,(95*len(times)+99)//100-1)],2) if times else None,
            "idle_before":before,"idle_after":after,"passed":len(times)==len(data)}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep",required=True)
    p.add_argument("--client",required=True)
    p.add_argument("--count",type=int,default=3000)
    args=p.parse_args()
    if not 1<=args.count<=100000:p.error("count out of range")
    result=run(args)
    print(json.dumps(result,indent=2))
    raise SystemExit(int(not result["passed"]))
