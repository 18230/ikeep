#!/usr/bin/env python3
"""Run the release regression matrix against installed stock clients, loopback only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parent.parent


def run_test(item, tmp, args):
    label,filename,flags,native_report=item
    output=tmp/(label+".json")
    params=[sys.executable,str(ROOT/"tests"/filename),"--ikeep",str(args.ikeep.resolve()),*flags]
    if label == "tuic_tcp_udp" and args.tuic_sha256:
        params += ["--client-sha256",args.tuic_sha256]
    if label == "reality_tcp_udp" and args.xray_sha256:
        params += ["--xray-sha256",args.xray_sha256]
    if native_report:
        params += ["--output",str(output)]
    result=subprocess.run(params,capture_output=True,text=True,timeout=210,cwd=ROOT)
    data=None
    if result.returncode==0:
        current=output.read_text(encoding="utf-8") if native_report else result.stdout
        data=json.loads(current)
    return {"case":label,"passed":result.returncode==0,"report":data,
            "failure":None if result.returncode==0 else result.stderr.splitlines()[-1:]}


def run(args):
    xray,ss,anytls,hy,tuic=map(lambda p:str(p.resolve()),(args.xray,args.sslocal,args.anytls,args.hysteria,args.tuic))
    matrix=[
        ("trojan_tcp","trojan_interop.py",["--xray",xray],True),
        ("trojan_udp","trojan_udp_interop.py",["--xray",xray],True),
        ("ss2022_tcp","ss2022_interop.py",["--sslocal",ss],True),
        ("ss2022_udp","ss2022_udp_interop.py",["--sslocal",ss],True),
        ("anytls_tcp","anytls_interop.py",["--client",anytls],True),
        ("anytls_udp","anytls_stock_udp.py",["--client",anytls],False),
        ("vmess_tcp_udp","vmess_interop.py",["--xray",xray,"--udp"],True),
        ("hysteria2_tcp_udp","hy2_interop.py",["--client",hy],True),
        ("tuic_tcp_udp","tuic_interop.py",["--client",tuic],True),
        ("reality_tcp_udp","reality_interop.py",["--xray",xray],True),
    ]
    with tempfile.TemporaryDirectory(prefix="ikeep-matrix-") as d,ThreadPoolExecutor(max_workers=args.jobs) as workers:
        tmp=Path(d)
        results=list(workers.map(lambda item:run_test(item,tmp,args),matrix))
    return {"server_sha256":hashlib.sha256(args.ikeep.read_bytes()).hexdigest(),
            "verified_cases":sum(row["passed"] for row in results),"total_cases":len(results),
            "cases":results,"passed":all(case["passed"] for case in results)}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for key in ("ikeep","xray","sslocal","anytls","hysteria","tuic"):
        cli.add_argument("--"+key,required=True,type=Path)
    cli.add_argument("--jobs",choices=(1,2,3,4),type=int,default=2)
    cli.add_argument("--tuic-sha256")
    cli.add_argument("--xray-sha256")
    args=cli.parse_args()
    result=run(args)
    print(json.dumps(result,indent=2))
    raise SystemExit(int(not result["passed"]))
