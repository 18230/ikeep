"""Run both FIN orders against two standalone clients. Never whitelist a failure."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def run(args):
    results = []
    for protocol, client, option in [("vmess",args.xray,"--xray"),
                                      ("hy2",args.hysteria,"--client")]:
        script = Path(__file__).with_name(protocol+"_load.py")
        for order in ("client","origin"):
            cmd = [sys.executable,"-B",str(script),"--ikeep",str(args.ikeep.resolve()),
                   option,str(client.resolve()),"--rate","200","--seconds","5"]
            if order == "origin":
                cmd.append("--origin-first")
            process = subprocess.run(cmd,capture_output=True,timeout=150,text=True)
            if process.stdout:
                record = json.loads(process.stdout)
            else:
                record = {"checks_failed":["test process exited without a report"]}
            passed = (process.returncode == 0 and not record["checks_failed"]
                      and record["warmup"]["ok"] == 512 and record["load"]["ok"] == 1000
                      and record["load"]["failed"] == 0)
            results.append(dict(protocol=protocol,first=order,passed=passed,report=record))
    return dict(passed=all(r["passed"] for r in results),tests=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    for key in ["ikeep","xray","hysteria"]:
        cli.add_argument("--"+key,required=True,type=Path)
    result = run(cli.parse_args())
    print(json.dumps(result,indent=2))
    raise SystemExit(int(not result["passed"]))
