"""Start all seven local protocol listeners in one ikeep process; no WAN traffic."""
import argparse
import base64
import errno
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import uuid

from trojan_interop import HOST, NAME, executable, file_hash, issue_cert, ports, process, ready


def main(args, path):
    binary=executable(args.ikeep)
    cert,key,_=issue_cert(path)
    names=("mixed","trojan","ss2022","anytls","vmess","hysteria2","tuic","reality")
    p=dict(zip(names,ports(len(names)),strict=True))
    config={
        "mixed-port":p["mixed"],
        "rules":["IP-CIDR,127.0.0.1/32,DIRECT","MATCH,REJECT"],
    }
    for name in ("trojan","anytls","hysteria2","tuic"):
        config[name]={"listen":f"{HOST}:{p[name]}","certificate":str(cert),"private-key":str(key),
                      "password-env":"IKEEP_FIXTURE_PASSWORD"}
    config["tuic"]["uuid-env"]="IKEEP_FIXTURE_UUID"
    config["ss2022"]={"listen":f"{HOST}:{p['ss2022']}","method":"2022-blake3-aes-128-gcm","key-env":"IKEEP_FIXTURE_SS"}
    config["vmess"]={"listen":f"{HOST}:{p['vmess']}","uuid-env":"IKEEP_FIXTURE_UUID"}
    config["reality"]={"listen":f"{HOST}:{p['reality']}","uuid-env":"IKEEP_FIXTURE_UUID",
                       "private-key-env":"IKEEP_FIXTURE_REALITY","server-name":NAME,"short-id":secrets.token_hex(8)}
    cfg=path/"listeners.yaml"
    cfg.write_text(json.dumps(config),encoding="utf-8")  # JSON is valid YAML.
    encode=lambda n,alt=False:(base64.urlsafe_b64encode if alt else base64.b64encode)(secrets.token_bytes(n)).decode()
    env={**os.environ,"IKEEP_FIXTURE_PASSWORD":secrets.token_hex(24),"IKEEP_FIXTURE_UUID":str(uuid.uuid4()),
         "IKEEP_FIXTURE_SS":encode(16),"IKEEP_FIXTURE_REALITY":encode(32,True).rstrip("=")}
    tcp=("mixed","trojan","ss2022","anytls","vmess","reality")
    udp=("ss2022","hysteria2","tuic")
    with process([binary,str(cfg)],path,"ikeep",env) as (daemon,_):
        for n in tcp:ready(daemon,p[n])
        for n in udp:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                try:s.bind((HOST,p[n]))
                except OSError as e:
                    if e.errno!=errno.EADDRINUSE and getattr(e,"winerror",None)!=10048:raise
                else:raise AssertionError(f"{n} UDP port not bound")
        if daemon.poll() is not None:raise RuntimeError("ikeep unexpectedly exited")
    for n in udp:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.bind((HOST,p[n]))
    return {"server_sha256":file_hash(binary),"active_tcp":tcp,"active_udp":udp,
            "shared_process":True,"udp_released_after_exit":True,"passed":True}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep",required=True)
    args=cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-listeners-") as d:
        print(json.dumps(main(args,Path(d)),indent=2))
