"""Exercise a blocked upload and a healthy stream in the same AnyTLS v2 session."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import time

from anytls_uot import ENV, address, frame, get_frame
from trojan_interop import HOST, NAME, check, executable, file_hash, issue_cert, ports, process, ready


def run(binary, root):
    cert, key, ca = issue_cert(root)
    mixed, port = ports(2)
    cfg = root/"server.yaml"
    cfg.write_text(json.dumps({"mixed-port":mixed, "anytls":{
        "listen":f"{HOST}:{port}", "certificate":str(cert), "private-key":str(key),
        "password-env":ENV}, "rules":["IP-CIDR,127.0.0.1/32,DIRECT","MATCH,REJECT"]}))
    secret = secrets.token_hex(24)
    context = ssl.create_default_context(cafile=str(ca))
    with process([binary,str(cfg)], root, "server", {**os.environ,ENV:secret}) as (daemon, log):
        ready(daemon,port)
        with socket.socket() as origin, socket.create_connection((HOST,port),5) as raw, \
                context.wrap_socket(raw,server_hostname=NAME) as sock:
            origin.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
            origin.settimeout(4)
            origin.bind((HOST,0))
            origin.listen()
            target = address(origin.getsockname())
            sock.sendall(hashlib.sha256(secret.encode()).digest()+b"\0\0"+frame(4,0,b"v=2"))
            check(get_frame(sock)==(10,0,b"v=2"), "missing settings")
            sock.sendall(frame(1,1)+frame(2,1,target))
            check(get_frame(sock)==(7,1,b""), "missing stream acknowledgment")
            with origin.accept()[0]:
                chunk = frame(2,1,bytes(32768))
                start = time.monotonic()
                for _ in range(256):
                    sock.sendall(chunk)
                sock.sendall(frame(1,2)+frame(2,2,target+b"ping"))
                events = {get_frame(sock),get_frame(sock)}
                check(events == {(3,1,b""),(7,2,b"")}, "unexpected stream lifecycle")
                with origin.accept()[0] as fast:
                    fast.settimeout(3)
                    check(fast.makefile("rb").read(4)==b"ping","healthy stream request")
                    fast.sendall(b"pong")
                    check(get_frame(sock)==(2,2,b"pong"),"healthy stream response")
                elapsed = time.monotonic()-start
                check(elapsed < 1.0,"slow stream stalled session for one second")
    lines = [line for line in log.read_text().splitlines() if "totals protocol=anytls " in line]
    check(lines and "capacity=1 " in lines[-1] and secret not in lines[-1], "overload counter missing")
    return dict(server_sha256=file_hash(binary),elapsed_seconds=round(elapsed,4),
                stalled_upload_mib=8,healthy_roundtrip=True,passed=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--ikeep",required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(executable(cli.parse_args().ikeep),Path(tmp))))
