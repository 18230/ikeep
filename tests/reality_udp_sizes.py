#!/usr/bin/env python3
"""Characterize the loopback Xray SOCKS UDP ingress size boundary.

No payloads, UUIDs, or keys are saved. Counts are measurements, not a pass/fail
gate. The SOCKS5 IPv4 request header contributes 10 bytes to each UDP write.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import tempfile
import uuid

from reality_interop import KEY_ENV, UUID_ENV, XRAY_SHA, config, keypair, profile
from trojan_interop import (HOST, TIMEOUT, check, executable, file_hash, ports, process, ready)
from trojan_udp_interop import PREFIX, associate, bound_udp, socks_port


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep", default="target/release/ikeep")
    p.add_argument("--xray", default="xray")
    p.add_argument("--xray-sha256", default=XRAY_SHA)
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    xray = executable(args.xray)
    digest = file_hash(xray)
    check(digest == args.xray_sha256, "unexpected stock Xray hash")
    with tempfile.TemporaryDirectory(prefix="ikeep-size-check-") as work:
        tmp = Path(work)
        source = executable(args.ikeep)
        ikeep = shutil.copy(source, tmp / Path(source).name)
        user, sid = str(uuid.uuid4()), secrets.token_hex(8)
        private, public = keypair(xray)
        port, mixed = ports(2)
        socks = socks_port()
        server_path = tmp / "local.yaml"
        server_path.write_text(config(port, mixed, "allow", sid), encoding="utf8")
        client_path = tmp / "local.json"
        client_path.write_text(json.dumps(profile(socks, port, user, public, sid, True)),
                               encoding="utf8")
        env = dict(os.environ, **{UUID_ENV: user, KEY_ENV: private})
        report = {"scope": "loopback only; SOCKS5 UDP IPv4 via Xray VLESS REALITY",
                  "server_sha256": file_hash(ikeep), "client_sha256": digest, "measurements": []}
        with process([ikeep, str(server_path)], tmp, "server", env) as (server, _):
            ready(server, mixed)
            cmd = [xray, "run", "-c", str(client_path)]
            with process(cmd, tmp, "client") as (child, _):
                ready(child, socks)
                with socket.create_connection((HOST, socks), TIMEOUT) as control:
                    with bound_udp() as src, bound_udp() as target:
                        associate(control, src)
                        header = PREFIX + target.getsockname()[1].to_bytes(2, "big")
                        report["socks_header_bytes"] = len(header)
                        for n in (4096, 8000, 8181, 8182, 8183, 8191, 8192, 8300, 9000, 64):
                            data = secrets.token_bytes(n)
                            check(src.send(header + data) == n + len(header), "short local write")
                            actual, peer = target.recvfrom(65535)
                            check(peer[0] == HOST and actual and data.startswith(actual),
                                  "unexpected peer or non-prefix bytes")
                            ack = secrets.token_bytes(16)
                            target.sendto(ack, peer)
                            check(src.recv(65535) == header + ack, "wrong reply")
                            report["measurements"].append({"sent_payload_bytes": n,
                                "origin_payload_bytes": len(actual), "intact": data == actual})
                check(server.poll() is None and child.poll() is None, "process stopped")
    body = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(body, encoding="utf8")
    print(body, end="")


if __name__ == "__main__":
    main()

