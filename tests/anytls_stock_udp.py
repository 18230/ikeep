#!/usr/bin/env python3
"""Stock anytls-go SOCKS UDP to two local echo endpoints; generated secrets only."""
import argparse
import contextlib
import json
import os
import secrets
import socket
import tempfile
from pathlib import Path

from trojan_interop import NAME, HOST, executable, file_hash, issue_cert, ports, process, ready, server_text
from trojan_udp_interop import associate, bound_udp, socks_port, one_datagram


def run(args, path):
    ikeep, reference = executable(args.ikeep), executable(args.client)
    with contextlib.ExitStack() as stack:
        cert, key, ca = issue_cert(path)
        mixed, service = ports(2)
        socks = socks_port()
        secret = secrets.token_hex(24)
        cfg = path / "ikeep.yaml"
        cfg.write_text(server_text(mixed, service, cert, key).replace("trojan:", "anytls:"))
        proc, _ = stack.enter_context(process(
            [ikeep, str(cfg)], path, "ikeep", {**os.environ, "IKEEP_TEST_TROJAN_PASSWORD": secret}
        ))
        ready(proc, service)
        uri = f"anytls://{secret}@{HOST}:{service}/?sni={NAME}&insecure=0"
        client, _ = stack.enter_context(process(
            [reference, "-l", f"{HOST}:{socks}", "-s", uri], path, "client",
            {**os.environ, "SSL_CERT_FILE": str(ca)}
        ))
        ready(client, socks)
        origins = [stack.enter_context(bound_udp()) for _ in range(2)]
        udp = stack.enter_context(bound_udp())
        tcp = stack.enter_context(socket.create_connection((HOST, socks), 4))
        associate(tcp, udp)
        for i in range(32):
            one_datagram(udp, origins, i % 2, 25 + i, True)
        return {"server_sha256": file_hash(ikeep), "client_sha256": file_hash(reference),
                "verified_datagrams": 32, "destinations": 2, "cert_check": "not asserted for stock client",
                "passed": True}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", required=True)
    cli.add_argument("--client", required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-anytls-stock-udp-") as tmp:
        print(json.dumps(run(args, Path(tmp)), indent=2))
