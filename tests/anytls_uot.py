#!/usr/bin/env python3
"""Test AnyTLS UoT v2 with verified TLS and a direct wire fixture (loopback only)."""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import tempfile
import time

from trojan_interop import HOST, NAME, executable, file_hash, issue_cert, ports, process, ready, receive
from trojan_load import stats
from trojan_udp_local import Echo

ENV = "IKEEP_TEST_ANYTLS_PASSWORD"


def frame(command, stream, body=b""):
    return struct.pack("!BIH", command, stream, len(body)) + body


def get_frame(sock):
    command, stream, length = struct.unpack("!BIH", receive(sock, 7))
    return command, stream, receive(sock, length) if length else b""


def address(addr, uot=False):
    host, port = addr
    ip = ipaddress.ip_address(host)
    kind = (0 if ip.version == 4 else 1) if uot else (1 if ip.version == 4 else 4)
    return bytes([kind]) + ip.packed + struct.pack("!H", port)


def packet(addr, payload, connected):
    hdr = b"" if connected else address(addr, True)
    return hdr + struct.pack("!H", len(payload)) + payload


def run(args, tmp):
    exe = executable(args.ikeep)
    cert, key, ca = issue_cert(tmp)
    context = ssl.create_default_context(cafile=str(ca))
    target = ports(2)
    secret = secrets.token_hex(32)
    conf = tmp / "ikeep.yaml"
    conf.write_text(
        f"mixed-port: {target[1]}\nanytls:\n  listen: '127.0.0.1:{target[0]}'\n"
        f"  certificate: {json.dumps(str(cert))}\n  private-key: {json.dumps(str(key))}\n"
        f"  password-env: {ENV}\n"
        "rules: ['IP-CIDR,127.0.0.1/32,DIRECT','IP-CIDR6,::1/128,DIRECT','MATCH,REJECT']\n",
        encoding="utf-8",
    )
    with contextlib.ExitStack() as stack:
        first = Echo(HOST, inject=True)
        stack.callback(first.close)
        try:
            second = Echo("::1")
        except OSError:
            second = Echo(HOST)
        stack.callback(second.close)
        runner, _ = stack.enter_context(process([exe, str(conf)], tmp, "ikeep", {**os.environ, ENV: secret}))
        ready(runner, target[0])
        time.sleep(0.2)
        initial = stats(runner.pid)
        with socket.create_connection((HOST, target[0]), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=NAME) as sock:
                tls = sock.version()
                proof = hashlib.sha256(secret.encode()).digest()
                target_name = b"sp.v2.udp-over-tcp.arpa"
                magic = bytes([3, len(target_name)]) + target_name + b"\0\0"
                sock.sendall(proof + b"\0\0" + frame(4, 0, b"v=2\nclient=ikeep-test") + frame(8, 73))
                assert get_frame(sock) == (10, 0, b"v=2")
                assert get_frame(sock) == (9, 73, b"")
                sock.sendall(frame(1, 1) + frame(2, 1, magic + b"\x01" + address(first.address))
                             + frame(1, 2) + frame(2, 2, magic + b"\0" + address(("0.0.0.0", 0))))
                assert {get_frame(sock), get_frame(sock)} == {(7, 1, b""), (7, 2, b"")}
                got = 0
                for i in range(16):
                    one = packet(first.address, bytes([i]) + b"x" * 1400, True)
                    left = packet(first.address, bytes([i]) + b"left", False)
                    right = packet(second.address, bytes([i]) + b"right", False)
                    sock.sendall(frame(2, 1, one[:13]) + frame(2, 2, left + right)
                                 + frame(2, 1, one[13:]))
                    answers = {1: bytearray(), 2: bytearray()}
                    wanted = len(one) + len(left) + len(right)
                    while sum(len(buf) for buf in answers.values()) < wanted:
                        kind, stream, body = get_frame(sock)
                        assert kind == 2 and stream in answers, (kind, stream)
                        answers[stream].extend(body)
                    assert answers[1] == one
                    assert answers[2] in (left + right, right + left)
                    got += 3
                sock.sendall(frame(3, 1) + frame(3, 2))
        time.sleep(0.5)
        final = stats(runner.pid)
        if initial and final:
            assert initial["fd"] == final["fd"], (initial, final)
        return {"server_sha256": file_hash(exe), "tls": tls, "verified_datagrams": got,
                "verified_uot_v2_connected_and_unconnected": True,
                "ipv6": ":" in second.address[0], "multiplexed_logical_streams": 2,
                "frame_split_and_coalescing_verified": True, "udp_unexpected_source_rejected": True,
                "idle_baseline": initial, "idle_after": final, "passed": True}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-anytls-uot-") as directory:
        print(json.dumps(run(args, Path(directory)), indent=2))
