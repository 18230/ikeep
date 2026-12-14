#!/usr/bin/env python3
"""Check both SS2022 AES-GCM TCP modes against a stock shadowsocks-rust sslocal.

From the project root, with Python 3.9+ and the client already installed:
python3 tests/ss2022_interop.py --ikeep target/release/ikeep --sslocal /path/to/sslocal

Uses only generated keys and temporary loopback listeners. No network downloads.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import tempfile
import time

# These helpers only handle processes, SOCKS5, and the local TCP origin.
from trojan_interop import (HOST, check, exchange, executable, file_hash,
                            local_origin, ports, process, ready)

from trojan_udp_interop import socks_port

KEY_ENV = "IKEEP_TEST_SS2022_KEY"
METHODS = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32}


def test_key(length):
    return base64.b64encode(secrets.token_bytes(length)).decode("ascii")


def config(port, mixed, method, deny_domain):
    rule = "  - DOMAIN,localhost,REJECT\n" if deny_domain else ""
    return (
        f"mixed-port: {mixed}\n"
        "handshake-timeout-seconds: 3\n"
        "idle-timeout-seconds: 3\n"
        "ss2022:\n"
        f"  listen: '{HOST}:{port}'\n"
        f"  method: '{method}'\n"
        f"  key-env: {KEY_ENV}\n"
        f"rules:\n{rule}"
        "  - IP-CIDR,127.0.0.1/32,DIRECT\n"
        "  - MATCH,REJECT\n"
    )


def idle_fds(proc, expect=None):
    if platform.system() != "Linux":
        return None
    fd_path = Path("/proc") / str(proc.pid) / "fd"
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        check(proc.poll() is None, "ikeep exited early")
        time.sleep(0.12)
        try:
            n = len(os.listdir(fd_path))
        except OSError:
            if expect is None:
                return None
            raise
        if expect is None or n == expect:
            return n
    raise RuntimeError(f"descriptor count did not settle to {expect} (last: {n})")


def check_one(socks, origin, label, domain, size, allow):
    before = origin.hits
    result = exchange(socks, origin.server_address[1], domain, size)
    if not allow:
        time.sleep(0.35)
    delta = origin.hits - before
    check((result == "verified") == allow, f"{label}: unexpected SOCKS outcome: {result}")
    check(delta == int(allow), f"{label}: {delta} unexpected origin accepts")
    check(not origin.errors, f"{label}: origin could not verify the framing")
    row = {"case": label, "requested_host": "localhost" if domain else HOST,
           "result": result, "origin_accepts": delta}
    if allow:
        row.update(request_bytes=size, reply_bytes=size + 32)
    return row


def concurrent(socks, origin):
    # Fresh SOCKS and SS connections; test multiple records and concurrent sessions.
    jobs = 32
    before = origin.hits
    with ThreadPoolExecutor(max_workers=8) as pool:
        tasks = [pool.submit(exchange, socks, origin.server_address[1], False, 16384)
                 for _ in range(jobs)]
        check(all(f.result() == "verified" for f in tasks), "invalid response in burst")
    delta = origin.hits - before
    check(delta == jobs and not origin.errors, "unexpected burst count or origin error")
    return {"case": "burst", "verified": jobs, "max_workers": 8, "origin_accepts": delta,
            "request_bytes_each": 16384, "reply_bytes_each": 16416}


def run_phase(tmp, ikeep, sslocal, method, length, origin, deny_domain):
    # ikeep always binds TCP and UDP, even for a TCP-only client.
    service_port = socks_port()
    mixed = ports(1)[0]
    while mixed == service_port:
        mixed = ports(1)[0]
    secret = test_key(length)
    path = tmp / "server.yaml"
    path.write_text(config(service_port, mixed, method, deny_domain), encoding="utf8")
    env = dict(os.environ, **{KEY_ENV: secret})
    first_hit = origin.hits
    result = {"phase": "reject-localhost" if deny_domain else "loopback", "tests": []}
    cases = [("ip-control", secret)] if deny_domain else [
        ("positive", secret), ("mismatch", test_key(length)), ("positive-after-mismatch", secret)
    ]
    with process([ikeep, str(path)], tmp, "ikeep", env) as (server, _):
        try:
            ready(server, service_port)
        except (RuntimeError, TimeoutError) as exc:
            raise RuntimeError(f"ikeep {method} startup: {exc}") from exc
        result["idle_fds_before"] = idle_fds(server)
        for label, client_key in cases:
            socks = ports(1)[0]
            cfg = {"server": HOST, "server_port": service_port,
                   "local_address": HOST, "local_port": socks,
                   "method": method, "password": client_key, "mode": "tcp_only", "timeout": 3}
            # Keep ephemeral fixture material out of argv and reports.
            client_path = tmp / "client.json"
            client_path.write_text(json.dumps(cfg), encoding="utf8")
            with process([sslocal, "-c", str(client_path)], tmp, "sslocal") as (client, _):
                try:
                    ready(client, socks)
                except (RuntimeError, TimeoutError) as exc:
                    raise RuntimeError(f"sslocal {method} {label} startup: {exc}") from exc
                tests = result["tests"]
                if deny_domain:
                    tests.append(check_one(socks, origin, "ip-before", False, 64, True))
                    tests.append(check_one(socks, origin, "domain-rejected", True, 64, False))
                    tests.append(check_one(socks, origin, "ip-after", False, 64, True))
                elif label == "positive":
                    tests.append(check_one(socks, origin, "ipv4", False, 262144, True))
                    tests.append(check_one(socks, origin, "domain", True, 8193, True))
                    tests.append(concurrent(socks, origin))
                elif label == "mismatch":
                    tests.append(check_one(socks, origin, "test-key-mismatch", False, 64, False))
                else:
                    tests.append(check_one(socks, origin, label, False, 64, True))
                check(client.poll() is None and server.poll() is None, f"process exited: {label}")
        result["idle_fds_after"] = idle_fds(server, result["idle_fds_before"])
    check(origin.hits - first_hit == (2 if deny_domain else 35), "unexpected or late connection")
    return result


def run(args):
    ikeep = executable(args.ikeep)
    sslocal = executable(args.sslocal)
    version = subprocess.check_output([sslocal, "--version"], text=True, timeout=10).strip()
    report = {"client": version, "client_sha256": file_hash(sslocal),
              "server_sha256": file_hash(ikeep), "os": platform.system(), "arch": platform.machine(),
              "transport": "SOCKS5 CONNECT -> stock sslocal -> SS2022 TCP -> ikeep -> loopback TCP",
              "methods": {}}
    with tempfile.TemporaryDirectory(prefix="ikeep-ss2022-") as d, local_origin() as origin:
        for method, length in METHODS.items():
            report["methods"][method] = [
                run_phase(Path(d), ikeep, sslocal, method, length, origin, deny_domain)
                for deny_domain in (False, True)
            ]
        check(origin.hits == 74 and not origin.errors, "incorrect total accepted connections")
    report.update(verified_transfers=74, negative_controls=4, passed=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--sslocal", default="sslocal")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    body = json.dumps(run(args), indent=2) + "\n"
    if args.output:
        args.output.write_text(body, encoding="utf8")
    print(body, end="")


if __name__ == "__main__":
    main()

