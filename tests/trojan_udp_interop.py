#!/usr/bin/env python3
"""Loopback-only stock Xray -> ikeep Trojan UDP integration test.

Place beside trojan_interop.py, then run from the project root:
python3 tests/trojan_udp_interop.py --ikeep target/release/ikeep --xray /path/to/xray
Requires Python 3.9+ and the OpenSSL CLI. No downloads, real secrets, or WAN access.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import secrets
import select
import socket
import subprocess
import tempfile
import time

from trojan_interop import (HOST, NAME, PASSWORD_ENV, TIMEOUT, check, executable, file_hash,
                            issue_cert, ports, process, ready, receive, server_text, xray_profile)

ADDR = b"\x01" + socket.inet_aton(HOST)
PREFIX = b"\0\0\0" + ADDR
SIZES = (1, 17, 64, 257, 513, 1024, 1200, 1392)
DENY_SECONDS = 1.3


def bound_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, 0))
    sock.settimeout(TIMEOUT)
    return sock


def socks_port():
    # Xray binds both TCP and UDP on its SOCKS listener.
    for _ in range(25):
        with bound_udp() as udp, socket.socket() as tcp:
            try:
                tcp.bind(udp.getsockname())
                return tcp.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("no loopback port available for SOCKS")


def associate(control, udp):
    control.sendall(b"\x05\x01\x00")
    check(receive(control, 2) == b"\x05\x00", "SOCKS negotiation failed")
    control.sendall(b"\x05\x03\x00" + ADDR + udp.getsockname()[1].to_bytes(2, "big"))
    reply = receive(control, 4)
    check(reply == b"\x05\x00\x00\x01", f"SOCKS UDP associate rejected: {reply.hex()}")
    ip = socket.inet_ntoa(receive(control, 4))
    port = int.from_bytes(receive(control, 2), "big")
    check(ip == HOST and port, "SOCKS UDP relay must be IPv4 loopback")
    udp.connect((ip, port))


def resource_sample(proc):
    check(proc.poll() is None, "ikeep unexpectedly exited")
    if platform.system() != "Linux":
        return None
    base = Path("/proc") / str(proc.pid)
    try:
        return {"fds": len(os.listdir(base / "fd")),
                "rss_kib": int((base / "statm").read_text().split()[1])
                           * os.sysconf("SC_PAGE_SIZE") // 1024}
    except (OSError, IndexError):
        return None


def wait_settled(proc, baseline):
    if baseline is None:
        return None
    deadline = time.monotonic() + TIMEOUT
    stable = 0
    while time.monotonic() < deadline:
        time.sleep(0.1)
        current = resource_sample(proc)
        check(current is not None, "process observations became unavailable")
        stable = stable + 1 if current["fds"] == baseline["fds"] else 0
        if stable >= 3:
            return current
    raise RuntimeError(f"FD count did not settle: {baseline} -> {current}")


def one_datagram(udp, origins, index, size, allowed):
    target = origins[index]
    header = PREFIX + target.getsockname()[1].to_bytes(2, "big")
    payload = secrets.token_bytes(size)
    check(udp.send(header + payload) == len(header) + size, "short send")
    ready_sockets, _, _ = select.select([*origins, udp], [], [], TIMEOUT if allowed else DENY_SECONDS)
    if not allowed:
        check(not ready_sockets, "unexpected datagram during negative control")
        return None
    check(ready_sockets == [target], "missing, out-of-order, or misdirected UDP datagram")
    got, peer = target.recvfrom(65535)
    check(peer[0] == HOST and got == payload, "origin received incorrect request")
    reply = bytes([index]) + payload[::-1] + secrets.token_bytes(16)
    check(target.sendto(reply, peer) == len(reply), "short origin reply")
    packet = udp.recv(65535)
    check(packet == header + reply, "SOCKS reply address, port, or payload mismatch")
    return peer[1]


def run_client(tmp, xray, service, tls_port, ca, password, origins, label, count, allowed):
    socks = socks_port()
    profile = xray_profile(socks, tls_port, ca, NAME, password)
    profile["inbounds"][0]["settings"].update({"udp": True, "ip": HOST})
    path = tmp / f"{label}.json"
    path.write_text(json.dumps(profile), encoding="utf8")
    cmd = [xray, "run", "-c", str(path)]
    subprocess.run(cmd + ["-test"], check=True, timeout=10, cwd=tmp,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    origin_hits = [0, 0]
    source_ports = [set(), set()]
    row = {"case": label, "socks5_udp_associations": 1,
           "datagrams_sent": count, "observed_origin_datagrams": origin_hits}
    with process(cmd, tmp, label) as (child, log):
        ready(child, socks)
        with socket.create_connection((HOST, socks), TIMEOUT) as control, bound_udp() as udp:
            associate(control, udp)
            for n in range(count):
                i = n % 2
                size = SIZES[(n // 2) % len(SIZES)] if allowed else 48
                port = one_datagram(udp, origins, i, size, allowed)
                if port is not None:
                    origin_hits[i] += 1
                    source_ports[i].add(port)
            check(child.poll() is None and service.poll() is None, "test process exited")
            check(not select.select([*origins, udp], [], [], 0.08)[0], "extra datagram")
            row["active_snapshot"] = resource_sample(service)
    check(not select.select(origins, [], [], 0.15)[0], "unexpected late datagram")
    # Do not count local silence as a valid refusal if the client did not
    # dispatch a Trojan UDP request. Xray 26.11.9 emits this at info level.
    records = log.read_text(encoding="utf8", errors="replace")
    events = records.count("proxy/trojan: tunneling request to udp:")
    row["xray_trojan_udp_log_events"] = events
    if not allowed:
        check(events > 0, "negative control inconclusive: Xray showed no Trojan UDP request")
    if allowed:
        check(sum(origin_hits) == count, "incorrect origin count")
        row["verified_replies"] = count
        row["distinct_source_ports_per_origin"] = [len(x) for x in source_ports]
    else:
        check(sum(origin_hits) == 0, "denied target reached")
        row["observation_seconds"] = DENY_SECONDS
    return row


def run(args, tmp, origins):
    ikeep = executable(args.ikeep)
    xray = executable(args.xray)
    info = {"os": platform.system(), "arch": platform.machine(),
            "client": subprocess.check_output([xray, "version"], text=True, timeout=10).splitlines()[0],
            "client_sha256": file_hash(xray), "server_sha256": file_hash(ikeep),
            "transport": "Xray SOCKS5 UDP ASSOCIATE -> Trojan over TLS -> two IPv4 loopback UDP ports",
            "note": "One client association per case; number of Trojan streams is not inferred.",
            "request_sizes_bytes": SIZES, "tests": []}
    cert, key, ca = issue_cert(tmp)
    password = secrets.token_hex(24)
    env = dict(os.environ, **{PASSWORD_ENV: password})
    cases = (
        ("allow", [("two-destinations", password, 64, True),
                   ("test-password-mismatch", secrets.token_hex(24), 1, False),
                   ("after-mismatch", password, 2, True)]),
        ("deny", [("policy-reject", password, 1, False)]),
        ("restore", [("after-policy-restore", password, 2, True)]),
    )
    for phase, tests in cases:
        mixed, tls_port = ports(2)
        config = server_text(mixed, tls_port, cert, key)
        config = "idle-timeout-seconds: 2\n" + config
        if phase == "deny":
            config = config.replace("  - IP-CIDR,127.0.0.1/32,DIRECT\n", "")
            check("DIRECT" not in config, "deny fixture should contain no direct rule")
        path = tmp / f"server-{phase}.yaml"
        path.write_text(config, encoding="utf8")
        with process([ikeep, str(path)], tmp, f"server-{phase}", env=env) as (service, _):
            ready(service, tls_port)
            time.sleep(0.25)
            baseline = resource_sample(service)
            for label, pw, count, allowed in tests:
                row = run_client(tmp, xray, service, tls_port, ca, pw, origins, label, count, allowed)
                row["idle_before"] = baseline
                row["idle_after"] = wait_settled(service, baseline)
                baseline = row["idle_after"]
                info["tests"].append(row)
    info["passed"] = True
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--xray", default="xray")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-udp-") as work, bound_udp() as first, bound_udp() as second:
        info = run(args, Path(work), [first, second])
    text = json.dumps(info, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf8")
    print(text, end="")


if __name__ == "__main__":
    main()

