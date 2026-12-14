#!/usr/bin/env python3
"""Local SS2022 UDP checks for stock sslocal against ikeep, both AES-GCM methods.

Run beside the other interop scripts. Use --wait-idle on Linux to observe
descriptor reclamation beyond the UDP session timeout (roughly 65 seconds).
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import select
import socket
import subprocess
import tempfile
import time

from ss2022_interop import KEY_ENV, METHODS, config, test_key
from trojan_interop import HOST, TIMEOUT, check, executable, file_hash, ports, process, ready
from trojan_udp_interop import (DENY_SECONDS, SIZES, associate, bound_udp, one_datagram,
                                resource_sample, socks_port)


def exercise(tmp, binary, service, ss_port, method, key, origins, label, count, allowed):
    socks = socks_port()
    cfg = {"server": HOST, "server_port": ss_port, "local_address": HOST,
           "local_port": socks, "method": method, "password": key, "mode": "tcp_and_udp"}
    path = tmp / f"client-{label}.json"
    path.write_text(json.dumps(cfg), encoding="utf8")
    hits = [0, 0]
    source_ports = set()
    with process([binary, "-c", str(path)], tmp, label) as (child, _):
        ready(child, socks)
        with socket.create_connection((HOST, socks), TIMEOUT) as control, bound_udp() as udp:
            associate(control, udp)
            for n in range(count):
                i = n % 2
                size = SIZES[(n // 2) % len(SIZES)] if allowed else 48
                port = one_datagram(udp, origins, i, size, allowed)
                if port is not None:
                    hits[i] += 1
                    source_ports.add(port)
            check(not select.select([*origins, udp], [], [], 0.12)[0], "unexpected late packet")
            check(child.poll() is None and service.poll() is None, "test process exited")
            active = resource_sample(service)
    check(not select.select(origins, [], [], 0.2)[0], "unexpected additional UDP datagram")
    check(sum(hits) == (count if allowed else 0), "wrong number of UDP datagrams at origin")
    row = {"case": label, "socks5_udp_associations": 1, "sent_to_sslocal": count,
           "origin_datagrams": hits, "verified_replies": sum(hits),
           "distinct_origin_peer_ports": len(source_ports), "active_snapshot": active}
    if not allowed:
        row["observation_seconds"] = DENY_SECONDS
    return row


def observe(proc, base):
    check(base is not None, "Linux procfs must be accessible with --wait-idle")
    start = time.monotonic()
    previous = None
    samples = []
    stable = 0
    while time.monotonic() - start < 75:
        data = resource_sample(proc)
        check(data is not None, "procfs became inaccessible")
        if data["fds"] != previous:
            samples.append({"t_s": round(time.monotonic() - start, 3), **data})
            previous = data["fds"]
        stable = stable + 1 if data["fds"] == base["fds"] else 0
        if stable >= 3:
            return {"changes": samples, "settled": data,
                    "waited_s": round(time.monotonic() - start, 3)}
        time.sleep(0.25)
    raise RuntimeError("UDP descriptors did not return to baseline within 75s")


def run_method(server, binary, method, length, wait):
    with tempfile.TemporaryDirectory(prefix="ikeep-sst-") as work, bound_udp() as a, bound_udp() as b:
        tmp = Path(work)
        ss_port = socks_port()
        mixed = ports(1)[0]
        while mixed == ss_port:
            mixed = ports(1)[0]
        key = test_key(length)
        daemon = tmp / "server.yaml"
        daemon.write_text(config(ss_port, mixed, method, False), encoding="utf8")
        env = dict(os.environ, **{KEY_ENV: key})
        with process([server, str(daemon)], tmp, "server", env) as (service, _):
            ready(service, ss_port)
            time.sleep(0.25)
            base = resource_sample(service)
            tests = []
            for label, secret, count, allow in (
                ("two-origins", key, 64, True),
                ("test-key-mismatch", test_key(length), 1, False),
                ("after-mismatch", key, 2, True),
            ):
                tests.append(exercise(tmp, binary, service, ss_port, method, secret,
                                      [a, b], label, count, allow))
            cleanup = observe(service, base) if wait else None
            check(service.poll() is None, "server exited during test")
            return {"idle_before": base, "tests": tests, "idle_cleanup": cleanup}


def run(args):
    server, binary = executable(args.ikeep), executable(args.sslocal)
    report = {"os": platform.system(), "arch": platform.machine(),
              "client": subprocess.check_output([binary, "--version"], text=True, timeout=10).strip(),
              "client_sha256": file_hash(binary), "server_sha256": file_hash(server),
              "request_sizes_bytes": SIZES,
              "transport": "SOCKS5 UDP ASSOCIATE -> stock sslocal -> SS2022 UDP -> ikeep -> two loopback ports"}
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {m: pool.submit(run_method, server, binary, m, length, args.wait_idle)
                for m, length in METHODS.items()}
        report["methods"] = {m: job.result() for m, job in jobs.items()}
    report.update(verified_replies=132, mismatch_cases_without_origin_traffic=2, passed=True)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep", default="target/release/ikeep")
    p.add_argument("--sslocal", default="sslocal")
    p.add_argument("--output", type=Path)
    p.add_argument("--wait-idle", action="store_true", help="verify FD reclamation via Linux procfs")
    args = p.parse_args()
    body = json.dumps(run(args), indent=2) + "\n"
    if args.output:
        args.output.write_text(body, encoding="utf8")
    print(body, end="")


if __name__ == "__main__":
    main()

