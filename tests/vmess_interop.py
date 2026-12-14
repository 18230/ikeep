#!/usr/bin/env python3
"""Stock Xray to ikeep over raw VMess AEAD, on generated loopback fixtures only.

python3 tests/vmess_interop.py --ikeep target/release/ikeep --xray /path/to/xray
Add --udp for classic, single-destination VMess UDP. No network downloads.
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
import uuid

from anytls_interop import ControlledOrigin, HOLD, PARALLEL, listener, trial
from trojan_interop import (HOST, TIMEOUT, check, exchange, executable, file_hash,
                            ports, process, ready)
from trojan_udp_interop import (DENY_SECONDS, SIZES, associate, bound_udp, one_datagram,
                                resource_sample, socks_port)

UUID_ENV = "IKEEP_TEST_VMESS_UUID"
CIPHERS = ("aes-128-gcm", "chacha20-poly1305")


def profile(socks, target, test_id, cipher, udp):
    return {
        # Xray otherwise defaults to a cone-style UDP path even without mux.
        "env": {"XRAY_CONE_DISABLED": "true"} if udp else {},
        "log": {"loglevel": "info"},
        "inbounds": [{"protocol": "socks", "listen": HOST, "port": socks,
                      "settings": {"auth": "noauth", "udp": udp, "ip": HOST}}],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {"address": HOST, "port": target, "id": test_id,
                         "alterId": 0, "security": cipher,
                         "multiplex": {"maxInnerConns": 0, "xudpMaxInnerConns": 0}},
            "streamSettings": {"network": "raw", "security": "none"},
            "mux": {"enabled": False},
        }],
    }


def config(port, mixed, policy):
    rules = {
        "allow": ["IP-CIDR,127.0.0.1/32,DIRECT", "MATCH,REJECT"],
        "domain": ["DOMAIN,localhost,REJECT", "IP-CIDR,127.0.0.1/32,DIRECT", "MATCH,REJECT"],
        "reject": ["MATCH,REJECT"],
    }[policy]
    return (f"mixed-port: {mixed}\n"
            "idle-timeout-seconds: 3\n"
            "handshake-timeout-seconds: 3\n"
            "vmess:\n"
            f"  listen: '{HOST}:{port}'\n"
            f"  uuid-env: {UUID_ENV}\n"
            "rules:\n" + "".join(f"  - {r}\n" for r in rules))


def tcp_checks(socks, origin, case):
    if case == "positive":
        rows = [trial(socks, origin, "ipv4", False, 262144, True),
                trial(socks, origin, "domain", True, 8193, True),
                trial(socks, origin, "short", False, 1, True)]
        before = origin.accepts
        with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
            futures = [pool.submit(exchange, socks, origin.server_address[1], False, HOLD)
                       for _ in range(PARALLEL)]
            check(all(f.result() == "verified" for f in futures), "parallel payload failed")
        check(origin.accepts - before == PARALLEL and not origin.errors, "origin barrier failed")
        rows.append({"case": "parallel", "verified": PARALLEL, "origin_accepts": PARALLEL,
                     "request_bytes_each": HOLD, "reply_bytes_each": HOLD + 32})
        return rows
    if case == "reject-domain":
        return [trial(socks, origin, "ip-before", False, 64, True),
                trial(socks, origin, "domain-denied", True, 64, False),
                trial(socks, origin, "ip-after", False, 64, True)]
    return [trial(socks, origin, case, False, 64, case == "after-mismatch")]


def udp_checks(socks, origin, case, log):
    allowed = case in ("positive", "after-mismatch", "after-reject")
    count = 32 if case == "positive" else (2 if allowed else 1)
    hits = 0
    with socket.create_connection((HOST, socks), TIMEOUT) as control, bound_udp() as udp:
        associate(control, udp)
        for i in range(count):
            size = SIZES[i % len(SIZES)] if allowed else 48
            if one_datagram(udp, [origin], 0, size, allowed) is not None:
                hits += 1
        check(not select.select([origin, udp], [], [], 0.12)[0], "unexpected UDP response")
    check(hits == (count if allowed else 0), "unexpected target UDP count")
    row = {"datagrams_sent_to_client": count, "origin_datagrams": hits, "verified_replies": hits,
           "destinations_per_association": 1}
    if not allowed:
        # Silence alone is insufficient: check that Xray attempted dispatch.
        body = log.read_text(encoding="utf8", errors="replace").lower()
        dest = f"udp:{HOST}:{origin.getsockname()[1]}"
        dispatched = any("vmess" in line and dest in line for line in body.splitlines())
        check(dispatched, "negative control inconclusive: missing Xray VMess UDP dispatch")
        row["xray_reported_dispatch"] = True
        row["observation_seconds"] = DENY_SECONDS
    return row


def client_case(tmp, xray, vmess_port, server, cipher, identity, case, tcp, udp):
    socks = socks_port()
    path = tmp / f"{case}.json"
    path.write_text(json.dumps(profile(socks, vmess_port, identity, cipher, udp is not None)),
                    encoding="utf8")
    cmd = [xray, "run", "-c", str(path)]
    subprocess.run(cmd + ["-test"], check=True, timeout=10, cwd=tmp,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    row = {"case": case}
    with process(cmd, tmp, case) as (client, log):
        ready(client, socks)
        if tcp is not None:
            row["tcp"] = tcp_checks(socks, tcp, case)
        if udp is not None:
            row["udp"] = udp_checks(socks, udp, case, log)
        check(client.poll() is None and server.poll() is None, f"process exited during {case}")
    if udp is not None:
        check(not select.select([udp], [], [], 0.15)[0], "late UDP datagram")
    return row


def run_cipher(tmp, ikeep, xray, cipher, test_udp, test_tcp):
    rows = []
    with listener(ControlledOrigin) as tcp, bound_udp() as udp:
        phases = []
        if test_tcp:
            phases.append(("domain", [("reject-domain", True, False)]))
        if test_udp:
            phases.append(("reject", [("policy-reject", False, True)]))
        phases.append(("allow", [("positive", test_tcp, test_udp),
                                 ("test-uuid-mismatch", test_tcp, test_udp),
                                 ("after-mismatch", test_tcp, test_udp)]))
        for policy, cases in phases:
            port, mixed = ports(2)
            identity = str(uuid.uuid4())
            path = tmp / "ikeep.yaml"
            path.write_text(config(port, mixed, policy), encoding="utf8")
            env = dict(os.environ, **{UUID_ENV: identity})
            with process([ikeep, str(path)], tmp, "ikeep", env) as (server, _):
                ready(server, port)
                time.sleep(0.15)
                before = resource_sample(server)
                for label, use_tcp, use_udp in cases:
                    selected = str(uuid.uuid4()) if label == "test-uuid-mismatch" else identity
                    item = client_case(tmp, xray, port, server, cipher, selected, label,
                                       tcp if use_tcp else None, udp if use_udp else None)
                    rows.append(item)
                time.sleep(0.35)
                after = resource_sample(server)
                rows[-1]["phase_idle_before"] = before
                rows[-1]["phase_idle_after"] = after
        check(tcp.accepts == (10 if test_tcp else 0) and not tcp.errors, "unexpected TCP activity")
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep", default="target/release/ikeep")
    p.add_argument("--xray", default="xray")
    p.add_argument("--output", type=Path)
    p.add_argument("--cipher", choices=(*CIPHERS, "both"), default="both")
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--udp", action="store_true", help="include classic fixed-destination UDP")
    modes.add_argument("--udp-only", action="store_true")
    args = p.parse_args()
    ikeep, xray = executable(args.ikeep), executable(args.xray)
    version = subprocess.check_output([xray, "version"], text=True, timeout=10).splitlines()[0]
    report = {"server_sha256": file_hash(ikeep), "client": version,
              "client_sha256": file_hash(xray), "os": platform.system(), "arch": platform.machine(),
              "transport": "raw VMess AEAD over loopback", "alterId": 0, "mux": False,
              "results": {}}
    methods = CIPHERS if args.cipher == "both" else [args.cipher]
    test_udp = args.udp or args.udp_only
    for cipher in methods:
        with tempfile.TemporaryDirectory(prefix="ikeep-vmess-") as work:
            report["results"][cipher] = run_cipher(
                Path(work), ikeep, xray, cipher, test_udp, not args.udp_only)
    cases = [case for rows in report["results"].values() for case in rows]
    tcp = [t for case in cases for t in case.get("tcp", [])]
    if tcp:
        report["verified_tcp_transfers"] = sum(t["origin_accepts"] for t in tcp)
        report["tcp_controls_without_origin_traffic"] = sum(t["origin_accepts"] == 0 for t in tcp)
    if test_udp:
        udp = [case["udp"] for case in cases if "udp" in case]
        report["xray_udp_mode"] = "XRAY_CONE_DISABLED=true (test client only)"
        report["udp_payload_sizes"] = SIZES
        report["verified_udp_replies"] = sum(t["verified_replies"] for t in udp)
        report["udp_controls_without_origin_traffic"] = sum(t["origin_datagrams"] == 0 for t in udp)
    report["passed"] = True
    contents = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(contents, encoding="utf8")
    print(contents, end="")


if __name__ == "__main__":
    main()

