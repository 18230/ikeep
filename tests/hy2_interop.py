#!/usr/bin/env python3
"""Official Hysteria 2 over loopback QUIC. Run beside the other interop scripts.

python3 tests/hy2_interop.py --ikeep target/release/ikeep --client /path/to/hysteria
Uses Python 3.9+, OpenSSL, a temporary test CA and synthetic per-run credentials.
The official client is run with update checks off; no Internet test targets.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import secrets
import select
import shutil
import socket
import subprocess
import tempfile
import time

from anytls_interop import ControlledOrigin, HOLD, PARALLEL, listener, trial
from trojan_interop import (HOST, NAME, TIMEOUT, check, exchange, executable, file_hash,
                            issue_cert, ports, process, ready, server_text)
from trojan_udp_interop import (DENY_SECONDS, SIZES, associate, bound_udp, one_datagram,
                                socks_port)

ENV = "IKEEP_TEST_HY2_PASSWORD"


def profile(port, socks, password, ca, name=NAME):
    return {"server": f"{HOST}:{port}", "auth": password, "lazy": False,
            "fastOpen": False, "tls": {"sni": name, "ca": str(ca), "insecure": False},
            "socks5": {"listen": f"{HOST}:{socks}", "disableUDP": False}}


def client(tmp, binary, cfg, label, quic=None):
    if quic:
        cfg["quic"] = quic
    path = tmp / f"{label}.json"
    path.write_text(json.dumps(cfg), encoding="utf8")
    return process([binary, "client", "--disable-update-check", "-c", str(path)],
                   tmp, label, dict(os.environ, HYSTERIA_DISABLE_UPDATE_CHECK="1"))


def datagrams(socks, origins, count, allowed, sizes):
    hits = [0, 0]
    with socket.create_connection((HOST, socks), TIMEOUT) as control, bound_udp() as udp:
        associate(control, udp)
        for i in range(count):
            n = sizes[(i // 2) % len(sizes)] if allowed else 48
            target = i % 2
            try:
                peer = one_datagram(udp, origins, target, n, allowed)
            except (RuntimeError, OSError) as exc:
                raise RuntimeError(f"UDP datagram {i+1}, target {target+1}, "
                                   f"{n} request bytes: {exc}") from exc
            if peer is not None:
                hits[target] += 1
        check(not select.select([*origins, udp], [], [], 0.1)[0], "unexpected residual datagram")
    check(sum(hits) == (count if allowed else 0), "origin UDP count differs")
    return {"client_datagrams_sent": count, "origin_counts": hits, "verified_replies": sum(hits),
            "observation_seconds": None if allowed else DENY_SECONDS}


def concurrent(socks, origin):
    before = origin.accepts
    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        requests = [pool.submit(exchange, socks, origin.server_address[1], False, HOLD)
                    for _ in range(PARALLEL)]
        check(all(r.result() == "verified" for r in requests), "concurrent response failed")
    check(origin.accepts - before == PARALLEL and not origin.errors, "origin barrier failed")
    return {"case": "overlap-barrier", "verified": PARALLEL,
            "origin_accepts": PARALLEL, "request_bytes_each": HOLD, "reply_bytes_each": HOLD + 32}


def negative_client(tmp, binary, port, pw, ca, label, server, tcp, origins, quic=None):
    before = tcp.accepts
    cfg = profile(port, socks_port(), pw, ca)
    with client(tmp, binary, cfg, label, quic) as (child, log):
        status = child.wait(timeout=8)
        details = log.read_text(encoding="utf8", errors="replace").lower()
    check(status != 0 and "connected to server" not in details, f"{label} was not rejected")
    if label == "wrong-test-password":
        check("authentication error" in details, "missing explicit authentication failure")
        evidence = "authentication error reported by official client"
    else:
        check("x509" in details and ("unknown authority" in details or "certificate" in details),
              "missing explicit certificate failure")
        evidence = "x509 error reported by official client"
    check(tcp.accepts == before and not select.select(origins, [], [], 0.15)[0],
          "unexpected target traffic after a negative control")
    check(server.poll() is None, "server exited")
    return {"case": label, "client_exit_code": status, "evidence": evidence,
            "target_tcp_accepts": 0, "target_udp_datagrams": 0}


def transactions(tmp, binary, port, pw, ca, label, server, tcp, origins, include_udp,
                 sizes=SIZES, quic=None):
    socks = socks_port()
    cfg = profile(port, socks, pw, ca)
    row = {"case": label}
    with client(tmp, binary, cfg, label, quic) as (child, log):
        ready(child, socks)
        if label == "positive":
            rows = [trial(socks, tcp, "ipv4", False, 262144, True),
                    trial(socks, tcp, "domain", True, 8193, True),
                    trial(socks, tcp, "short", False, 1, True), concurrent(socks, tcp)]
        elif label == "ip-control":
            rows = [trial(socks, tcp, "ip-before", False, 64, True),
                    trial(socks, tcp, "domain-rejected", True, 64, False),
                    trial(socks, tcp, "ip-after", False, 64, True)]
        elif label == "reject-all":
            rows = [trial(socks, tcp, "ip-rejected", False, 64, False)]
        else:
            rows = [trial(socks, tcp, "restored", False, 64, True)]
        row["tcp"] = rows
        if include_udp and label != "ip-control":
            count = {"positive": 64, "reject-all": 1, "post-controls": 2}[label]
            row["udp"] = datagrams(socks, origins, count, label != "reject-all", sizes)
        check(child.poll() is None and server.poll() is None, f"{label}: process died")
        body = log.read_text(encoding="utf8", errors="replace").lower()
        check("connected to server" in body, "official client did not record a successful connection")
        row["client_connect_log_events"] = body.count("connected to server")
        advertised = '"udpenabled": true' in body
        row["client_reported_udp_enabled"] = advertised
        if include_udp:
            check(advertised, "UDP was not negotiated")
    check(not select.select(origins, [], [], 0.15)[0], "late origin UDP datagram")
    return row


def write_config(tmp, cert, key, mixed, port, phase):
    text = server_text(mixed, port, cert, key).replace(
        "trojan:", "hysteria2:").replace("IKEEP_TEST_TROJAN_PASSWORD", ENV)
    if phase == "ip-control":
        text = text.replace("rules:\n", "rules:\n  - DOMAIN,localhost,REJECT\n")
    elif phase == "reject-all":
        text = text.replace("  - IP-CIDR,127.0.0.1/32,DIRECT\n", "")
        check("DIRECT" not in text, "deny server contains a direct rule")
    path = tmp / f"server-{phase}.yaml"
    path.write_text(text, encoding="utf8")
    return path


def run(args, tmp, tcp, origins):
    ikeep, binary = executable(args.ikeep), executable(args.client)
    # Use one build throughout the run even if a developer rebuilds concurrently.
    ikeep = shutil.copy(ikeep, tmp / Path(ikeep).name)
    quic = {}
    if args.standard_quic:
        quic["disableChromeParrot"] = True
    if args.disable_path_mtu_discovery:
        quic["disablePathMTUDiscovery"] = True
    sizes = tuple(n for n in SIZES if n <= args.max_udp_bytes)
    raw = subprocess.check_output([binary, "version", "--disable-update-check"],
                                  cwd=tmp, text=True, timeout=10)
    version = next(line.split(":", 1)[1].strip() for line in raw.splitlines()
                   if line.strip().startswith("Version:"))
    report = {"os": platform.system(), "arch": platform.machine(),
              "server_sha256": file_hash(ikeep), "client_sha256": file_hash(binary),
              "client": "Hysteria " + version, "transport": "QUIC, TLS with local CA",
              "tests": [], "tls_skip_verification": False,
              "client_quic_overrides": quic, "tcp_only": args.tcp_only}
    cert, key, ca = issue_cert(tmp)
    other = tmp / "other"
    other.mkdir()
    _, _, other_ca = issue_cert(other)
    pw = secrets.token_hex(24)
    env = dict(os.environ, **{ENV: pw})
    for phase in ("ip-control", "reject-all", "positive"):
        mixed, port = ports(1)[0], socks_port()
        path = write_config(tmp, cert, key, mixed, port, phase)
        with process([ikeep, str(path)], tmp, "service-" + phase, env) as (service, _):
            ready(service, mixed)
            time.sleep(0.18)
            report["tests"].append(transactions(tmp, binary, port, pw, ca, phase, service,
                                                tcp, origins, not args.tcp_only, sizes, quic))
            if phase == "positive":
                for label, password, root in (("wrong-test-password", secrets.token_hex(24), ca),
                                              ("untrusted-ca", pw, other_ca)):
                    report["tests"].append(negative_client(tmp, binary, port, password, root,
                                                           label, service, tcp, origins, quic))
                report["tests"].append(transactions(tmp, binary, port, pw, ca, "post-controls",
                                                    service, tcp, origins, not args.tcp_only, sizes, quic))
    check(tcp.accepts == 10 and not tcp.errors, "TCP origin acceptance count mismatch")
    report["verified_tcp_transfers"] = tcp.accepts
    report["rejected_client_logins"] = 2
    report["tcp_policy_controls"] = 2
    if not args.tcp_only:
        report["udp_request_sizes_bytes"] = sizes
        report["udp_reply_sizes_bytes"] = tuple(n + 17 for n in sizes)
        report["verified_udp_replies"] = sum(
            row["udp"]["verified_replies"] for row in report["tests"] if "udp" in row)
        report["udp_policy_controls"] = 1
    report["passed"] = True
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep", default="target/release/ikeep")
    p.add_argument("--client", default="hysteria")
    p.add_argument("--tcp-only", action="store_true")
    p.add_argument("--max-udp-bytes", type=int, choices=(1200, 1392), default=1392,
                   help="largest tested application request, not a transport limit")
    p.add_argument("--standard-quic", action="store_true",
                   help="disable the v2.14 client’s built-in browser imitation")
    p.add_argument("--disable-path-mtu-discovery", action="store_true")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-hy2-") as work, listener(ControlledOrigin) as tcp:
        with bound_udp() as a, bound_udp() as b:
            report = run(args, Path(work), tcp, [a, b])
    contents = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(contents, encoding="utf8")
    print(contents, end="")


if __name__ == "__main__":
    main()


