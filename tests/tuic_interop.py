#!/usr/bin/env python3
"""Stock TUIC v5 loopback interoperability. Run beside the other interop tests.

python3 tests/tuic_interop.py --client /path/to/tuic-client --ikeep target/release/ikeep
Requires Python 3.9+, OpenSSL and the unmodified TUIC project reference client 1.0.0.
The default pin is for x86_64-unknown-linux-gnu. For another platform supply the
corresponding SHA-256 from the release's .sha256sum with --client-sha256.
No downloads or non-loopback targets. Certificates and credentials are disposable.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import secrets
import select
import shutil
import subprocess
import tempfile
import time
import uuid

from anytls_interop import ControlledOrigin, listener, trial
from hy2_interop import concurrent, datagrams
from trojan_interop import (HOST, NAME, check, executable, file_hash, issue_cert, ports,
                            process, ready, server_text)
from trojan_udp_interop import SIZES, bound_udp, resource_sample, socks_port

CLIENT_SHA = "8224772f1f363ee94870ca7b341845096dc1a0c99916fe9319e330c2d32ed0e7"
UUID_ENV = "IKEEP_TEST_TUIC_UUID"
PASS_ENV = "IKEEP_TEST_TUIC_PASSWORD"
PACKETS = SIZES + (1500, 2048, 4096, 8192)


def profile(port, socks, user, password, ca, mode):
    # The relay address is hard-coded to loopback; NAME is only the TLS identity.
    return {
        "relay": {"server": f"{NAME}:{port}", "ip": HOST, "uuid": user, "password": password,
                  "certificates": [str(ca)], "disable_native_certs": True,
                  "udp_relay_mode": mode, "alpn": ["h3"], "zero_rtt_handshake": False,
                  "timeout": "3s"},
        "local": {"server": f"{HOST}:{socks}", "max_packet_size": 16384},
        "log_level": "info",
    }


def config(tmp, phase, mixed, port, cert, key):
    text = server_text(mixed, port, cert, key).replace("trojan:", "tuic:")
    text = text.replace("IKEEP_TEST_TROJAN_PASSWORD", PASS_ENV)
    text = text.replace("  password-env:", f"  uuid-env: {UUID_ENV}\n  password-env:")
    if phase == "ip-control":
        text = text.replace("rules:\n", "rules:\n  - DOMAIN,localhost,REJECT\n")
    elif phase == "reject-all":
        text = text.replace("  - IP-CIDR,127.0.0.1/32,DIRECT\n", "")
        check("DIRECT" not in text, "unexpected allow rule in reject-all profile")
    path = tmp / f"server-{phase}.yaml"
    path.write_text(text, encoding="utf8")
    return path


def transaction(tmp, binary, server, port, user, password, ca, tcp, origins, label, mode):
    socks = socks_port()
    cfg = profile(port, socks, user, password, ca, mode)
    path = tmp / f"{label}-{mode}.json"
    path.write_text(json.dumps(cfg), encoding="utf8")
    row = {"case": label, "udp_mode": mode}
    negative = label in {"wrong-password", "wrong-uuid", "untrusted-ca", "reject-all"}
    before = tcp.accepts
    with process([binary, "-c", str(path)], tmp, f"{label}-{mode}") as (child, log):
        ready(child, socks)
        if label == "positive":
            row["tcp"] = [trial(socks, tcp, "ipv4", False, 262144, True),
                          trial(socks, tcp, "domain", True, 8193, True),
                          trial(socks, tcp, "short", False, 1, True),
                          concurrent(socks, tcp)]
        elif label == "ip-control":
            row["tcp"] = [trial(socks, tcp, "ip-before", False, 64, True),
                          trial(socks, tcp, "domain-blocked", True, 64, False),
                          trial(socks, tcp, "ip-after", False, 64, True)]
        else:
            row["tcp"] = [trial(socks, tcp, label, False, 64, not negative)]

        if label != "ip-control":
            count = 1 if negative else (6 * len(PACKETS) if label == "positive" else 2)
            row["udp"] = datagrams(socks, origins, count, not negative, PACKETS)
        check(server.poll() is None and child.poll() is None, f"{label}: process stopped")
        body = log.read_text(encoding="utf8", errors="replace").lower()
        row["relay_connection_events"] = body.count("[relay] connection established")
        if label == "untrusted-ca":
            check("unknownissuer" in body and row["relay_connection_events"] == 0,
                  "expected an explicit unknown-issuer failure")
            row["evidence"] = "official client reported UnknownIssuer"
        else:
            check(row["relay_connection_events"] > 0, f"{label}: no QUIC connection evidence")
        if label in {"wrong-password", "wrong-uuid"}:
            check("closed by peer" in body or "connection lost" in body,
                  f"{label}: no evidence of a closed QUIC connection")
            row["evidence"] = "peer closed connection or client reported connection loss"
        if label in {"positive", "restored"}:
            check(f"[to-{mode}]" in body and f"[from-{mode}]" in body,
                  f"{mode}: missing bidirectional client relay events")
            parts = [int(x) for x in re.findall(r"fragment \d+/(\d+)", body)]
            row["largest_reply_fragment_count_in_client_log"] = max(parts, default=0)
            if label == "positive" and mode == "native":
                check(max(parts, default=0) > 1, "no multi-fragment native response observed")
    if negative:
        check(tcp.accepts == before, f"{label}: unexpected TCP target accepts")
    check(not select.select(origins, [], [], 0.12)[0], f"{label}: late UDP traffic")
    return row


def settle(server, baseline):
    # The reference client's SIGTERM need not deliver a QUIC close. Allow
    # timeout-based cleanup instead of assuming a remote FIN at process exit.
    if baseline is None:
        return None, None
    start = time.monotonic()
    now, stable = baseline, 0
    while time.monotonic() - start < 66:
        time.sleep(0.1)
        now = resource_sample(server)
        check(now is not None, "server process observation lost")
        stable = stable + 1 if now["fds"] == baseline["fds"] else 0
        if stable >= 3:
            return now, round(time.monotonic() - start, 3)
    raise RuntimeError(f"FD count did not settle: {baseline} -> {now}")


def run(args, tmp, tcp, origins):
    binary = executable(args.client)
    digest = file_hash(binary)
    check(digest == args.client_sha256.lower(), "reference client SHA-256 mismatch")
    version = subprocess.check_output([binary, "--version"], text=True, cwd=tmp, timeout=10).strip()
    check(version == "1.0.0", "expected the TUIC project client 1.0.0")
    source = executable(args.ikeep)
    ikeep = shutil.copy(source, tmp / Path(source).name)
    report = {"os": platform.system(), "arch": platform.machine(), "protocol": "TUIC v5",
              "server_sha256": file_hash(ikeep), "client": "tuic-client " + version,
              "client_sha256": digest, "alpn": "h3", "zero_rtt": False,
              "trust": "temporary local CA only", "udp_request_sizes_bytes": PACKETS,
              "udp_reply_sizes_bytes": tuple(n + 17 for n in PACKETS),
              "tests": [], "resource_samples": []}
    cert, key, ca = issue_cert(tmp)
    other = tmp / "other"
    other.mkdir()
    _, _, other_ca = issue_cert(other)
    user, pw = str(uuid.uuid4()), secrets.token_hex(24)
    env = dict(os.environ, **{UUID_ENV: user, PASS_ENV: pw})
    for phase in ("ip-control", "reject-all", "positive"):
        port, mixed = socks_port(), ports(1)[0]
        conf = config(tmp, phase, mixed, port, cert, key)
        with process([ikeep, str(conf)], tmp, f"server-{phase}", env) as (server, _):
            ready(server, mixed)
            time.sleep(0.2)
            baseline = resource_sample(server)
            variants = [(phase, "native", user, pw, ca)]
            if phase == "reject-all":
                variants.append((phase, "quic", user, pw, ca))
            if phase == "positive":
                variants.extend([
                    ("positive", "quic", user, pw, ca),
                    ("wrong-password", "native", user, secrets.token_hex(24), ca),
                    ("wrong-uuid", "quic", str(uuid.uuid4()), pw, ca),
                    ("untrusted-ca", "native", user, pw, other_ca),
                    ("restored", "native", user, pw, ca),
                    ("restored", "quic", user, pw, ca),
                ])
            for label, mode, uid, secret, root in variants:
                try:
                    row = transaction(tmp, binary, server, port, uid, secret, root,
                                      tcp, origins, label, mode)
                except Exception as exc:
                    raise RuntimeError(f"{label}/{mode} failed: {exc}") from exc
                report["tests"].append(row)
            settled, delay = settle(server, baseline)
            report["resource_samples"].append({"phase": phase, "baseline": baseline,
                                               "after_clients_closed": settled, "wait_seconds": delay})
    check(tcp.accepts == 18 and not tcp.errors, "TCP origin acceptance mismatch")
    report["verified_tcp_transfers"] = tcp.accepts
    report["verified_udp_replies_by_mode"] = {
        mode: sum(row.get("udp", {}).get("verified_replies", 0) for row in report["tests"]
                  if row["udp_mode"] == mode) for mode in ("native", "quic")
    }
    check(all(n == 6 * len(PACKETS) + 2 for n in report["verified_udp_replies_by_mode"].values()),
          "UDP count mismatch")
    report.update(tcp_policy_controls=3, udp_policy_controls=2,
                  negative_identity_or_trust_cases=3, passed=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--client", default="tuic-client")
    parser.add_argument("--client-sha256", default=CLIENT_SHA)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-tuic-") as work, listener(ControlledOrigin) as tcp:
        with bound_udp() as a, bound_udp() as b:
            report = run(args, Path(work), tcp, [a, b])
    contents = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(contents, encoding="utf8")
    print(contents, end="")


if __name__ == "__main__":
    main()

