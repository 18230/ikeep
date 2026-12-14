#!/usr/bin/env python3
"""Stock Xray VLESS test on loopback with a generated, disposable REALITY identity.

Run beside the other tests. Requires Python 3.9+ and the unmodified Xray CLI.
python3 tests/reality_interop.py --ikeep target/release/ikeep --xray /path/to/xray
Default pinned executable: Xray 26.11.9 Linux amd64. Other platforms must pass
--xray-sha256 with a verified hash. No downloads or remote test targets.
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
import socket
import subprocess
import tempfile
import time
import uuid

from anytls_interop import ControlledOrigin, listener
from trojan_interop import (HOST, NAME, TIMEOUT, check, executable, file_hash, ports,
                            process, ready)
from trojan_udp_interop import (DENY_SECONDS, SIZES, associate, bound_udp, one_datagram,
                                resource_sample, socks_port, wait_settled)
from vmess_interop import tcp_checks

XRAY_SHA = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
UUID_ENV = "IKEEP_TEST_REALITY_UUID"
KEY_ENV = "IKEEP_TEST_REALITY_PRIVATE"
PACKETS = SIZES + (2048, 4096)


def keypair(binary):
    raw = subprocess.check_output([binary, "x25519"], text=True, timeout=10)
    values = dict(line.split(": ", 1) for line in raw.splitlines() if ": " in line)
    secret = values.get("PrivateKey", "")
    public = values.get("Password (PublicKey)", "")
    check(all(re.fullmatch(r"[A-Za-z0-9_-]{43}", s) for s in (secret, public)),
          "unexpected Xray X25519 output format")
    return secret, public


def profile(socks, port, identity, public, short_id, udp, name=NAME):
    return {
        "env": {"XRAY_CONE_DISABLED": "true"} if udp else {},
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": HOST, "port": socks, "protocol": "socks",
                      "settings": {"auth": "noauth", "ip": HOST, "udp": udp}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"address": HOST, "port": port, "id": identity,
                         "flow": "", "encryption": "none",
                         "multiplex": {"maxInnerConns": 0, "xudpMaxInnerConns": 0}},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                "serverName": name, "password": public, "shortId": short_id,
                "fingerprint": "chrome"}},
            "mux": {"enabled": False},
        }],
    }


def config(port, mixed, policy, short_id):
    rules = {
        "allow": ["IP-CIDR,127.0.0.1/32,DIRECT", "MATCH,REJECT"],
        "domain": ["DOMAIN,localhost,REJECT", "IP-CIDR,127.0.0.1/32,DIRECT", "MATCH,REJECT"],
        "reject": ["MATCH,REJECT"],
    }[policy]
    return (f"mixed-port: {mixed}\n"
            "idle-timeout-seconds: 3\n"
            "handshake-timeout-seconds: 3\n"
            "reality:\n"
            f"  listen: '{HOST}:{port}'\n"
            f"  uuid-env: {UUID_ENV}\n"
            f"  private-key-env: {KEY_ENV}\n"
            f"  server-name: '{NAME}'\n"
            f"  short-id: '{short_id}'\n"
            "rules:\n" + "".join(f"  - {r}\n" for r in rules))


def udp_case(socks, origin, label, log):
    allowed = label in ("positive", "after-mismatch")
    count = 4 * len(PACKETS) if label == "positive" else (2 if allowed else 1)
    hits = 0
    with socket.create_connection((HOST, socks), TIMEOUT) as control, bound_udp() as udp:
        associate(control, udp)
        for i in range(count):
            n = PACKETS[i % len(PACKETS)] if allowed else 64
            try:
                hits += int(one_datagram(udp, [origin], 0, n, allowed) is not None)
            except (RuntimeError, OSError) as exc:
                raise RuntimeError(f"UDP {i+1}/{count}, {n} bytes: {exc}") from exc
        check(not select.select([origin, udp], [], [], 0.15)[0], "unexpected UDP response")
    check(hits == (count if allowed else 0), "incorrect number of UDP packets")
    dest = f"udp:{HOST}:{origin.getsockname()[1]}"
    lines = log.read_text(encoding="utf8", errors="replace").lower().splitlines()
    check(any(dest in line and ("default route" in line or "vless/outbound" in line)
              for line in lines), "no dispatch recorded for UDP request")
    if allowed or label in ("policy-reject", "bad-uuid"):
        check(any(dest in line and "vless/outbound" in line for line in lines),
              "expected client VLESS dispatch")
    return {"client_requests": count, "target_datagrams": hits, "verified_replies": hits,
            "fixed_destinations_per_association": 1,
            "negative_observation_seconds": None if allowed else DENY_SECONDS}


def client_case(tmp, xray, port, server, user, public, sid, label, tcp, udp):
    socks = socks_port()
    path = tmp / f"{label}.json"
    sni = "other.test" if label == "bad-sni" else NAME
    cfg = profile(socks, port, user, public, sid, udp is not None, sni)
    path.write_text(json.dumps(cfg), encoding="utf8")
    cmd = [xray, "run", "-c", str(path)]
    subprocess.run(cmd + ["-test"], check=True, cwd=tmp, timeout=10,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    row = {"case": label}
    with process(cmd, tmp, label) as (child, log):
        ready(child, socks)
        row["tcp"] = tcp_checks(socks, tcp, label)
        if udp is not None:
            row["udp"] = udp_case(socks, udp, label, log)
        body = log.read_text(encoding="utf8", errors="replace").lower()
        check(f"dialing tcp to tcp:{HOST}:{port}" in body, "no Xray relay dial evidence")
        dispatched = "proxy/vless/outbound: tunneling request" in body
        if label in ("bad-short-id", "bad-key", "bad-sni"):
            check(not dispatched, "VLESS dispatch occurred with mismatched REALITY identity")
        else:
            check(dispatched, "no VLESS dispatch recorded")
        row["xray_reported_vless_dispatch"] = dispatched
        check(child.poll() is None and server.poll() is None, "test process exited")
    if udp is not None:
        check(not select.select([udp], [], [], 0.2)[0], "late unexpected UDP traffic")
    return row


def run(tmp, args, tcp, udp):
    xray = executable(args.xray)
    digest = file_hash(xray)
    check(digest == args.xray_sha256.lower(), "reference client SHA-256 mismatch")
    version = subprocess.check_output([xray, "version"], text=True, timeout=10).splitlines()[0]
    source = executable(args.ikeep)
    ikeep = shutil.copy(source, tmp / Path(source).name)
    report = {"os": platform.system(), "arch": platform.machine(), "client": version,
              "server_sha256": file_hash(ikeep), "client_sha256": digest,
              "transport": "VLESS over REALITY, raw TCP, loopback only",
              "flow": "", "mux": False, "client_profile": "chrome",
              "classic_fixed_destination_udp": udp is not None,
              "tests": [], "resources": []}
    for phase, labels in (("domain", ("reject-domain",)), ("reject", ("policy-reject",)),
                          ("allow", ("positive", "bad-uuid", "bad-short-id", "bad-key",
                                     "bad-sni", "after-mismatch"))):
        port, mixed = ports(2)
        user, sid = str(uuid.uuid4()), secrets.token_hex(8)
        secret, public = keypair(xray)
        conf = tmp / f"server-{phase}.yaml"
        conf.write_text(config(port, mixed, phase, sid), encoding="utf8")
        env = dict(os.environ, **{UUID_ENV: user, KEY_ENV: secret})
        with process([ikeep, str(conf)], tmp, f"server-{phase}", env) as (server, _):
            ready(server, port)
            time.sleep(0.15)
            baseline = resource_sample(server)
            for label in labels:
                uid = str(uuid.uuid4()) if label == "bad-uuid" else user
                short_id = secrets.token_hex(8) if label == "bad-short-id" else sid
                selected = keypair(xray)[1] if label == "bad-key" else public
                try:
                    row = client_case(tmp, xray, port, server, uid, selected, short_id, label,
                                      tcp, udp if phase != "domain" else None)
                except Exception as exc:
                    raise RuntimeError(f"{label}: {exc}") from exc
                report["tests"].append(row)
            settled = wait_settled(server, baseline)
            report["resources"].append({"phase": phase, "baseline": baseline, "idle": settled})
    check(tcp.accepts == 10 and not tcp.errors, "unexpected target TCP activity")
    report.update(verified_tcp_transfers=tcp.accepts, tcp_policy_controls=2,
                  identity_negative_controls=4)
    if udp is not None:
        report["udp_request_sizes_bytes"] = PACKETS
        report["udp_reply_sizes_bytes"] = tuple(n + 17 for n in PACKETS)
        report["verified_udp_replies"] = sum(
            row.get("udp", {}).get("verified_replies", 0) for row in report["tests"])
        report["udp_policy_controls"] = 1
    report["passed"] = True
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--xray", default="xray")
    parser.add_argument("--xray-sha256", default=XRAY_SHA)
    parser.add_argument("--tcp-only", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-reality-") as work:
        with listener(ControlledOrigin) as tcp, bound_udp() as udp:
            report = run(Path(work), args, tcp, None if args.tcp_only else udp)
    contents = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(contents, encoding="utf8")
    print(contents, end="")


if __name__ == "__main__":
    main()

