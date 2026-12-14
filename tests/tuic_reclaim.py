"""Kill a loopback TUIC client while UDP is live, verify egress port release."""
import argparse
import errno
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import time
import uuid

from trojan_interop import HOST, check, executable, file_hash, issue_cert, ports, process, ready
from trojan_udp_interop import associate, bound_udp, one_datagram, socks_port
from tuic_interop import CLIENT_SHA, PASS_ENV, UUID_ENV, config, profile


def available(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((HOST, port))
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
            return False
        return True


def run(args, root):
    binary, client = executable(args.ikeep), executable(args.client)
    check(file_hash(client) == args.client_sha256, "TUIC client hash mismatch")
    cert, key, ca = issue_cert(root)
    service, mixed = socks_port(), ports(1)[0]
    cfg = config(root, "positive", mixed, service, cert, key)
    cfg.write_text(cfg.read_text().replace("tuic:\n", "tuic:\n  udp-idle-timeout-seconds: 2\n"))
    user, password = str(uuid.uuid4()), secrets.token_hex(24)
    env = {**os.environ, UUID_ENV: user, PASS_ENV: password}
    samples = []
    with process([binary, str(cfg)], root, "ikeep", env) as (daemon, _), bound_udp() as origin:
        ready(daemon, mixed)
        for mode in ["native", "quic"] * 3:
            socks = socks_port()
            path = root/"client.json"
            path.write_text(json.dumps(profile(service, socks, user, password, ca, mode)))
            with process([client, "-c", str(path)], root, mode) as (child, _):
                ready(child, socks)
                with socket.create_connection((HOST, socks), 5) as control, bound_udp() as udp:
                    associate(control, udp)
                    port = one_datagram(udp, [origin], 0, 1024, True)
                    check(not available(port), "egress port was not bound")
                    start = time.monotonic()
                    child.kill()
                    child.wait(timeout=3)
            while not available(port):
                check(time.monotonic()-start < 4, "UDP egress socket still open")
                time.sleep(.05)
            check(daemon.poll() is None, "server exited")
            samples.append([mode, round(time.monotonic()-start, 3)])
    return dict(server_sha256=file_hash(binary),client_sha256=file_hash(client),
                udp_idle_seconds=2,port_release_seconds=samples,passed=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--ikeep",required=True)
    cli.add_argument("--client",required=True)
    cli.add_argument("--client-sha256",default=CLIENT_SHA)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(cli.parse_args(),Path(tmp)),indent=2))
