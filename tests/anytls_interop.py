#!/usr/bin/env python3
"""Stock anytls-go TCP interoperability on loopback only.

Run python3 tests/anytls_interop.py --ikeep target/release/ikeep --client /path/to/anytls-client
Requires Python 3.9+ and OpenSSL. No downloads or retained credentials. The
example client takes a *disposable* test password via argv and must not be
assumed to verify certificates. A separate TLS test validates CA and hostname.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import errno
import sys
import json
import os
from pathlib import Path
import platform
import secrets
import select
import socket
import socketserver
import ssl
import tempfile
import threading
import time

from trojan_interop import (HOST, NAME, TIMEOUT, check, executable, exchange, file_hash,
                            issue_cert, ports, process, ready, receive, response, server_text)

ENV = "IKEEP_TEST_ANYTLS_PASSWORD"
PARALLEL = 4
HOLD = 32768


class TestListener(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, handler):
        super().__init__((HOST, 0), handler)
        self.accepts = 0
        self.errors = []
        self.barrier = threading.Barrier(PARALLEL, timeout=4)

    def get_request(self):
        sock, addr = super().get_request()
        self.accepts += 1
        return sock, addr

    def handle_error(self, request, client_address):
        self.errors.append(type(sys.exc_info()[1]).__name__)


@contextlib.contextmanager
def listener(handler, destination=None):
    with TestListener(handler) as server:
        server.destination = destination
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


class Meter(socketserver.BaseRequestHandler):
    """Count client TCP connections to a single local test port; do not terminate TLS."""
    def handle(self):
        try:
            with socket.create_connection((HOST, self.server.destination), TIMEOUT) as peer:
                streams = [self.request, peer]
                for stream in streams:
                    stream.settimeout(TIMEOUT)
                    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                live = streams[:]
                while live:
                    active, _, _ = select.select(live, [], [], 12)
                    if not active:
                        return
                    for src in active:
                        dst = peer if src is self.request else self.request
                        chunk = src.recv(65536)
                        if chunk:
                            dst.sendall(chunk)
                        else:
                            live.remove(src)
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError as exc:
                                # Both ends can close before the meter mirrors the FIN.
                                if exc.errno != errno.ENOTCONN:
                                    raise
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            return


class ControlledOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        n = int.from_bytes(receive(self.request, 4), "big")
        check(0 < n <= 1048576, "invalid origin payload length")
        data = receive(self.request, n)
        # No concurrent client can finish until all four requests reached us.
        if n == HOLD:
            self.server.barrier.wait()
        self.request.sendall(response(data))


def tls_checks(port, ca):
    ctx = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection((HOST, port), TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=NAME) as tls:
            version = tls.version()
    with socket.create_connection((HOST, port), TIMEOUT) as sock:
        try:
            with ctx.wrap_socket(sock, server_hostname="mismatch.test"):
                raise RuntimeError("incorrect hostname was accepted")
        except ssl.SSLCertVerificationError as exc:
            check(exc.verify_code == 62, "unexpected certificate validation failure")
    return {"client": "Python ssl, generated CA", "verified_tls": version,
            "wrong_hostname_rejected": True}


def trial(socks, origin, name, domain, n, ok):
    before = origin.accepts
    outcome = exchange(socks, origin.server_address[1], domain, n)
    if not ok:
        time.sleep(0.25)
    check((outcome == "verified") == ok, f"{name} failed: {outcome}")
    hits = origin.accepts - before
    check(hits == int(ok) and not origin.errors, f"{name}: unexpected origin activity")
    row = {"case": name, "result": outcome, "origin_accepts": hits,
           "requested_host": "localhost" if domain else HOST}
    if ok:
        row.update(request_bytes=n, reply_bytes=n + 32)
    return row


def client_tests(tmp, binary, origin, service, port, ca, passwd, case):
    socks = ports(1)[0]
    rows = []
    with listener(Meter, port) as meter:
        uri = f"anytls://{passwd}@{HOST}:{meter.server_address[1]}/?sni={NAME}&insecure=0"
        cmd = [binary, "-l", f"{HOST}:{socks}", "-s", uri]
        with process(cmd, tmp, case, dict(os.environ, SSL_CERT_FILE=str(ca))) as (client, log):
            ready(client, socks)
            if case == "positive":
                for i, n in enumerate((262144, 8193, 1)):
                    rows.append(trial(socks, origin, "serial", bool(i % 2), n, True))
                    time.sleep(0.09)
                serial_connections = meter.accepts
                before = origin.accepts
                with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
                    futures = [pool.submit(exchange, socks, origin.server_address[1], False, HOLD)
                               for _ in range(PARALLEL)]
                    check(all(f.result() == "verified" for f in futures), "parallel payload failed")
                check(origin.accepts - before == PARALLEL and not origin.errors, "barrier failed")
                rows.append({"case": "target-barrier", "concurrently_verified": PARALLEL,
                             "request_bytes_each": HOLD, "reply_bytes_each": HOLD + 32,
                             "client_tcp_connections_for_first_three_serial": serial_connections,
                             "client_tcp_connections_total_after_parallel": meter.accepts})
            elif case == "test-password-mismatch":
                rows.append(trial(socks, origin, case, False, 64, False))
            elif case == "after-mismatch":
                rows.append(trial(socks, origin, case, False, 64, True))
            else:
                rows.append(trial(socks, origin, "ip-before", False, 64, True))
                rows.append(trial(socks, origin, "domain-denied", True, 64, False))
                rows.append(trial(socks, origin, "ip-after", False, 64, True))
            check(client.poll() is None and service.poll() is None, "process died during test")
            check(meter.accepts > 0 and not meter.errors, f"{case}: accepts={meter.accepts}, meter errors={meter.errors}")
            version_line = next((x for x in log.read_text(errors="replace").splitlines()
                                 if "[Client] anytls/" in x), "")
            version = version_line.split("[Client] ")[-1].split('"')[0][:30] if version_line else None
        return {"phase": case, "client_tcp_connections": meter.accepts, "version": version,
                "checks": rows}


def run(args, tmp, origin):
    ikeep, binary = executable(args.ikeep), executable(args.client)
    cert, key, ca = issue_cert(tmp)
    report = {"server_sha256": file_hash(ikeep), "client_sha256": file_hash(binary),
              "os": platform.system(), "arch": platform.machine(), "tests": [],
              "scope": "loopback TCP only; native client TLS validation not inferred from data transfer"}
    pw = secrets.token_hex(24)
    for deny in (False, True):
        mixed, tls = ports(2)
        cfg = server_text(mixed, tls, cert, key).replace("trojan:", "anytls:").replace(
            "IKEEP_TEST_TROJAN_PASSWORD", ENV)
        if deny:
            cfg = cfg.replace("rules:\n", "rules:\n  - DOMAIN,localhost,REJECT\n")
        path = tmp / "server.yaml"
        path.write_text(cfg, encoding="utf8")
        with process([ikeep, str(path)], tmp, "daemon", dict(os.environ, **{ENV: pw})) as (server, _):
            ready(server, tls)
            if not deny:
                report["independent_ca_test"] = tls_checks(tls, ca)
            cases = [("policy", pw)] if deny else [
                ("positive", pw), ("test-password-mismatch", secrets.token_hex(24)),
                ("after-mismatch", pw)]
            for case, password in cases:
                report["tests"].append(client_tests(tmp, binary, origin, server, tls, ca, password, case))
    check(origin.accepts == 10 and not origin.errors, "unexpected total origin traffic")
    report.update(verified_transfers=10, denied_controls=2, passed=True)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep", default="target/release/ikeep")
    p.add_argument("--client", default="anytls-client")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-anytls-") as work, listener(ControlledOrigin) as origin:
        result = run(args, Path(work), origin)
    body = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(body, encoding="utf8")
    print(body, end="")


if __name__ == "__main__":
    main()

