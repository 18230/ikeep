#!/usr/bin/env python3
"""Offline interoperability check, after installing ikeep, OpenSSL and stock Xray or sing-box.

Example: python3 trojan_interop.py --ikeep target/release/ikeep --sing-box /path/to/sing-box
Or: python3 trojan_interop.py --ikeep target/release/ikeep --xray /path/to/xray
Only generated fixture credentials are used. All sockets are local; no downloads.
"""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"
NAME = "ikeep.test"  # certificate name, not resolved via DNS
PASSWORD_ENV = "IKEEP_TEST_TROJAN_PASSWORD"
TIMEOUT = 5


def check(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def executable(value):
    path = shutil.which(value)
    check(path is not None, f"command not found: {value}")
    return str(Path(path).resolve())


def file_hash(name):
    h = hashlib.sha256()
    with open(name, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind((HOST, 0))
        return [sock.getsockname()[1] for sock in sockets]


def receive(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError("peer closed the stream")
        buf.extend(part)
    return bytes(buf)


def response(data):
    return hashlib.sha256(data).digest() + data[::-1]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(TIMEOUT)
            length = int.from_bytes(receive(self.request, 4), "big")
            check(0 < length <= 1048576, "unexpected data size at origin")
            self.request.sendall(response(receive(self.request, length)))
        except Exception as exc:
            self.server.errors.append(type(exc).__name__)


class Origin(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self):
        super().__init__((HOST, 0), Handler)
        self.hits = 0
        self.errors = []

    def get_request(self):
        sock, peer = super().get_request()
        self.hits += 1  # count *accepts*, even when the peer sends no application data
        return sock, peer


@contextlib.contextmanager
def local_origin():
    with Origin() as origin:
        thread = threading.Thread(target=origin.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield origin
        finally:
            origin.shutdown()
            thread.join()


def issue_cert(directory, days=1):
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    ca = directory / "ca.pem"
    ext = directory / "ext.conf"
    ext.write_text(f"subjectAltName=DNS:{NAME}\nbasicConstraints=critical,CA:FALSE\n"
                   "authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\nextendedKeyUsage=serverAuth\n", encoding="ascii")

    def openssl(*args):
        subprocess.run([executable("openssl"), *args], cwd=directory, check=True,
                       timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
            "-subj", "/CN=ikeep loopback test only", "-keyout", "ca.key", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={NAME}",
            "-keyout", "key.pem", "-out", "server.csr")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "cert.pem", "-days", str(days), "-extfile", str(ext))
    return cert, key, ca


@contextlib.contextmanager
def process(command, directory, label, env=None):
    log = directory / f"{label}.log"
    with log.open("wb") as out:
        child = subprocess.Popen(command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=subprocess.STDOUT)
        try:
            yield child, log
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)


def ready(child, port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        check(child.poll() is None, f"test process exited with status {child.returncode}")
        try:
            with socket.create_connection((HOST, port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.03)
    raise TimeoutError("test listener not ready")


def server_text(mixed, tls_port, cert, key):
    # Use JSON-quoted file names, which are also valid double-quoted YAML.
    return (
        f"mixed-port: {mixed}\n"
        "trojan:\n"
        f"  listen: '{HOST}:{tls_port}'\n"
        f"  certificate: {json.dumps(str(cert))}\n"
        f"  private-key: {json.dumps(str(key))}\n"
        f"  password-env: {PASSWORD_ENV}\n"
        "rules:\n"
        "  - IP-CIDR,127.0.0.1/32,DIRECT\n"
        "  - MATCH,REJECT\n"
    )


def client_profile(socks, tls_port, cert, name, password):
    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "listen": HOST, "listen_port": socks}],
        "outbounds": [
            {"type": "trojan", "server": HOST, "server_port": tls_port,
             "password": password, "tag": "via-ikeep", "network": "tcp",
             "tls": {"enabled": True, "server_name": name, "certificate_path": str(cert)}}
        ],
        "route": {"final": "via-ikeep"},
    }


def xray_profile(socks, tls_port, ca, name, password):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{"protocol": "socks", "listen": HOST, "port": socks,
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{"protocol": "trojan",
                       "settings": {"address": HOST, "port": tls_port, "password": password},
                       "streamSettings": {"network": "raw", "security": "tls",
                                          "tlsSettings": {
                                              "serverName": name, "disableSystemRoot": True,
                                              "certificates": [{"usage": "verify", "certificateFile": str(ca)}]
                                          }}}],
    }


def upstream_reset(socks):
    """Reset an established target connection while keeping the SOCKS client open."""
    with socket.socket() as listener, socket.create_connection((HOST, socks), 6) as sock:
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(6)
        sock.sendall(b"\x05\x01\x00")
        assert receive(sock, 2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST)
                     + listener.getsockname()[1].to_bytes(2, "big"))
        reply = receive(sock, 4)
        assert reply[:2] == b"\x05\x00"
        receive(sock, {1: 6, 4: 18}[reply[3]])
        sock.sendall(b"ping")
        with listener.accept()[0] as peer:
            peer.settimeout(6)
            assert receive(peer, 4) == b"ping"
            peer.sendall(b"pong")
            assert receive(sock, 4) == b"pong"
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            assert sock.recv(1) == b""
        except ConnectionResetError:
            pass


def exchange(port, dst_port, domain, size):
    with socket.create_connection((HOST, port), timeout=TIMEOUT) as sock:
        sock.sendall(b"\x05\x01\x00")
        check(receive(sock, 2) == b"\x05\x00", "local SOCKS5 client negotiation failed")
        addr = b"\x03\x09localhost" if domain else b"\x01\x7f\x00\x00\x01"
        sock.sendall(b"\x05\x01\x00" + addr + dst_port.to_bytes(2, "big"))
        try:
            header = receive(sock, 4)
            check(header[0] == 5 and header[2] == 0, "unexpected SOCKS response")
            if header[1] != 0:
                return f"SOCKS5 error {header[1]}"
            n = {1: 4, 4: 16}.get(header[3])
            if header[3] == 3:
                n = receive(sock, 1)[0]
            check(n, "invalid SOCKS response address")
            receive(sock, n + 2)
            request = secrets.token_bytes(size)
            sock.sendall(size.to_bytes(4, "big") + request)
            expected = response(request)
            got = sock.recv(len(expected))
            if not got:
                return "EOF"
            check(got + receive(sock, len(expected) - len(got)) == expected, "payload mismatch")
            return "verified"
        except (EOFError, ConnectionResetError, BrokenPipeError, ConnectionAbortedError) as exc:
            return type(exc).__name__


def suite(args, tmp, origin):
    ikeep = executable(args.ikeep)
    binary = executable(args.xray or args.sing_box or "sing-box")
    version = subprocess.check_output([binary, "version"], text=True, timeout=10).splitlines()[0]
    report = {"client": version, "client_sha256": file_hash(binary),
              "server_sha256": file_hash(ikeep), "os": platform.system(),
              "arch": platform.machine(), "tests": []}
    cert, key, ca = issue_cert(tmp)
    mixed, tls_port, socks = ports(3)
    pw = secrets.token_hex(20)
    daemon = tmp / "server.yaml"
    daemon.write_text(server_text(mixed, tls_port, cert, key), encoding="utf8")
    server_env = dict(os.environ, **{PASSWORD_ENV: pw})
    with process([ikeep, str(daemon)], tmp, "server", env=server_env) as (server, _):
        ready(server, tls_port)
        # Prove the server presented our expected, ephemeral certificate.
        ctx = ssl.create_default_context(cafile=str(ca))
        with socket.create_connection((HOST, tls_port), timeout=TIMEOUT) as plain:
            with ctx.wrap_socket(plain, server_hostname=NAME) as secured:
                report["direct_verified_tls"] = secured.version()
        variants = [
            ("valid", NAME, pw, [(False, 262144), (True, 8193)]),
            ("test-password-mismatch", NAME, secrets.token_hex(20), [(False, 32)]),
            ("certificate-name-mismatch", "mismatch.test", pw, [(False, 32)]),
            ("valid-after-negative-controls", NAME, pw, [(False, 64)]),
        ]
        for label, name, secret, requests in variants:
            # A single configured outbound, no direct or alternate destination.
            client = tmp / f"{label}.json"
            make_profile = xray_profile if args.xray else client_profile
            client.write_text(json.dumps(make_profile(socks, tls_port, ca, name, secret)), encoding="utf8")
            run = [binary, "run", "-c", str(client)]
            validate = run + ["-test"] if args.xray else [binary, "check", "-c", str(client)]
            subprocess.run(validate, check=True, timeout=10, cwd=tmp,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with process(run, tmp, label) as (child, log):
                ready(child, socks)
                for domain, size in requests:
                    start = origin.hits
                    result = exchange(socks, origin.server_address[1], domain, size)
                    positive = label.startswith("valid")
                    if not positive:
                        time.sleep(0.4)
                    check(child.poll() is None and server.poll() is None, f"process exited: {label}")
                    delta = origin.hits - start
                    check((result == "verified") == positive, f"unexpected result for {label}: {result}")
                    check(delta == int(positive), f"unexpected origin accepts for {label}: {delta}")
                    row = {"case": label, "requested_host": "localhost" if domain else HOST,
                           "result": result, "origin_accepts": delta}
                    if positive:
                        row.update({"request_bytes": size, "reply_bytes": size + 32})
                    if label == "certificate-name-mismatch":
                        detail = log.read_text(encoding="utf8", errors="replace").lower()
                        check("x509" in detail or "certificate" in detail, "missing TLS error evidence")
                        row["client_reported_certificate_error"] = True
                    report["tests"].append(row)
                if label == "valid":
                    start = origin.hits
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        trials = [pool.submit(exchange, socks, origin.server_address[1], False, 16384)
                                  for _ in range(32)]
                        check(all(t.result() == "verified" for t in trials), "burst mismatch")
                    check(origin.hits - start == 32, "unexpected burst origin accepts")
                    report["tests"].append({"case": "valid-burst", "max_workers": 8,
                                            "verified": 32, "origin_accepts": origin.hits - start,
                                            "request_bytes_each": 16384, "reply_bytes_each": 16416})
        check(not origin.errors and origin.hits == 35, "unexpected origin activity")
    report["passed"] = True
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ikeep", default="target/release/ikeep")
    clients = p.add_mutually_exclusive_group()
    clients.add_argument("--sing-box")
    clients.add_argument("--xray")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="ikeep-interop-") as work, local_origin() as origin:
        report = suite(args, Path(work), origin)
    contents = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(contents, encoding="utf8")
    print(contents, end="")


if __name__ == "__main__":
    main()

