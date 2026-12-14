#!/usr/bin/env python3
"""Linux loopback TLS/Trojan load check. Requires Python 3 and OpenSSL CLI."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"
SECRET_ENV = "IKEEP_LOAD_TROJAN_PASSWORD"
DATA = b"ikeep-load" * 820


def recv_exact(conn, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            raise EOFError("peer closed before expected payload")
        buf.extend(chunk)
    return bytes(buf)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.counter_lock:
            self.server.accepts += 1
        self.request.settimeout(5)
        data = recv_exact(self.request, len(DATA))
        if data != DATA:
            raise AssertionError("payload mismatch at origin")
        with self.server.counter_lock:
            self.server.hits += 1
        self.request.sendall(data)


class OriginServer(socketserver.ThreadingTCPServer):
    request_queue_size = 128
    daemon_threads = True


def stats(pid):
    root = Path(f"/proc/{pid}")
    try:
        rss = next(x for x in (root / "status").read_text().splitlines() if x.startswith("VmRSS:"))
        return {"rss_KiB": int(rss.split()[1]), "fd": len(list((root / "fd").iterdir()))}
    except (OSError, StopIteration):
        return None


def free_ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind((HOST, 0))
        b.bind((HOST, 0))
        return a.getsockname()[1], b.getsockname()[1]


def run(args, temp, origin):
    p = Path(temp)
    cert, key = p / "cert.pem", p / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj",
         "/CN=ikeep.test", "-addext", "subjectAltName=DNS:ikeep.test"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    context = ssl.create_default_context(cafile=str(cert))
    trojan_port, mixed_port = free_ports()
    op = origin.server_address[1]
    conf = p / "server.yaml"
    conf.write_text(
        f"mixed-port: {mixed_port}\n"
        f"rules: ['IP-CIDR,127.0.0.1/32,DIRECT','MATCH,REJECT']\n"
        f"trojan:\n  listen: '127.0.0.1:{trojan_port}'\n  certificate: cert.pem\n"
        f"  private-key: key.pem\n  password-env: {SECRET_ENV}\n",
        encoding="utf-8",
    )
    password = secrets.token_hex(32)
    good = hashlib.sha224(password.encode()).hexdigest().encode()
    bad = hashlib.sha224(secrets.token_bytes(32)).hexdigest().encode()
    target = b"\r\n\x01\x01" + socket.inet_aton(HOST) + struct.pack("!H", op) + b"\r\n"

    def transaction(i):
        start = time.perf_counter()
        deny = i % 4 == 3
        with socket.create_connection((HOST, trojan_port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="ikeep.test", suppress_ragged_eofs=False) as tls:
                if deny:
                    # Header only: server can cleanly deny without extra application traffic.
                    try:
                        tls.sendall(bad + target)
                        result = tls.recv(1)
                    except (ssl.SSLEOFError, ConnectionResetError):
                        result = b""
                    if result:
                        raise AssertionError("incorrect password received unexpected data")
                else:
                    tls.sendall(good + target + DATA)
                    if recv_exact(tls, len(DATA)) != DATA:
                        raise AssertionError("payload mismatch at client")
        return 1000 * (time.perf_counter() - start), deny

    with subprocess.Popen(
        [str(args.binary.resolve()), str(conf)], env={**os.environ, SECRET_ENV: password},
        stdout=subprocess.DEVNULL,
    ) as proxy:
        try:
            for _ in range(100):
                if proxy.poll() is not None:
                    raise RuntimeError("ikeep exited before accepting")
                try:
                    with socket.create_connection((HOST, trojan_port), timeout=0.25):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("Trojan listener did not start")
            with concurrent.futures.ThreadPoolExecutor(args.concurrency) as pool:
                warm = list(pool.map(transaction, range(128)))
                time.sleep(0.6)
                before = stats(proxy.pid)
                t0 = time.perf_counter()
                data = list(pool.map(transaction, range(args.connections)))
                secs = time.perf_counter() - t0
                time.sleep(0.6)
                after = stats(proxy.pid)
            positive = sum(not deny for _, deny in data)
            origin_expected = positive + sum(not deny for _, deny in warm)
            if origin.accepts != origin_expected or origin.hits != origin_expected:
                raise AssertionError(f"origin accepts/payloads {origin.accepts}/{origin.hits}; expected {origin_expected}")
            if before and after and before["fd"] != after["fd"]:
                raise AssertionError(f"fd count changed: {before['fd']} -> {after['fd']}")
            values = sorted(ms for ms, deny in data if not deny)
            return {
                "attempts": len(data), "forwards": positive, "rejected_wrong_password": len(data)-positive,
                "origin_accepts_including_warmup": origin.accepts,
                "concurrency": args.concurrency, "bytes_each_way": len(DATA),
                "elapsed_seconds": round(secs, 3),
                "transactions_per_second": round(len(data)/secs, 1),
                "positive_p95_ms": round(values[max(0, (95*len(values)+99)//100-1)], 2),
                "after_warmup": before, "after_load": after,
            }
        finally:
            proxy.terminate()
            try:
                proxy.wait(5)
            except subprocess.TimeoutExpired:
                proxy.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--concurrency", type=int, default=32, choices=range(1, 129))
    parser.add_argument("--connections", type=int, default=4000)
    args = parser.parse_args()
    if not 4 <= args.connections <= 100000:
        parser.error("connections must be 4–100000")
    with tempfile.TemporaryDirectory() as temp, OriginServer((HOST, 0), Origin) as origin:
        origin.hits = 0
        origin.accepts = 0
        origin.counter_lock = threading.Lock()
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            print(json.dumps(run(args, temp, origin), indent=2))
        finally:
            origin.shutdown()
