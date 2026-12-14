"""Offline, cross-platform integration checks against the compiled binary."""
import argparse
import contextlib
import pathlib
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest

ARGS = argparse.ArgumentParser()
ARGS.add_argument("binary", type=pathlib.Path)


def recv_until(s, expected):
    """Read through a delimiter without swallowing pipelined bytes."""
    data = bytearray()
    while not data.endswith(expected):
        b = s.recv(1)
        if not b or len(data) > 8192:
            raise AssertionError(f"response incomplete: {data[:64]!r}")
        data.extend(b)
    return bytes(data)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        chunks = []
        while (chunk := self.request.recv(65536)):
            chunks.append(chunk)
        self.request.sendall(b"reply:" + b"".join(chunks))


class TestProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.resources = contextlib.ExitStack()
        cls.addClassCleanup(cls.resources.close)
        temp = pathlib.Path(cls.resources.enter_context(tempfile.TemporaryDirectory()))
        cls.origin = cls.resources.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
        cls.origin.daemon_threads = True
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.resources.callback(cls.origin.shutdown)
        with socket.socket() as port:
            port.bind(("127.0.0.1", 0))
            cls.proxy = port.getsockname()
        cfg = temp / "config.yaml"
        cfg.write_text(
            f"mixed-port: {cls.proxy[1]}\n"
            "handshake-timeout-seconds: 1\nidle-timeout-seconds: 1\n"
            "rules:\n  - DOMAIN-SUFFIX,example.invalid,REJECT\n  - MATCH,DIRECT\n",
            encoding="utf8",
        )
        proc = cls.resources.enter_context(subprocess.Popen([str(BINARY), str(cfg)]))
        cls.resources.callback(cls.stop, proc)
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("ikeep exited before accepting connections")
            try:
                with socket.create_connection(cls.proxy, 0.1):
                    return
            except OSError:
                time.sleep(0.03)
        raise RuntimeError("ikeep startup timed out")

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    @property
    def origin_port(self):
        return self.origin.server_address[1]

    def client(self):
        return socket.create_connection(self.proxy, 4)

    def http(self, s, host, payload=b""):
        s.sendall(f"CONNECT {host}:{self.origin_port} HTTP/1.1\r\n\r\n".encode() + payload)
        return recv_until(s, b"\r\n\r\n")

    def test_http_pipelined_and_half_close(self):
        with self.client() as s:
            self.assertIn(b" 200 ", self.http(s, "127.0.0.1", b"early"))
            s.shutdown(socket.SHUT_WR)
            self.assertEqual(recv_until(s, b"early"), b"reply:early")
            self.assertEqual(s.recv(1), b"")

    def test_domain_rule_rejects(self):
        with self.client() as s:
            self.assertIn(b" 403 ", self.http(s, "sub.example.invalid"))

    def test_incomplete_handshake_times_out(self):
        with self.client() as s:
            s.sendall(b"C")
            self.assertEqual(s.recv(1), b"")

    def test_established_idle_tunnel_times_out(self):
        with self.client() as s:
            self.assertIn(b" 200 ", self.http(s, "127.0.0.1"))
            self.assertEqual(s.recv(1), b"")

    def test_socks_unsupported_command(self):
        with self.client() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(recv_until(s, b"\x00"), b"\x05\x00")
            s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            self.assertEqual(recv_until(s, b"\x07"), b"\x05\x07")


if __name__ == "__main__":
    BINARY = ARGS.parse_args().binary.resolve()
    unittest.main(argv=[__file__], verbosity=2)
