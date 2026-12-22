#!/usr/bin/env python3
"""Loopback-only Trojan UDP framing, source filtering and resource tests."""
import argparse
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from trojan_load import free_ports, stats

HOST = "127.0.0.1"
NAME = "ikeep.test"
ENV = "IKEEP_UDP_TEST_PASSWORD"


class Echo:
    def __init__(self, host, inject=False):
        addr = ipaddress.ip_address(host)
        family = socket.AF_INET if addr.version == 4 else socket.AF_INET6
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        if self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) < 65535:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65535)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.25)
        self.decoy = socket.socket(family, socket.SOCK_DGRAM) if inject else None
        self.alive = True
        self.thread = threading.Thread(target=self.listen, daemon=True)
        self.thread.start()

    @property
    def address(self):
        return self.sock.getsockname()[:2]

    def listen(self):
        while self.alive:
            try:
                data, peer = self.sock.recvfrom(65508)
                if self.decoy:
                    self.decoy.sendto(b"unexpected source must not reach client", peer)
                self.sock.sendto(data, peer)
            except (socket.timeout, TimeoutError):
                pass
            except OSError:
                if self.alive:
                    raise
                return

    def close(self):
        self.alive = False
        self.thread.join(1)
        self.sock.close()
        if self.decoy:
            self.decoy.close()


def frame(address, payload):
    addr, port = address
    ip = ipaddress.ip_address(addr)
    return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack(
        "!HH", port, len(payload)
    ) + b"\r\n" + payload


async def expect(reader, address, payload):
    expected = frame(address, payload)
    actual = await asyncio.wait_for(reader.readexactly(len(expected)), 4)
    if actual != expected:
        raise AssertionError(f"wrong framed source/length/payload for {address}")


async def close(writer):
    writer.close()
    with contextlib.suppress(ssl.SSLError, ConnectionError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 3)


async def check(port, cafile, secret, first, second, pid, associations):
    context = ssl.create_default_context(cafile=str(cafile))
    proof = hashlib.sha224(secret.encode()).hexdigest().encode()
    associate = proof + b"\r\n\x03\x01\x00\x00\x00\x00\x00\x00\r\n"

    async def open_session():
        return await asyncio.wait_for(asyncio.open_connection(
            HOST, port, ssl=context, server_hostname=NAME, ssl_shutdown_timeout=2
        ), 8)

    async def batch(i, count=16):
        reader, writer = await open_session()
        try:
            writer.write(associate)
            for j in range(count):
                target = (first, second)[j % 2]
                payload = struct.pack("!HH", i, j) + b"x" * (1200 + j)
                writer.write(frame(target, payload))
                await writer.drain()
                await expect(reader, target, payload)
        finally:
            await close(writer)

    await asyncio.gather(*(batch(i) for i in range(min(associations, 32))))
    await asyncio.sleep(0.25)
    before = stats(pid)
    start = time.monotonic()
    phases = []
    for phase_begin in range(0, associations, 1000):
        phase_end = min(associations, phase_begin + 1000)
        for base in range(phase_begin, phase_end, 32):
            await asyncio.gather(*(batch(i) for i in range(base, min(base + 32, phase_end))))
        await asyncio.sleep(0.25)
        phases.append({"completed_associations": phase_end, "settled": stats(pid)})
    elapsed = time.monotonic() - start
    await asyncio.sleep(0.5)
    after = stats(pid)
    if before and after and before["fd"] != after["fd"]:
        raise AssertionError(f"fd count changed: {before['fd']} -> {after['fd']}")

    reader, writer = await open_session()
    try:
        large = b"z" * 32768
        # Make partial TLS writes and concatenate multiple UDP frames in one TLS write.
        compound = associate + frame(first, large) + frame(second, b"coalesced")
        writer.write(compound[:66])
        await writer.drain()
        await asyncio.sleep(0.03)
        writer.write(compound[66:16000])
        await writer.drain()
        await asyncio.sleep(0.03)
        writer.write(compound[16000:])
        await writer.drain()
        # UDP results from different address families can arrive in either order.
        cases = {first: large, second: b"coalesced"}
        for _ in range(2):
            atyp = (await asyncio.wait_for(reader.readexactly(1), 4))[0]
            ip = str(ipaddress.ip_address(await reader.readexactly({1: 4, 4: 16}[atyp])))
            sport, n = struct.unpack("!HH", await reader.readexactly(4))
            got = await reader.readexactly(n + 2)
            if got != b"\r\n" + cases.pop((ip, sport)):
                raise AssertionError("fragmented/coalesced payload mismatch")
        # Exercise idle timeout with a deliberately partial future datagram.
        writer.write(b"\x01\x7f")
        await writer.drain()
        if await asyncio.wait_for(reader.read(1), 5) != b"":
            raise AssertionError("idle association leaked unexpected data")
    finally:
        await close(writer)
    await asyncio.sleep(0.25)
    after_timeout = stats(pid)
    if before and after_timeout and before["fd"] != after_timeout["fd"]:
        raise AssertionError("FD count did not settle after incomplete frame timeout")
    return {
        "associations": associations, "concurrency": min(32, associations),
        "datagrams": associations * 16, "settled_before": before, "settled_after": after,
        "phases": phases,
        "settled_after_timeout": after_timeout, "elapsed_seconds": round(elapsed, 3),
        "ipv6_tested": ":" in second[0], "different_source_port_ignored": True,
        "fragmented_and_coalesced_frames_verified": True, "idle_partial_frame_closed": True,
    }


def run(args, tmp):
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    port, mixed = free_ports()
    secret = secrets.token_hex(32)
    conf = tmp / "server.yaml"
    conf.write_text(
        f"mixed-port: {mixed}\nidle-timeout-seconds: 2\n"
        "rules: ['IP-CIDR,127.0.0.1/32,DIRECT','IP-CIDR6,::1/128,DIRECT','MATCH,REJECT']\n"
        f"trojan:\n  listen: '127.0.0.1:{port}'\n  certificate: cert.pem\n"
        f"  private-key: key.pem\n  password-env: {ENV}\n",
        encoding="utf-8",
    )
    with contextlib.ExitStack() as stack:
        first = Echo(HOST, inject=True)
        stack.callback(first.close)
        try:
            second = Echo("::1")
        except OSError:
            second = Echo(HOST)
        stack.callback(second.close)
        with subprocess.Popen([str(args.binary.resolve()), str(conf)],
                              env={**os.environ, ENV: secret},
                              stdout=subprocess.DEVNULL) as proc:
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("ikeep exited before accepting")
                    try:
                        with socket.create_connection((HOST, port), timeout=0.25):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise RuntimeError("TLS listener did not start")
                return asyncio.run(check(port, cert, secret, first.address, second.address, proc.pid,
                                         args.associations))
            finally:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary", type=Path)
    cli.add_argument("--associations", type=int, default=256)
    args = cli.parse_args()
    if not 1 <= args.associations <= 60000:
        cli.error("associations must be 1–60000")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(args, Path(tmp)), indent=2))
