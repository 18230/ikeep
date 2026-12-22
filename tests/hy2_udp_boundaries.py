"""Verified local HY2 datagrams without SOCKS client size limits. Requires aioquic and OpenSSL."""
import argparse
import asyncio
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import tempfile

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import DatagramFrameReceived
from hy2_interop import ENV, write_config
from hy2_proxy_regression import Client
from trojan_interop import HOST, NAME, executable, issue_cert, ports, process, ready
from trojan_udp_interop import socks_port

SIZES = (1392, 2048, 4095, 4096, 4097, 4113, 8192)
HEADER = struct.Struct("!IHBBB")


class DatagramClient(Client):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datagrams = asyncio.Queue()

    def quic_event_received(self, event):
        if isinstance(event, DatagramFrameReceived):
            self.datagrams.put_nowait(event.data)
        else:
            super().quic_event_received(event)

    def send(self, dst, sequence, part, count, data):
        packet = HEADER.pack(9, sequence, part, count, len(dst)) + dst + data
        self._quic.send_datagram_frame(packet)
        self.transmit()

    async def exchange(self, origin, seq, size):
        loop = asyncio.get_running_loop()
        dst = f"{HOST}:{origin.getsockname()[1]}".encode()
        payload = secrets.token_bytes(size)
        parts = [payload[i:i+1024] for i in range(0, size, 1024)]
        for i in reversed(range(len(parts))):
            self.send(dst, seq, i, len(parts), parts[i])
        actual, peer = await asyncio.wait_for(loop.sock_recvfrom(origin, 65535), 3)
        assert actual == payload, (size, len(actual))
        reply = payload[::-1]
        await loop.sock_sendto(origin, reply, peer)
        fragments = {}
        sequence = None
        while True:
            data = await asyncio.wait_for(self.datagrams.get(), 3)
            session, number, part, count, n = HEADER.unpack_from(data)
            assert session == 9 and 0 <= part < count <= 64
            assert data[9:9+n] == dst and part not in fragments
            if sequence is None:
                sequence = (number, count)
            assert sequence == (number, count)
            fragments[part] = data[9+n:]
            if len(fragments) == count:
                break
        assert b"".join(fragments[i] for i in range(count)) == reply, size


def stats(port):
    api = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        api.request("GET", "/debug/stats")
        resp = api.getresponse()
        assert resp.status == 200, resp.status
        result = json.loads(resp.read())
        return result["tables"]["udpSessions"], result["poolUsed"], result["aliveTasks"]
    finally:
        api.close()


async def run(binary, rounds, monitor=None):
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin:
        origin.bind((HOST, 0))
        origin.setblocking(False)
        work = Path(tmp)
        cert, key, ca = issue_cert(work)
        mixed, api = ports(2)
        port, pw = socks_port(), secrets.token_hex(24)
        cfg = write_config(work, cert, key, mixed, port, "positive")
        cfg.write_text(f"api:\n  listen: {HOST}:{api}\nidle-timeout-seconds: 60\n" +
                       cfg.read_text().replace("rules:\n", (
                           "  up-mbps: 10\n  quic-idle-timeout-seconds: 6\n"
                           "  udp-idle-timeout-seconds: 1\nrules:\n")))
        with process([executable(binary), str(cfg)], work, "service", dict(os.environ, **{ENV: pw})) as (server, log):
            try:
                ready(server, api)
                for i in range(rounds):
                    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                                               server_name=NAME, cafile=str(ca),
                                               max_datagram_frame_size=65536, idle_timeout=30)
                    async with connect(HOST, port, configuration=config, create_protocol=DatagramClient) as c:
                        await c.request("/auth", pw, 0)
                        for sequence, size in enumerate(SIZES):
                            await c.exchange(origin, sequence, size)
                        assert stats(api)[0] == 1
                        dst = f"{HOST}:{origin.getsockname()[1]}".encode()
                        # Abandon partial packets. Their memory must return on expiry or close.
                        for j in range(32):
                            c.send(dst, 100+j, 0, 2, bytes(1000))
                        if i == 0:
                            await asyncio.sleep(0.15)
                            busy = stats(api)
                            await asyncio.sleep(3.1)
                            idle = stats(api)
                            assert idle[0] == 0 and idle[1] < busy[1], (idle, busy)
                            await c.exchange(origin, 80, 4097)
                            start = asyncio.get_running_loop().time()
                            await asyncio.wait_for(c.wait_closed(), 9)
                            elapsed = asyncio.get_running_loop().time() - start
                            assert 5 <= elapsed <= 9, elapsed
                            print("idle UDP reclaimed, same QUIC connection reused, QUIC idle", round(elapsed, 2))
                    if monitor:
                        await monitor(server.pid, i, api)
                await asyncio.sleep(0.6)
                end = stats(api)
                assert end[0] == end[2] == 0, end
                print("PASS", rounds, "rounds", SIZES, "sessions/pool bytes/tasks", end)
            except Exception:
                print(log.read_text()[-750:])
                raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--rounds", type=int, default=2)
    args = parser.parse_args()
    asyncio.run(run(args.ikeep, args.rounds))
