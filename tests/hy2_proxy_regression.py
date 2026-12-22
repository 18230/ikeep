"""Local HTTP/3 and HY2 negotiation regression test. Requires aioquic, OpenSSL."""
import argparse
import asyncio
import hashlib
import os
from pathlib import Path
import secrets
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamReset
from hy2_interop import ENV, write_config
from trojan_interop import HOST, NAME, executable, issue_cert, ports, process, ready
from trojan_udp_interop import socks_port

CHUNK = bytes(range(256)) * 64
COUNT = 321


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.events = asyncio.Queue()

    def quic_event_received(self, event):
        if isinstance(event, StreamReset):
            self.events.put_nowait(event)
        for item in self.http.handle_event(event):
            self.events.put_nowait(item)

    async def request(self, path, password=None, rate=0):
        stream = self._quic.get_next_available_stream_id()
        headers = [(b":method", b"POST"), (b":scheme", b"https"),
                   (b":authority", b"hysteria" if password else NAME.encode()),
                   (b":path", path.encode())]
        if password:
            headers.extend([(b"hysteria-auth", password.encode()),
                            (b"hysteria-cc-rx", str(rate).encode())])
        else:
            headers.append((b"content-length", b"3"))
        self.http.send_headers(stream, headers, end_stream=bool(password))
        if not password:
            self.http.send_data(stream, b"abc", end_stream=True)
        self.transmit()
        digest = hashlib.sha256()
        response = {}
        while True:
            event = await asyncio.wait_for(self.events.get(), 8)
            if isinstance(event, StreamReset):
                assert path == "/broken"
                return
            if isinstance(event, HeadersReceived):
                response = dict(event.headers)
                if path == "/cancel":
                    return
            if isinstance(event, DataReceived):
                digest.update(event.data)
            if event.stream_ended:
                break
        if password:
            assert response[b":status"] == b"233"
            assert response[b"hysteria-cc-rx"] == b"1250000"
        else:
            assert path != "/broken", "truncated chunk stream accepted as complete"
            assert response[b":status"] == b"200" and b"x-local" not in response
            expected = CHUNK * COUNT if path == "/large?q=1" else b"ok"
            assert digest.digest() == hashlib.sha256(expected).digest()


async def run(binary, rounds, monitor=None):
    failures = []
    active = set()

    async def upstream(reader, writer):
        active.add(writer)
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            path = raw.split()[1]
            assert path in (b"/prefix/large?q=1", b"/prefix/short", b"/prefix/broken",
                            b"/prefix/cancel"), path
            assert raw.lower().count(b"\r\ncontent-length:") == 1
            assert b"content-length: 3\r\n" in raw.lower()
            assert await reader.readexactly(3) == b"abc"
            writer.write(b"HTTP/1.1 200 OK\r\nConnection: close, x-local\r\n"
                         b"X-Local: private\r\nTransfer-Encoding: chunked\r\n\r\n")
            if path.endswith(b"cancel"):
                await writer.drain()
                await asyncio.wait_for(reader.read(), 5)
                return
            if path.endswith(b"broken"):
                writer.write(b"7\r\nx")
            else:
                if b"large" in path:
                    for _ in range(COUNT):
                        writer.write(b"4000\r\n" + CHUNK + b"\r\n")
                        await writer.drain()
                else:
                    writer.write(b"2\r\nok\r\n")
                writer.write(b"0\r\n\r\n")
            await writer.drain()
        except Exception as exc:
            failures.append(exc)
        finally:
            writer.close()
            active.discard(writer)

    async with await asyncio.start_server(upstream, HOST, 0) as origin:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            cert, key, ca = issue_cert(work)
            pw = secrets.token_hex(24)
            mixed, port = ports(1)[0], socks_port()
            base = origin.sockets[0].getsockname()[1]
            cfg = write_config(work, cert, key, mixed, port, "positive")
            cfg.write_text(cfg.read_text().replace("rules:\n", (
                "  up-mbps: 10\n  down-mbps: 20\n  masquerade:\n"
                f"    proxy: http://{HOST}:{base}/prefix\n    rewrite-host: true\nrules:\n")))
            env = dict(os.environ, IKEEP_HY2_DIAGNOSTICS="1", **{ENV: pw})
            env.pop("RUST_MIN_STACK", None)

            async def trial(path, rate=None):
                config = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                                           server_name=NAME, cafile=str(ca))
                async with connect(HOST, port, configuration=config, create_protocol=Client) as c:
                    await c.request(path, pw if rate is not None else None, rate)

            with process([executable(binary), str(cfg)], work, "server", env) as (proc, log):
                try:
                    ready(proc, mixed)
                    for i in range(rounds):
                        await asyncio.gather(*(trial("/auth", r) for r in (0, 125000, 9000000)),
                                             trial("/short"), trial("/broken"), trial("/cancel"))
                        await trial("/large?q=1")
                        if monitor:
                            await monitor(proc.pid, i)
                    await asyncio.sleep(0.5)
                    assert not failures, failures
                    assert not active, "upstream socket retained after cancellation"
                    for rate in (0, 125000, 2500000):
                        assert log.read_text().count(f"negotiated rate={rate} B/s") == rounds
                    print("PASS", rounds, "rounds, 7 QUIC sessions each")
                except Exception:
                    print(log.read_text()[-950:])
                    raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--rounds", type=int, default=2)
    args = parser.parse_args()
    asyncio.run(run(args.ikeep, args.rounds))
