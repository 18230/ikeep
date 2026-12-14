"""Loopback only. Verify a single Xray download beyond the old 512 MiB ceiling."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile
import uuid

from soak import negotiate
from trojan_interop import executable, file_hash, process, ready, ports
from vmess_interop import config, profile, UUID_ENV, CIPHERS


async def download(socks, mib):
    block = os.urandom(1024 * 1024)
    done = asyncio.get_running_loop().create_future()

    async def send(reader, writer):
        try:
            if await reader.readexactly(1) != b"!":
                raise ValueError("request mismatch")
            for _ in range(mib):
                writer.write(block)
                await writer.drain()
            if await reader.readexactly(1) != b"+":
                raise ValueError("ack mismatch")
            done.set_result(True)
        except Exception as exc:
            if not done.done():
                done.set_exception(exc)
        finally:
            writer.close()

    async with await asyncio.start_server(send, "127.0.0.1", 0) as server:
        reader, writer = await asyncio.open_connection("127.0.0.1", socks)
        try:
            await negotiate(reader, writer, server.sockets[0].getsockname()[1], "socks5")
            writer.write(b"!")
            for i in range(mib):
                if await reader.readexactly(len(block)) != block:
                    raise ValueError(f"payload mismatch at MiB {i}")
            writer.write(b"+")
            await writer.drain()
            await done
        finally:
            writer.close()


def run(args):
    server, client = executable(args.ikeep), executable(args.xray)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        service, mixed, socks = ports(3)
        ident = str(uuid.uuid4())
        sp, cp = root/"server.yaml", root/"client.json"
        sp.write_text(config(service, mixed, "allow"))
        with process([server, str(sp)], root, "ikeep", {**os.environ, UUID_ENV: ident}) as (daemon, _):
            ready(daemon, service)
            for cipher in CIPHERS:
                cp.write_text(json.dumps(profile(socks, service, ident, cipher, False)))
                with process([client, "run", "-c", str(cp)], root, cipher) as (child, _):
                    ready(child, socks)
                    asyncio.run(asyncio.wait_for(download(socks, args.mib), 120))
    print(json.dumps(dict(server_sha256=file_hash(server),client_sha256=file_hash(client),
                          mib_per_cipher=args.mib,ciphers=CIPHERS,passed=True)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ikeep",required=True)
    parser.add_argument("--xray",required=True)
    parser.add_argument("--mib",type=int,default=544)
    run(parser.parse_args())
