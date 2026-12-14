#!/usr/bin/env python3
"""Loopback SS2022 stock-client memory/FD pressure test with repeated TCP waves."""
import argparse
import asyncio
import json
import os
from pathlib import Path
from statistics import median
import tempfile
import time

from soak import HOST, negotiate, percentiles
from collections import Counter
from ss2022_interop import KEY_ENV, METHODS, config, test_key
from trojan_interop import executable, file_hash, ports, ready, process


def snapshot(pid):
    proc = Path(f"/proc/{pid}")
    memory = {}
    for line in (proc / "smaps_rollup").read_text().splitlines():
        name, _, val = line.partition(":")
        if name in ("Rss", "Private_Dirty", "Pss"):
            memory[name + "_KiB"] = int(val.split()[0])
    return {**memory, "fds": len(list((proc / "fd").iterdir()))}


async def echo(reader, writer):
    try:
        while payload := await reader.read(16384):
            writer.write(payload)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()
        await asyncio.gather(writer.wait_closed(), return_exceptions=True)


async def waves(args, socks_port, pid):
    start = time.monotonic()
    base = snapshot(pid)
    payload = os.urandom(32768)
    data = []
    async with await asyncio.start_server(echo, HOST, 0, backlog=512) as origin:
        origin_port = origin.sockets[0].getsockname()[1]
        for i in range(args.waves):
            hist = Counter()
            conns = []
            opening = asyncio.Semaphore(32)

            async def open_one():
                async with opening:
                    t0 = time.monotonic_ns()
                    r, w = await asyncio.open_connection(HOST, socks_port)
                    conns.append((r, w))
                    await negotiate(r, w, origin_port, "socks5/client-fin")
                    w.write(payload)
                    await w.drain()
                    if await r.readexactly(len(payload)) != payload:
                        raise RuntimeError("initial payload mismatch")
                    hist[(time.monotonic_ns() - t0 + 9999) // 10000] += 1

            async def payload_round(r, w):
                w.write(payload)
                await w.drain()
                if await r.readexactly(len(payload)) != payload:
                    raise RuntimeError("subsequent payload mismatch")

            wave_start = time.monotonic()
            try:
                async with asyncio.timeout(30):
                    async with asyncio.TaskGroup() as group:
                        for _ in range(args.connections):
                            group.create_task(open_one())
                    active = snapshot(pid)
                    if active["fds"] != base["fds"] + 2 * args.connections:
                        raise RuntimeError(f"not all proxy connections were held: {active!r}")
                    # Retain sockets while their buffers remain allocated.
                    await asyncio.sleep(args.hold)
                    async with asyncio.TaskGroup() as group:
                        for r, w in conns:
                            group.create_task(payload_round(r, w))
            finally:
                for _, w in conns:
                    w.close()
                await asyncio.gather(*(w.wait_closed() for _, w in conns), return_exceptions=True)
            after = snapshot(pid)
            for _ in range(100):
                if after["fds"] == base["fds"]:
                    break
                await asyncio.sleep(0.05)
                after = snapshot(pid)
            if after["fds"] != base["fds"]:
                raise RuntimeError(f"ikeep did not return to {base['fds']} FDs: {after!r}")
            data.append({
                "wave": i + 1, "elapsed_s": round(time.monotonic() - wave_start, 3),
                "active": active, "closed": after, "open_to_first_echo_ms": percentiles(hist),
            })
    return {
        "elapsed_s": round(time.monotonic() - start, 3),
        "protocol": args.method, "connections_per_wave": args.connections,
        "payload_each_direction_bytes_per_exchange": len(payload),
        "idle_hold_seconds_per_wave": args.hold,
        "ok_connections": args.connections * args.waves,
        "ok_payload_exchanges": 2 * args.connections * args.waves,
        "failed": 0, "before": base, "waves": data,
        "median_active_private_dirty_KiB": median(row["active"]["Private_Dirty_KiB"] for row in data),
    }


def run(args):
    server_bin, client_bin = executable(args.ikeep), executable(args.sslocal)
    with tempfile.TemporaryDirectory(prefix="ikeep-ss-pressure-") as d:
        p = Path(d)
        service, mixed, socks = ports(3)
        secret = test_key(METHODS[args.method])
        server_yaml, client_json = p / "server.yaml", p / "client.json"
        server_yaml.write_text(config(service, mixed, args.method, False).replace(
            "idle-timeout-seconds: 3", "idle-timeout-seconds: 25"
        ))
        client_json.write_text(json.dumps({
            "server": HOST, "server_port": service, "local_address": HOST,
            "local_port": socks, "method": args.method, "password": secret,
            "mode": "tcp_only", "timeout": 35,
        }))
        with process([server_bin, str(server_yaml)], p, "ikeep", {**os.environ, KEY_ENV: secret}) as (server, _):
            ready(server, service)
            with process([client_bin, "-c", str(client_json)], p, "sslocal") as (client, _):
                ready(client, socks)
                # Let listener readiness probe EOF settle before taking the FD baseline.
                time.sleep(0.3)
                return {
                    "server_sha256": file_hash(server_bin),
                    **asyncio.run(waves(args, socks, server.pid)),
                }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", required=True)
    cli.add_argument("--sslocal", required=True)
    cli.add_argument("--method", choices=METHODS, default="2022-blake3-aes-128-gcm")
    cli.add_argument("--connections", type=int, default=512, choices=range(1, 769))
    cli.add_argument("--waves", type=int, default=10)
    cli.add_argument("--hold", type=float, default=2)
    args = cli.parse_args()
    if not 1 <= args.waves <= 300 or not 0 <= args.hold <= 15:
        cli.error("use 1..300 waves and 0..15 seconds hold")
    print(json.dumps(run(args), indent=2))
