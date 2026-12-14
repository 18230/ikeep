#!/usr/bin/env python3
"""Loopback-only mixed-port soak test. Python >= 3.9, standard library only.

Run a fresh ikeep with 127.0.0.1 routed DIRECT and no client authentication:
    python3 soak.py --port 7890 --requests 2000 --concurrency 32 --pid 12345
    python3 soak.py --seconds 60 --bytes 32768 --output result.json
--pid is optional and Linux-only. RSS and FD trends are not leak proofs.
Each exchange uses a fresh connection; both endpoints run on this host.
"""
import argparse
import asyncio
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

HOST = "127.0.0.1"
CASES = ("http/client-fin", "socks5/client-fin", "http/origin-fin", "socks5/origin-fin")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


async def negotiate(reader, writer, port, case):
    if case.startswith("http/"):
        dst = f"{HOST}:{port}"
        writer.write(f"CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\n".encode("ascii"))
        await writer.drain()
        header = await reader.readuntil(b"\r\n\r\n")
        status = header.split(b"\r\n", 1)[0].split()
        require(len(status) >= 2 and status[0] in (b"HTTP/1.0", b"HTTP/1.1")
                and status[1] == b"200", "expected HTTP CONNECT 200")
        return
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    require(await reader.readexactly(2) == b"\x05\x00", "SOCKS5 no-auth rejected")
    writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
    await writer.drain()
    reply = await reader.readexactly(4)
    require(reply[:3] == b"\x05\x00\x00", "SOCKS5 CONNECT rejected")
    n = {1: 4, 4: 16}.get(reply[3], 0)
    if reply[3] == 3:
        n = (await reader.readexactly(1))[0]
    require(n > 0, "bad SOCKS5 address type or length")
    return reply[3:] + await reader.readexactly(n + 2)


async def send_fin(writer, payload):
    writer.write(payload)
    await writer.drain()
    writer.write_eof()


async def expect_fin(reader, expected):
    require(await reader.readexactly(len(expected)) == expected, "incorrect payload")
    require(await reader.read(1) == b"", "unexpected trailing data")


def short_error(exc):
    if isinstance(exc, asyncio.TimeoutError):
        return "timeout"
    if isinstance(exc, asyncio.IncompleteReadError):
        return "premature EOF"
    return f"{type(exc).__name__}: {str(exc)[:100]}"


class Harness:
    def __init__(self, args):
        self.args = args
        self.upload = os.urandom(args.size)
        self.download = os.urandom(args.size)
        self.pending = {}
        self.servers = set()

    async def origin(self, reader, writer):
        task = asyncio.current_task()
        self.servers.add(task)
        peer = writer.get_extra_info("peername")
        deadline = asyncio.get_running_loop().call_later(self.args.timeout, task.cancel)
        ack = None
        error = None
        try:
            token = await reader.readexactly(16)
            case, ack = self.pending.pop(token)
            if case.endswith("/origin-fin"):
                # The client must still be able to send after observing our EOF.
                await send_fin(writer, token + self.download)
                await expect_fin(reader, self.upload)
            else:
                # Do not reply until the proxy propagates the client's EOF.
                await expect_fin(reader, self.upload)
                await send_fin(writer, token + self.download)
        except asyncio.CancelledError:
            error = "origin timed out or was cancelled"
            raise
        except Exception as exc:
            error = short_error(exc)
        finally:
            deadline.cancel()
            writer.close()
            if ack is not None and not ack.done():
                ack.set_result((error, peer))
            self.servers.discard(task)

    async def exchange(self, port, case):
        token = os.urandom(16)
        ack = asyncio.get_running_loop().create_future()
        reader, writer = await asyncio.open_connection(HOST, self.args.port)
        self.pending[token] = case, ack
        try:
            bound = await negotiate(reader, writer, port, case)
            writer.write(token)
            if case.endswith("/origin-fin"):
                await writer.drain()
                await expect_fin(reader, token + self.download)
                await send_fin(writer, self.upload)
            else:
                await send_fin(writer, self.upload)
                await expect_fin(reader, token + self.download)
            error, peer = await ack
            require(error is None, f"origin: {error}")
            if self.args.check_bound and case.startswith("socks5/"):
                expected = b"\x01\x7f\x00\x00\x01" + peer[1].to_bytes(2, "big")
                require(peer[0] == HOST and bound == expected, "SOCKS5 BND.ADDR/PORT mismatch")
        finally:
            self.pending.pop(token, None)
            writer.close()

    async def close(self):
        for task in self.servers:
            task.cancel()
        if self.servers:
            await asyncio.gather(*self.servers, return_exceptions=True)

    async def batch(self, port, count, seconds, rate=None):
        stats = {name: Counter() for name in CASES}
        errors = Counter()
        next_id = 0
        consecutive_errors = 0
        aborted = False
        start = time.monotonic()

        async def worker():
            nonlocal next_id, consecutive_errors, aborted
            while not aborted:
                if count is not None and next_id >= count:
                    break
                if seconds is not None and time.monotonic() - start >= seconds:
                    break
                if rate is not None and seconds is not None and next_id >= seconds * rate:
                    break
                case = CASES[next_id % len(CASES)]
                due = start + next_id / rate if rate is not None else None
                next_id += 1
                if due is not None:
                    await asyncio.sleep(max(0, due - time.monotonic()))
                before = time.monotonic_ns()
                try:
                    await asyncio.wait_for(self.exchange(port, case), self.args.timeout)
                except Exception as exc:
                    errors[f"{case}: {short_error(exc)}"] += 1
                    consecutive_errors += 1
                    if consecutive_errors >= max(64, self.args.concurrency):
                        aborted = True
                else:
                    consecutive_errors = 0
                    # A 10 us histogram keeps memory bounded even in a long soak.
                    stats[case][(time.monotonic_ns() - before + 9999) // 10000] += 1

        await asyncio.gather(*(worker() for _ in range(self.args.concurrency)))
        dt = time.monotonic() - start
        merged = Counter()
        for hist in stats.values():
            merged.update(hist)
        good = sum(merged.values())
        return {
            "attempted": next_id, "ok": good, "failed": next_id - good,
            "aborted_for_errors": aborted, "errors": dict(errors), "elapsed_s": round(dt, 6),
            "ok_per_s": round(good / dt, 2),
            "payload_MiB_per_s_both_directions": round(2 * self.args.size * good / 1048576 / dt, 3),
            "latency_ms": percentiles(merged),
            "cases": {k: {"ok": sum(h.values()), "latency_ms": percentiles(h)}
                      for k, h in stats.items()},
        }


def percentiles(hist):
    total = sum(hist.values())
    if total == 0:
        return None
    out = {}
    cumulative = 0
    for tick, size in sorted(hist.items()):
        cumulative += size
        for p in (50, 95, 99, 100):
            if cumulative * 100 >= p * total:
                out.setdefault("max" if p == 100 else f"p{p}", tick / 100)
    return out


class Monitor:
    """Linux procfs, without inspecting any target URI, command line or FD contents."""
    def __init__(self, pid):
        self.path = Path("/proc") / str(pid)
        self.birth = self.starttime()
        self.t0 = time.monotonic()
        self.samples = []
        self.period = 0.25
        self.peak = {"rss_kib": 0, "fds": 0}

    def starttime(self):
        return (self.path / "stat").read_text().rsplit(")", 1)[1].split()[19]

    def sample(self, stage):
        rss = int((self.path / "statm").read_text().split()[1])
        point = {"s": round(time.monotonic() - self.t0, 3), "stage": stage,
                 "rss_kib": rss * os.sysconf("SC_PAGE_SIZE") // 1024,
                 "fds": len(os.listdir(self.path / "fd"))}
        require(self.starttime() == self.birth and rss > 0, "target exited or PID changed")
        for k in self.peak:
            self.peak[k] = max(self.peak[k], point[k])
        if len(self.samples) >= 1800:
            self.samples = self.samples[::2]
            self.period *= 2
        self.samples.append(point)
        return point

    async def poll(self):
        while True:
            await asyncio.sleep(self.period)
            self.sample("load")


async def run(args):
    harness = Harness(args)
    result = {"proxy": f"{HOST}:{args.port}", "concurrency": args.concurrency,
              "requested_connections": args.requests, "requested_seconds": args.seconds,
              "bytes_each_direction": args.size, "timeout_s": args.timeout,
              "check_bound": args.check_bound,
              "system": sys.platform, "python": sys.version.split()[0],
              "checks_failed": []}
    mon = Monitor(args.pid) if args.pid else None
    if mon:
        mon.sample("before")
    try:
        async with await asyncio.start_server(harness.origin, HOST, 0, backlog=512) as server:
            port = server.sockets[0].getsockname()[1]
            require(port != args.port, "loopback origin unexpectedly bound to mixed port")
            warm = await harness.batch(port, args.warmup, None)
            result["warmup"] = warm
            if warm["failed"]:
                result["checks_failed"].append("warmup failed; load not started")
                return result
            if mon:
                await asyncio.sleep(args.settle)
                base = mon.sample("warm_idle")
                sampler = asyncio.create_task(mon.poll())
            try:
                data = await harness.batch(port, args.requests, args.seconds, getattr(args, "rate", None))
            finally:
                if mon:
                    sampler.cancel()
                    try:
                        await sampler
                    except asyncio.CancelledError:
                        pass
            result["load"] = data
            if data["failed"] or any(not row["ok"] for row in data["cases"].values()):
                result["checks_failed"].append("failed or untested exchange(s)")
    finally:
        await harness.close()
    if mon:
        mon.sample("load_end")
        await asyncio.sleep(args.settle)
        end = mon.sample("end_idle")
        growth = {k: end[k] - base[k] for k in mon.peak}
        result["process"] = {"pid": args.pid, "settle_s": args.settle, "peak_sampled": mon.peak,
                             "idle_delta": growth, "samples": mon.samples}
        for k, limit in [("fds", args.max_fd_growth), ("rss_kib", args.max_rss_growth_kib)]:
            if limit is not None and growth[k] > limit:
                result["checks_failed"].append(f"{k} increased by {growth[k]} > {limit}")
    return result


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=7890)
    duration = parser.add_mutually_exclusive_group()
    duration.add_argument("--requests", "-n", type=int, help="total measured connections (default 1000)")
    duration.add_argument("--seconds", type=float, help="stop admitting new requests after N seconds")
    parser.add_argument("--concurrency", "-c", type=int, default=32)
    parser.add_argument("--bytes", dest="size", type=int, default=16384, help="application bytes each way")
    parser.add_argument("--warmup", type=int, default=64, help="exchanges omitted from metrics")
    parser.add_argument("--timeout", type=float, default=5, help="deadline per exchange in seconds")
    parser.add_argument("--check-bound", action="store_true",
                        help="compare SOCKS5 BND.ADDR/PORT against the origin peer (local DIRECT)")
    parser.add_argument("--pid", type=int, help="Linux ikeep process to monitor")
    parser.add_argument("--settle", type=float, default=1, help="idle time before RSS/FD comparisons")
    parser.add_argument("--max-fd-growth", type=int, help="fail if idle FD growth exceeds N")
    parser.add_argument("--max-rss-growth-kib", type=int, help="fail if idle RSS growth exceeds N KiB")
    parser.add_argument("--output", type=Path, help="write full JSON report to this file as well as stdout")
    a = parser.parse_args()
    if a.requests is None and a.seconds is None:
        a.requests = 1000
    if not (1 <= a.port <= 65535 and 1 <= a.concurrency <= 256 and 1 <= a.size <= 1048576):
        parser.error("port 1..65535, concurrency 1..256, bytes 1..1048576")
    if a.size * a.concurrency > 67108864:
        parser.error("bytes times concurrency must not exceed 64 MiB")
    if not (4 <= a.warmup <= 1000000 and 0.1 <= a.timeout <= 120 and 0 <= a.settle <= 60):
        parser.error("warmup 4..1000000, timeout 0.1..120, settle 0..60")
    if (a.seconds is not None and not 0.1 <= a.seconds <= 86400) or (a.requests is not None and a.requests < 4):
        parser.error("seconds 0.1..86400, requests >= 4")
    if a.pid is not None and (a.pid <= 0 or sys.platform != "linux"):
        parser.error("--pid requires a positive PID on Linux")
    if any(n is not None and (not a.pid or n < 0) for n in [a.max_fd_growth, a.max_rss_growth_kib]):
        parser.error("growth thresholds require --pid and must be non-negative")
    return a


def main():
    args = arguments()
    try:
        report = asyncio.run(run(args))
    except (OSError, ValueError, IndexError) as exc:
        report = {"checks_failed": [short_error(exc)]}
    contents = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(contents, encoding="utf-8")
    print(contents, end="")
    return int(bool(report["checks_failed"]))


if __name__ == "__main__":
    sys.exit(main())

