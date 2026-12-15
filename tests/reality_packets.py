"""Loopback-only REALITY UDP interop with Mihomo and Xray."""
import argparse
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import tempfile
import time
import uuid

from reality_interop import KEY_ENV, UUID_ENV, config, keypair, profile
from trojan_interop import HOST, NAME, executable, exchange, local_origin, ports, process, ready, receive


def echo(socks, a, b, denied, native):
    with socket.create_connection((HOST, socks), timeout=5) as ctl, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((HOST, 0))
        client.settimeout(4)
        ctl.sendall(b"\x05\x01\x00")
        assert receive(ctl, 2) == b"\x05\x00"
        ctl.sendall(b"\x05\x03\x00\x01" + bytes(6))
        assert receive(ctl, 4) == b"\x05\x00\x00\x01"
        port = int.from_bytes(receive(ctl, 6)[-2:], "big")
        cases = [(a, 64), (a, 1200), (b, 128), (denied, 32), (a, 512), (b, 256)]
        # Native VLESS UDP fixes one destination for the entire stream.
        for origin, size in (cases[:2] if native else cases):
            header = bytes(3) + b"\x01" + socket.inet_aton(HOST) + origin.getsockname()[1].to_bytes(2, "big")
            data = secrets.token_bytes(size)
            client.sendto(header + data, (HOST, port))
            if origin is denied:
                try:
                    origin.recvfrom(2048)
                except socket.timeout:
                    continue
                raise AssertionError("denied packet arrived")
            packet, addr = origin.recvfrom(2048)
            assert packet == data
            origin.sendto(packet, addr)
            assert client.recv(2048) == header + data


def run(args, d, origin, a, b, denied):
    for s in (a, b, denied):
        s.bind((HOST, 0))
        s.settimeout(0.35 if s is denied else 4)
    xr = executable(args.xray)
    private, public = keypair(xr)
    identity, sid = str(uuid.uuid4()), secrets.token_hex(8)
    port, mixed = ports(2)
    server = d / "server.yaml"
    server.write_text(config(port, mixed, "allow", sid).replace(
        "rules:\n", f"rules:\n  - DST-PORT,{denied.getsockname()[1]},REJECT\n"))
    env = {**os.environ, KEY_ENV: private, UUID_ENV: identity, "IKEEP_REALITY_DIAGNOSTICS": "1"}
    with process([executable(args.ikeep), str(server)], d, "ikeep", env) as (daemon, log):
        ready(daemon, mixed)
        for kind in ("default", "packetaddr", "xudp", "plain-packetaddr", "xray", "xray-vision", "native"):
            socks = ports(1)[0]
            f = d / "client.json"
            if kind in ("xray", "xray-vision", "native"):
                c = profile(socks, port, identity, public, sid, True)
                if kind == "xray-vision":
                    c["outbounds"][0]["settings"]["flow"] = "xtls-rprx-vision"
                if kind.startswith("xray"):
                    c["outbounds"][0]["mux"] = {"enabled": True, "concurrency": -1,
                                                   "xudpConcurrency": 8, "xudpProxyUDP443": "allow"}
                cmd = [xr, "run", "-c", str(f)]
            else:
                n = {"name": "test", "type": "vless", "server": HOST, "port": port,
                     "uuid": identity, "encryption": "none", "network": "tcp", "tls": True,
                     "udp": True, "servername": NAME, "reality-opts": {"public-key": public, "short-id": sid},
                     "client-fingerprint": "chrome"}
                if kind in ("default", "packetaddr"):
                    n["flow"] = "xtls-rprx-vision"
                if kind != "default":
                    n["packet-encoding"] = kind.split("-")[-1]
                c = {"mixed-port": socks, "allow-lan": False, "proxies": [n],
                     "rules": ["MATCH,test"], "log-level": "warning"}
                cmd = [executable(args.mihomo), "-d", str(d), "-f", str(f)]
            f.write_text(json.dumps(c))
            try:
                with process(cmd, d, kind) as (client, client_log):
                    ready(client, socks)
                    if kind == "default":
                        assert exchange(socks, origin.server_address[1], False, 4096) == "verified"
                    echo(socks, a, b, denied, kind == "native")
                time.sleep(.15)
                daemon.send_signal(signal.SIGUSR1)
                time.sleep(.15)
                print(kind, "2 echoes" if kind == "native" else "5 echoes + 1 rejected", flush=True)
            except Exception:
                print(kind, client_log.read_text()[-450:], log.read_text()[-750:])
                raise
        assert daemon.poll() is None
        lines = log.read_text().splitlines()
        last = [line for line in lines if line.startswith("ikeep endings ")][-1]
        fields = dict(field.split("=", 1) for field in last.split()[2:])
        assert fields.get("xudp_complete") == "4" and fields.get("packetaddr_complete") == "2", last
        assert fields.get("udp_complete") == "1" and fields.get("vision_complete") == "1", last
        assert fields.get("failed") == "0" and fields.get("interrupted") == "0", last
        policy = [line for line in lines if "ikeep totals protocol=reality" in line][-1]
        assert "udp_route_failed=6" in policy.split(), policy
        print(last)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", default="target/release/ikeep")
    cli.add_argument("--xray", default="xray")
    cli.add_argument("--mihomo", default="mihomo")
    def udp():
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with tempfile.TemporaryDirectory() as tmp, local_origin() as origin, udp() as a, udp() as b, udp() as denied:
        run(cli.parse_args(), Path(tmp), origin, a, b, denied)
