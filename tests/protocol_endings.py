"""Check protocol termination counters using sing-box and loopback-only traffic."""
import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import time
import uuid

from trojan_interop import (HOST, NAME, exchange, executable, issue_cert, local_origin,
                            ports, process, ready, receive, upstream_reset)


def metrics(api):
    conn = http.client.HTTPConnection(HOST, api, timeout=3)
    try:
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        assert resp.status == 200
        return [line for line in resp.read().decode().splitlines()
                if line.startswith("ikeep_protocol_endings_total{")]
    finally:
        conn.close()


def udp_echo(socks):
    with socket.create_connection((HOST, socks), timeout=4) as ctl, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        origin.bind((HOST, 0))
        origin.settimeout(4)
        client.settimeout(4)
        ctl.sendall(b"\x05\x01\x00")
        assert receive(ctl, 2) == b"\x05\x00"
        ctl.sendall(b"\x05\x03\x00\x01" + bytes(6))
        assert receive(ctl, 4) == b"\x05\x00\x00\x01"
        port = int.from_bytes(receive(ctl, 6)[-2:], "big")
        header = bytes(3) + b"\x01" + socket.inet_aton(HOST) + origin.getsockname()[1].to_bytes(2, "big")
        payload = secrets.token_bytes(64)
        client.sendto(header + payload, (HOST, port))
        packet, addr = origin.recvfrom(1024)
        assert packet == payload
        origin.sendto(packet, addr)
        assert client.recv(1024) == header + payload


def run(args, path, origin, blocked):
    cert, key, ca = issue_cert(path)
    names = ("trojan", "vmess", "ss2022", "anytls", "hysteria2", "tuic")
    api, socks, mixed, *listeners = ports(3 + len(names))
    password = secrets.token_hex(20)
    user = str(uuid.uuid4())
    secret = base64.b64encode(secrets.token_bytes(16)).decode()
    method = "2022-blake3-aes-128-gcm"
    cfg = {"mixed-port": mixed, "api": {"listen": f"{HOST}:{api}", "prometheus": True},
           "idle-timeout-seconds": 3, "rules": [f"DST-PORT,{blocked.server_address[1]},REJECT",
                                                  "IP-CIDR,127.0.0.1/32,DIRECT", "MATCH,REJECT"]}
    outbounds = {}
    for name, port in zip(names, listeners):
        inbound = cfg[name] = {"listen": f"{HOST}:{port}"}
        out = outbounds[name] = {"type": name, "server": HOST, "server_port": port}
        if name == "ss2022":
            inbound.update({"method": method, "key-env": "TEST_SS"})
            out.update(type="shadowsocks", method=method, password=secret)
        elif name == "vmess":
            inbound["uuid-env"] = "TEST_UUID"
            out.update(uuid=user, security="aes-128-gcm", packet_encoding="")
        else:
            inbound.update({"certificate": str(cert), "private-key": str(key), "password-env": "TEST_PASS"})
            out.update(password=password, tls={"enabled": True, "server_name": NAME, "certificate_path": str(ca)})
            if name in ("hysteria2", "tuic"):
                out["tls"]["alpn"] = ["h3"]
            if name == "tuic":
                inbound["uuid-env"] = "TEST_UUID"
                out["uuid"] = user
    outbounds["smux"] = dict(outbounds["trojan"], multiplex={"enabled": True, "protocol": "smux"})
    env = {**os.environ, "TEST_SS": secret, "TEST_UUID": user, "TEST_PASS": password}
    server = path / "server.yaml"
    server.write_text(json.dumps(cfg))
    client = path / "client.json"
    with process([executable(args.ikeep), str(server)], path, "server", env) as (daemon, log):
        try:
            ready(daemon, api)
            for name, outbound in outbounds.items():
                client.write_text(json.dumps({"log": {"level": "error"}, "inbounds": [
                    {"type": "socks", "listen": HOST, "listen_port": socks}], "outbounds": [outbound]}))
                with process([executable(args.sing_box), "run", "-c", str(client)], path, name) as (proc, err):
                    try:
                        ready(proc, socks)
                        assert exchange(socks, origin.server_address[1], False, 16384) == "verified"
                        upstream_reset(socks)
                        if name in ("ss2022", "hysteria2", "tuic"):
                            udp_echo(socks)
                        assert exchange(socks, blocked.server_address[1], False, 64) != "verified"
                        time.sleep(0.25)
                    except Exception:
                        print(err.read_text())
                        raise
                time.sleep(0.25)
                protocol = "trojan" if name == "smux" else name
                lines = [line for line in metrics(api) if f'protocol="{protocol}"' in line]
                print(name, lines, flush=True)
                scope = "stream" if name in ("anytls", "hysteria2", "tuic") else "connection"
                if name == "smux":
                    scope = "mux_stream"
                events = [line for line in lines if f'scope="{scope}"' in line]
                assert sum(int(line.split()[-1]) for line in events if 'stage="relay"' in line) == 2
                assert any('class="interrupted",stage="relay",reason="upstream_reset"} 1' in line
                           for line in events), events
                assert any('class="denied",stage="dial",reason="policy_denied"' in line for line in events)
                assert not any('class="failed"' in line for line in lines)
                if name in ("hysteria2", "tuic"):
                    assert any('scope="udp_session"' in line for line in lines)
            if args.wait_ss_idle:
                deadline = time.monotonic() + 70
                while True:
                    idle = [line for line in metrics(api)
                            if 'protocol="ss2022",scope="udp_session",class="idle"' in line]
                    if idle:
                        assert len(idle) == 1 and idle[0].endswith(" 1")
                        print(idle[0])
                        break
                    assert time.monotonic() < deadline, "SS2022 UDP expiry missing"
                    time.sleep(1)
        except Exception:
            print(log.read_text()[-1200:])
            raise
    assert origin.hits == len(outbounds) and blocked.hits == 0 and not origin.errors


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--wait-ss-idle", action="store_true", help="wait for the 61s SS2022 UDP expiry")
    cli.add_argument("--ikeep", default="target/release/ikeep")
    cli.add_argument("--sing-box", default="sing-box")
    with tempfile.TemporaryDirectory() as tmp, local_origin() as origin, local_origin() as blocked:
        run(cli.parse_args(), Path(tmp), origin, blocked)
