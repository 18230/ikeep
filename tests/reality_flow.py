"""Loopback REALITY account policy test using Mihomo and cryptography."""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import tempfile
import uuid

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from reality_interop import config, KEY_ENV, UUID_ENV
from trojan_interop import HOST, NAME, exchange, executable, local_origin, ports, process, ready


def encode(key):
    return base64.urlsafe_b64encode(key).decode().rstrip("=")


def run(binary, client):
    key = X25519PrivateKey.generate()
    sid = secrets.token_hex(8)
    vision, plain = str(uuid.uuid4()), str(uuid.uuid4())
    port, mixed, *socks = ports(6)
    with tempfile.TemporaryDirectory() as tmp, local_origin() as origin:
        work = Path(tmp)
        cfg = work / "server.yaml"
        cfg.write_text(config(port, mixed, "allow", sid).replace(
            f"  uuid-env: {UUID_ENV}\n",
            "  flow: xtls-rprx-vision\n  users:\n"
            f"    - name: vision\n      uuid: {vision}\n"
            f"    - name: plain\n      uuid: {plain}\n      flow: none\n"))
        proxies, listeners = [], []
        for i, local in enumerate(socks):
            name = f"case{i}"
            proxies.append({"type": "vless", "name": name, "server": HOST, "port": port,
                            "uuid": vision if i < 2 else plain, "network": "tcp", "tls": True,
                            "servername": NAME, "flow": "xtls-rprx-vision" if i % 2 == 0 else "",
                            "client-fingerprint": "chrome", "reality-opts": {
                                "public-key": encode(key.public_key().public_bytes_raw()), "short-id": sid}})
            listeners.append(dict(type="socks", listen=HOST, port=local, name=f"in{i}", proxy=name))
        (work / "config.yaml").write_text(json.dumps(dict(
            listeners=listeners, proxies=proxies, rules=["MATCH,REJECT"])))
        env = dict(os.environ, **{KEY_ENV: encode(key.private_bytes_raw())})
        with process([executable(binary), str(cfg)], work, "server", env) as (server, log), \
             process([executable(client), "-d", tmp], work, "client") as (proxy, cli):
            try:
                ready(server, port)
                for local in socks:
                    ready(proxy, local)
                for i in [0, 3, 1, 2, 0, 3]:
                    result = exchange(socks[i], origin.server_address[1], False, 16384)
                    assert (result == "verified") == (i in (0, 3)), (i, result)
                    print(i, result)
            except Exception:
                print(log.read_text()[-600:], cli.read_text()[-600:])
                raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ikeep", default="target/release/ikeep")
    parser.add_argument("--client", default="mihomo")
    args = parser.parse_args()
    run(args.ikeep, args.client)
