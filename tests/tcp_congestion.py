"""Linux loopback test for TCP congestion selection and transactional reloads."""
import contextlib
import json
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


HOST = "127.0.0.1"


def connect(proxy, origin, stack):
    client = stack.enter_context(socket.create_connection((HOST, proxy), timeout=3))
    client.sendall(bytes.fromhex("050100"))
    assert client.recv(2, socket.MSG_WAITALL) == bytes.fromhex("0500")
    port = origin.getsockname()[1]
    client.sendall(bytes.fromhex("050100017f000001") + port.to_bytes(2, "big"))
    assert client.recv(10, socket.MSG_WAITALL)[:2] == bytes.fromhex("0500")
    peer = stack.enter_context(origin.accept()[0])
    peer.settimeout(3)
    return client, peer


def check(pair, algo):
    client, peer = pair
    client.sendall(b"ping")
    assert peer.recv(4, socket.MSG_WAITALL) == b"ping"
    for sock in (client, peer):
        sport, port = sock.getpeername()[1], sock.getsockname()[1]
        row = subprocess.check_output(["ss", "-Htin", "sport", "=", f":{sport}",
                                       "and", "dport", "=", f":{port}"], text=True)
        assert row.splitlines()[1].split()[0] == algo, row


def run(binary):
    default = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip()
    other = "reno" if default != "reno" else "cubic"
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as origin, contextlib.ExitStack() as stack:
        origin.bind((HOST, 0))
        origin.listen()
        origin.settimeout(3)
        with socket.socket() as free:
            free.bind((HOST, 0))
            proxy = free.getsockname()[1]
        config = Path(tmp) / "config.json"
        log = Path(tmp) / "test.log"

        def write(mode):
            config.write_text(json.dumps({"mixed-listen": HOST, "mixed-port": proxy,
                                          "tcp-congestion-control": mode, "rules": ["MATCH,DIRECT"]}))

        def wait(message):
            for _ in range(100):
                if message in log.read_text():
                    return
                if proc.poll() is not None:
                    break
                time.sleep(.03)
            raise AssertionError(log.read_text())

        write(other)
        with log.open("w") as out:
            proc = subprocess.Popen([binary, str(config)], stdout=out, stderr=out)
        try:
            wait("ikeep listening on")
            old = connect(proxy, origin, stack)
            check(old, other)
            write("invalid")
            proc.send_signal(signal.SIGHUP)
            wait("reload rejected")
            check(connect(proxy, origin, stack), other)
            write("auto")
            proc.send_signal(signal.SIGHUP)
            wait("reload OK")
            check(connect(proxy, origin, stack), default)
            check(old, other)
            assert Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip() == default
            print(f"TCP {other} -> rejected invalid -> auto ({default}), both directions and old sockets OK")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    run(sys.argv[1])
