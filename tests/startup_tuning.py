"""Check startup-only sizing, SIGHUP, and a large loopback transfer."""
import pathlib
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from smoke import Origin, TestProxy, recv_until


def wait_for(path, message):
    for _ in range(200):
        if message in path.read_text():
            return
        time.sleep(0.025)
    raise AssertionError(path.read_text())


def main(binary):
    with tempfile.TemporaryDirectory() as tmp, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin) as origin:
        cfg = pathlib.Path(tmp, "server.yaml")
        log = pathlib.Path(tmp, "server.log")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            endpoint = sock.getsockname()
        initial = f"""mixed-port: {endpoint[1]}
tuning:
  mode: auto
  quic-window-bytes: 3145728
  udp-buffer-bytes: 1048576
max-connections: 1024
max-connections-per-ip: 23
max-pre-auth-connections: 14
relay-buffer-bytes: 12288
soft-memory-limit-bytes: 67108864
"""
        cfg.write_text(initial)
        summary = subprocess.check_output([binary, "--check", cfg], text=True).splitlines()[0]
        for line in initial.splitlines()[3:]:
            assert line.strip().replace(": ", "=") in summary.split(), summary
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        with log.open("w") as stream, subprocess.Popen([binary, cfg], stderr=stream) as proc:
            try:
                wait_for(log, summary)
                for _ in range(100):
                    try:
                        client = socket.create_connection(endpoint, timeout=5)
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.025)
                else:
                    raise AssertionError(log.read_text())
                with client:
                    client.sendall(f"CONNECT 127.0.0.1:{origin.server_address[1]} HTTP/1.1\r\n\r\n".encode())
                    assert b" 200 " in recv_until(client, b"\r\n\r\n")
                    cfg.write_text(initial + "idle-timeout-seconds: 17\n")
                    proc.send_signal(signal.SIGHUP)
                    wait_for(log, "reload OK")
                    cfg.write_text(initial.replace("12288", "32768"))
                    proc.send_signal(signal.SIGHUP)
                    wait_for(log, "changing startup tuning requires a restart")
                    assert log.read_text().count("tuning mode=auto") == 1
                    payload = bytes(range(256)) * 12288
                    client.sendall(payload)
                    client.shutdown(socket.SHUT_WR)
                    with client.makefile("rb") as reader:
                        assert reader.read() == b"reply:" + payload
            finally:
                TestProxy.stop(proc)
                origin.shutdown()
    print("Startup tuning, reload and 3 MiB transfer passed")


if __name__ == "__main__":
    main(sys.argv[1])
