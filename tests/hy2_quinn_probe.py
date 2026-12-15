"""Local Quinn fixture for Hysteria2 auth, TCP, UDP and fragment ordering."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socketserver
import subprocess
import tempfile
import threading
import time

from hy2_interop import write_config
from trojan_interop import NAME, executable, file_hash, issue_cert, ports, process
from trojan_udp_local import Echo


class Mirror(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        # Withhold the response until the QUIC FIN reaches the TCP origin.
        with self.request.makefile("rb") as reader:
            data = reader.read(4096)
        if data != b"ikeep QUIC TCP fixture":
            raise ValueError("unexpected request")
        self.request.sendall(data)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ikeep", required=True)
    cli.add_argument("--probe", required=True)
    cli.add_argument("--startup-tuning", action="store_true")
    args=cli.parse_args()
    binary,probe=executable(args.ikeep),executable(args.probe)
    with tempfile.TemporaryDirectory(prefix="ikeep-hy2-probe-") as d:
        p=Path(d)
        cert,key,ca=issue_cert(p)
        mixed,port=ports(2)
        secret=secrets.token_hex(24)
        cfg=write_config(p,cert,key,mixed,port,"allow")
        if args.startup_tuning:
            cfg.write_text("tuning: {mode: auto}\n" + cfg.read_text())
        env={**os.environ,"IKEEP_TEST_HY2_PASSWORD":secret}
        with socketserver.ThreadingTCPServer(("127.0.0.1",0),Mirror) as tcp:
            tcp.daemon_threads=True
            threading.Thread(target=tcp.serve_forever,daemon=True).start()
            udp=Echo("127.0.0.1",inject=True)
            try:
                args=[probe,f"127.0.0.1:{port}",NAME,str(ca),
                      f"127.0.0.1:{tcp.server_address[1]}",f"127.0.0.1:{udp.address[1]}"]
                with process([binary,str(cfg)],p,"ikeep",env):
                    time.sleep(0.2)
                    checks=subprocess.check_output(args,env=env,text=True,timeout=15).splitlines()
                print(json.dumps({"server_sha256":file_hash(binary),"client_fin_before_reply":True,"checks":checks,"passed":True},indent=2))
            finally:
                udp.close()
                tcp.shutdown()
