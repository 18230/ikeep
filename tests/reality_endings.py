"""Loopback-only REALITY close accounting. Requires a local Xray CLI."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import tempfile
import time
import uuid

from reality_interop import KEY_ENV, UUID_ENV, config, keypair, profile
from trojan_interop import HOST, exchange, executable, local_origin, ports, process, ready, receive, upstream_reset


def metrics(port):
    conn = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        conn.request('GET', '/metrics')
        response = conn.getresponse()
        assert response.status == 200
        data = response.read().decode()
    finally:
        conn.close()
    result = {}
    for line in data.splitlines():
        if line.startswith('ikeep_reality_endings_total{'):
            labels = dict(re.findall(r'(\w+)="([^"]*)"', line))
            if labels['scope'] == 'connection':
                result[labels['stage'] + '_' + labels['reason']] = int(line.split()[-1])
        if line.startswith('ikeep_protocol_events_total{protocol="reality",kind="errors"}'):
            result['errors'] = int(line.split()[-1])
    return result


def main(ikeep, xray, tmp, baseline):
    port, mixed, socks, api = ports(4)
    uid, sid = str(uuid.uuid4()), secrets.token_hex(8)
    secret, public = keypair(xray)
    server = tmp / 'settings.yaml'
    server.write_text(config(port, mixed, 'allow', sid) +
                      f'\napi:\n  listen: {HOST}:{api}\n  prometheus: true\n')
    env = dict(os.environ, **{UUID_ENV: uid, KEY_ENV: secret})
    client = tmp / 'client.json'
    client.write_text(json.dumps(profile(socks, port, uid, public, sid, False)))
    with process([ikeep, str(server)], tmp, 'server', env) as (daemon, log):
        ready(daemon, api)
        with process([xray, 'run', '-c', str(client)], tmp, 'client') as (cli, _):
            ready(cli, socks)
            with local_origin() as origin:
                assert exchange(socks, origin.server_address[1], False, 512) == 'verified'
            time.sleep(.3)
            clean = metrics(api)
            print('after normal close', clean)
            # Ensure a successful authenticated request before leaving both peers idle.
            with socket.socket() as listener, socket.create_connection((HOST, socks), 6) as sock:
                listener.bind((HOST, 0))
                listener.listen()
                listener.settimeout(6)
                sock.sendall(b'\x05\x01\x00')
                assert receive(sock, 2) == b'\x05\x00'
                sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(HOST)
                             + listener.getsockname()[1].to_bytes(2, 'big'))
                reply = receive(sock, 4)
                assert reply[:2] == b'\x05\x00'
                receive(sock, {1:6, 4:18}[reply[3]])
                sock.sendall(b'hello')
                with listener.accept()[0] as peer:
                    peer.settimeout(6)
                    assert receive(peer, 5) == b'hello'
                    peer.sendall(b'hello')
                    assert receive(sock, 5) == b'hello'
                    assert peer.recv(1) == b''
                time.sleep(.2)
                idle = metrics(api)
                print('after application idle timeout', idle)
            with socket.create_connection((HOST, port), 6) as stalled:
                assert stalled.recv(1) == b''
            time.sleep(.2)
            final = metrics(api)
            print('after hello timeout', final)
            assert clean['errors'] == 0
            assert idle['errors'] == int(baseline)
            assert final['errors'] == int(baseline) + 1
            if not baseline:
                assert final == {'relay_complete': 1, 'relay_idle': 1, 'hello_timeout': 1, 'errors': 1}
                daemon.send_signal(signal.SIGUSR1)
                for _ in range(30):
                    time.sleep(.05)
                    if 'scope=connection' in log.read_text():
                        break
                row = next(x for x in log.read_text().splitlines() if 'scope=connection' in x)
                assert 'normal=1 idle=1 interrupted=0 denied=0 failed=1' in row
                print(row)
                upstream_reset(socks)
                resets = metrics(api)
                assert resets.get('relay_upstream_reset') == 1, resets
                assert resets['errors'] == 2, resets
                print('after upstream reset', resets)
                vision_port = ports(1)[0]
                vision = profile(vision_port, port, uid, public, sid, False)
                vision['outbounds'][0]['settings']['flow'] = 'xtls-rprx-vision'
                vision_file = tmp / 'vision.json'
                vision_file.write_text(json.dumps(vision))
                with process([xray, 'run', '-c', str(vision_file)], tmp, 'vision') as (v, _):
                    ready(v, vision_port)
                    upstream_reset(vision_port)
                    resets = metrics(api)
                    assert resets.get('vision_upstream_reset') == 1, resets
                    assert resets['errors'] == 3, resets
                    print('after Vision reset', resets)
                # An explicit rule rejection must be distinct from a failed dial.
                with local_origin() as denied:
                    policy = config(port, mixed, 'reject', sid)
                    server.write_text(policy + f'\napi:\n  listen: {HOST}:{api}\n  prometheus: true\n')
                    daemon.send_signal(signal.SIGHUP)
                    for _ in range(50):
                        if 'ikeep reload OK' in log.read_text():
                            break
                        time.sleep(.05)
                    assert 'ikeep reload OK' in log.read_text()
                    assert exchange(socks, denied.server_address[1], False, 512) != 'verified'
                    assert denied.hits == 0
                time.sleep(.2)
                blocked = metrics(api)
                assert blocked.get('dial_policy_denied') == 1, blocked
                assert blocked['errors'] == 4 and blocked['relay_idle'] == 1
                print('after rule denial', blocked)


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--ikeep', default='target/release/ikeep')
    args.add_argument('--xray', required=True)
    args.add_argument('--baseline', action='store_true')
    opts = args.parse_args()
    with tempfile.TemporaryDirectory() as work:
        main(executable(opts.ikeep), executable(opts.xray), Path(work), opts.baseline)
