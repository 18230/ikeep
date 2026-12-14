"""Seven stock SOCKS clients, one ikeep PID and loopback-only TCP/UDP origins.
Run with Python 3.12+ on Linux. All credentials and listeners are temporary.
"""
import argparse
import asyncio
import base64
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import tempfile
import time
import uuid

import hy2_interop as hy
import reality_interop as reality
import tuic_interop as tuic
import vmess_interop as vm
from soak import Monitor, negotiate, percentiles
from trojan_interop import (HOST, NAME, check, file_hash, issue_cert, process,
                            ready, xray_profile)
from trojan_udp_interop import associate, bound_udp, one_datagram, socks_port

NAMES = ("trojan","ss2022","anytls","vmess","hysteria2","tuic","reality")


def setup(stack, root, binaries):
    used = set()
    def port():
        n = socks_port()
        while n in used:
            n = socks_port()
        used.add(n)
        return n

    cert, key, ca = issue_cert(root, days=3)
    user, pw = str(uuid.uuid4()), secrets.token_hex(24)
    ss = base64.b64encode(secrets.token_bytes(16)).decode()
    private, public = reality.keypair(binaries["xray"])
    sid = secrets.token_hex(8)
    listen = {k:port() for k in NAMES}
    socks = {k:port() for k in NAMES}
    conf = {k:{"listen":f"{HOST}:{v}"} for k,v in listen.items()}
    conf.update({"mixed-port":port(), "rules":["IP-CIDR,127.0.0.1/32,DIRECT","MATCH,REJECT"]})
    for name in ("trojan","anytls","hysteria2","tuic"):
        conf[name].update({"password-env":"TEST_PASS","certificate":str(cert),"private-key":str(key)})
    for name in ("vmess","tuic","reality"):
        conf[name]["uuid-env"]="TEST_ID"
    conf["reality"].update({"server-name":NAME,"short-id":sid,"private-key-env":"TEST_REALITY"})
    conf["ss2022"].update({"key-env":"TEST_SS","method":"2022-blake3-aes-128-gcm"})
    path = root/"ikeep.yaml"
    path.write_text(json.dumps(conf))
    daemon, log = stack.enter_context(process([binaries["ikeep"],str(path)],root,"ikeep",
        dict(os.environ,TEST_ID=user,TEST_PASS=pw,TEST_REALITY=private,TEST_SS=ss)))
    ready(daemon,conf["mixed-port"])
    clients = {}
    for name in NAMES:
        dest, local = listen[name], socks[name]
        path = root/(name+".json")
        env = os.environ.copy()
        if name == "anytls":
            cmd = [binaries["anytls-client"],"-l",f"{HOST}:{local}","-s",
                   f"anytls://{pw}@{HOST}:{dest}/?sni={NAME}&insecure=0"]
            env["SSL_CERT_FILE"]=str(ca)
        elif name == "hysteria2":
            ctx = hy.client(root,binaries["hysteria"],hy.profile(dest,local,pw,ca),name)
        else:
            if name == "ss2022":
                cfg = dict(server=HOST,server_port=dest,local_address=HOST,local_port=local,
                           password=ss,method=conf[name]["method"],mode="tcp_and_udp")
                cmd = [binaries["sslocal"],"-c",str(path)]
            elif name == "tuic":
                cfg = tuic.profile(dest,local,user,pw,ca,"native")
                cfg["log_level"]="warn"
                cmd = [binaries["tuic-client"],"-c",str(path)]
            else:
                if name == "trojan":
                    cfg = xray_profile(local,dest,ca,NAME,pw)
                    cfg["inbounds"][0]["settings"].update(udp=True,ip=HOST)
                elif name == "vmess":
                    cfg = vm.profile(local,dest,user,"aes-128-gcm",True)
                else:
                    cfg = reality.profile(local,dest,user,public,sid,True)
                cfg["log"]["loglevel"]="warning"
                cmd = [binaries["xray"],"run","-c",str(path)]
            path.write_text(json.dumps(cfg))
        if name != "hysteria2":
            ctx = process(cmd,root,name,env)
        clients[name],_ = stack.enter_context(ctx)
        ready(clients[name],local)
    return daemon, log, clients, socks


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def exercise(args,root):
    binaries = {k:str(args.bin_dir.resolve()/k) for k in
                ("ikeep","sslocal","xray","hysteria","anytls-client","tuic-client")}
    result = dict(kernel=platform.release(),arch=platform.machine(),cpus=os.cpu_count(),
                  sha256={k:file_hash(v) for k,v in binaries.items()},seconds=args.seconds,
                  burst_per_protocol=args.burst,rounds=args.rounds,passed=False)
    counts = {k:Counter() for k in NAMES}
    errors = Counter()
    latency = {k:Counter() for k in NAMES}
    with ExitStack() as stack:
        daemon, log, clients, socks = setup(stack,root,binaries)
        monitor = Monitor(daemon.pid)
        await asyncio.sleep(.5)
        base = monitor.sample("before")
        start = time.monotonic()
        def snapshot(stage):
            if stage!="finished":
                check(all(c.poll() is None for c in clients.values()),"client exited")
            point = monitor.sample(stage)
            result.update(stage=stage,elapsed_s=round(time.monotonic()-start,2),
                          counts=counts,errors=errors,peak=monitor.peak,latest=point,
                          latency_ms={k:percentiles(hist) for k,hist in latency.items()})
            tmp = args.output.with_suffix(".tmp")
            tmp.write_text(json.dumps(result,indent=2)+"\n")
            tmp.replace(args.output)
            with args.output.with_suffix(".jsonl").open("a") as fh:
                fh.write(json.dumps(dict(point,errors=sum(errors.values())))+"\n")

        async with await asyncio.start_server(echo,HOST,0,backlog=1024) as origin:
            dst = origin.sockets[0].getsockname()[1]
            persistent = {}
            udp = {}
            async def transfer(name,kind):
                started = time.monotonic_ns()
                pair = persistent.get(name) if kind=="long" else None
                try:
                    async with asyncio.timeout(10):
                        if pair is None:
                            pair = await asyncio.open_connection(HOST,socks[name])
                            await negotiate(*pair,dst,"socks5")
                            if kind=="long":
                                persistent[name]=pair
                                counts[name]["long_opens"]+=1
                        reader, writer = pair
                        data = os.urandom(16384 if kind!="long" else 1024)
                        writer.write(data)
                        await writer.drain()
                        check(await reader.readexactly(len(data))==data,"TCP mismatch")
                    counts[name][kind]+=1
                    if kind=="burst":
                        latency[name][(time.monotonic_ns()-started+9999)//10000]+=1
                except Exception as exc:
                    errors[f"{name}/{kind}/{type(exc).__name__}"]+=1
                    if kind=="long":
                        persistent.pop(name,None)
                finally:
                    if pair and pair is not persistent.get(name):
                        pair[1].close()

            def datagram(name):
                if name not in udp:
                    ctl = socket.create_connection((HOST,socks[name]),5)
                    sock = bound_udp()
                    target = bound_udp()
                    udp[name]=(ctl,sock,target)
                    associate(ctl,sock)
                _,sock,target = udp[name]
                one_datagram(sock,[target],0,1024,True)

            async def packet(name):
                try:
                    await asyncio.to_thread(datagram,name)
                    counts[name]["udp"]+=1
                except Exception as exc:
                    errors[f"{name}/udp/{type(exc).__name__}"]+=1
                    for s in udp.pop(name,()):
                        s.close()

            snapshot("ready")
            for _ in range(args.rounds):
                await asyncio.gather(*(transfer(n,"burst") for _ in range(args.burst) for n in NAMES),
                                     *(packet(n) for n in NAMES))
                snapshot("burst")
            steady = time.monotonic()
            next_sample = steady
            tick = 0
            while time.monotonic()-steady < args.seconds:
                jobs = [transfer(n,"short") for n in NAMES]
                if tick%2==0:
                    jobs += [packet(n) for n in NAMES]
                if tick%10==0:
                    jobs += [transfer(n,"long") for n in NAMES]
                await asyncio.gather(*jobs)
                if time.monotonic() >= next_sample:
                    snapshot("steady")
                    next_sample = time.monotonic()+min(60,max(1,args.seconds/30))
                tick += 1
                await asyncio.sleep(max(0,steady+tick-time.monotonic()))
            result["steady_seconds"]=round(time.monotonic()-steady,2)
            result["ticks"]=tick
            for _,writer in persistent.values():
                writer.close()
            for group in udp.values():
                for sock in group:
                    sock.close()
            snapshot("draining")
            for child in clients.values():
                child.terminate()
            for child in clients.values():
                child.wait(timeout=5)
            for _ in range(args.settle):
                await asyncio.sleep(1)
                monitor.sample("idle")
            end = monitor.sample("after")
            result["server_totals"]=[s for s in log.read_text().splitlines() if s.startswith("ikeep totals ")][-7:]
            result.update(idle_fd_delta=end["fds"]-base["fds"],
                          idle_rss_delta_kib=end["rss_kib"]-base["rss_kib"],samples=monitor.samples)
            result["passed"]=bool(not errors and end["fds"]==base["fds"] and
                all(c["long_opens"]==1 and c["short"]==tick and c["burst"]==args.burst*args.rounds
                    and c["udp"]==args.rounds+(tick+1)//2 for c in counts.values()))
            snapshot("finished")
            if hasattr(origin,"close_clients"):
                origin.close_clients()
    return result["passed"]


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--bin-dir",type=Path,required=True)
    cli.add_argument("--output",type=Path,required=True)
    cli.add_argument("--seconds",type=int,default=3600)
    cli.add_argument("--rounds",type=int,default=32)
    cli.add_argument("--burst",type=int,default=16)
    cli.add_argument("--settle",type=int,default=72)
    opts=cli.parse_args()
    if not (1<=opts.seconds<=172800 and 1<=opts.burst<=64 and 1<=opts.rounds<=1024 and 0<=opts.settle<=300):
        cli.error("invalid test limits")
    with tempfile.TemporaryDirectory() as tmp:
        raise SystemExit(int(not asyncio.run(exercise(opts,Path(tmp)))))
