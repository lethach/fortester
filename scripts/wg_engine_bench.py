#!/usr/bin/env python3
"""Compare kernel WireGuard with the exact Tailscale wireguard-go dependency.
No control plane, relay, external peers, or credentials. CI-only isolated namespaces.
"""
import csv, json, math, os, pathlib, random, re, statistics, subprocess as sp, tempfile, time
import local_lab as L

PIN="v0.0.0-20260928213032-417aef361226"
TARGET="10.42.0.2"
FIXED=[]
def out(n,*args):
    return L.ns(n,*args,capture_output=True,timeout=10).stdout.strip()
def check_no_default(n):
    for family in ("-4","-6"):
        if out(n,"ip",family,"route","show","default"):
            raise RuntimeError("unexpected default route")
def configure(kind,tmp):
    userspace=kind=="tailscale-wireguard-go"
    names=("wgts-a","wgts-b") if userspace else ("wgk-a","wgk-b")
    keys=[L.capture("wg","genkey") for _ in range(2)]
    pubs=[L.run("wg","pubkey",input=k+"\n",capture_output=True).stdout.strip() for k in keys]
    pids=[]
    for i,n in enumerate((L.A,L.B)):
        dev=names[i]
        if userspace:
            p=L.proc(n,["env","WG_TUN_QUEUES=1","LOG_LEVEL=error",os.environ["TS_WG_BIN"],"-f",dev],L.OUT/f"{dev}.log")
            pids.append(p.pid)
            for _ in range(100):
                if p.poll() is not None:raise RuntimeError("userspace daemon exited")
                if pathlib.Path(f"/var/run/wireguard/{dev}.sock").exists():
                    if sp.run(["ip","netns","exec",n,"wg","show",dev],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0:break
                time.sleep(.1)
            else:raise RuntimeError("userspace UAPI not ready")
        else:
            L.ns(n,"ip","link","add",dev,"type","wireguard")
        k=tmp/f"key{i}"; k.write_text(keys[i]);k.chmod(0o600)
        L.ns(n,"wg","set",dev,"private-key",k,"listen-port","51820","peer",pubs[1-i],
             "allowed-ips",f"10.42.0.{2-i}/32","endpoint",f"192.0.2.{2-i}:51820")
        L.ns(n,"ip","addr","add",f"10.42.0.{i+1}/24","dev",dev)
        L.ns(n,"ip","link","set",dev,"mtu","1360","up")
        check_no_default(n)
    L.ready(TARGET)
    evidence=[]
    for i,n in enumerate((L.A,L.B)):
        dev=names[i]
        route=json.loads(out(n,"ip","-j","route","get",f"10.42.0.{2-i}"))[0]
        if route.get("dev")!=dev:raise RuntimeError("test bypasses tunnel")
        endpoint=out(n,"wg","show",dev,"endpoints")
        if f"192.0.2.{2-i}:51820" not in endpoint:raise RuntimeError("unexpected endpoint")
        handshake=out(n,"wg","show",dev,"latest-handshakes")
        if int(handshake.split()[-1])<=0:raise RuntimeError("no authenticated handshake")
        evidence += [out(n,"ip","-d","link","show",dev),endpoint,handshake]
        try:evidence.append(out(n,"ethtool","-k",dev))
        except sp.SubprocessError:pass
    (L.OUT/f"{kind}-path.txt").write_text("\n".join(evidence))
    return pids

def fixed_load(name,pids):
    """Three matched TCP offered-rate tests, and ICMP RTT during load."""
    server=L.proc(L.B,["iperf3","-s","-B",TARGET],L.OUT/f"{name}-fixed-server.log")
    try:
        time.sleep(.5)
        for repeat in range(1,4):
            c0,i0=L.cpu()
            args=["ip","netns","exec",L.A,"iperf3","-c",TARGET,"-P","1","-b","500M","-t","8","-J"]
            with (L.OUT/f"{name}-fixed-{repeat}.json").open("w") as f:
                p=sp.Popen(args,stdout=f,stderr=sp.PIPE,text=True)
                try:
                    time.sleep(1)
                    ping=sp.run(["ip","netns","exec",L.A,"ping","-c","25","-i",".2","-W","1",TARGET],
                                capture_output=True,text=True,timeout=15)
                    _,err=p.communicate(timeout=20)
                    if p.returncode:raise RuntimeError("fixed-rate iperf failed")
                finally:
                    if p.poll() is None:p.kill();p.wait()
            c1,i1=L.cpu()
            end=json.loads((L.OUT/f"{name}-fixed-{repeat}.json").read_text())["end"]
            rtts=sorted(float(x) for x in re.findall(r"time[=<]([\d.]+)",ping.stdout))
            row=dict(vpn=name,repeat=repeat,target_mbps=500,
                     received_mbps=round(end["sum_received"]["bits_per_second"]/1e6,2),
                     system_cpu_pct=round(100*(1-(i1-i0)/max(1,c1-c0)),2),
                     loaded_rtt_p95_ms=rtts[math.ceil(.95*len(rtts))-1] if rtts else None,
                     icmp_loss_pct=round(100*(25-len(rtts))/25,2),
                     retransmits=end["sum_sent"].get("retransmits"))
            FIXED.append(row);print("FIXED_RATE",json.dumps(row),flush=True)
            time.sleep(1)
    finally:
        server.terminate()
        try:server.wait(timeout=3)
        except sp.TimeoutExpired:server.kill();server.wait()

def main():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":raise SystemExit("ephemeral CI only")
    # The CI runner is dedicated to this workflow; the test namespaces never have default routes.
    (L.OUT/"host.txt").write_text(L.capture("lscpu")+"\n"+L.capture("uname","-a")+"\n"+L.capture("iperf3","--version"))
    print(L.capture("lscpu"),flush=True)
    cases=["wireguard-kernel","tailscale-wireguard-go"]
    random.Random(20261204).shuffle(cases)
    for name in cases:
        start=len(L.ROWS);fixed_start=len(FIXED)
        try:
            L.clean();L.setup()
            with tempfile.TemporaryDirectory() as d:
                pids=configure(name,pathlib.Path(d))
                version=PIN if pids else L.capture("uname","-r")
                L.measure(name,TARGET,version,pids)
                fixed_load(name,pids)
            L.STATUS.append(dict(vpn=name,status="completed",detail="direct authenticated WireGuard"))
        except Exception as e:
            del L.ROWS[start:];del FIXED[fixed_start:]
            L.STATUS.append(dict(vpn=name,status="failed",detail=type(e).__name__))
            print(name,type(e).__name__,str(e)[:300],flush=True)
        finally:
            L.clean()
            for dev in ("wgts-a","wgts-b"):
                pathlib.Path(f"/var/run/wireguard/{dev}.sock").unlink(missing_ok=True)
    L.reports()
    (L.OUT/"fixed-rate.json").write_text(json.dumps(FIXED,indent=2))
    if FIXED:
        with (L.OUT/"fixed-rate.csv").open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=FIXED[0].keys());w.writeheader();w.writerows(FIXED)
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
            f.write("\n### Matched offered rate (TCP upload 500 Mbps)\n\n|Engine|Median received Mbps|Mean VM CPU %|Median loaded p95 RTT ms|\n|---|---:|---:|---:|\n")
            for name in cases:
                g=[r for r in FIXED if r["vpn"]==name]
                if not g:continue
                latency=[r["loaded_rtt_p95_ms"] for r in g if r["loaded_rtt_p95_ms"] is not None]
                f.write(f"|{name}|{statistics.median(r['received_mbps'] for r in g):.2f}|{statistics.mean(r['system_cpu_pct'] for r in g):.2f}|{statistics.median(latency) if latency else 'n/a'}|\n")
    if len(L.ROWS)!=24 or len(FIXED)!=6:raise SystemExit("incomplete comparison; see status")
if __name__=="__main__":main()
