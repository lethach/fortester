#!/usr/bin/env python3
"""Bounded, offline VPN data-plane CI test. All traffic stays inside two namespaces."""
import csv, html, json, os, pathlib, random, secrets, statistics, subprocess as sp, tempfile, time
from contextlib import contextmanager

OUT=pathlib.Path("results-local").resolve()
OUT.mkdir(exist_ok=True)
A,B="vpnlab-a","vpnlab-b"
ROWS=[]; STATUS=[]
def run(*args, **kw):
    return sp.run([str(x) for x in args],check=True,text=True,**kw)
def ns(n,*args,**kw): return run("ip","netns","exec",n,*args,**kw)
def capture(*args): return run(*args,capture_output=True).stdout.strip()
def proc(n,args,log):
    f=open(log,"w")
    try: return sp.Popen(["ip","netns","exec",n,*map(str,args)],stdout=f,stderr=sp.STDOUT)
    finally: f.close()
def clean():
    for n in (A,B):
        p=sp.run(["ip","netns","pids",n],capture_output=True,text=True)
        for pid in p.stdout.split():
            try: os.kill(int(pid),15)
            except ProcessLookupError: pass
    time.sleep(.4)
    for n in (A,B):
        p=sp.run(["ip","netns","pids",n],capture_output=True,text=True)
        for pid in p.stdout.split():
            try: os.kill(int(pid),9)
            except ProcessLookupError: pass
        sp.run(["ip","netns","del",n],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
def setup():
    for n in (A,B): run("ip","netns","add",n)
    run("ip","link","add","va","type","veth","peer","name","vb")
    for n,dev,addr in ((A,"va","192.0.2.1/30"),(B,"vb","192.0.2.2/30")):
        run("ip","link","set",dev,"netns",n)
        ns(n,"ip","link","set","lo","up")
        ns(n,"ip","addr","add",addr,"dev",dev)
        ns(n,"ip","link","set",dev,"up")
        assert not capture("ip","-n",n,"route","show","default")
def ready(target):
    for _ in range(30):
        if sp.run(["ip","netns","exec",A,"ping","-c","1","-W","1",target],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0: return
        time.sleep(.5)
    raise RuntimeError("isolated peer unreachable")
def cpu():
    a=list(map(int,pathlib.Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(a),a[3]+a[4]
def rss(pids):
    total=0
    for p in pids:
        try:
            line=next(x for x in pathlib.Path(f"/proc/{p}/status").read_text().splitlines() if x.startswith("VmRSS:"))
            total+=int(line.split()[1])
        except (OSError,StopIteration): pass
    return total/1024
def measure(name,target,version,pids=()):
    ready(target)
    server=proc(B,["iperf3","-s","-B",target],OUT/f"{name}-server.log")
    try:
        time.sleep(1)
        ns(A,"iperf3","-c",target,"-t","2","-P","1",stdout=sp.DEVNULL,timeout=15)
        ping=ns(A,"ping","-c","20","-i",".1","-W","1",target,capture_output=True,timeout=30).stdout
        import re
        rtts=sorted(float(x) for x in re.findall(r"time[=<]([\d.]+)",ping))
        p95=rtts[max(0,__import__("math").ceil(.95*len(rtts))-1)] if rtts else None
        idle=rss(pids)
        for streams in (1,4):
            for direction in ("upload","download"):
                for repeat in range(1,4):
                    args=["ip","netns","exec",A,"iperf3","-c",target,"-P",str(streams),"-t","8","-J"]
                    if direction=="download": args+=["-R"]
                    logfile=OUT/f"{name}-{streams}-{direction}-{repeat}.json"
                    c0,i0=cpu(); peak=idle
                    with logfile.open("w") as f:
                        p=sp.Popen(args,stdout=f,stderr=sp.PIPE,text=True)
                        try:
                            deadline=time.monotonic()+30
                            while p.poll() is None:
                                if time.monotonic()>deadline: raise TimeoutError("iperf timeout")
                                peak=max(peak,rss(pids)); time.sleep(.25)
                            if p.returncode: raise RuntimeError(p.stderr.read())
                        finally:
                            if p.poll() is None: p.kill(); p.wait()
                    c1,i1=cpu()
                    d=json.loads(logfile.read_text())
                    end=d["end"]
                    row=dict(vpn=name,version=version,streams=streams,direction=direction,repeat=repeat,
                        mbps=round(end["sum_received"]["bits_per_second"]/1e6,2),
                        system_cpu_pct=round(100*(1-(i1-i0)/max(1,c1-c0)),2),
                        vpn_process_rss_idle_mib=round(idle,2) if pids else None,
                        vpn_process_rss_peak_mib=round(peak,2) if pids else None,
                        idle_rtt_p95_ms=p95,icmp_loss_pct=5*(20-len(rtts)),
                        retransmits=end["sum_sent"].get("retransmits"))
                    ROWS.append(row); print(row,flush=True)
                    time.sleep(1)
    finally:
        server.terminate()
        try: server.wait(timeout=3)
        except sp.TimeoutExpired: server.kill(); server.wait()
def baseline():
    for n,d in ((A,"va"),(B,"vb")): ns(n,"ip","link","set",d,"mtu","1360")
    measure("baseline","192.0.2.2","none")
def wireguard(tmp):
    keys=[capture("wg","genkey") for _ in range(2)]
    pubs=[run("wg","pubkey",input=k+"\n",capture_output=True).stdout.strip() for k in keys]
    for i,n in enumerate((A,B)):
        k=tmp/f"key{i}"; k.write_text(keys[i]); k.chmod(0o600)
        ns(n,"ip","link","add","wg0","type","wireguard")
        ns(n,"wg","set","wg0","private-key",k,"listen-port","51820","peer",pubs[1-i],
           "allowed-ips",f"10.42.0.{2-i}/32","endpoint",f"192.0.2.{2-i}:51820")
        ns(n,"ip","addr","add",f"10.42.0.{i+1}/24","dev","wg0")
        ns(n,"ip","link","set","wg0","mtu","1360","up")
    measure("wireguard-linux","10.42.0.2",capture("wg","--version"))
def easytier(tmp):
    exe=os.environ["EASYTIER_CORE"]
    version=capture(exe,"--version")
    secret=secrets.token_hex(24)
    shared=["--network-name","local-ci","--network-secret",secret,"--mtu","1360","--encryption-algorithm","chacha20"]
    p1=proc(A,[exe,"-i","10.43.0.1","-l","udp://192.0.2.1:11010",*shared],OUT/"easytier-a.log")
    time.sleep(2)
    p2=proc(B,[exe,"-i","10.43.0.2","-l","udp://192.0.2.2:11010","-p","udp://192.0.2.1:11010",*shared],OUT/"easytier-b.log")
    measure("easytier","10.43.0.2",version,[p1.pid,p2.pid])
def reports():
    (OUT/"measurements.json").write_text(json.dumps(ROWS,indent=2))
    (OUT/"status.json").write_text(json.dumps(STATUS,indent=2))
    if ROWS:
        with (OUT/"measurements.csv").open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=ROWS[0].keys()); w.writeheader();w.writerows(ROWS)
    summary=[]
    for key in sorted({(r["vpn"],r["streams"],r["direction"]) for r in ROWS}):
        g=[r for r in ROWS if (r["vpn"],r["streams"],r["direction"])==key]
        summary.append(dict(vpn=key[0],streams=key[1],direction=key[2],runs=len(g),
                            median_mbps=round(statistics.median(r["mbps"] for r in g),2),
                            mean_system_cpu_pct=round(statistics.mean(r["system_cpu_pct"] for r in g),2)))
    if summary:
        with (OUT/"summary.csv").open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=summary[0].keys());w.writeheader();w.writerows(summary)
    def table(data):
        if not data:return "<p>No measurements.</p>"
        keys=list(data[0])
        return "<table><tr>"+ "".join("<th>"+html.escape(k)+"</th>" for k in keys)+"</tr>"+ "".join("<tr>"+"".join("<td>"+html.escape(str(r.get(k,"")))+"</td>" for k in keys)+"</tr>" for r in data)+"</table>"
    (OUT/"report.html").write_text("<!doctype html><meta charset=utf-8><title>VPN lab</title><style>body{font:16px system-ui;margin:32px}table{border-collapse:collapse}td,th{padding:8px;border:1px solid #bbb}</style><h1>Isolated Linux VPN benchmark</h1><p>Two namespaces on one shared VM, not WAN or Windows. CPU is whole VM; kernel RSS not measured. Direct paths only. Partial groups are not full results.</p>"+table(STATUS)+table(summary))
    print(json.dumps(summary,indent=2),flush=True)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
            f.write("## Local Linux VPN benchmark\n\nTwo namespaces, one shared VM; not Windows or WAN.\n\n|VPN|Streams|Direction|Runs|Median Mbps|System CPU %|\n|---|---:|---|---:|---:|---:|\n")
            for r in summary:f.write("|"+"|".join(str(x) for x in r.values())+"|\n")
if __name__=="__main__":
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":raise SystemExit("Run on ephemeral GitHub Linux runner only")
    (OUT/"host.txt").write_text(capture("lscpu")+"\n"+capture("uname","-a")+"\n"+capture("free","-m"))
    tests=[("wireguard-linux",wireguard),("easytier",easytier)]
    random.Random(42).shuffle(tests)
    tests.insert(0,("baseline",lambda tmp:baseline()))
    for name,fn in tests:
        try:
            clean();setup()
            with tempfile.TemporaryDirectory() as d:fn(pathlib.Path(d))
            STATUS.append(dict(vpn=name,status="completed",detail=""))
        except Exception as e:
            STATUS.append(dict(vpn=name,status="failed",detail=type(e).__name__))
            print(name,type(e).__name__,flush=True)
        finally:
            clean();reports()
    if any(s["status"]!="completed" for s in STATUS):raise SystemExit(1)
