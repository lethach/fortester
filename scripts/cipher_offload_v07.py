#!/usr/bin/env python3
"""v0.7: controlled cipher x offload factorial, with two WireGuard references."""
import csv, json, math, os, pathlib, random, re, statistics as S, subprocess as sp, tempfile, time
import local_lab as L
import full_lab_v05 as V
import wg_engine_bench as E

RATES=(100,500,1000)
FIXED=[]
def med(xs):return round(S.median(xs),3) if xs else None
def mean(xs):return round(S.mean(xs),3) if xs else None

def nebula(tmp,name,cipher,offloads):
    binary=os.environ["NEBULA_BIN"]; cert=os.environ["NEBULA_CERT"]
    flag="true" if offloads else "false"
    L.run(cert,"ca","-name","Fortester isolated lab","-out-crt",tmp/"ca.crt","-out-key",tmp/"ca.key")
    pids=[]; logs=[]
    for i,n in enumerate((L.A,L.B),1):
        c=tmp/f"n{i}.crt";k=tmp/f"n{i}.key"
        args=[cert,"sign","-name",f"node{i}","-ca-crt",tmp/"ca.crt","-ca-key",tmp/"ca.key","-out-crt",c,"-out-key",k]
        try:L.run(*args,"-networks",f"10.46.0.{i}/24",capture_output=True)
        except sp.CalledProcessError:L.run(*args,"-ip",f"10.46.0.{i}/24",capture_output=True)
        cfg=tmp/f"nebula{i}.yaml"
        cfg.write_text(f"""pki:
  ca: {tmp}/ca.crt
  cert: {c}
  key: {k}
cipher: {cipher}
routines: 1
static_host_map:
  "10.46.0.{3-i}": ["192.0.2.{3-i}:4242"]
lighthouse:
  am_lighthouse: {"true" if i==2 else "false"}
  hosts: {"[]" if i==2 else '["10.46.0.2"]'}
listen:
  host: 192.0.2.{i}
  port: 4242
  udp_offloads: {flag}
tun:
  dev: nebula0
  mtu: 1360
  use_offloads: {flag}
relay:
  am_relay: false
  use_relays: false
firewall:
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: any
      proto: any
      host: any
logging:
  level: info
  format: json
""")
        log=L.OUT/f"{name}-{i}.log";logs.append(log)
        pids.append(L.proc(n,[binary,"-config",cfg],log).pid)
    L.ready("10.46.0.2")
    ev=[]
    for i,(n,log) in enumerate(zip((L.A,L.B),logs),1):
        V.route(n,"nebula0",f"10.46.0.{3-i}")
        lines=log.read_text(errors="replace").splitlines()
        tun=[x for x in lines if "TUN offload status" in x]
        gro=[x for x in lines if "udp: GRO enabled" in x]
        # Inspect observed startup state, not just requested config.
        # Support JSON and text slog formats.
        if not tun:raise RuntimeError("missing observed TUN offload status")
        actual=bool(re.search(r'(?:"tso"\s*:\s*true|\btso=true\b)',tun[-1],re.I))
        explicit_false=bool(re.search(r'(?:"tso"\s*:\s*false|\btso=false\b)',tun[-1],re.I))
        if (offloads and not actual) or (not offloads and not explicit_false):
            raise RuntimeError("TUN offload status does not match request")
        if bool(gro)!=offloads:raise RuntimeError("UDP GRO status does not match request")
        ev += [f"peer={i} cipher={cipher} requested_offloads={flag}",tun[-1],*gro,
               V.out(n,"ip","-d","link","show","nebula0"),
               V.out(n,"ip","route","get",f"10.46.0.{3-i}"),
               V.out(n,"ethtool","-k","nebula0"),
               V.out(n,"ethtool","-k","va" if i==1 else "vb")]
    (L.OUT/f"{name}-path.txt").write_text("\n".join(ev))
    print("NEBULA_OFFLOAD_VERIFIED",name,"TUN TSO",offloads,"UDP GRO",offloads,flush=True)
    return "10.46.0.2",pids,f"nebula v1.12.0 {cipher} offload={flag}; routines=1"

def fixed_load(name,target,pids):
    server=L.proc(L.B,["iperf3","-s","-B",target],L.OUT/f"{name}-fixed-server.log")
    try:
        time.sleep(1)
        for rate in RATES:
            for rep in range(1,4):
                args=["ip","netns","exec",L.A,"iperf3","-c",target,"-P","1","-b",f"{rate}M","-t","8","-J"]
                logfile=L.OUT/f"{name}-rate{rate}-{rep}.json"
                with logfile.open("w") as f:
                    c0,i0=L.cpu()
                    p=sp.Popen(args,stdout=f,stderr=sp.PIPE,text=True)
                    try:
                        time.sleep(1)
                        ping=sp.run(["ip","netns","exec",L.A,"ping","-c","25","-i",".2","-W","1","-w","6",target],
                            capture_output=True,text=True,timeout=9)
                        _,err=p.communicate(timeout=25)
                        c1,i1=L.cpu()
                        if p.returncode:raise RuntimeError("iperf matched-rate failed")
                    finally:
                        if p.poll() is None:p.kill();p.wait()
                end=json.loads(logfile.read_text())["end"]
                rtts=sorted(float(x) for x in re.findall(r"time[=<]([\d.]+)",ping.stdout))
                sent=end["sum_sent"];received=end["sum_received"];mbps=received["bits_per_second"]/1e6
                n_sent=re.search(r"(\d+) packets transmitted",ping.stdout)
                n_ping=int(n_sent.group(1)) if n_sent else 25
                row=dict(vpn=name,target_mbps=rate,repeat=rep,
                    received_mbps=round(mbps,3),target_met=mbps>=.95*rate,
                    system_cpu_pct=round(100*(1-(i1-i0)/max(1,c1-c0)),3),
                    loaded_rtt_p95_ms=rtts[math.ceil(.95*len(rtts))-1] if rtts else None,
                    icmp_loss_pct=round(100*(1-len(rtts)/max(1,n_ping)),3),
                    retransmits=sent.get("retransmits"),
                    retransmits_per_gib=round(sent["retransmits"]/(received["bytes"]/2**30),3) if sent.get("retransmits") is not None and received["bytes"] else None,
                    received_bytes=received["bytes"])
                FIXED.append(row);print("MATCHED_RATE",json.dumps(row),flush=True)
                time.sleep(1)
    finally:
        server.terminate()
        try:server.wait(timeout=3)
        except sp.TimeoutExpired:server.kill();server.wait()

def reports():
    L.reports()
    (L.OUT/"matched-rate.json").write_text(json.dumps(FIXED,indent=2))
    if FIXED:
        with (L.OUT/"matched-rate.csv").open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=FIXED[0].keys());w.writeheader();w.writerows(FIXED)
    done={s["vpn"] for s in L.STATUS if s["status"]=="completed"}
    saturated=[];matched=[]
    for name in sorted(done):
        for streams in (1,4):
            for direction in ("upload","download"):
                g=[r for r in L.ROWS if r["vpn"]==name and r["streams"]==streams and r["direction"]==direction]
                if len(g)!=3:continue
                normalized=[]
                for r in g:
                    raw=json.loads((L.OUT/f"{name}-{streams}-{direction}-{r['repeat']}.json").read_text())["end"]
                    b=raw["sum_received"]["bytes"]
                    if b and r["retransmits"] is not None:normalized.append(r["retransmits"]/(b/2**30))
                saturated.append(dict(vpn=name,streams=streams,direction=direction,runs=len(g),
                   median_mbps=med([r["mbps"] for r in g]),
                   mean_cpu_pct=mean([r["system_cpu_pct"] for r in g]),
                   idle_rtt_p95_ms=g[0]["idle_rtt_p95_ms"],
                   rss_idle_mib=g[0]["vpn_process_rss_idle_mib"],
                   median_retransmits=med([r["retransmits"] for r in g if r["retransmits"] is not None]),
                   median_retransmits_per_gib=med(normalized)))
        for rate in RATES:
            g=[r for r in FIXED if r["vpn"]==name and r["target_mbps"]==rate]
            if len(g)!=3:continue
            matched.append(dict(vpn=name,target_mbps=rate,runs=len(g),
               all_trials_met_target=all(r["target_met"] for r in g),
               median_received_mbps=med([r["received_mbps"] for r in g]),
               mean_cpu_pct=mean([r["system_cpu_pct"] for r in g]),
               median_loaded_rtt_p95_ms=med([r["loaded_rtt_p95_ms"] for r in g if r["loaded_rtt_p95_ms"] is not None]),
               median_icmp_loss_pct=med([r["icmp_loss_pct"] for r in g]),
               median_retransmits=med([r["retransmits"] for r in g if r["retransmits"] is not None]),
               median_retransmits_per_gib=med([r["retransmits_per_gib"] for r in g if r["retransmits_per_gib"] is not None])))
    for filename,rows in [("saturated-summary",saturated),("matched-summary",matched)]:
        (L.OUT/f"{filename}.json").write_text(json.dumps(rows,indent=2))
        if rows:
            with (L.OUT/f"{filename}.csv").open("w",newline="") as f:
                w=csv.DictWriter(f,fieldnames=rows[0].keys());w.writeheader();w.writerows(rows)
    print("SATURATED_SUMMARY",json.dumps(saturated),flush=True)
    print("MATCHED_SUMMARY",json.dumps(matched),flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
        f.write("\n### 4-stream download\n\n|Engine|Mbps|VM CPU %|Median TCP retransmits/GiB|\n|---|---:|---:|---:|\n")
        for r in sorted((r for r in saturated if r["streams"]==4 and r["direction"]=="download"),key=lambda r:r["median_mbps"],reverse=True):
            f.write(f"|{r['vpn']}|{r['median_mbps']}|{r['mean_cpu_pct']}|{r['median_retransmits_per_gib']}|\n")
        f.write("\n### Matched-rate TCP upload (CPU includes both endpoints, OS and tools)\n\n|Engine|Target Mbps|Received Mbps|All >=95% target?|VM CPU %|Loaded p95 ms|Retrans/GiB|\n|---|---:|---:|---|---:|---:|---:|\n")
        for r in matched:
            f.write(f"|{r['vpn']}|{r['target_mbps']}|{r['median_received_mbps']}|{r['all_trials_met_target']}|{r['mean_cpu_pct']}|{r['median_loaded_rtt_p95_ms']}|{r['median_retransmits_per_gib']}|\n")
        f.write("\n### Status\n")
        for s in L.STATUS:f.write(f"- {s['vpn']}: {s['status']}, {s['detail']}\n")

def main():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":raise SystemExit("ephemeral CI only")
    host=L.capture("lscpu")+"\n"+L.capture("uname","-a")+"\n"+L.capture("iperf3","--version")
    print(host,flush=True);(L.OUT/"host.txt").write_text(host)
    cases=[(f"nebula-{cipher}-offload-{state}",cipher,state=="on") for cipher in ("aes","chachapoly") for state in ("on","off")]
    cases += [("wireguard-kernel",None,None),("tailscale-wireguard-go",None,None)]
    random.Random(20261207).shuffle(cases)
    (L.OUT/"case-order.json").write_text(json.dumps(cases,indent=2))
    for name,cipher,offloads in cases:
        start=len(L.ROWS);fs=len(FIXED)
        print("BEGIN",name,flush=True)
        try:
            V.clean();V.setup()
            with tempfile.TemporaryDirectory() as d:
                tmp=pathlib.Path(d)
                if cipher:target,pids,version=nebula(tmp,name,cipher,offloads)
                else:
                    pids=E.configure(name,tmp);target=E.TARGET
                    version=E.PIN if pids else L.capture("uname","-r")
                L.measure(name,target,version,pids)
                fixed_load(name,target,pids)
            if len(L.ROWS)-start!=12 or len(FIXED)-fs!=9:raise RuntimeError("incomplete measurements")
            L.STATUS.append(dict(vpn=name,status="completed",detail="direct, 21 trials"))
        except Exception as ex:
            del L.ROWS[start:];del FIXED[fs:]
            L.STATUS.append(dict(vpn=name,status="failed",detail=type(ex).__name__))
            print("FAILED",name,type(ex).__name__,flush=True)
        finally:
            V.clean()
            (L.OUT/"status.json").write_text(json.dumps(L.STATUS,indent=2))
    reports()
    print("FINAL_STATUS",json.dumps(L.STATUS),flush=True)
    if len(L.ROWS)!=72 or len(FIXED)!=54:raise SystemExit("incomplete benchmark, valid cases retained")
if __name__=="__main__":main()
