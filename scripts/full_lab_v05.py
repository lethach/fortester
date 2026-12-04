#!/usr/bin/env python3
"""v0.5: all requested products tracked, isolated three-node Linux lab.
Only completed, validated direct measurements enter the direct summary.
"""
import os, pathlib, json, time, secrets, random, tempfile, subprocess as sp, statistics, csv
import local_lab as L
import wg_engine_bench as E
import local_lab_v03 as V3
C="vpnlab-control"
def out(n,*a,timeout=30,**kw):
    return L.ns(n,*a,capture_output=True,timeout=timeout,**kw).stdout.strip()
def wait(fn,secs=50):
    end=time.monotonic()+secs
    while time.monotonic()<end:
        try:
            v=fn()
            if v:return v
        except (sp.SubprocessError,KeyError,IndexError,ValueError,OSError):pass
        time.sleep(1)
    raise RuntimeError("readiness timeout")
def clean():
    L.clean()
    p=sp.run(["ip","netns","pids",C],capture_output=True,text=True)
    for pid in p.stdout.split():
        try:os.kill(int(pid),9)
        except ProcessLookupError:pass
    sp.run(["ip","netns","del",C],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    for dev in ("wgts-a","wgts-b"):
        pathlib.Path(f"/var/run/wireguard/{dev}.sock").unlink(missing_ok=True)
def setup():
    for n in (L.A,L.B,C):
        L.run("ip","netns","add",n)
        L.ns(n,"ip","link","set","lo","up")
    L.ns(C,"ip","link","add","br0","type","bridge")
    L.ns(C,"ip","addr","add","192.0.2.3/24","dev","br0")
    L.ns(C,"ip","link","set","br0","up")
    for i,(n,dev) in enumerate(((L.A,"va"),(L.B,"vb")),1):
        port=f"vc{i}"
        L.run("ip","link","add",dev,"type","veth","peer","name",port)
        L.run("ip","link","set",dev,"netns",n)
        L.run("ip","link","set",port,"netns",C)
        L.ns(C,"ip","link","set",port,"master","br0")
        L.ns(C,"ip","link","set",port,"up")
        L.ns(n,"ip","addr","add",f"192.0.2.{i}/24","dev",dev)
        L.ns(n,"ip","link","set",dev,"up")
    for n in (L.A,L.B,C):
        E.check_no_default(n)
def route(n,dev,target):
    E.check_no_default(n)
    d=json.loads(out(n,"ip","-j","route","get",target))[0]
    if d.get("dev")!=dev:raise RuntimeError("traffic not routed through expected VPN")
    L.ns(n,"ip","link","set",dev,"mtu","1360")
    mtu=json.loads(out(n,"ip","-j","link","show",dev))[0]["mtu"]
    if mtu!=1360:raise RuntimeError("MTU mismatch")
def wgpath(name,devs,targets):
    evidence=[]
    for i,n in enumerate((L.A,L.B)):
        dev=devs[i];route(n,dev,targets[1-i])
        s=out(n,"wg","show",dev,"endpoints")
        if not any(x.split()[-1].startswith(f"192.0.2.{2-i}:") for x in s.splitlines() if x.split()):
            raise RuntimeError("direct kernel peer endpoint not established")
        # Interface kind (not merely wg UAPI) proves kernel implementation.
        info=json.loads(out(n,"ip","-d","-j","link","show",dev))[0]
        if info.get("linkinfo",{}).get("info_kind")!="wireguard":raise RuntimeError("not a kernel WireGuard device")
        evidence.append(s)
    (L.OUT/f"{name}-path.txt").write_text("\n".join(evidence))
def engine(kind,tmp):
    pids=E.configure(kind,tmp)
    L.measure(kind,E.TARGET,E.PIN if pids else L.capture("uname","-r"),pids)
    E.fixed_load(kind,pids)
def nebula(tmp):
    bin=os.environ["NEBULA_BIN"]; cert=os.environ["NEBULA_CERT"]
    L.run(cert,"ca","-name","Fortester CI","-out-crt",tmp/"ca.crt","-out-key",tmp/"ca.key")
    pids=[]
    for i,n in enumerate((L.A,L.B),1):
        c=tmp/f"n{i}.crt";k=tmp/f"n{i}.key"
        args=[cert,"sign","-name",f"node{i}","-ca-crt",tmp/"ca.crt","-ca-key",tmp/"ca.key","-out-crt",c,"-out-key",k]
        try:L.run(*args,"-networks",f"10.46.0.{i}/24",capture_output=True)
        except sp.CalledProcessError:L.run(*args,"-ip",f"10.46.0.{i}/24",capture_output=True)
        cfg=tmp/f"nebula{i}.yaml"
        # Static map, a local lighthouse, no relay and no external paths.
        cfg.write_text(f"""pki:
  ca: {tmp}/ca.crt
  cert: {c}
  key: {k}
static_host_map:
  "10.46.0.{3-i}": ["192.0.2.{3-i}:4242"]
lighthouse:
  am_lighthouse: {"true" if i==2 else "false"}
  hosts: {"[]" if i==2 else '["10.46.0.2"]'}
listen:
  host: 192.0.2.{i}
  port: 4242
  udp_offloads: true
tun:
  dev: nebula0
  mtu: 1360
  use_offloads: true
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
  level: error
""")
        pids.append(L.proc(n,[bin,"-config",cfg],L.OUT/f"nebula-{i}.log").pid)
    L.ready("10.46.0.2")
    route(L.A,"nebula0","10.46.0.2");route(L.B,"nebula0","10.46.0.1")
    L.measure("nebula","10.46.0.2","1.12.0 (offloads on, default cipher)",pids)
def vnt(tmp):
    bin=os.environ["VNT_BIN"]
    pw=secrets.token_hex(24);pids=[]
    for i,n in enumerate((L.A,L.B),1):
        cfg=tmp/f"vnt{i}.toml"
        cfg.write_text(f'''server = []
peer_address = ["udp://192.0.2.{3-i}:29872"]
network_code = "isolated-ci"
password = "{pw}"
device_id = "local-{i}"
device_name = "node-{i}"
ip = "10.44.0.{i}/24"
device_mode = "tun"
tun_name = "vnt0"
tunnel_port = 29872
udp_stun = []
tcp_stun = []
ctrl_port = 0
mtu = 1360
''')
        pids.append(L.proc(n,[bin,"--conf",cfg],L.OUT/f"vnt-{i}.log").pid)
    # No server or third VNT process, direct only.
    L.ready("10.44.0.2")
    route(L.A,"vnt0","10.44.0.2");route(L.B,"vnt0","10.44.0.1")
    L.measure("vnt","10.44.0.2","2.0.11 serverless",pids)
def tailscale(tmp):
    import yaml
    hs=os.environ["HS_BIN"];cli=os.environ["TS_BIN"];daemon=os.environ["TSD_BIN"]
    cert=tmp/"ca.crt"; key=tmp/"tls.key"
    L.run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=192.0.2.3","-addext","subjectAltName=IP:192.0.2.3","-keyout",key,"-out",cert,capture_output=True)
    cfg=yaml.safe_load(pathlib.Path(os.environ["HS_EXAMPLE"]).read_text())
    cfg.update(server_url="https://192.0.2.3:8443",listen_addr="192.0.2.3:8443",metrics_listen_addr="127.0.0.1:9090",
               tls_cert_path=str(cert),tls_key_path=str(key),disable_check_updates=True,
               unix_socket=str(tmp/"headscale.sock"),unix_socket_permission="0700")
    cfg["noise"]["private_key_path"]=str(tmp/"noise.key")
    cfg["database"]["sqlite"]["path"]=str(tmp/"headscale.db")
    cfg["dns"].update(magic_dns=False,override_local_dns=False,nameservers={"global":[],"split":{}},search_domains=[],extra_records=[])
    cfg["derp"].update(urls=[],paths=[],auto_update_enabled=False)
    cfg["derp"]["server"].update(enabled=True,region_id=999,region_code="lab",region_name="Isolated lab",stun_listen_addr="192.0.2.3:3478",
        private_key_path=str(tmp/"derp.key"),ipv4="192.0.2.3",ipv6="",automatically_add_embedded_derp_region=True)
    if "logtail" in cfg:cfg["logtail"]["enabled"]=False
    cfg["policy"]["path"]=""
    conf=tmp/"headscale.yaml";conf.write_text(yaml.safe_dump(cfg))
    L.ns(C,hs,"-c",conf,"configtest",capture_output=True,timeout=20)
    L.proc(C,[hs,"-c",conf,"serve"],L.OUT/"headscale.log")
    wait(lambda:(tmp/"headscale.sock").exists())
    out(C,hs,"-c",conf,"users","create","lab")
    auth=out(C,hs,"-c",conf,"preauthkeys","create","--user","1","--reusable","--expiration","1h").splitlines()[-1]
    pids=[];sockets=[]
    for i,n in enumerate((L.A,L.B)):
        sock=tmp/f"ts{i}.sock";sockets.append(sock)
        pids.append(L.proc(n,["env",f"SSL_CERT_FILE={cert}","TS_DEBUG_MTU=1360",daemon,f"--socket={sock}",f"--state={tmp}/ts{i}.state","--tun=tailscale0","--port=41641"],L.OUT/f"ts-{i}.log").pid)
        wait(lambda:sock.exists())
        out(n,"env",f"SSL_CERT_FILE={cert}",cli,f"--socket={sock}","up","--login-server=https://192.0.2.3:8443",f"--auth-key={auth}",f"--hostname=lab-{i}","--accept-dns=false","--accept-routes=false","--netfilter-mode=off","--timeout=40s",timeout=50)
    a,b=[out(n,cli,f"--socket={s}","ip","-4") for n,s in zip((L.A,L.B),sockets)]
    def direct():
        s=out(L.A,cli,f"--socket={sockets[0]}","ping","--until-direct=true","--c=3","--timeout=2s",b,timeout=12)
        return s if "via 192.0.2.2:" in s else None
    (L.OUT/"tailscale-path.txt").write_text(wait(direct,60))
    route(L.A,"tailscale0",b);route(L.B,"tailscale0",a)
    L.measure("tailscale-headscale",b,"Tailscale 1.104.2 / Headscale 0.29.8",pids)
    if not direct():raise RuntimeError("direct path lost")
def innernet(tmp):
    srv=os.environ["INNERNET_SERVER"];cli=os.environ["INNERNET_CLIENT"]
    sc=[srv,"--config-dir",tmp/"sc","--data-dir",tmp/"sd"]
    out(C,*sc,"new","--network-name","lab","--network-cidr","10.45.0.0/24","--external-endpoint","192.0.2.3:51820","--listen-port","51820")
    out(C,*sc,"add-cidr","lab","--name","peers","--cidr","10.45.0.128/25","--parent","lab","--yes")
    invites=[]
    for i in (1,2):
        inv=tmp/f"invite{i}.toml";invites.append(inv)
        out(C,*sc,"add-peer","lab","--name",f"peer{i}","--cidr","peers","--ip",f"10.45.0.{129+i}","--admin","false","--save-config",inv,"--invite-expires","1h","--yes")
    L.proc(C,[*sc,"serve","lab","--backend","kernel","--mtu","1360","--no-write-hosts"],L.OUT/"innernet-server.log")
    wait(lambda:out(C,"ip","link","show","lab"))
    cmds=[]
    for i,n in enumerate((L.A,L.B),1):
        cmd=[cli,"--config-dir",tmp/f"c{i}","--data-dir",tmp/f"d{i}","--backend","kernel","--mtu","1360"]
        cmds.append(cmd)
        out(n,*cmd,"install",invites[i-1],"--default-name","--delete-invite","--no-write-hosts","--listen-port","51820",timeout=60)
    for n,cmd in zip((L.A,L.B),cmds):
        out(n,*cmd,"fetch","lab","--no-write-hosts",timeout=60)
    L.ready("10.45.0.131")
    wgpath("innernet",("lab","lab"),("10.45.0.130","10.45.0.131"))
    L.measure("innernet","10.45.0.131","2.0.0")
def netbird(tmp):
    # Retry the v0.3 adapter with the official combined server binary extracted from the container.
    # This is still an experimental adapter; no measurement enters the summary unless it passes the kernel/direct gate.
    V3.netbird(tmp)
def tinyvpn(tmp):
    # At the pinned source revision, connect always requests a relay (not direct).
    # A separate relay-connectivity attempt, never substitute raw kernel numbers.
    server=os.environ["TINYVPN_CCS"];relay=os.environ["TINYVPN_RELAY"];cli=os.environ["TINYVPN_CLI"]
    def launch(n,args,cwd,log):
        with open(log,"w") as f:
            return sp.Popen(["ip","netns","exec",n,*map(str,args)],cwd=cwd,stdout=f,stderr=sp.STDOUT)
    launch(C,["env","CCS_ADDR=192.0.2.3:9090","RELAY_ADDR=192.0.2.3:9091",server],tmp,L.OUT/"tinyvpn-ccs.log")
    launch(C,["env","RELAY_ADDR=192.0.2.3:9091",relay],tmp,L.OUT/"tinyvpn-relay.log")
    time.sleep(2);cmds=[];ips=[]
    for i,n in enumerate((L.A,L.B),1):
        home=tmp/f"home{i}";home.mkdir()
        cmd=["env",f"HOME={home}",cli,"--ccs","192.0.2.3:9090","--interface","wg-tinyvpn","--port","51820"]
        out(n,*cmd,"register","--name",f"peer{i}",timeout=30)
        ips.append(json.loads((home/".tinyvpn/config.json").read_text())["vpn_ip"])
        cmds.append(cmd)
    pids=[launch(n,[*cmd,"connect"],tmp,L.OUT/f"tinyvpn-{i}.log").pid for i,(n,cmd) in enumerate(zip((L.A,L.B),cmds))]
    L.ready(ips[1])
    route(L.A,"wg-tinyvpn",ips[1]);route(L.B,"wg-tinyvpn",ips[0])
    # Relay numbers get their own explicit row, excluded from direct ranking.
    L.measure("tinyvpn-relay",ips[1],"db8e5fc93532",pids)
def main():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":raise SystemExit("ephemeral CI only")
    print(L.capture("lscpu"),flush=True)
    (L.OUT/"host.txt").write_text(L.capture("lscpu")+"\n"+L.capture("uname","-a")+"\n"+L.capture("iperf3","--version"))
    L.STATUS.extend([dict(vpn="wireguardnt",status="separate_windows_lab_required",detail="two isolated Windows-compatible network stacks required"),
        dict(vpn="netmaker",status="bootstrap_pending",detail="isolated server, broker, independent netclient enrollment required; no raw WireGuard substitution"),
        dict(vpn="headscale",status="control_plane_only",detail="included in tailscale-headscale, not a separate packet engine")])
    tests=[("wireguard-kernel",lambda t:engine("wireguard-kernel",t)),
           ("tailscale-wireguard-go",lambda t:engine("tailscale-wireguard-go",t)),
           ("easytier",L.easytier),("nebula",nebula),("vnt",vnt),("tailscale-headscale",tailscale),
           ("innernet",innernet),("netbird-kernel",netbird),("tinyvpn-relay",tinyvpn)]
    random.Random(20261204).shuffle(tests);tests.insert(0,("baseline",lambda t:L.baseline()))
    for name,fn in tests:
        print("BEGIN",name,flush=True);start=len(L.ROWS);fixedstart=len(E.FIXED)
        try:
            clean();setup()
            with tempfile.TemporaryDirectory() as d:fn(pathlib.Path(d))
            L.STATUS.append(dict(vpn=name,status="completed_relay" if name=="tinyvpn-relay" else "completed",detail=""))
        except Exception as ex:
            del L.ROWS[start:];del E.FIXED[fixedstart:]
            L.STATUS.append(dict(vpn=name,status="failed",detail=type(ex).__name__))
            # Exceptions can include credentials; print only type.
            print("FAILED",name,type(ex).__name__,flush=True)
        finally:
            clean()
            (L.OUT/"status.json").write_text(json.dumps(L.STATUS,indent=2))
    L.reports()
    (L.OUT/"fixed-rate.json").write_text(json.dumps(E.FIXED,indent=2))
    direct={s["vpn"] for s in L.STATUS if s["status"]=="completed" and s["vpn"]!="baseline"}
    table=[]
    for name in sorted(direct):
        g=[r for r in L.ROWS if r["vpn"]==name and r["direction"]=="download" and r["streams"]==4]
        if len(g)==3:table.append(dict(vpn=name,median_mbps=round(statistics.median(r["mbps"] for r in g),2),mean_cpu_pct=round(statistics.mean(r["system_cpu_pct"] for r in g),2)))
    table.sort(key=lambda r:r["median_mbps"],reverse=True)
    (L.OUT/"direct-ranking.json").write_text(json.dumps(table,indent=2))
    print("FINAL_STATUS",json.dumps(L.STATUS),flush=True)
    print("DIRECT_RANKING",json.dumps(table),flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
        f.write("\n### Eligible direct download 4 streams\n\n|VPN|Mbps|VM CPU %|\n|---|---:|---:|\n")
        for r in table:f.write(f"|{r['vpn']}|{r['median_mbps']}|{r['mean_cpu_pct']}|\n")
        f.write("\n### Coverage / blockers\n\n|VPN|Status|Detail|\n|---|---|---|\n")
        for s in L.STATUS:f.write(f"|{s['vpn']}|{s['status']}|{s['detail']}|\n")
    # Publish only sanitized data, no credentials or daemon logs.
    for p in L.OUT.glob("*.log"):p.unlink()
    if any(s["status"] not in ("completed","completed_relay","control_plane_only") for s in L.STATUS):
        raise SystemExit("suite incomplete; partial valid results retained")
if __name__=="__main__":main()
