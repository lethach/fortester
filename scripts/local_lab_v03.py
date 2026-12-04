"""v0.3 expansion, same measurement engine as v0.2; ephemeral isolated Linux only."""
import os, pathlib, json, time, tempfile, secrets, random, subprocess as sp, re
import local_lab as L

def nsout(n,*a,**kw):
    return L.ns(n,*a,capture_output=True,**kw).stdout.strip()

def waitfor(fn, seconds=45):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        try:
            r=fn()
            if r:return r
        except (sp.SubprocessError, OSError, ValueError, KeyError):pass
        time.sleep(1)
    raise RuntimeError("readiness check timed out")

def no_defaults():
    for n in (L.A,L.B):
        for family in ("-4","-6"):
            if nsout(n,"ip",family,"route","show","default"):
                raise RuntimeError("unexpected default route")
def tun_mtu(n,dev,target):
    route=json.loads(nsout(n,"ip","-j","route","get",target))[0]
    if route.get("dev")!=dev:raise RuntimeError("target not routed through VPN")
    L.ns(n,"ip","link","set",dev,"mtu","1360")

def ts(tmp):
    hs=os.environ["HS_BIN"]; cli=os.environ["TS_BIN"]; daemon=os.environ["TSD_BIN"]
    config=tmp/"hs.yaml"
    # No public DERP or internet routes; a dummy local-only DERP entry satisfies map validation.
    derp=tmp/"derp.json"
    derp.write_text(json.dumps({"Regions":{"999":{"RegionID":999,"RegionCode":"lab","RegionName":"Lab only","Nodes":[{"Name":"999a","RegionID":999,"HostName":"lab.invalid","IPv4":"192.0.2.2","DERPPort":4443,"STUNPort":-1}]}}}))
    config.write_text(f"""server_url: http://192.0.2.2:8080
listen_addr: 192.0.2.2:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: {tmp}/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: false
  urls: []
  paths: [{derp}]
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: {tmp}/headscale.db
dns:
  magic_dns: false
  override_local_dns: false
unix_socket: {tmp}/hs.sock
unix_socket_permission: "0700"
log:
  level: warn
""")
    L.proc(L.B,[hs,"-c",config,"serve"],L.OUT/"headscale.log")
    waitfor(lambda: (tmp/"hs.sock").exists())
    nsout(L.B,hs,"-c",config,"users","create","lab")
    key=nsout(L.B,hs,"-c",config,"preauthkeys","create","--user","1","--reusable","--expiration","1h").splitlines()[-1]
    pids=[]; sockets=[]
    for i,n in enumerate((L.A,L.B)):
        sock=tmp/f"ts{i}.sock"; sockets.append(sock)
        p=L.proc(n,[daemon,f"--state={tmp}/state{i}",f"--socket={sock}","--port=41641"],L.OUT/f"tailscaled-{i}.log")
        pids.append(p.pid)
        waitfor(lambda:sock.exists())
        nsout(n,cli,f"--socket={sock}","up","--login-server=http://192.0.2.2:8080",f"--auth-key={key}",f"--hostname=lab-{i}","--accept-dns=false","--accept-routes=false","--netfilter-mode=off","--timeout=40s",timeout=50)
    a=nsout(L.A,cli,f"--socket={sockets[0]}","ip","-4")
    b=nsout(L.B,cli,f"--socket={sockets[1]}","ip","-4")
    # Direct transport required, never benchmark relay as direct.
    def direct():
        x=nsout(L.A,cli,f"--socket={sockets[0]}","ping","--until-direct=true","--c=3","--timeout=2s",b,timeout=12)
        return x if "via 192.0.2.2:" in x else None
    evidence=waitfor(direct,60)
    (L.OUT/"tailscale-path.txt").write_text(evidence)
    tun_mtu(L.A,"tailscale0",b);tun_mtu(L.B,"tailscale0",a);no_defaults()
    L.measure("tailscale-headscale",b,L.capture(cli,"version").splitlines()[0],pids)
    if not direct():raise RuntimeError("direct path lost")

def vnt(tmp):
    server=os.environ["VNTS_BIN"]; client=os.environ["VNT_BIN"]
    # Distinct state paths via cwd, distinct device names and virtual IPs.
    def launch(n,args,folder,log):
        folder.mkdir(exist_ok=True)
        with open(log,"w") as f:
            return sp.Popen(["ip","netns","exec",n,*map(str,args)],cwd=folder,stdout=f,stderr=sp.STDOUT)
    launch(L.B,[server],tmp/"server",L.OUT/"vnts.log")
    time.sleep(2)
    password=secrets.token_hex(24)
    pids=[]
    for i,n in enumerate((L.A,L.B)):
        folder=tmp/f"peer{i}"; folder.mkdir()
        conf=folder/"client.toml"
        conf.write_text(f"""server = ["192.0.2.2:29872"]
network_code = "local-ci"
password = "{password}"
device_name = "lab-{i}"
ip = "10.44.0.{i+2}/24"
device_mode = "tun"
tun_name = "vnt-tun"
""")
        pids.append(launch(n,[client,"--conf",conf],folder,L.OUT/f"vnt-{i}.log").pid)
    L.ready("10.44.0.3")
    tun_mtu(L.A,"vnt-tun","10.44.0.3");tun_mtu(L.B,"vnt-tun","10.44.0.2");no_defaults()
    # VNTS is co-located on B, so reachability alone cannot establish direct peer transport.
    # Capture state for validation; withhold ranking if direct path cannot be verified.
    ctrl=os.environ["VNT_CTRL"]
    status=nsout(L.A,ctrl,"info",cwd=tmp/"peer0",timeout=10)
    (L.OUT/"vnt-path.txt").write_text(status)
    # Explicitly label path unverified in every measurement.
    L.measure("vnt-path-unverified","10.44.0.3","v2.0.11",pids)


def netbird(tmp):
    client=os.environ["NB_BIN"]; server=os.environ["NBS_BIN"]
    import base64
    def token():return base64.b64encode(secrets.token_bytes(32)).decode()
    url="http://192.0.2.2:8080"
    cfg=tmp/"server.json"
    cfg.write_text(json.dumps({"server":{"listenAddress":"192.0.2.2:8080","exposedAddress":url,
        "stunPorts":[3478],"metricsPort":9090,"healthcheckAddress":"127.0.0.1:9000",
        "logLevel":"warn","logFile":"console","authSecret":token(),"dataDir":str(tmp/"data"),
        "auth":{"issuer":url+"/oauth2","signKeyRefreshEnabled":True,"cliRedirectURIs":["http://localhost:53000/"]},
        "store":{"engine":"sqlite","encryptionKey":token()}}}))
    L.proc(L.B,["env","NB_SETUP_PAT_ENABLED=true","NETBIRD_DISABLE_ANONYMOUS_METRICS=true",server,"--config",cfg],L.OUT/"netbird-server.log")
    def api(path,body=None,pat=None):
        a=["curl","-fsS","--max-time","5",url+path]
        if pat:a+=["-H","Authorization: Token "+pat]
        if body is not None:a+=["-H","Content-Type: application/json","-d",json.dumps(body)]
        return json.loads(nsout(L.B,*a,timeout=8))
    waitfor(lambda: api("/api/setup"),60)
    owner=api("/api/setup",{"email":"admin@example.invalid","name":"CI Admin","password":secrets.token_hex(24),"create_pat":True,"pat_expire_in":1})
    pat=owner["personal_access_token"]
    key=api("/api/setup-keys",{"name":"lab","type":"reusable","expires_in":86400,"auto_groups":[],"usage_limit":2,"ephemeral":True},pat)["key"]
    pids=[]; addresses=[]
    for i,n in enumerate((L.A,L.B)):
        folder=tmp/f"nb{i}";folder.mkdir()
        p=L.proc(n,["env","NB_DISABLE_DNS=true",f"NB_STATE_DIR={folder}",client,"up",
            "--foreground-mode","--config",folder/"config.json","--management-url",url,
            "--setup-key",key,"--hostname",f"nb-{i}","--interface-name","wt0","--mtu","1360",
            "--log-file","console"],L.OUT/f"netbird-{i}.log")
        pids.append(p.pid)
        def addr():
            d=json.loads(nsout(n,"ip","-j","-4","addr","show","dev","wt0"))
            return d[0]["addr_info"][0]["local"]
        addresses.append(waitfor(addr,60))
    a,b=addresses
    L.ready(b)
    # A genuine kernel interface and direct underlay endpoints are required.
    def direct():
        x=nsout(L.A,"wg","show","wt0","endpoints")
        y=nsout(L.B,"wg","show","wt0","endpoints")
        return x+"\n"+y if "192.0.2.2:" in x and "192.0.2.1:" in y else None
    evidence=waitfor(direct,45)
    (L.OUT/"netbird-path.txt").write_text(evidence)
    tun_mtu(L.A,"wt0",b);tun_mtu(L.B,"wt0",a);no_defaults()
    L.measure("netbird-kernel",b,L.capture(client,"version").splitlines()[0],pids)
    if not direct():raise RuntimeError("direct kernel path lost")

def main():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":raise SystemExit("CI only")
    (L.OUT/"host.txt").write_text(L.capture("lscpu")+"\n"+L.capture("uname","-a"))
    tests=[("wireguard-linux",L.wireguard),("easytier",L.easytier),("tailscale-headscale",ts),("vnt-path-unverified",vnt),("netbird-kernel",netbird)]
    random.Random(43).shuffle(tests)
    tests.insert(0,("baseline",lambda tmp:L.baseline()))
    # NetBird and Netmaker not silently substituted with raw WireGuard.
    L.STATUS.append(dict(vpn="netmaker",status="not_implemented",detail="local server, broker and enrollment adapter pending"))
    for name,fn in tests:
        start=len(L.ROWS)
        try:
            L.clean(); L.setup()
            with tempfile.TemporaryDirectory() as d:fn(pathlib.Path(d))
            L.STATUS.append(dict(vpn=name,status="unverified_path" if name.startswith("vnt") else "completed",detail=""))
        except Exception as e:
            # Do not rank partially completed or unverified direct-path tests.
            del L.ROWS[start:]
            L.STATUS.append(dict(vpn=name,status="failed",detail=type(e).__name__))
            print(name,type(e).__name__,flush=True)
        finally:
            L.clean(); L.reports()
    # Public artifacts must not include temporary auth tokens or service logs.
    for p in L.OUT.glob("*.log"):p.unlink()
    if any(s["status"]=="failed" for s in L.STATUS):raise SystemExit(1)
if __name__=="__main__":main()
