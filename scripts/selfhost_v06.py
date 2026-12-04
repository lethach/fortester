#!/usr/bin/env python3
"""Focused self-hosted VPN comparison, all data paths confined to disposable CI."""
import json, os, pathlib, secrets, random, subprocess as sp, tempfile, time, statistics
import local_lab as L
import full_lab_v05 as V
import wg_engine_bench as E

def dock(*args,timeout=45):
    return L.run("docker",*args,capture_output=True,timeout=timeout).stdout.strip()
def stop_containers(names):
    for name in names:
        sp.run(["docker","rm","-f",name],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=30)
def netmaker(tmp):
    # Real upstream images; no host networking, host mounts, published ports or production credentials.
    suffix=secrets.token_hex(4)
    names=[f"fortester-nm-{x}-{suffix}" for x in ("server","a","b")]
    ca=tmp/"lab-ca.crt";key=tmp/"lab-ca.key"
    L.run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
          "-subj","/CN=192.0.2.3","-addext","subjectAltName=IP:192.0.2.3",
          "-addext","basicConstraints=critical,CA:TRUE","-keyout",key,"-out",ca,capture_output=True)
    pw=secrets.token_hex(24)
    # Local authenticated MQTT broker. Its filesystem and listener are ephemeral.
    passwd=tmp/"mqtt.pass"
    L.run("mosquitto_passwd","-b","-c",passwd,"fortester",pw,capture_output=True)
    broker=tmp/"mosquitto.conf"
    broker.write_text(f"""user root
listener 1883 192.0.2.3
protocol websockets
allow_anonymous false
password_file {passwd}
persistence false
""")
    caddy=tmp/"Caddyfile"
    caddy.write_text(f"""{{
  admin off
  auto_https disable_redirects
}}
https://192.0.2.3 {{
  tls {ca} {key}
  reverse_proxy 192.0.2.4:8081
}}
https://192.0.2.3:8443 {{
  tls {ca} {key}
  reverse_proxy 192.0.2.3:1883
}}
http://192.0.2.3:8090 {{
  respond "192.0.2.3"
}}
""")
    def launch(n,args,log):
        return L.proc(n,args,L.OUT/log)
    try:
        launch(V.C,["mosquitto","-c",broker],"nm-mqtt.log")
        launch(V.C,["caddy","run","--config",caddy,"--adapter","caddyfile"],"nm-caddy.log")
        env={
            "SERVER_NAME":"192.0.2.3","SERVER_HOST":"192.0.2.3",
            "SERVER_HTTP_HOST":"192.0.2.3","SERVER_API_CONN_STRING":"192.0.2.3:443",
            "API_PORT":"8081","DATABASE":"sqlite","DNS_MODE":"off","TELEMETRY":"off",
            "NETCLIENT_AUTO_UPDATE":"disabled","BROKER_TYPE":"mosquitto",
            "BROKER_ENDPOINT":"wss://192.0.2.3:8443","SERVER_BROKER_ENDPOINT":"ws://192.0.2.3:1883",
            "MQ_USERNAME":"fortester","MQ_PASSWORD":pw,"MASTER_KEY":secrets.token_hex(32),
            "BASIC_AUTH":"yes","PUBLIC_IP_SERVICE":"http://192.0.2.3:8090",
            "STUN_SERVERS":"192.0.2.3:3478","COREDNS_ADDR":"192.0.2.3",
            "FRONTEND_URL":"https://192.0.2.3","VERBOSITY":"0"}
        srv=names[0]
        opts=[x for k,v in env.items() for x in ("--env",f"{k}={v}")]
        dock("run","-d","--network","none","--name",srv,"--hostname","nm-server",
             *opts,"--entrypoint","/bin/sh","gravitl/netmaker:v1.8.0","-c","sleep 1500")
        pid=int(dock("inspect","-f","{{.State.Pid}}",srv))
        L.run("ip","netns","attach","vpnlab-nm-srv",str(pid))
        L.run("ip","link","add","nm-c","type","veth","peer","name","nm-s")
        L.run("ip","link","set","nm-c","netns",V.C)
        L.run("ip","link","set","nm-s","netns","vpnlab-nm-srv")
        L.ns(V.C,"ip","link","set","nm-c","master","br0")
        L.ns(V.C,"ip","link","set","nm-c","up")
        L.ns("vpnlab-nm-srv","ip","addr","add","192.0.2.4/24","dev","nm-s")
        L.ns("vpnlab-nm-srv","ip","link","set","nm-s","up")
        E.check_no_default("vpnlab-nm-srv")
        dock("exec","-d",srv,"/bin/sh","-c","cd /root && ./netmaker >/tmp/netmaker.log 2>&1")
        base="https://192.0.2.3"
        def api(path,body=None,token=None):
            cmd=["curl","--silent","--show-error","--fail","--max-time","8","--cacert",ca,base+path]
            if token:cmd+=["-H","Authorization: Bearer "+token]
            if body is not None:cmd+=["-H","Content-Type: application/json","-d",json.dumps(body)]
            raw=V.out(V.C,*cmd,timeout=12)
            return json.loads(raw) if raw else {}
        V.wait(lambda: {"ready":api("/api/users/adm/hassuperadmin")},90)
        print("NETMAKER_STAGE server API ready",flush=True)
        admin=secrets.token_hex(24)+"A1!"
        user="admin@fortester.invalid"
        api("/api/users/adm/createsuperadmin",{"username":user,"password":admin,"display_name":"Lab Admin"})
        response=api("/api/users/adm/authenticate",{"username":user,"password":admin})
        def find_token(obj):
            if isinstance(obj,dict):
                for k,v in obj.items():
                    if k.lower().replace("_","") in ("authtoken","token") and isinstance(v,str) and len(v)>30:return v
                    r=find_token(v)
                    if r:return r
            if isinstance(obj,list):
                for v in obj:
                    r=find_token(v)
                    if r:return r
            return None
        jwt=find_token(response)
        if not jwt:raise RuntimeError("no admin auth token")
        network=api("/api/networks",{"netid":"fortester","addressrange":"10.47.0.0/24",
                     "defaultmtu":1360,"defaultkeepalive":20,"auto_join":True},jwt)
        enrollment=api("/api/v1/enrollment-keys",{"networks":["fortester"],"tags":[],
                       "uses_remaining":2,"unlimited":False,"expiration":int(time.time())+3600},jwt)
        token=enrollment.get("token")
        if not token:raise RuntimeError("no enrollment token")
        print("NETMAKER_STAGE network and enrollment key created",flush=True)
        pids=[]
        for i,(n,dev,name) in enumerate(zip((L.A,L.B),("va","vb"),names[1:]),1):
            dock("run","-d","--network","none","--name",name,"--hostname",f"nm-peer-{i}",
                 "--cap-add","NET_ADMIN","--cap-add","NET_RAW",
                 "--entrypoint","/bin/sh","gravitl/netclient:v1.8.0","-c","sleep 1500")
            pid=int(dock("inspect","-f","{{.State.Pid}}",name))
            # Move only this lab's veth to the container, then attach measurement alias.
            L.ns(n,"ip","link","set",dev,"netns",str(pid))
            L.run("ip","netns","del",n)
            L.run("ip","netns","attach",n,str(pid))
            L.ns(n,"ip","link","set","lo","up")
            L.ns(n,"ip","addr","replace",f"192.0.2.{i}/24","dev",dev)
            L.ns(n,"ip","link","set",dev,"up")
            E.check_no_default(n)
            dock("cp",ca,name+":/tmp/lab-ca.crt")
            dock("exec","-e","SSL_CERT_FILE=/tmp/lab-ca.crt",name,"/root/netclient","join",
                 "-t",token,"-e",f"192.0.2.{i}","-p","51820","-o",f"nm-peer-{i}","-I","netmaker",timeout=90)
            dock("exec","-d","-e","SSL_CERT_FILE=/tmp/lab-ca.crt",name,"/bin/sh","-c","/root/netclient daemon >/tmp/netclient.log 2>&1")
        print("NETMAKER_STAGE both clients enrolled",flush=True)
        def address(n):
            d=json.loads(V.out(n,"ip","-j","-4","addr","show","dev","netmaker"))
            return next(a["local"] for a in d[0]["addr_info"] if a["local"].startswith("10.47."))
        a,b=[V.wait(lambda n=n:address(n),90) for n in (L.A,L.B)]
        def direct():
            try:
                V.wgpath("netmaker",("netmaker","netmaker"),(a,b))
                return True
            except (RuntimeError,sp.SubprocessError):return False
        V.wait(direct,90)
        L.ready(b)
        # Handshake and traffic must use the real kernel device and direct endpoint.
        for n in (L.A,L.B):
            if not any(int(x.split()[-1])>0 for x in V.out(n,"wg","show","netmaker","latest-handshakes").splitlines() if x.split()):
                raise RuntimeError("no authenticated handshake")
            for p in V.out(n,"ip","link","show","netmaker").splitlines():
                if "mtu 1360" in p:break
            else:raise RuntimeError("MTU mismatch")
            for p in L.capture("ip","netns","pids",n).split():
                try:
                    if pathlib.Path(f"/proc/{p}/comm").read_text().strip()=="netclient":pids.append(int(p))
                except OSError:pass
        print("NETMAKER_STAGE authenticated direct kernel path",flush=True)
        L.measure("netmaker",b,"1.8.0",pids)
        if not direct():raise RuntimeError("direct path lost")
    finally:
        stop_containers(names)
        sp.run(["ip","netns","del","vpnlab-nm-srv"],stdout=sp.DEVNULL,stderr=sp.DEVNULL)

def main():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":raise SystemExit("ephemeral CI only")
    print(L.capture("lscpu"),flush=True)
    (L.OUT/"host.txt").write_text(L.capture("lscpu")+"\n"+L.capture("uname","-a"))
    tests=[("netmaker",netmaker),("tailscale-headscale",V.tailscale),("nebula",V.nebula),
           ("wireguard-kernel",lambda t:V.engine("wireguard-kernel",t)),
           ("tailscale-wireguard-go",lambda t:V.engine("tailscale-wireguard-go",t))]
    random.Random(20261204).shuffle(tests)
    tests.insert(0,("baseline",lambda t:L.baseline()))
    for name,fn in tests:
        start=len(L.ROWS)
        fixedstart=len(E.FIXED)
        print("BEGIN",name,flush=True)
        try:
            V.clean();V.setup()
            with tempfile.TemporaryDirectory() as d:fn(pathlib.Path(d))
            L.STATUS.append(dict(vpn=name,status="completed",detail=""))
        except Exception as ex:
            del L.ROWS[start:];del E.FIXED[fixedstart:]
            L.STATUS.append(dict(vpn=name,status="failed",detail=type(ex).__name__))
            print("FAILED",name,type(ex).__name__,flush=True)
        finally:
            V.clean()
    L.reports()
    (L.OUT/"fixed-rate.json").write_text(json.dumps(E.FIXED,indent=2))
    print("FINAL_STATUS",json.dumps(L.STATUS),flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
        f.write("\n### Coverage\n")
        for s in L.STATUS:f.write(f"- {s['vpn']}: {s['status']} ({s['detail']})\n")
    # Never publish raw control-plane logs or temporary secrets.
    for p in L.OUT.glob("*.log"):p.unlink()
    if any(s["status"]!="completed" for s in L.STATUS):raise SystemExit("comparison incomplete")
if __name__=="__main__":main()
