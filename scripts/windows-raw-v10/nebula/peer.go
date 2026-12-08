package main
import(
 "encoding/json"
 "fmt"
 "log/slog"
 "net/netip"
 "os"
 "sync/atomic"
 "time"
 "github.com/slackhq/nebula"
 "github.com/slackhq/nebula/config"
 "github.com/slackhq/nebula/overlay"
 "github.com/slackhq/nebula/overlay/tio"
 "github.com/slackhq/nebula/routing"
)
type rawDevice struct{
 src *rawSource
 networks []netip.Prefix
 tx atomic.Uint64
}
func(v *rawDevice) Read(b []byte)(int,error){n,e:=v.src.next(b);if n>0{v.tx.Add(uint64(n))};return n,e}
func(v *rawDevice) Write(b []byte)(int,error){return len(b),nil}
func(v *rawDevice) Close()error{v.src.close();return nil}
func(v *rawDevice) Activate()error{return nil}
func(v *rawDevice) Name()string{return "fortester-raw-peer"}
func(v *rawDevice) Networks()[]netip.Prefix{return v.networks}
func(v *rawDevice) RoutesFor(netip.Addr)routing.Gateways{return nil}
func(v *rawDevice) Queues(int)([]tio.Queue,error){return []tio.Queue{tio.NewSingleQueueNoClose(v,65535)},nil}
var _ overlay.Device=(*rawDevice)(nil)
func runPeer(path,dir string)error{
 l:=slog.New(slog.NewTextHandler(os.Stderr,&slog.HandlerOptions{Level:slog.LevelInfo}))
 c:=config.NewC(l);if e:=c.Load(path);e!=nil{return e}
 var v *rawDevice
 ctrl,e:=nebula.Main(c,false,"v1.12.0",l,func(_ *config.C,_ *slog.Logger,n []netip.Prefix,_ int)(overlay.Device,error){v=&rawDevice{src:newSource(dir),networks:n};return v,nil})
 if e!=nil{return e}
 if e=ctrl.Start();e!=nil{return e}
 fmt.Println("PEER_READY")
 go func(){
  t:=time.NewTicker(250*time.Millisecond);defer t.Stop()
  for range t.C{
   h:=ctrl.GetHostInfoByVpnAddr(netip.MustParseAddr("198.18.77.1"),false)
   if h==nil||h.Cert==nil||h.CurrentRemote.String()!="127.0.0.1:42421"||len(h.CurrentRelaysToMe)>0||len(h.CurrentRelaysThroughMe)>0{continue}
   m:=map[string]any{"authenticated":true,"endpoint":h.CurrentRemote.String(),"tx":v.tx.Load(),"counter":h.MessageCounter}
   b,_:=json.Marshal(m);fmt.Println("PEER_PATH "+string(b))
  }
 }()
 return ctrl.Wait()
}
