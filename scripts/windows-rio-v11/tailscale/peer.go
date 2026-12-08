package main
import(
 "fmt"
 "os"
 "github.com/tailscale/wireguard-go/conn"
 "github.com/tailscale/wireguard-go/device"
 "github.com/tailscale/wireguard-go/tun"
)
type rawTun struct{
 src *rawSource
 events chan tun.Event
 batch int
}
func(t *rawTun) File()*os.File{return nil}
func(t *rawTun) Read(slab []byte,packets []tun.ReadPacket)(int,error){
 limit:=min(t.batch,len(packets))
 off:=tun.ReadPacketSpacing
 for i:=0;i<limit;i++{
  if off+packetLen+tun.ReadPacketSpacing>len(slab){
   if i==0{return 0,fmt.Errorf("short slab")}
   return i,nil
  }
  n,e:=t.src.packet(slab[off:off+packetLen],i==0)
  if e!=nil{return i,e}
  if n==0{return i,nil}
  packets[i]=tun.ReadPacket{Offset:off,Size:n}
  off+=n+tun.ReadPacketSpacing
 }
 return limit,nil
}
func(t *rawTun) Write(bufs [][]byte,offset int)(int,error){return len(bufs),nil}
func(t *rawTun) MTU()(int,error){return 1360,nil}
func(t *rawTun) Name()(string,error){return "fortester-raw-peer",nil}
func(t *rawTun) Events()<-chan tun.Event{return t.events}
func(t *rawTun) Close()error{t.src.close();return nil}
func(t *rawTun) BatchSize()int{return t.batch}
var _ tun.Device=(*rawTun)(nil)
func runPeer(path,dir string)error{
 mode,batch,e:=options();if e!=nil{return e}
 b,e:=os.ReadFile(path);if e!=nil{return e}
 t:=&rawTun{src:newSource(dir),events:make(chan tun.Event,1),batch:batch}
 var bind conn.Bind
 if mode=="std"{bind=conn.NewStdNetBind()}else{
  bind=conn.NewWinRingBind()
  if _,ok:=bind.(*conn.WinRingBind);!ok{return fmt.Errorf("RIO fallback refused: %T",bind)}
 }
 d:=device.NewDevice(t,bind,device.NewLogger(device.LogLevelError,"raw-peer: "))
 if e=d.IpcSet(string(b));e!=nil{return fmt.Errorf("peer config failed")}
 if e=d.Up();e!=nil{return e}
 fmt.Printf("PEER_CONFIG bind=%T requested=%s tun_batch=%d bind_batch=%d\n",bind,mode,t.BatchSize(),bind.BatchSize())
 fmt.Println("PEER_READY")
 <-d.Wait()
 return fmt.Errorf("WireGuard peer stopped")
}
