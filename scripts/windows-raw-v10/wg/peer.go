package main
import(
 "fmt"
 "os"
 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun"
)
type rawTun struct{
 src *rawSource
 events chan tun.Event
}
func(t *rawTun) File()*os.File{return nil}
func(t *rawTun) Read(bufs [][]byte,sizes []int,offset int)(int,error){
 if len(bufs)==0||len(sizes)==0{return 0,fmt.Errorf("no buffers")}
 n,e:=t.src.next(bufs[0][offset:])
 if e!=nil{return 0,e};sizes[0]=n;return 1,nil
}
func(t *rawTun) Write(bufs [][]byte,offset int)(int,error){return len(bufs),nil}
func(t *rawTun) MTU()(int,error){return 1360,nil}
func(t *rawTun) Name()(string,error){return "fortester-raw-peer",nil}
func(t *rawTun) Events()<-chan tun.Event{return t.events}
func(t *rawTun) Close()error{t.src.close();return nil}
func(t *rawTun) BatchSize()int{return 1}
var _ tun.Device=(*rawTun)(nil)
func runPeer(path,dir string)error{
 b,e:=os.ReadFile(path);if e!=nil{return e}
 t:=&rawTun{src:newSource(dir),events:make(chan tun.Event,1)}
 d:=device.NewDevice(t,conn.NewStdNetBind(),device.NewLogger(device.LogLevelError,"raw-peer: "))
 if e=d.IpcSet(string(b));e!=nil{return fmt.Errorf("peer config failed")}
 if e=d.Up();e!=nil{return e}
 fmt.Println("PEER_READY")
 <-d.Wait()
 return fmt.Errorf("WireGuard peer stopped")
}
