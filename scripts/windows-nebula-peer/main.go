// Nebula Windows lab: production native adapter on the client, independent gVisor peer.
package main

import (
 "encoding/binary"
 "encoding/json"
 "fmt"
 "io"
 "log"
 "net"
 "net/netip"
 "os"
 "strconv"
 "sync"
 "time"

 "log/slog"
 "sync/atomic"

 "github.com/slackhq/nebula"
 "github.com/slackhq/nebula/config"
 "github.com/slackhq/nebula/overlay"
 "github.com/slackhq/nebula/overlay/tio"
 "github.com/slackhq/nebula/routing"
 "gvisor.dev/gvisor/pkg/buffer"
 "gvisor.dev/gvisor/pkg/tcpip"
 "gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
 "gvisor.dev/gvisor/pkg/tcpip/header"
 "gvisor.dev/gvisor/pkg/tcpip/link/channel"
 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
 "gvisor.dev/gvisor/pkg/tcpip/stack"
 "gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
 "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
 "gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const target = "198.18.77.2:5201"
const source = "198.18.77.1"

type halfCloser interface { CloseWrite() error }
func halfClose(c net.Conn) error {
 h,ok:=c.(halfCloser)
 if !ok { return fmt.Errorf("TCP half-close unsupported") }
 return h.CloseWrite()
}
func send(c net.Conn, dur time.Duration, rate int64) (int64,error) {
 buf:=make([]byte,64*1024)
 start:=time.Now()
 end:=start.Add(dur)
 var total int64
 for time.Now().Before(end) {
  if rate>0 {
   next:=start.Add(time.Duration(float64(total)*8e9/float64(rate)))
   if next.After(end) { time.Sleep(time.Until(end)); break }
   if d:=time.Until(next); d>0 { time.Sleep(d) }
  }
  n,err:=c.Write(buf)
  total+=int64(n)
  if err!=nil{return total,err}
 }
 return total,halfClose(c)
}
func ack(c net.Conn,n int64) error {
 var b [8]byte; binary.BigEndian.PutUint64(b[:],uint64(n))
 _,err:=c.Write(b[:]);return err
}
func readAck(c net.Conn)(int64,error){
 var b [8]byte;_,err:=io.ReadFull(c,b[:])
 return int64(binary.BigEndian.Uint64(b[:])),err
}
func handle(c net.Conn) error {
 defer c.Close()
 c.SetDeadline(time.Now().Add(45*time.Second))
 var b [13]byte
 if _,err:=io.ReadFull(c,b[:]);err!=nil{return err}
 dur:=time.Duration(binary.BigEndian.Uint32(b[1:5]))*time.Second
 rate:=int64(binary.BigEndian.Uint64(b[5:]))
 if dur<time.Second||dur>20*time.Second||rate<0||rate>10000000000{return fmt.Errorf("invalid lab test parameters")}
 if b[0]==0 {
  count,err:=io.Copy(io.Discard,c)
  if err!=nil{return err}
  return ack(c,count)
 }
 if b[0]!=1{return fmt.Errorf("invalid mode")}
 count,err:=send(c,dur,rate)
 if err!=nil{return err}
 received,err:=readAck(c)
 if err!=nil{return err}
 if received!=count{return fmt.Errorf("download byte count mismatch")}
 return nil
}
// virtualPeer has no Windows adapter, no external network route, and no plaintext
// host socket. Only Nebula can feed its IP packets.
type virtualPeer struct {
 ep *channel.Endpoint
 ns *stack.Stack
 networks []netip.Prefix
 notify chan struct{}
 done chan struct{}
 once sync.Once
 rx,tx atomic.Uint64
}
func newVirtualPeer(networks []netip.Prefix)(*virtualPeer,error){
 v:=&virtualPeer{networks:networks,ep:channel.New(1024,1360,""),
  ns:stack.New(stack.Options{
   NetworkProtocols:[]stack.NetworkProtocolFactory{ipv4.NewProtocol},
   TransportProtocols:[]stack.TransportProtocolFactory{tcp.NewProtocol,udp.NewProtocol,icmp.NewProtocol4},
   HandleLocal:true,
  }),notify:make(chan struct{},1),done:make(chan struct{})}
 v.ep.AddNotify(v)
 if err:=v.ns.CreateNIC(1,v.ep);err!=nil{return nil,fmt.Errorf("NIC: %v",err)}
 sack:=tcpip.TCPSACKEnabled(true)
 if err:=v.ns.SetTransportProtocolOption(tcp.ProtocolNumber,&sack);err!=nil{return nil,fmt.Errorf("SACK: %v",err)}
 for _,p:=range networks{
  if !p.Addr().Is4(){return nil,fmt.Errorf("IPv4-only lab")}
  pa:=tcpip.ProtocolAddress{Protocol:ipv4.ProtocolNumber,
    AddressWithPrefix:tcpip.AddressWithPrefix{Address:tcpip.AddrFromSlice(p.Addr().AsSlice()),PrefixLen:p.Bits()}}
  if err:=v.ns.AddProtocolAddress(1,pa,stack.AddressProperties{});err!=nil{return nil,fmt.Errorf("address: %v",err)}
 }
 // Only the virtual IP stack can use this route.
 v.ns.AddRoute(tcpip.Route{Destination:header.IPv4EmptySubnet,NIC:1})
 return v,nil
}
func(v *virtualPeer) WriteNotify(){select{case v.notify<-struct{}{}:default:}}
func(v *virtualPeer) Read(p []byte)(int,error){
 for{
  pkt:=v.ep.Read()
  if !pkt.IsNil(){
   view:=pkt.ToView()
   pkt.DecRef()
   n,err:=view.Read(p)
   view.Release()
   v.tx.Add(uint64(n))
   return n,err
  }
  select{case <-v.done:return 0,os.ErrClosed;case <-v.notify:}
 }
}
func(v *virtualPeer) Write(p []byte)(int,error){
 if len(p)==0||p[0]>>4!=4{return 0,fmt.Errorf("expected IPv4")}
 pkt:=stack.NewPacketBuffer(stack.PacketBufferOptions{Payload:buffer.MakeWithData(p)})
 v.ep.InjectInbound(header.IPv4ProtocolNumber,pkt)
 pkt.DecRef()
 v.rx.Add(uint64(len(p)))
 return len(p),nil
}
func(v *virtualPeer) Close()error{v.once.Do(func(){close(v.done);v.ep.Close()});return nil}
func(v *virtualPeer) Activate()error{return nil}
func(v *virtualPeer) Name()string{return "fortester-virtual-peer"}
func(v *virtualPeer) Networks()[]netip.Prefix{return v.networks}
func(v *virtualPeer) RoutesFor(netip.Addr)routing.Gateways{return nil}
func(v *virtualPeer) Queues(int)([]tio.Queue,error){return []tio.Queue{tio.NewSingleQueueNoClose(v,65535)},nil}
var _ overlay.Device=(*virtualPeer)(nil)
func peer(path string) error {
 l:=slog.New(slog.NewTextHandler(os.Stderr,&slog.HandlerOptions{Level:slog.LevelInfo}))
 c:=config.NewC(l)
 if err:=c.Load(path);err!=nil{return err}
 var v *virtualPeer
 ctrl,err:=nebula.Main(c,false,"v1.12.0",l,func(_ *config.C,_ *slog.Logger,networks []netip.Prefix,_ int)(overlay.Device,error){
  var e error
  v,e=newVirtualPeer(networks)
  return v,e
 })
 if err!=nil{return err}
 if err=ctrl.Start();err!=nil{return err}
 defer ctrl.Stop()
 ln,err:=gonet.ListenTCP(v.ns,tcpip.FullAddress{NIC:1,Addr:tcpip.AddrFromSlice(netip.MustParseAddr("198.18.77.2").AsSlice()),Port:5201},ipv4.ProtocolNumber)
 if err!=nil{return err}
 defer ln.Close()
 fmt.Println("PEER_READY")
 go func(){
  t:=time.NewTicker(500*time.Millisecond);defer t.Stop()
  for range t.C{
   h:=ctrl.GetHostInfoByVpnAddr(netip.MustParseAddr(source),false)
   if h==nil||h.Cert==nil||h.CurrentRemote.String()!="127.0.0.1:42421"||len(h.CurrentRelaysToMe)>0||len(h.CurrentRelaysThroughMe)>0{continue}
   m:=map[string]any{"authenticated":true,"endpoint":h.CurrentRemote.String(),"rx":v.rx.Load(),"tx":v.tx.Load(),"counter":h.MessageCounter}
   b,_:=json.Marshal(m);fmt.Println("PEER_PATH "+string(b))
  }
 }()
 for{
  conn,err:=ln.Accept()
  if err!=nil{return err}
  go func(){if err:=handle(conn);err!=nil{log.Print("connection ended: ",err)}}()
 }
}
type result struct {
 Direction string `json:"direction"`
 Streams int `json:"streams"`
 Seconds float64 `json:"seconds"`
 ReceivedBytes int64 `json:"received_bytes"`
 Mbps float64 `json:"mbps"`
 TargetMbps int64 `json:"target_mbps"`
}
func client(direction string,streams,seconds int,mbps int64) error {
 if streams!=1&&streams!=4{return fmt.Errorf("streams must be 1 or 4")}
 if direction!="upload"&&direction!="download"{return fmt.Errorf("invalid direction")}
 if seconds<1||seconds>20||mbps<0||mbps>10000{return fmt.Errorf("invalid test")}
 sockets:=make([]net.Conn,streams)
 defer func(){for _,c:=range sockets{if c!=nil{c.Close()}}}()
 for i:=range sockets {
  dial:=net.Dialer{Timeout:10*time.Second,LocalAddr:&net.TCPAddr{IP:net.ParseIP(source)}}
  c,err:=dial.Dial("tcp4",target)
  if err!=nil{return err}
  sockets[i]=c
  c.SetDeadline(time.Now().Add(time.Duration(seconds+25)*time.Second))
 }
 var wg sync.WaitGroup
 counts:=make([]int64,streams)
 errors:=make([]error,streams)
 barrier:=make(chan struct{})
 for i,c:=range sockets {
  wg.Add(1)
  go func(i int,c net.Conn){
   defer wg.Done()
   <-barrier
   var b [13]byte
   if direction=="download"{b[0]=1}
   binary.BigEndian.PutUint32(b[1:5],uint32(seconds))
   rate:=mbps*1000000/int64(streams)
   binary.BigEndian.PutUint64(b[5:],uint64(rate))
   if _,err:=c.Write(b[:]);err!=nil{errors[i]=err;return}
   if direction=="upload"{
    n,err:=send(c,time.Duration(seconds)*time.Second,rate)
    if err!=nil{errors[i]=err;return}
    got,err:=readAck(c)
    if err!=nil{errors[i]=err;return}
    if got!=n{errors[i]=fmt.Errorf("upload byte count mismatch");return}
    counts[i]=got
   }else{
    n,err:=io.Copy(io.Discard,c)
    if err!=nil{errors[i]=err;return}
    if err=ack(c,n);err!=nil{errors[i]=err;return}
    counts[i]=n
   }
  }(i,c)
 }
 start:=time.Now()
 close(barrier)
 wg.Wait()
 elapsed:=time.Since(start).Seconds()
 var n int64
 for i,e:=range errors{if e!=nil{return fmt.Errorf("stream %d: %w",i,e)};n+=counts[i]}
 if n<=0{return fmt.Errorf("no received bytes")}
 return json.NewEncoder(os.Stdout).Encode(result{direction,streams,elapsed,n,float64(n)*8/elapsed/1e6,mbps})
}
func main(){
 if len(os.Args)==3&&os.Args[1]=="peer"{if err:=peer(os.Args[2]);err!=nil{log.Fatal(err)};return}
 if len(os.Args)!=6||os.Args[1]!="client"{log.Fatal("usage: peer config | client upload/download streams seconds targetMbps")}
 n,e:=strconv.Atoi(os.Args[3]);if e!=nil{log.Fatal(e)}
 s,e:=strconv.Atoi(os.Args[4]);if e!=nil{log.Fatal(e)}
 r,e:=strconv.ParseInt(os.Args[5],10,64);if e!=nil{log.Fatal(e)}
 if e=client(os.Args[2],n,s,r);e!=nil{log.Fatal(e)}
}
