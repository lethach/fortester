// Disposable Windows lab peer. The remote IP exists only in gVisor netstack.
// WireGuard protocol and crypto are upstream; the application counts TCP bytes.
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

 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun/netstack"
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
func peer(config string) error {
 conf,err:=os.ReadFile(config)
 if err!=nil{return err}
 tun,stack,err:=netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("198.18.77.2")},nil,1360)
 if err!=nil{return err}
 d:=device.NewDevice(tun,conn.NewStdNetBind(),device.NewLogger(device.LogLevelError,"peer: "))
 defer d.Close()
 if err=d.IpcSet(string(conf));err!=nil{return fmt.Errorf("peer config failed")}
 if err=d.Up();err!=nil{return err}
 ln,err:=stack.ListenTCPAddrPort(netip.MustParseAddrPort(target))
 if err!=nil{return err}
 defer ln.Close()
 fmt.Println("PEER_READY")
 for {
  c,err:=ln.Accept()
  if err!=nil{return err}
  go func(){if err:=handle(c);err!=nil{log.Print("connection ended: ",err)}}()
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
