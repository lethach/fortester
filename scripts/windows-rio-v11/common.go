// Raw IPv4/UDP download lab; no gVisor or TCP implementation in this peer.
// All addresses are hardcoded to the disposable test overlay.
package main

import (
 "encoding/binary"
 "encoding/json"
 "fmt"
 "net"
 "os"
 "path/filepath"
 "strconv"
 "sync"
 "time"
)

const payload=1332
const packetLen=payload+28
const maxPackets=8000000
const magic=0x46543031
type request struct {
 ID uint32
 Seconds int
 RateMbps int
 Streams int
}
type offered struct{
 ID uint32
 Packets uint64
 Seconds float64
 ReadCalls uint64
}
type rawSource struct{
 dir string
 stop chan struct{}
 once sync.Once
 r request
 active bool
 last uint32
 start time.Time
 count uint64
 reads uint64
}
func newSource(dir string)*rawSource{return &rawSource{dir:dir,stop:make(chan struct{})}}
func(s *rawSource)close(){s.once.Do(func(){close(s.stop)})}
func(s *rawSource)wait(d time.Duration)bool{
 t:=time.NewTimer(d);defer t.Stop()
 select{case <-s.stop:return false;case <-t.C:return true}
}
func atomicJSON(path string,v any)error{
 b,e:=json.Marshal(v);if e!=nil{return e}
 if e=os.WriteFile(path+".tmp",b,0600);e!=nil{return e}
 return os.Rename(path+".tmp",path)
}
// The first packet may wait for a request or pacing deadline. Additional
// packets are returned only if immediately eligible. Never stall a partial batch.
func(s *rawSource)next(p []byte)(int,error){return s.packet(p,true)}
func(s *rawSource)packet(p []byte,wait bool)(int,error){
 for{
  select{case <-s.stop:return 0,os.ErrClosed;default:}
  if !s.active{
   if !wait{return 0,nil}
   b,e:=os.ReadFile(filepath.Join(s.dir,"request.json"))
   var r request
   if e!=nil||json.Unmarshal(b,&r)!=nil||r.ID==0||r.ID==s.last{
    if !s.wait(10*time.Millisecond){return 0,os.ErrClosed};continue
   }
   if r.Seconds<1||r.Seconds>15||r.RateMbps<0||r.RateMbps>4000||(r.Streams!=1&&r.Streams!=4){return 0,fmt.Errorf("invalid local request")}
   s.r=r;s.last=r.ID;s.count=0;s.reads=0;s.start=time.Now();s.active=true
  }
  elapsed:=time.Since(s.start)
  if elapsed>=time.Duration(s.r.Seconds)*time.Second||s.count>=maxPackets{
   out:=offered{s.r.ID,s.count,elapsed.Seconds(),s.reads}
   if e:=atomicJSON(filepath.Join(s.dir,fmt.Sprintf("offered-%d.json",s.r.ID)),out);e!=nil{return 0,e}
   s.active=false
   if !wait{return 0,nil}
   continue
  }
  if s.r.RateMbps>0{
   target:=time.Duration(float64(s.count)*payload*8000/float64(s.r.RateMbps))
   if d:=target-elapsed;d>200*time.Microsecond{
    if !wait{return 0,nil}
    if !s.wait(d){return 0,os.ErrClosed};continue
   }
  }
  if len(p)<packetLen{return 0,fmt.Errorf("short packet buffer")}
  buildPacket(p[:packetLen],s.r.ID,s.count,s.r.Streams)
  s.count++
  if wait{s.reads++}
  return packetLen,nil
 }
}
func options()(string,int,error){
 mode:=os.Getenv("FORTESTER_BIND")
 if mode!="std"&&mode!="rio"{return "",0,fmt.Errorf("explicit std or rio required")}
 batch,e:=strconv.Atoi(os.Getenv("FORTESTER_BATCH"))
 if e!=nil||(batch!=1&&batch!=8&&batch!=16&&batch!=32&&batch!=64){return "",0,fmt.Errorf("invalid batch")}
 return mode,batch,nil
}
func buildPacket(p []byte,id uint32,seq uint64,streams int){
 // IPv4 UDP checksum 0 is valid; IPv4 header checksum is computed.
 // Initialize synthetic payload; never expose prior buffer contents.
 clear(p)
 p[0]=0x45
 binary.BigEndian.PutUint16(p[2:4],packetLen)
 binary.BigEndian.PutUint16(p[4:6],uint16(seq))
 p[6]=0x40;p[8]=64;p[9]=17
 copy(p[12:16],[]byte{198,18,77,2})
 copy(p[16:20],[]byte{198,18,77,1})
 var sum uint32
 for i:=0;i<20;i+=2{sum+=uint32(binary.BigEndian.Uint16(p[i:i+2]))}
 for sum>65535{sum=(sum&65535)+(sum>>16)}
 binary.BigEndian.PutUint16(p[10:12],^uint16(sum))
 binary.BigEndian.PutUint16(p[20:22],5201)
 binary.BigEndian.PutUint16(p[22:24],uint16(5202+seq%uint64(streams)))
 binary.BigEndian.PutUint16(p[24:26],payload+8)
 binary.BigEndian.PutUint32(p[28:32],magic)
 binary.BigEndian.PutUint32(p[32:36],id)
 binary.BigEndian.PutUint64(p[36:44],seq)
}
type received struct{unique,duplicate,reordered uint64;max uint64}
func receive(dir string,r request)error{
 if r.ID==0||r.Seconds<1||r.Seconds>15||r.RateMbps<0||r.RateMbps>4000||(r.Streams!=1&&r.Streams!=4){return fmt.Errorf("invalid sink request")}
 sockets:=make([]*net.UDPConn,r.Streams)
 defer func(){for _,s:=range sockets{if s!=nil{s.Close()}}}()
 for i:=range sockets{
  s,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(198,18,77,1),Port:5202+i})
  if e!=nil{return e}
  sockets[i]=s
  if e=s.SetReadBuffer(4*1024*1024);e!=nil{return e}
 }
 var wg sync.WaitGroup
 counts:=make([]received,r.Streams)
 errs:=make([]error,r.Streams)
 for i,s:=range sockets{
  wg.Add(1)
  go func(i int,s *net.UDPConn){
   defer wg.Done()
   seen:=make([]uint64,(maxPackets+63)/64)
   b:=make([]byte,2048)
   s.SetReadDeadline(time.Now().Add(time.Duration(r.Seconds+20)*time.Second))
   var c received
   for{
    n,addr,e:=s.ReadFromUDPAddrPort(b)
    if e!=nil{
     if ne,ok:=e.(net.Error);ok&&ne.Timeout(){break}
     if !isClosed(e){errs[i]=e}
     break
    }
    if n!=payload||addr.Addr().String()!="198.18.77.2"||addr.Port()!=5201||binary.BigEndian.Uint32(b[:4])!=magic||binary.BigEndian.Uint32(b[4:8])!=r.ID{continue}
    seq:=binary.BigEndian.Uint64(b[8:16])
    if seq>=maxPackets||seq%uint64(r.Streams)!=uint64(i){continue}
    k:=seq/64;bit:=uint64(1)<<(seq%64)
    if seen[k]&bit!=0{c.duplicate++;continue}
    seen[k]|=bit
    if c.unique>0&&seq<c.max{c.reordered++}
    if c.unique==0||seq>c.max{c.max=seq}
    c.unique++
   }
   counts[i]=c
  }(i,s)
 }
 if e:=atomicJSON(filepath.Join(dir,"request.json"),r);e!=nil{return e}
 path:=filepath.Join(dir,fmt.Sprintf("offered-%d.json",r.ID))
 deadline:=time.Now().Add(time.Duration(r.Seconds+15)*time.Second)
 var sent offered
 for{
  b,e:=os.ReadFile(path)
  if e==nil&&json.Unmarshal(b,&sent)==nil&&sent.ID==r.ID{break}
  if time.Now().After(deadline){return fmt.Errorf("raw generator report timed out")}
  time.Sleep(20*time.Millisecond)
 }
 // Drain delayed packets; elapsed for throughput remains actual sender interval.
 time.Sleep(1200*time.Millisecond)
 for _,s:=range sockets{s.Close()}
 wg.Wait()
 var unique,dupe,reordered uint64
 for i,c:=range counts{if errs[i]!=nil{return errs[i]};unique+=c.unique;dupe+=c.duplicate;reordered+=c.reordered}
 if sent.Packets==0||sent.ReadCalls==0||sent.Seconds<=0||unique>sent.Packets{return fmt.Errorf("invalid packet counts")}
 return json.NewEncoder(os.Stdout).Encode(map[string]any{
  "id":r.ID,"streams":r.Streams,"target_mbps":r.RateMbps,
  "seconds":sent.Seconds,"read_calls":sent.ReadCalls,"mean_packets_per_read":float64(sent.Packets)/float64(sent.ReadCalls),"offered_packets":sent.Packets,"received_packets":unique,
  "offered_mbps":float64(sent.Packets*payload)*8/sent.Seconds/1e6,
  "received_mbps":float64(unique*payload)*8/sent.Seconds/1e6,
  "received_bytes":unique*payload,"loss_pct":100*float64(sent.Packets-unique)/float64(sent.Packets),
  "duplicates":dupe,"reordered_within_stream":reordered,
 })
}
func isClosed(e error)bool{if x,ok:=e.(*net.OpError);ok{return isClosed(x.Err)};return e==net.ErrClosed||e.Error()=="use of closed network connection"}
func main(){
 var e error
 if len(os.Args)==4&&os.Args[1]=="peer"{e=runPeer(os.Args[2],os.Args[3])
 }else if len(os.Args)==7&&os.Args[1]=="sink"{
  id,a:=strconv.ParseUint(os.Args[3],10,32);sec,b:=strconv.Atoi(os.Args[4]);rate,c:=strconv.Atoi(os.Args[5]);streams,d:=strconv.Atoi(os.Args[6])
  if a!=nil||b!=nil||c!=nil||d!=nil{e=fmt.Errorf("bad arguments")}else{e=receive(os.Args[2],request{uint32(id),sec,rate,streams})}
 }else{e=fmt.Errorf("usage: peer config dir | sink dir id seconds rateMbps streams")}
 if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}
}
