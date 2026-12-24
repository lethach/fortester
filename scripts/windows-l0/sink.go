package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/conn/winrio"
)

const (
	loopPort = 42620
	tunPort  = 42621
	sinkSelf = "198.18.78.1" // exists only on the disposable machine
	rxSlots  = 8192
	rxSlot   = 2048
	rxBatch  = 64
)

var sinkPeer = [4]byte{198, 18, 78, 2}

// tally checks every datagram that arrives. Datagrams of other runs are ignored.
type tally struct {
	run            atomic.Uint32
	size           atomic.Int64
	got, bad, late atomic.Uint64
	next           uint64 // receiver thread only
	seen           uint32
}

func (t *tally) reset(run uint32, size int) {
	t.run.Store(0)
	t.size.Store(int64(size))
	t.got.Store(0)
	t.bad.Store(0)
	t.late.Store(0)
	t.run.Store(run)
}

func (t *tally) add(p []byte) {
	run := t.run.Load()
	if len(p) < stampSize || run == 0 || binary.LittleEndian.Uint32(p[8:]) != run {
		return
	}
	if run != t.seen {
		t.seen, t.next = run, 0
	}
	last := len(p) - 1
	if int64(len(p)) != t.size.Load() || binary.LittleEndian.Uint32(p[12:]) != ^run || (last >= stampSize && p[last] != byte(last*7)) {
		t.bad.Add(1)
		return
	}
	seq := binary.LittleEndian.Uint64(p)
	if seq < t.next { // reordered or duplicated
		t.late.Add(1)
	} else {
		t.next = seq + 1
	}
	t.got.Add(1)
}

// listenLoopback receives with RIO, in batches, so that the receiver keeps up with every arm.
func listenLoopback(t *tally) error {
	if !winrio.Initialize() {
		return fmt.Errorf("registered I/O unavailable")
	}
	mem := make([]byte, rxSlots*rxSlot)
	id, err := winrio.RegisterBuffer(mem)
	if err != nil {
		return err
	}
	iocp, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 0)
	if err != nil {
		return err
	}
	ov := new(windows.Overlapped)
	cq, err := winrio.CreateIOCPCompletionQueue(rxSlots+1, iocp, 0, ov)
	if err != nil {
		return err
	}
	s, err := newSocket(true, loopPort)
	if err != nil {
		return err
	}
	rq, err := winrio.CreateRequestQueue(s, rxSlots, 1, 1, 1, cq, cq, 0)
	if err != nil {
		return err
	}
	buf := new(winrio.Buffer)
	buf.Id, buf.Length = id, rxSlot
	post := func(i uint64, flags uint32) error {
		buf.Offset = uint32(i) * rxSlot
		return winrio.ReceiveEx(rq, buf, 1, nil, nil, nil, nil, flags, uintptr(i))
	}
	for i := uint64(0); i < rxSlots; i++ {
		if err = post(i, 0); err != nil {
			return err
		}
	}
	go func() {
		runtime.LockOSThread()
		var res [rxBatch]winrio.Result
		for {
			n := winrio.DequeueCompletion(cq, res[:])
			if n == 0 {
				fatal(winrio.Notify(cq))
				var b uint32
				var key uintptr
				var o *windows.Overlapped
				fatal(windows.GetQueuedCompletionStatus(iocp, &b, &key, &o, windows.INFINITE))
				continue
			}
			for _, r := range res[:n] {
				if r.Status == 0 {
					t.add(mem[r.RequestContext*rxSlot:][:r.BytesTransferred])
				} else {
					t.bad.Add(1)
				}
				fatal(post(r.RequestContext, winrio.MsgDefer))
			}
			fatal(winrio.ReceiveEx(rq, nil, 0, nil, nil, nil, nil, winrio.MsgCommitOnly, 0))
		}
	}()
	runtime.KeepAlive(ov)
	return nil
}

// openTunSink creates an adapter that swallows packets. Sending to it runs the Windows
// output path without the receive half that loopback runs as well.
func openTunSink(t *tally) (func(), error) {
	ad, err := wintun.CreateAdapter("FortesterL0", "Fortester", nil)
	if err != nil {
		return nil, err
	}
	s, err := ad.StartSession(wintun.RingCapacityMax)
	if err != nil {
		ad.Close()
		return nil, err
	}
	if err = powershell("New-NetIPAddress -InterfaceAlias FortesterL0 -IPAddress " + sinkSelf + " -PrefixLength 24 | Out-Null;" +
		"Set-NetIPInterface -InterfaceAlias FortesterL0 -AddressFamily IPv4 -NlMtuBytes 1500"); err != nil {
		s.End()
		ad.Close()
		return nil, err
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(done)
		for {
			p, err := s.ReceivePacket()
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				select {
				case <-stop:
					return
				default:
				}
				windows.WaitForSingleObject(s.ReadWaitEvent(), 100)
				continue
			}
			fatal(err)
			if u := udpPayload(p); u != nil {
				t.add(u)
			}
			s.ReleaseReceivePacket(p)
		}
	}()
	return func() { close(stop); <-done; s.End(); ad.Close() }, nil
}

// udpPayload returns the payload of an unfragmented IPv4 UDP packet to the sink port.
func udpPayload(p []byte) []byte {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 17 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return nil
	}
	h := int(p[0]&15) * 4
	if h < 20 || len(p) < h+8 || binary.BigEndian.Uint16(p[h+2:]) != tunPort {
		return nil
	}
	n := int(binary.BigEndian.Uint16(p[h+4:]))
	if n < 8 || h+n > len(p) {
		return nil
	}
	return p[h+8 : h+n]
}
