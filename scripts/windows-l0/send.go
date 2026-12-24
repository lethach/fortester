package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn/winrio"
)

const (
	ringPackets = 1024 // same send depth as Nebula 1.12.0
	addrSpace   = 32   // sockaddr_in6, padded
	ctrlSpace   = 32   // RIO_CMSG_BUFFER (8) + one WSACMSGHDR (16) + DWORD, padded
	udpSendMsg  = 2    // UDP_SEND_MSG_SIZE
	stampSize   = 16
)

// arm is one way to hand packets to Windows. Every arm copies each payload into
// its send buffer once, as Nebula does.
type arm struct {
	Name  string
	RIO   bool
	Batch int  // packets per loop iteration
	Defer bool // RIO_MSG_DEFER for each packet, then one RIO_MSG_COMMIT_ONLY
	USO   bool // one send call carries the whole batch, Windows splits it
}

var allArms = []arm{
	{"rio", true, 1, false, false},         // Nebula 1.12.0: one dequeue and one send per packet
	{"rio-poll32", true, 32, false, false}, // control: one dequeue per 32 sends, no other batching
	{"rio-defer8", true, 8, true, false},
	{"rio-defer32", true, 32, true, false},
	{"wsa", false, 1, false, false},
	{"wsa-uso8", false, 8, false, true},
	{"wsa-uso32", false, 32, false, true},
	{"rio-uso8", true, 8, false, true},
	{"rio-uso32", true, 32, false, true},
}

type sender interface {
	// send transmits the next batch, numbered from seq.
	send(seq uint64) error
	close()
}

// newSocket returns a bound socket: RIO rejects sends from an unbound one.
func newSocket(rio bool, port int) (windows.Handle, error) {
	flags := uint32(windows.WSA_FLAG_OVERLAPPED)
	if rio {
		flags = windows.WSA_FLAG_REGISTERED_IO
	}
	s, err := windows.WSASocket(windows.AF_INET6, windows.SOCK_DGRAM, windows.IPPROTO_UDP, nil, 0, flags)
	if err != nil {
		return 0, err
	}
	// Nebula sends IPv4 through a dual-stack socket.
	if err = windows.SetsockoptInt(s, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 0); err != nil {
		windows.Closesocket(s)
		return 0, err
	}
	sa := &windows.SockaddrInet6{Port: port}
	if port != 0 {
		sa.Addr = mapped([4]byte{127, 0, 0, 1}, 0).Addr
	}
	if err = windows.Bind(s, sa); err != nil {
		windows.Closesocket(s)
		return 0, err
	}
	return s, nil
}

func mapped(ip [4]byte, port uint16) (a windows.RawSockaddrInet6) {
	a.Family = windows.AF_INET6
	a.Addr[10], a.Addr[11] = 0xff, 0xff
	copy(a.Addr[12:], ip[:])
	a.Port = port>>8 | port<<8
	return a
}

// putCmsg writes the WSACMSGHDR that carries UDP_SEND_MSG_SIZE and returns its aligned size.
func putCmsg(b []byte, size int) uint32 {
	binary.LittleEndian.PutUint64(b, 20) // WSA_CMSG_LEN(sizeof(DWORD))
	binary.LittleEndian.PutUint32(b[8:], windows.IPPROTO_UDP)
	binary.LittleEndian.PutUint32(b[12:], udpSendMsg)
	binary.LittleEndian.PutUint32(b[16:], uint32(size))
	return 24
}

func fill(dst, payload []byte, run uint32, seq uint64) {
	copy(dst, payload)
	binary.LittleEndian.PutUint64(dst, seq)
	binary.LittleEndian.PutUint32(dst[8:], run)
	binary.LittleEndian.PutUint32(dst[12:], ^run)
}

func newSender(a arm, run uint32, size int, to windows.RawSockaddrInet6) (sender, error) {
	if size < stampSize || a.Batch*size > 65507 {
		return nil, fmt.Errorf("size %d does not fit arm %s", size, a.Name)
	}
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	if a.RIO {
		return newRIO(a, run, payload, to)
	}
	return newWSA(a, run, payload, to)
}

// ---- Winsock ----

type wsaSender struct {
	arm
	sock    windows.Handle
	run     uint32
	payload []byte
	data    []byte
	ctrl    [ctrlSpace]byte
	to      windows.RawSockaddrInet6
	buf     windows.WSABuf
	msg     windows.WSAMsg
}

func newWSA(a arm, run uint32, payload []byte, to windows.RawSockaddrInet6) (sender, error) {
	s, err := newSocket(false, 0)
	if err != nil {
		return nil, err
	}
	w := &wsaSender{arm: a, sock: s, run: run, payload: payload, to: to, data: make([]byte, a.Batch*len(payload))}
	w.buf = windows.WSABuf{Len: uint32(len(w.data)), Buf: &w.data[0]}
	w.msg.Name = (*syscall.RawSockaddrAny)(unsafe.Pointer(&w.to))
	w.msg.Namelen = int32(unsafe.Sizeof(w.to))
	w.msg.Buffers, w.msg.BufferCount = &w.buf, 1
	if a.USO {
		w.msg.Control = windows.WSABuf{Len: putCmsg(w.ctrl[:], len(payload)), Buf: &w.ctrl[0]}
	}
	return w, nil
}

func (w *wsaSender) send(seq uint64) error {
	n := len(w.payload)
	for i := 0; i < w.Batch; i++ {
		fill(w.data[i*n:(i+1)*n], w.payload, w.run, seq+uint64(i))
	}
	var sent uint32
	if err := windows.WSASendMsg(w.sock, &w.msg, 0, &sent, nil, nil); err != nil {
		return err
	}
	if int(sent) != len(w.data) {
		return fmt.Errorf("short send: %d of %d", sent, len(w.data))
	}
	return nil
}

func (w *wsaSender) close() { windows.Closesocket(w.sock) }

// ---- Registered I/O ----

type rioSender struct {
	arm
	sock          windows.Handle
	run           uint32
	payload       []byte
	mem           uintptr
	view          []byte
	id            winrio.BufferId
	iocp          windows.Handle
	cq            winrio.Cq
	rq            winrio.Rq
	ov            windows.Overlapped
	slot, slots   uint32 // bytes per slot, number of slots
	next, pending uint32
	results       [ringPackets]winrio.Result
	dataBuf       winrio.Buffer
	addrBuf       winrio.Buffer
	ctrlBuf       winrio.Buffer
}

func newRIO(a arm, run uint32, payload []byte, to windows.RawSockaddrInet6) (_ sender, err error) {
	if !winrio.Initialize() {
		return nil, fmt.Errorf("registered I/O unavailable")
	}
	r := &rioSender{arm: a, run: run, payload: payload}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	perSlot := 1
	if a.USO {
		perSlot = a.Batch
	}
	r.slots = uint32(ringPackets / perSlot)
	r.slot = uint32(addrSpace+ctrlSpace+perSlot*len(payload)+63) &^ 63
	total := uintptr(r.slot) * uintptr(r.slots)
	if r.mem, err = windows.VirtualAlloc(0, total, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE); err != nil {
		return nil, err
	}
	r.view = unsafe.Slice(*(**byte)(unsafe.Pointer(&r.mem)), total)
	if r.id, err = winrio.RegisterPointer(unsafe.Pointer(&r.view[0]), uint32(total)); err != nil {
		return nil, err
	}
	if r.iocp, err = windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 0); err != nil {
		return nil, err
	}
	if r.cq, err = winrio.CreateIOCPCompletionQueue(ringPackets+1, r.iocp, 0, &r.ov); err != nil {
		return nil, err
	}
	if r.sock, err = newSocket(true, 0); err != nil {
		return nil, err
	}
	// The send queue shares one CQ with a receive side that is never used.
	if r.rq, err = winrio.CreateRequestQueue(r.sock, 1, 1, r.slots, 1, r.cq, r.cq, 0); err != nil {
		return nil, err
	}
	for i := uint32(0); i < r.slots; i++ {
		b := r.view[i*r.slot:]
		copy(b, unsafe.Slice((*byte)(unsafe.Pointer(&to)), unsafe.Sizeof(to)))
		binary.LittleEndian.PutUint32(b[addrSpace:], 8+putCmsg(b[addrSpace+8:], len(payload)))
	}
	r.dataBuf = winrio.Buffer{Id: r.id, Length: uint32(perSlot * len(payload))}
	r.addrBuf = winrio.Buffer{Id: r.id, Length: uint32(unsafe.Sizeof(to))}
	r.ctrlBuf = winrio.Buffer{Id: r.id, Length: ctrlSpace}
	return r, nil
}

// reap returns finished slots and waits, the way Nebula does, until need slots are free.
func (r *rioSender) reap(need uint32) error {
	for {
		n := winrio.DequeueCompletion(r.cq, r.results[:])
		for i := range r.results[:n] {
			if s := r.results[i].Status; s != 0 {
				return fmt.Errorf("send completion: %w", windows.Errno(s))
			}
		}
		r.pending -= n
		if r.slots-r.pending >= need {
			return nil
		}
		if err := winrio.Notify(r.cq); err != nil {
			return err
		}
		var b uint32
		var key uintptr
		var ov *windows.Overlapped
		if err := windows.GetQueuedCompletionStatus(r.iocp, &b, &key, &ov, 5000); err != nil {
			return fmt.Errorf("waiting for send completions: %w", err)
		}
	}
}

func (r *rioSender) post(flags uint32) error {
	off := (r.next % r.slots) * r.slot
	r.addrBuf.Offset, r.ctrlBuf.Offset, r.dataBuf.Offset = off, off+addrSpace, off+addrSpace+ctrlSpace
	var ctrl *winrio.Buffer
	if r.USO {
		ctrl = &r.ctrlBuf
	}
	if err := winrio.SendEx(r.rq, &r.dataBuf, 1, nil, &r.addrBuf, ctrl, nil, flags, 0); err != nil {
		return err
	}
	r.next++
	r.pending++
	return nil
}

func (r *rioSender) data() []byte {
	return r.view[(r.next%r.slots)*r.slot+addrSpace+ctrlSpace:]
}

func (r *rioSender) send(seq uint64) error {
	n := len(r.payload)
	if r.USO {
		if err := r.reap(1); err != nil {
			return err
		}
		d := r.data()
		for i := 0; i < r.Batch; i++ {
			fill(d[i*n:(i+1)*n], r.payload, r.run, seq+uint64(i))
		}
		return r.post(0)
	}
	if err := r.reap(uint32(r.Batch)); err != nil {
		return err
	}
	flags := uint32(0)
	if r.Defer {
		flags = winrio.MsgDefer
	}
	for i := 0; i < r.Batch; i++ {
		fill(r.data()[:n], r.payload, r.run, seq+uint64(i))
		if err := r.post(flags); err != nil {
			return err
		}
	}
	if r.Defer {
		return winrio.SendEx(r.rq, nil, 0, nil, nil, nil, nil, winrio.MsgCommitOnly, 0)
	}
	return nil
}

func (r *rioSender) close() {
	if r.rq != 0 {
		r.reap(r.slots) // the kernel must not own a slot when the memory goes away
	}
	if r.sock != 0 {
		windows.Closesocket(r.sock)
	}
	if r.cq != 0 {
		winrio.CloseCompletionQueue(r.cq)
	}
	if r.iocp != 0 {
		windows.CloseHandle(r.iocp)
	}
	if r.id != 0 {
		winrio.DeregisterBuffer(r.id)
	}
	if r.mem != 0 {
		windows.VirtualFree(r.mem, 0, windows.MEM_RELEASE)
	}
}
