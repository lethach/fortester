package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Everything here runs on addresses that exist only inside the disposable lab tunnel.
const (
	hostIP     = "198.18.77.1" // Wintun side, the device under test
	peerIP     = "198.18.77.2" // synthetic side
	srcPort    = 5201
	basePort   = 5202
	streams    = 4
	magic      = 0x46543132
	ipUDP      = 28
	minPayload = 64
	maxPayload = 1332
	maxSeq     = 1 << 25 // bitmap bound per run, 4 MiB
	// Sleeping for less than this is not possible on Windows, so a paced sender
	// sleeps only when it is at least this far ahead, then catches up in a burst.
	sleepSlack = 500 * time.Microsecond
)

type runSpec struct {
	ID       uint32
	Payload  int
	RateMbps int // 0 means unpaced
	Millis   int // sending time
}

func (r runSpec) check() error {
	if r.ID == 0 || r.Payload < minPayload || r.Payload > maxPayload || r.RateMbps < 0 || r.RateMbps > 10000 || r.Millis < 100 || r.Millis > 60000 {
		return fmt.Errorf("invalid run %+v", r)
	}
	return nil
}

// due returns how far packet n is ahead of its schedule.
func due(start time.Time, n uint64, payload int, mbps float64) time.Duration {
	return time.Duration(float64(n)*float64(payload)*8000/mbps) - time.Since(start)
}

// header fields after UDP: magic(4) id(4) seq(8)
func putPayload(p []byte, id uint32, seq uint64) {
	binary.BigEndian.PutUint32(p[0:4], magic)
	binary.BigEndian.PutUint32(p[4:8], id)
	binary.BigEndian.PutUint64(p[8:16], seq)
}

// ---- receiver accounting, shared by the native sink and the synthetic device ----

type lane struct {
	unique, bytes, dup, reorder, invalid atomic.Uint64
	max                                  uint64
	_                                    [64]byte
}

type receiver struct {
	id      uint32
	payload int
	seen    [streams][]uint64 // each lane is written by one goroutine only
	lanes   [streams]lane
}

func newReceiver(id uint32, payload int) *receiver {
	r := &receiver{id: id, payload: payload}
	for i := range r.seen {
		r.seen[i] = make([]uint64, maxSeq/streams/64)
		// Touch every page now, so page faults do not land in the measured window.
		for j := range r.seen[i] {
			r.seen[i][j] = 0
		}
	}
	return r
}

func (r *receiver) accept(stream int, p []byte) {
	if stream < 0 || stream >= streams {
		return
	}
	l := &r.lanes[stream]
	if len(p) != r.payload || binary.BigEndian.Uint32(p[0:4]) != magic || binary.BigEndian.Uint32(p[4:8]) != r.id {
		l.invalid.Add(1)
		return
	}
	seq := binary.BigEndian.Uint64(p[8:16])
	if seq >= maxSeq || seq%streams != uint64(stream) {
		l.invalid.Add(1)
		return
	}
	k := seq / streams
	bit := uint64(1) << (k % 64)
	if r.seen[stream][k/64]&bit != 0 {
		l.dup.Add(1)
		return
	}
	r.seen[stream][k/64] |= bit
	if l.unique.Load() > 0 && seq < l.max {
		l.reorder.Add(1)
	} else {
		l.max = seq
	}
	l.unique.Add(1)
	l.bytes.Add(uint64(len(p)))
}

type counts struct {
	Sent, SendErrors                       uint64
	Unique, Bytes, Dup, Reordered, Invalid uint64
	SendDone                               bool
	SendMillis                             float64
}

func (r *receiver) fill(c *counts) {
	if r == nil {
		return
	}
	for i := range r.lanes {
		l := &r.lanes[i]
		c.Unique += l.unique.Load()
		c.Bytes += l.bytes.Load()
		c.Dup += l.dup.Load()
		c.Reordered += l.reorder.Load()
		c.Invalid += l.invalid.Load()
	}
}

// ---- synthetic tunnel device traffic: generated inside Read, counted inside Write ----

type synth struct {
	src, dst string
	mu       sync.Mutex
	next     *genRun
	wake     chan struct{}
	stop     chan struct{}
	once     sync.Once
	cur      *genRun // owned by the single reader goroutine
	last     atomic.Pointer[genRun]
	recv     atomic.Pointer[receiver]
	rxAll    atomic.Uint64
}

type genRun struct {
	spec    runSpec
	tmpl    []byte
	start   time.Time
	n       uint64
	sent    atomic.Uint64
	done    atomic.Bool
	elapsed atomic.Int64
}

// newSynth builds the device that owns src; it sends to the other tunnel address.
func newSynth(src string) *synth {
	dst := hostIP
	if src == hostIP {
		dst = peerIP
	}
	return &synth{src: src, dst: dst, wake: make(chan struct{}, 1), stop: make(chan struct{})}
}

func (s *synth) close() { s.once.Do(func() { close(s.stop) }) }

func (s *synth) begin(spec runSpec) {
	g := &genRun{spec: spec, tmpl: template(spec, s.src, s.dst)}
	s.last.Store(g)
	s.mu.Lock()
	s.next = g
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// template builds one valid IPv4/UDP packet. Only port, sequence and nothing else
// change per packet; UDP checksum 0 is valid for IPv4.
func template(spec runSpec, from, to string) []byte {
	p := make([]byte, ipUDP+spec.Payload)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[6], p[8], p[9] = 0x40, 64, 17
	src, dst := netip.MustParseAddr(from).As4(), netip.MustParseAddr(to).As4()
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(p[20:22], srcPort)
	binary.BigEndian.PutUint16(p[24:26], uint16(spec.Payload+8))
	putPayload(p[ipUDP:], spec.ID, 0)
	return p
}

func (s *synth) read(b []byte) (int, error) {
	for {
		g := s.cur
		if g == nil {
			select {
			case <-s.stop:
				return 0, os.ErrClosed
			case <-s.wake:
			}
			s.mu.Lock()
			s.cur, s.next = s.next, nil
			s.mu.Unlock()
			if s.cur != nil {
				s.cur.start = time.Now()
			}
			continue
		}
		if time.Since(g.start) >= time.Duration(g.spec.Millis)*time.Millisecond || g.n >= maxSeq {
			g.elapsed.Store(int64(time.Since(g.start)))
			g.done.Store(true)
			s.cur = nil
			continue
		}
		if g.spec.RateMbps > 0 {
			if d := due(g.start, g.n, g.spec.Payload, float64(g.spec.RateMbps)); d > sleepSlack {
				time.Sleep(d)
				continue
			}
		}
		if len(b) < len(g.tmpl) {
			return 0, fmt.Errorf("short device buffer")
		}
		n := copy(b, g.tmpl)
		binary.BigEndian.PutUint16(b[22:24], uint16(basePort+g.n%streams))
		binary.BigEndian.PutUint64(b[ipUDP+8:ipUDP+16], g.n)
		g.n++
		g.sent.Store(g.n)
		return n, nil
	}
}

func (s *synth) write(p []byte) (int, error) {
	s.rxAll.Add(1)
	if r := s.recv.Load(); r != nil && len(p) >= ipUDP+16 && p[0] == 0x45 && p[9] == 17 {
		if port := int(binary.BigEndian.Uint16(p[22:24])); port >= basePort && port < basePort+streams {
			r.accept(port-basePort, p[ipUDP:])
		}
	}
	return len(p), nil
}

func (s *synth) counts() counts {
	var c counts
	if g := s.last.Load(); g != nil {
		c.Sent, c.SendDone = g.sent.Load(), g.done.Load()
		c.SendMillis = float64(g.elapsed.Load()) / 1e6
	}
	s.recv.Load().fill(&c)
	return c
}

// ---- native Windows application: ordinary sockets on the Wintun address ----

type app struct {
	mu    sync.Mutex
	socks []*net.UDPConn
	recv  *receiver
	send  *appSend
}

type appSend struct {
	sent, errs atomic.Uint64
	done       atomic.Bool
	elapsed    atomic.Int64
}

func (a *app) listen(spec runSpec) error {
	a.closeSocks()
	r := newReceiver(spec.ID, spec.Payload)
	socks := make([]*net.UDPConn, 0, streams)
	for i := 0; i < streams; i++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(hostIP), Port: basePort + i})
		if err == nil {
			err = c.SetReadBuffer(4 << 20)
		}
		if c != nil {
			socks = append(socks, c)
		}
		if err != nil {
			for _, s := range socks {
				s.Close()
			}
			return err
		}
	}
	want := netip.AddrPortFrom(netip.MustParseAddr(peerIP), srcPort)
	for i, c := range socks {
		go func() {
			b := make([]byte, 2048)
			for {
				n, from, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return
				}
				if from == want {
					r.accept(i, b[:n])
				}
			}
		}()
	}
	a.mu.Lock()
	a.socks, a.recv = socks, r
	a.mu.Unlock()
	return nil
}

func (a *app) closeSocks() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.socks {
		s.Close()
	}
	a.socks = nil
}

func (a *app) begin(spec runSpec) error {
	conns := make([]*net.UDPConn, 0, streams)
	for i := 0; i < streams; i++ {
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(hostIP)}, &net.UDPAddr{IP: net.ParseIP(peerIP), Port: basePort + i})
		if err != nil {
			for _, c := range conns {
				c.Close()
			}
			return err
		}
		conns = append(conns, c)
	}
	s := &appSend{}
	// One goroutine for all four flows. Wintun 0.14.1 corrupts its ring when several
	// threads send while it is full (fixed upstream in dd050927, unreleased), which
	// makes Nebula 1.12.0 exit: https://github.com/slackhq/nebula/issues/2072
	go func() {
		defer func() {
			for _, c := range conns {
				c.Close()
			}
		}()
		b := make([]byte, spec.Payload)
		start := time.Now()
		var n uint64
		for time.Since(start) < time.Duration(spec.Millis)*time.Millisecond && n < maxSeq {
			if spec.RateMbps > 0 {
				if d := due(start, n, spec.Payload, float64(spec.RateMbps)); d > sleepSlack {
					time.Sleep(d)
					continue
				}
			}
			putPayload(b, spec.ID, n)
			if _, err := conns[n%streams].Write(b); err != nil {
				s.errs.Add(1)
			}
			n++
			s.sent.Store(n)
		}
		s.elapsed.Store(int64(time.Since(start)))
		s.done.Store(true)
	}()
	a.mu.Lock()
	a.send = s
	a.mu.Unlock()
	return nil
}

func (a *app) counts() counts {
	a.mu.Lock()
	r, s := a.recv, a.send
	a.mu.Unlock()
	var c counts
	if s != nil {
		c.Sent, c.SendErrors, c.SendDone = s.sent.Load(), s.errs.Load(), s.done.Load()
		c.SendMillis = float64(s.elapsed.Load()) / 1e6
	}
	r.fill(&c)
	return c
}
