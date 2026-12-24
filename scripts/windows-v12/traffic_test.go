package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// Every generated packet must be a valid IPv4 packet the receiver accepts exactly once.
func TestSynthRoundTrip(t *testing.T) {
	for _, payload := range []int{minPayload, 256, maxPayload} {
		s := newSynth(peerIP)
		spec := runSpec{ID: 7, Payload: payload, Millis: 100}
		s.recv.Store(newReceiver(spec.ID, payload))
		s.begin(spec)
		b := make([]byte, 2048)
		for i := 0; i < 1000; i++ {
			n, err := s.read(b)
			if err != nil || n != ipUDP+payload {
				t.Fatal(n, err)
			}
			var sum uint32
			for j := 0; j < 20; j += 2 {
				sum += uint32(binary.BigEndian.Uint16(b[j:]))
			}
			if sum = sum&65535 + sum>>16; sum != 65535 {
				t.Fatalf("header checksum %x", sum)
			}
			s.write(b[:n])
			if i == 0 {
				s.write(b[:n]) // duplicate
			}
		}
		c := s.counts()
		if c.Sent != 1000 || c.Unique != 1000 || c.Dup != 1 || c.Invalid != 0 || c.Reordered != 0 || c.Bytes != uint64(1000*payload) {
			t.Fatalf("%+v", c)
		}
	}
}

func TestSynthAddresses(t *testing.T) {
	for _, own := range []string{hostIP, peerIP} {
		s := newSynth(own)
		p := template(runSpec{ID: 1, Payload: 100}, s.src, s.dst)
		src, dst := netip.AddrFrom4([4]byte(p[12:16])).String(), netip.AddrFrom4([4]byte(p[16:20])).String()
		if src != own || dst == own || (dst != hostIP && dst != peerIP) {
			t.Fatalf("%s sends %s to %s", own, src, dst)
		}
	}
}

func TestReceiverRejects(t *testing.T) {
	r := newReceiver(3, 100)
	p := make([]byte, 100)
	put := func(id uint32, seq uint64) []byte { putPayload(p, id, seq); return p }
	r.accept(0, put(4, 0))      // other run
	r.accept(1, put(3, 0))      // wrong stream
	r.accept(0, put(3, maxSeq)) // out of range
	r.accept(0, put(3, 0)[:99]) // short
	r.accept(0, put(3, 8))
	r.accept(0, put(3, 4)) // late
	var c counts
	r.fill(&c)
	if c.Invalid != 4 || c.Unique != 2 || c.Reordered != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestPacing(t *testing.T) {
	s := newSynth(peerIP)
	s.begin(runSpec{ID: 1, Payload: 1000, RateMbps: 80, Millis: 300})
	b := make([]byte, 2048)
	start := time.Now()
	for time.Since(start) < 200*time.Millisecond {
		if _, err := s.read(b); err != nil {
			t.Fatal(err)
		}
	}
	// 80 Mbps of 1000-byte payloads is 10 packets per millisecond.
	if n := s.counts().Sent; n < 1900 || n > 2300 {
		t.Fatalf("sent %d, want about 2000", n)
	}
}
