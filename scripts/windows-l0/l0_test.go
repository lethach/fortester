package main

import (
	"testing"
	"time"
)

// Every arm must deliver intact datagrams of the right size over loopback.
func TestArmsDeliver(t *testing.T) {
	c := &tally{}
	if err := listenLoopback(c); err != nil {
		t.Fatal(err)
	}
	to := mapped([4]byte{127, 0, 0, 1}, loopPort)
	run := uint32(0)
	for _, a := range allArms {
		for _, size := range sizes {
			run++
			c.reset(run, size)
			s, err := newSender(a, run, size, to)
			if err != nil {
				t.Fatal(a.Name, err)
			}
			const n = 3200 // more than one full ring
			for seq := 0; seq < n; seq += a.Batch {
				if err := s.send(uint64(seq)); err != nil {
					t.Fatal(a.Name, size, err)
				}
			}
			s.close()
			for end := time.Now().Add(2 * time.Second); c.got.Load() < n && time.Now().Before(end); {
				time.Sleep(5 * time.Millisecond)
			}
			if c.got.Load() != n || c.bad.Load() != 0 || c.late.Load() != 0 {
				t.Errorf("%s %d: got %d of %d, invalid %d, out of order %d", a.Name, size, c.got.Load(), n, c.bad.Load(), c.late.Load())
			}
		}
	}
}

func TestUDPPayload(t *testing.T) {
	p := make([]byte, 28+20)
	p[0], p[9] = 0x45, 17
	p[22], p[23] = tunPort>>8, tunPort&0xff
	p[25] = 28
	if got := udpPayload(p); len(got) != 20 {
		t.Fatalf("payload length %d", len(got))
	}
	p[6] = 0x20 // more fragments
	if udpPayload(p) != nil {
		t.Fatal("fragment accepted")
	}
}
