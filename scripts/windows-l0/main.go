// Command l0 compares ways to send UDP on Windows, without any VPN code.
//
// One locked thread sends as fast as it can. The result is the CPU time that thread,
// and the whole machine, spend per packet.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// UDP payloads that Nebula emits for inner packets of 1360 and 284 bytes.
var sizes = []int{1392, 316}

type row struct {
	Block        int     `json:"block"`
	Order        int     `json:"order"`
	Arm          string  `json:"arm"`
	Path         string  `json:"path"`
	Size         int     `json:"size"`
	WindowSec    float64 `json:"window_s"`
	PPS          float64 `json:"sent_pps"`
	Mbps         float64 `json:"sent_mbps"`
	ThreadCores  float64 `json:"thread_cores"`
	ThreadUser   float64 `json:"thread_user_us"`   // per packet
	ThreadKernel float64 `json:"thread_kernel_us"` // per packet
	SystemUs     float64 `json:"system_us"`        // per packet, receiver included
	Sent         uint64  `json:"sent_total"`
	Got          uint64  `json:"received_total"`
	LossPct      float64 `json:"loss_pct"`
	Bad          uint64  `json:"invalid"`
	Late         uint64  `json:"out_of_order"`
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "l0:", err)
		os.Exit(1)
	}
}

func powershell(cmd string) error {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+cmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("powershell: %w: %s", err, out)
	}
	return nil
}

func main() {
	out := flag.String("out", "results", "output directory")
	blocks := flag.Int("blocks", 5, "blocks; every combination runs once per block")
	seed := flag.Int64("seed", 1, "order seed")
	warm := flag.Duration("warm", 500*time.Millisecond, "unmeasured sending time")
	window := flag.Duration("window", 4*time.Second, "measured sending time")
	tun := flag.Bool("tun", false, "also send to a Wintun adapter; disposable CI machines only")
	flag.Parse()
	if *tun && os.Getenv("GITHUB_ACTIONS") != "true" {
		fatal(fmt.Errorf("-tun creates a network adapter: disposable CI machines only"))
	}
	fatal(os.MkdirAll(*out, 0o755))
	fatal(host(*out, *seed))
	f, err := os.Create(filepath.Join(*out, "rows.jsonl"))
	fatal(err)
	defer f.Close()

	type path struct {
		name string
		to   windows.RawSockaddrInet6
		t    *tally
	}
	loop := &tally{}
	fatal(listenLoopback(loop))
	paths := []path{{"loopback", mapped([4]byte{127, 0, 0, 1}, loopPort), loop}}
	if *tun {
		t := &tally{}
		stop, err := openTunSink(t)
		fatal(err)
		defer stop()
		time.Sleep(5 * time.Second) // address detection
		paths = append(paths, path{"tunsink", mapped(sinkPeer, tunPort), t})
	}

	type combo struct {
		a    arm
		p    path
		size int
	}
	var all []combo
	for _, a := range allArms {
		for _, p := range paths {
			for _, s := range sizes {
				all = append(all, combo{a, p, s})
			}
		}
	}
	rng := rand.New(rand.NewSource(*seed))
	order := 0
	for b := 1; b <= *blocks; b++ {
		for _, i := range rng.Perm(len(all)) {
			c := all[i]
			order++
			r, err := trial(c.a, uint32(order), c.size, c.p.to, c.p.t, *warm, *window)
			if err != nil {
				fatal(fmt.Errorf("%s %s %d: %w", c.a.Name, c.p.name, c.size, err))
			}
			r.Block, r.Order, r.Path = b, order, c.p.name
			line, _ := json.Marshal(r)
			fmt.Printf("L0_ROW %s\n", line)
			_, err = f.Write(append(line, '\n'))
			fatal(err)
		}
	}
}

func host(dir string, seed int64) error {
	h := map[string]any{"logical_cpus": runtime.NumCPU(), "go": runtime.Version(), "seed": seed, "os_build": windows.RtlGetVersion().BuildNumber,
		"run_id": os.Getenv("GITHUB_RUN_ID"), "commit": os.Getenv("GITHUB_SHA")}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		h["cpu"], _, _ = k.GetStringValue("ProcessorNameString")
		k.Close()
	}
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	fmt.Printf("L0_HOST %s\n", b)
	return os.WriteFile(filepath.Join(dir, "host.json"), b, 0o644)
}

var (
	kernel32       = windows.NewLazySystemDLL("kernel32.dll")
	getThreadTimes = kernel32.NewProc("GetThreadTimes")
	getSystemTimes = kernel32.NewProc("GetSystemTimes")
)

type usage struct {
	at                   time.Time
	sent                 uint64
	user, kernel, system float64 // seconds
}

func seconds(f windows.Filetime) float64 {
	return float64(uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)) / 1e7
}

func measure(thread windows.Handle, sent *atomic.Uint64) (u usage, err error) {
	var c, e, k, us, idle, sk, su windows.Filetime
	u.sent, u.at = sent.Load(), time.Now()
	if ok, _, err := getThreadTimes.Call(uintptr(thread), uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&e)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&us))); ok == 0 {
		return u, err
	}
	if ok, _, err := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&sk)), uintptr(unsafe.Pointer(&su))); ok == 0 {
		return u, err
	}
	u.user, u.kernel = seconds(us), seconds(k)
	u.system = seconds(sk) + seconds(su) - seconds(idle) // kernel time includes idle time
	return u, nil
}

func trial(a arm, run uint32, size int, to windows.RawSockaddrInet6, t *tally, warm, window time.Duration) (row, error) {
	t.reset(run, size)
	var sent atomic.Uint64
	var stop atomic.Bool
	ready, done := make(chan windows.Handle, 1), make(chan error, 1)
	go func() {
		// Never unlocked: the thread ends with the goroutine.
		runtime.LockOSThread()
		s, err := newSender(a, run, size, to)
		if err != nil {
			done <- err
			return
		}
		defer s.close()
		h, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, windows.GetCurrentThreadId())
		if err != nil {
			done <- err
			return
		}
		ready <- h
		var seq uint64
		for !stop.Load() {
			if err = s.send(seq); err != nil {
				break
			}
			seq += uint64(a.Batch)
			sent.Store(seq)
		}
		done <- err
	}()
	var h windows.Handle
	select {
	case h = <-ready:
	case err := <-done:
		return row{}, err
	}
	defer windows.CloseHandle(h)
	time.Sleep(warm)
	x, err := measure(h, &sent)
	if err != nil {
		return row{}, err
	}
	time.Sleep(window)
	y, err := measure(h, &sent)
	stop.Store(true)
	if e := <-done; e != nil {
		return row{}, e
	}
	if err != nil {
		return row{}, err
	}
	time.Sleep(300 * time.Millisecond) // drain
	total, got := sent.Load(), t.got.Load()
	if got == 0 || got > total {
		return row{}, fmt.Errorf("implausible counts: sent %d, received %d, invalid %d", total, got, t.bad.Load())
	}
	dt, n := y.at.Sub(x.at).Seconds(), float64(y.sent-x.sent)
	return row{Arm: a.Name, Size: size, WindowSec: dt, PPS: n / dt, Mbps: n * float64(size) * 8 / dt / 1e6,
		ThreadCores: (y.user + y.kernel - x.user - x.kernel) / dt,
		ThreadUser:  (y.user - x.user) * 1e6 / n, ThreadKernel: (y.kernel - x.kernel) * 1e6 / n,
		SystemUs: (y.system - x.system) * 1e6 / n,
		Sent:     total, Got: got, LossPct: 100 * float64(total-got) / float64(total), Bad: t.bad.Load(), Late: t.late.Load()}, nil
}
