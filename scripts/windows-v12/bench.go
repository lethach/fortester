package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	peerCtl = "127.0.0.1:42510"
	dutCtl  = "127.0.0.1:42511"
	appCtl  = "127.0.0.1:42512"
	fwRule  = "FortesterV12"
)

// Arms. The peer is always the same rebuilt engine with a synthetic device.
//
//	release  official nebula.exe with Wintun
//	built    the same source and Wintun, rebuilt with this workflow's Go
//	null     as built, but a synthetic device replaces Wintun, the Windows inner stack and the app
var allArms = []string{"release", "built", "null"}

type caseSpec struct {
	Dir      string // down: peer sends, DUT receives. up: DUT sends, peer receives.
	RateMbps int
	Payload  int
}

func (c caseSpec) name() string {
	rate := "max"
	if c.RateMbps > 0 {
		rate = fmt.Sprint(c.RateMbps)
	}
	return fmt.Sprintf("%s-%s-%d", c.Dir, rate, c.Payload)
}

var allCases = []caseSpec{
	{"down", 0, 1332}, {"down", 1000, 1332}, {"down", 0, 256},
	{"up", 0, 1332}, {"up", 500, 1332}, {"up", 0, 256},
}

type options struct {
	releaseDir, out string
	blocks          int
	seed            int64
	warm, window    time.Duration
	smoke           bool
}

type lab struct {
	options
	self, tmp string
	id        uint32
	rows      *os.File
}

type cpuTimes struct{ User, Kernel float64 } // seconds

type row struct {
	Kind        string              `json:"kind"` // trial, profile or crash
	Block       int                 `json:"block"`
	Order       int                 `json:"order"`
	Arm         string              `json:"arm"`
	Case        string              `json:"case"`
	TargetMbps  int                 `json:"target_mbps"`
	Payload     int                 `json:"payload"`
	WindowSec   float64             `json:"window_s"`
	SentMbps    float64             `json:"sent_mbps"`
	RecvMbps    float64             `json:"recv_mbps"`
	RecvPPS     float64             `json:"recv_pps"`
	Sent        uint64              `json:"sent_total"`
	Unique      uint64              `json:"unique_total"`
	LossPct     float64             `json:"loss_pct"`
	SendErrors  uint64              `json:"send_errors"`
	Dup         uint64              `json:"duplicates"`
	Reordered   uint64              `json:"reordered"`
	Invalid     uint64              `json:"invalid"`
	SystemCores float64             `json:"system_cores"`
	Cores       map[string]cpuTimes `json:"cores"` // average busy cores per process
	UsPerPacket map[string]float64  `json:"cpu_us_per_packet"`
}

func bench(fs *flag.FlagSet, args []string) error {
	var o options
	fs.StringVar(&o.releaseDir, "release", "", "directory with nebula.exe, nebula-cert.exe and dist/")
	fs.StringVar(&o.out, "out", "results", "output directory")
	fs.IntVar(&o.blocks, "blocks", 3, "blocks; every arm runs once per block")
	fs.Int64Var(&o.seed, "seed", 1, "order seed")
	fs.DurationVar(&o.warm, "warm", 2*time.Second, "unmeasured sending time")
	fs.DurationVar(&o.window, "window", 8*time.Second, "measured sending time")
	fs.BoolVar(&o.smoke, "smoke", false, "short run of every arm and case")
	fs.Parse(args)
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return fmt.Errorf("this creates a network adapter and a firewall rule: disposable CI machines only")
	}
	if o.smoke {
		o.blocks, o.warm, o.window = 1, 500*time.Millisecond, time.Second
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	l := &lab{options: o, self: self}
	if l.releaseDir, err = filepath.Abs(o.releaseDir); err != nil {
		return err
	}
	if l.out, err = filepath.Abs(o.out); err != nil {
		return err
	}
	if err = os.MkdirAll(l.out, 0o755); err != nil {
		return err
	}
	// Keys live outside the result directory and never reach the artifact.
	if l.tmp, err = os.MkdirTemp("", "fortester"); err != nil {
		return err
	}
	defer os.RemoveAll(l.tmp)
	if l.rows, err = os.Create(filepath.Join(l.out, "rows.jsonl")); err != nil {
		return err
	}
	defer l.rows.Close()
	if err = l.configs(); err != nil {
		return err
	}
	if err = l.host(); err != nil {
		return err
	}
	defer powershell("Remove-NetFirewallRule -Name " + fwRule + " -ErrorAction SilentlyContinue")
	if err = powershell(fmt.Sprintf("New-NetFirewallRule -Name %s -DisplayName %s -Direction Inbound -Action Allow -Protocol UDP -LocalAddress %s -RemoteAddress %s -LocalPort '%d-%d' -Program '%s' | Out-Null",
		fwRule, fwRule, hostIP, peerIP, basePort, basePort+streams-1, l.self)); err != nil {
		return err
	}

	rng := rand.New(rand.NewSource(l.seed))
	order := 0
	for b := 1; b <= l.blocks; b++ {
		for _, a := range rng.Perm(len(allArms)) {
			if err = l.runCases(allArms[a], b, &order, rng.Perm(len(allCases)), false); err != nil {
				return err
			}
		}
	}
	// Profiling perturbs the engine, so it never shares a trial with the numbers above.
	for _, arm := range []string{"built", "null"} {
		if err = l.runCases(arm, 0, &order, rng.Perm(len(allCases)), true); err != nil {
			return err
		}
	}
	return nil
}

var errExited = errors.New("process exited")

// runCases runs the cases in one session. An engine that dies is a result: it is
// recorded, and the remaining cases continue in a fresh session.
func (l *lab) runCases(arm string, block int, order *int, cases []int, prof bool) error {
	for len(cases) > 0 {
		err := l.withArm(arm, func(s *session) error {
			for len(cases) > 0 {
				c := allCases[cases[0]]
				cases = cases[1:]
				*order++
				if err := l.trial(s, block, *order, c, prof); err != nil {
					if errors.Is(err, errExited) {
						if err := l.record(row{Kind: "crash", Block: block, Order: *order, Arm: arm, Case: c.name(), TargetMbps: c.RateMbps, Payload: c.Payload}); err != nil {
							return err
						}
					}
					return fmt.Errorf("%s %s: %w", arm, c.name(), err)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, errExited) {
			return err
		}
	}
	return nil
}

func (l *lab) record(r row) error {
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	fmt.Printf("V12_ROW %s\n", line)
	_, err = l.rows.Write(append(line, '\n'))
	return err
}

func (l *lab) configs() error {
	cert := filepath.Join(l.releaseDir, "nebula-cert.exe")
	in := func(n string) string { return filepath.Join(l.tmp, n) }
	if out, err := exec.Command(cert, "ca", "-name", "ephemeral lab", "-out-crt", in("ca.crt"), "-out-key", in("ca.key")).CombinedOutput(); err != nil {
		return fmt.Errorf("ca: %w: %s", err, out)
	}
	for i, ip := range []string{hostIP, peerIP} {
		n := i + 1
		if out, err := exec.Command(cert, "sign", "-name", fmt.Sprintf("n%d", n), "-ca-crt", in("ca.crt"), "-ca-key", in("ca.key"),
			"-out-crt", in(fmt.Sprintf("n%d.crt", n)), "-out-key", in(fmt.Sprintf("n%d.key", n)), "-networks", ip+"/24").CombinedOutput(); err != nil {
			return fmt.Errorf("sign: %w: %s", err, out)
		}
		other, hosts := peerIP, `["`+peerIP+`"]`
		if n == 2 {
			other, hosts = hostIP, "[]"
		}
		// Same settings as v0.11, so WDF stays in charge.
		cfg := fmt.Sprintf(`pki: {ca: '%[1]s/ca.crt', cert: '%[1]s/n%[2]d.crt', key: '%[1]s/n%[2]d.key'}
cipher: aes
routines: 1
static_host_map: {'%[3]s': ['127.0.0.1:%[4]d']}
lighthouse: {am_lighthouse: %[5]t, hosts: %[6]s}
listen: {host: 127.0.0.1, port: %[7]d, windows_bypass_wdf: false}
tun: {dev: FortesterNebula, mtu: 1360, windows_bypass_wdf: false}
relay: {am_relay: false, use_relays: false}
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound: [{port: any, proto: any, host: any}]
logging: {level: info, format: text}
`, filepath.ToSlash(l.tmp), n, other, 42420+3-n, n == 2, hosts, 42420+n)
		if err := os.WriteFile(in(fmt.Sprintf("n%d.yml", n)), []byte(cfg), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (l *lab) host() error {
	h := map[string]any{"logical_cpus": runtime.NumCPU(), "go": runtime.Version(), "seed": l.seed, "blocks": l.blocks,
		"warm_s": l.warm.Seconds(), "window_s": l.window.Seconds(), "run_id": os.Getenv("GITHUB_RUN_ID"), "commit": os.Getenv("GITHUB_SHA")}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		h["cpu"], _, _ = k.GetStringValue("ProcessorNameString")
		k.Close()
	}
	v := windows.RtlGetVersion()
	h["os_build"] = v.BuildNumber
	b, err := json.MarshalIndent(h, "", " ")
	if err != nil {
		return err
	}
	line, _ := json.Marshal(h)
	fmt.Printf("V12_HOST %s\n", line)
	return os.WriteFile(filepath.Join(l.out, "host.json"), b, 0o644)
}

func powershell(cmd string) error {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+cmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("powershell: %w: %s", err, out)
	}
	return nil
}

// ---- one arm: its processes ----

type proc struct {
	cmd    *exec.Cmd
	handle windows.Handle
	log    string
}

type session struct {
	arm     string
	hostCtl string // whichever process terminates inner traffic on the DUT side
	procs   map[string]*proc
}

func (l *lab) start(s *session, name, exe string, args ...string) error {
	log := filepath.Join(l.tmp, fmt.Sprintf("%s-%s-%d.log", s.arm, name, time.Now().UnixNano()))
	f, err := os.Create(log)
	if err != nil {
		return err
	}
	defer f.Close()
	c := exec.Command(exe, args...)
	c.Dir, c.Stdout, c.Stderr = filepath.Dir(exe), f, f
	if err = c.Start(); err != nil {
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(c.Process.Pid))
	if err != nil {
		c.Process.Kill()
		return err
	}
	s.procs[name] = &proc{cmd: c, handle: h, log: log}
	return nil
}

func (s *session) stop() {
	for _, p := range s.procs {
		p.cmd.Process.Kill()
		p.cmd.Wait()
		windows.CloseHandle(p.handle)
	}
}

func (s *session) logs() string {
	var b strings.Builder
	for n, p := range s.procs {
		t, _ := os.ReadFile(p.log)
		fmt.Fprintf(&b, "--- %s\n%s\n", n, t)
	}
	return b.String()
}

func (l *lab) withArm(arm string, f func(*session) error) (err error) {
	s := &session{arm: arm, hostCtl: appCtl, procs: map[string]*proc{}}
	defer func() {
		if err != nil {
			fmt.Println(s.logs())
		}
		s.stop()
		time.Sleep(2 * time.Second) // let Windows remove the adapter
	}()
	cfg := func(n int) string { return filepath.Join(l.tmp, fmt.Sprintf("n%d.yml", n)) }
	if err = l.start(s, "peer", l.self, "engine", "-config", cfg(2), "-tun", "null", "-http", peerCtl); err != nil {
		return err
	}
	ctls := []string{peerCtl}
	switch arm {
	case "release":
		err = l.start(s, "dut", filepath.Join(l.releaseDir, "nebula.exe"), "-config", cfg(1))
	case "built":
		// Nebula finds wintun.dll next to its own executable.
		err = l.start(s, "dut", filepath.Join(l.releaseDir, "lab.exe"), "engine", "-config", cfg(1), "-tun", "wintun", "-http", dutCtl)
		ctls = append(ctls, dutCtl)
	case "null":
		s.hostCtl = dutCtl
		err = l.start(s, "dut", l.self, "engine", "-config", cfg(1), "-tun", "null", "-http", dutCtl)
		ctls = append(ctls, dutCtl)
	}
	if err != nil {
		return err
	}
	if arm != "null" {
		if err = l.start(s, "app", l.self, "app", "-http", appCtl); err != nil {
			return err
		}
		ctls = append(ctls, appCtl)
		if err = until(40*time.Second, "tunnel address", func() bool {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(hostIP)})
			if err == nil {
				c.Close()
			}
			return err == nil
		}); err != nil {
			return err
		}
	}
	for _, a := range ctls {
		if err = until(20*time.Second, a, func() bool { return call(a, "/ready", nil, nil) == nil }); err != nil {
			return err
		}
	}
	// Both directions must carry traffic before anything is timed.
	for _, dir := range []string{"down", "up"} {
		if err = until(40*time.Second, dir+" path", func() bool {
			l.id++
			spec := runSpec{ID: l.id, Payload: maxPayload, RateMbps: 10, Millis: 300}
			from, to := s.ends(dir)
			if call(to, "/listen", spec, nil) != nil || call(from, "/begin", spec, nil) != nil {
				return false
			}
			time.Sleep(600 * time.Millisecond)
			var c counts
			return call(to, "/counts", struct{}{}, &c) == nil && c.Unique > 0
		}); err != nil {
			return err
		}
	}
	if strings.Contains(s.logs(), "Falling back to standard udp sockets") {
		return fmt.Errorf("RIO unavailable")
	}
	return f(s)
}

func (s *session) ends(dir string) (from, to string) {
	if dir == "down" {
		return peerCtl, s.hostCtl
	}
	return s.hostCtl, peerCtl
}

func until(d time.Duration, what string, ok func() bool) error {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if ok() {
			return nil
		}
	}
	return fmt.Errorf("timed out waiting for %s", what)
}

// ---- one trial ----

type snapshot struct {
	at       time.Time
	from, to counts
	cpu      map[string]cpuTimes
	busy     float64 // system-wide busy seconds, all cores
}

func seconds(f windows.Filetime) float64 {
	return float64(uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)) / 1e7
}

var getSystemTimes = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimes")

func (s *session) snap(from, to string) (snapshot, error) {
	v := snapshot{cpu: map[string]cpuTimes{}}
	if err := call(from, "/counts", struct{}{}, &v.from); err != nil {
		return v, err
	}
	v.at = time.Now()
	if err := call(to, "/counts", struct{}{}, &v.to); err != nil {
		return v, err
	}
	for n, p := range s.procs {
		var c, e, k, u windows.Filetime
		if err := windows.GetProcessTimes(p.handle, &c, &e, &k, &u); err != nil {
			return v, fmt.Errorf("%s: %w", n, err)
		}
		if e != (windows.Filetime{}) {
			return v, fmt.Errorf("%s: %w", n, errExited)
		}
		v.cpu[n] = cpuTimes{seconds(u), seconds(k)}
	}
	var idle, kernel, user windows.Filetime // kernel includes idle
	if ok, _, err := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); ok == 0 {
		return v, err
	}
	v.busy = seconds(kernel) + seconds(user) - seconds(idle)
	return v, nil
}

func (l *lab) trial(s *session, block, order int, c caseSpec, prof bool) error {
	l.id++
	spec := runSpec{ID: l.id, Payload: c.Payload, RateMbps: c.RateMbps, Millis: int((l.warm + l.window + 500*time.Millisecond).Milliseconds())}
	from, to := s.ends(c.Dir)
	if err := call(to, "/listen", spec, nil); err != nil {
		return err
	}
	if err := call(from, "/begin", spec, nil); err != nil {
		return err
	}
	time.Sleep(l.warm)
	profiled := map[string]string{"peer": peerCtl, "dut": dutCtl}
	if prof {
		for n, a := range profiled {
			if err := call(a, "/profile/start", filepath.Join(l.out, fmt.Sprintf("%s-%s-%s.pprof", s.arm, c.name(), n)), nil); err != nil {
				return err
			}
		}
	}
	a, err := s.snap(from, to)
	if err != nil {
		return err
	}
	time.Sleep(l.window)
	b, err := s.snap(from, to)
	if err != nil {
		return err
	}
	if prof {
		for _, a := range profiled {
			if err := call(a, "/profile/stop", struct{}{}, nil); err != nil {
				return err
			}
		}
	}
	if b.from.SendDone {
		return fmt.Errorf("sender stopped inside the measured window")
	}
	var end counts
	if err := until(10*time.Second, "sender", func() bool { return call(from, "/counts", struct{}{}, &end) == nil && end.SendDone }); err != nil {
		return err
	}
	time.Sleep(700 * time.Millisecond) // drain; affects loss only, not rates or CPU
	var got counts
	if err := call(to, "/counts", struct{}{}, &got); err != nil {
		return err
	}
	if got.Unique == 0 || got.Unique > end.Sent {
		return fmt.Errorf("implausible counts sent=%d unique=%d", end.Sent, got.Unique)
	}

	dt := b.at.Sub(a.at).Seconds()
	pkts := float64(b.to.Unique - a.to.Unique)
	r := row{Kind: "trial", Block: block, Order: order, Arm: s.arm, Case: c.name(), TargetMbps: c.RateMbps, Payload: c.Payload, WindowSec: dt,
		SentMbps: float64(b.from.Sent-a.from.Sent) * float64(c.Payload) * 8 / dt / 1e6,
		RecvMbps: float64(b.to.Bytes-a.to.Bytes) * 8 / dt / 1e6, RecvPPS: pkts / dt,
		Sent: end.Sent, Unique: got.Unique, LossPct: 100 * float64(end.Sent-got.Unique) / float64(end.Sent),
		SendErrors: end.SendErrors, Dup: got.Dup, Reordered: got.Reordered, Invalid: got.Invalid,
		SystemCores: (b.busy - a.busy) / dt, Cores: map[string]cpuTimes{}, UsPerPacket: map[string]float64{}}
	if prof {
		r.Kind = "profile"
	}
	for n, t := range b.cpu {
		u, k := t.User-a.cpu[n].User, t.Kernel-a.cpu[n].Kernel
		r.Cores[n] = cpuTimes{u / dt, k / dt}
		if pkts > 0 {
			r.UsPerPacket[n] = (u + k) * 1e6 / pkts
		}
	}
	if pkts > 0 {
		r.UsPerPacket["system"] = (b.busy - a.busy) * 1e6 / pkts
	}
	return l.record(r)
}
