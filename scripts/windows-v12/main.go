// Command lab measures an unmodified Nebula release on one Windows machine.
//
//	lab engine -config c.yml -tun null|wintun -http addr   Nebula with a synthetic or a real device
//	lab app -http addr                                     ordinary UDP sockets on the Wintun address
//	lab bench ...                                          starts the other roles and records trials
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/pprof"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
)

func main() {
	if len(os.Args) < 2 {
		fatal(fmt.Errorf("role required: engine, app or bench"))
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	switch os.Args[1] {
	case "engine":
		cfg := fs.String("config", "", "nebula config")
		tun := fs.String("tun", "", "null or wintun")
		addr := fs.String("http", "", "control address")
		fs.Parse(os.Args[2:])
		fatal(engine(*cfg, *tun, *addr))
	case "app":
		addr := fs.String("http", "", "control address")
		fs.Parse(os.Args[2:])
		fatal(runApp(*addr))
	case "bench":
		fatal(bench(fs, os.Args[2:]))
	default:
		fatal(fmt.Errorf("unknown role %q", os.Args[1]))
	}
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab:", err)
		os.Exit(1)
	}
}

// ---- roles ----

type synthDevice struct {
	*synth
	networks []netip.Prefix
}

func (d *synthDevice) Read(b []byte) (int, error)            { return d.read(b) }
func (d *synthDevice) Write(b []byte) (int, error)           { return d.write(b) }
func (d *synthDevice) Close() error                          { d.close(); return nil }
func (d *synthDevice) Activate() error                       { return nil }
func (d *synthDevice) Name() string                          { return "fortester-synthetic" }
func (d *synthDevice) Networks() []netip.Prefix              { return d.networks }
func (d *synthDevice) RoutesFor(netip.Addr) routing.Gateways { return nil }

// Queues matches the Windows device: one queue, one packet per Read.
func (d *synthDevice) Queues(int) ([]tio.Queue, error) {
	return []tio.Queue{tio.NewSingleQueueNoClose(d, 65535)}, nil
}

func engine(path, tun, addr string) error {
	l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	c := config.NewC(l)
	if err := c.Load(path); err != nil {
		return err
	}
	var dev *synthDevice
	var factory overlay.DeviceFactory
	switch tun {
	case "wintun": // nil selects Nebula's own Windows device
	case "null":
		factory = func(_ *config.C, _ *slog.Logger, n []netip.Prefix, _ int) (overlay.Device, error) {
			dev = &synthDevice{synth: newSynth(n[0].Addr().String()), networks: n}
			return dev, nil
		}
	default:
		return fmt.Errorf("unknown tun %q", tun)
	}
	ctrl, err := nebula.Main(c, false, "v1.12.0", l, factory)
	if err != nil {
		return err
	}
	if err = ctrl.Start(); err != nil {
		return err
	}
	mux := http.NewServeMux()
	if dev != nil {
		handle(mux, "/begin", func(r runSpec) (any, error) {
			if err := r.check(); err != nil {
				return nil, err
			}
			dev.begin(r)
			return nil, nil
		})
		handle(mux, "/listen", func(r runSpec) (any, error) {
			if err := r.check(); err != nil {
				return nil, err
			}
			dev.recv.Store(newReceiver(r.ID, r.Payload))
			return nil, nil
		})
		handle(mux, "/counts", func(struct{}) (any, error) { return dev.counts(), nil })
	}
	profile(mux)
	go func() { fatal(serve(addr, mux)) }()
	return ctrl.Wait()
}

func runApp(addr string) error {
	a := &app{}
	mux := http.NewServeMux()
	handle(mux, "/begin", func(r runSpec) (any, error) {
		if err := r.check(); err != nil {
			return nil, err
		}
		return nil, a.begin(r)
	})
	handle(mux, "/listen", func(r runSpec) (any, error) {
		if err := r.check(); err != nil {
			return nil, err
		}
		return nil, a.listen(r)
	})
	handle(mux, "/counts", func(struct{}) (any, error) { return a.counts(), nil })
	profile(mux)
	return serve(addr, mux)
}

func profile(mux *http.ServeMux) {
	var out *os.File
	handle(mux, "/profile/start", func(path string) (any, error) {
		f, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		out = f
		return nil, pprof.StartCPUProfile(f)
	})
	handle(mux, "/profile/stop", func(struct{}) (any, error) {
		pprof.StopCPUProfile()
		return nil, out.Close()
	})
}

// ---- control plane, loopback only ----

func serve(addr string, mux *http.ServeMux) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("control address must be on 127.0.0.1")
	}
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "null") })
	return http.ListenAndServe(addr, mux)
}

func handle[T any](mux *http.ServeMux, path string, f func(T) (any, error)) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		var in T
		err := json.NewDecoder(r.Body).Decode(&in)
		var out any
		if err == nil {
			out, err = f(in)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(out)
	})
}

var client = &http.Client{Timeout: 10 * time.Second}

func call(addr, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	resp, err := client.Post("http://"+addr+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, bytes.TrimSpace(body))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}
