package main

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// processTimes asks ps, which reports hundredths of a second.
func processTimes(pid int) (t cpuTimes, err error) {
	out, err := exec.Command("ps", "-o", "utime=,time=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return t, err
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return t, fmt.Errorf("unexpected ps output %q", out)
	}
	u, err := clock(f[0])
	if err != nil {
		return t, err
	}
	all, err := clock(f[1])
	return cpuTimes{u, all - u}, err
}

func clock(s string) (float64, error) {
	var total float64
	for _, p := range strings.Split(s, ":") {
		v, err := strconv.ParseFloat(p, 64)
		if err != nil {
			return 0, err
		}
		total = total*60 + v
	}
	return total, nil
}

func systemBusy() (float64, error) { return 0, nil } // needs cgo, not measured

func cpuName() string {
	out, _ := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output()
	return strings.TrimSpace(string(out))
}
