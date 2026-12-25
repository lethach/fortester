package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const tick = 100 // USER_HZ, fixed at 100 on every architecture Go supports

func processTimes(pid int) (t cpuTimes, err error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return t, err
	}
	// The name may hold spaces; fields are counted after its closing parenthesis.
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 13 {
		return t, fmt.Errorf("short stat")
	}
	u, err := strconv.ParseFloat(f[11], 64)
	if err != nil {
		return t, err
	}
	k, err := strconv.ParseFloat(f[12], 64)
	return cpuTimes{u / tick, k / tick}, err
}

func systemBusy() (float64, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return 0, fmt.Errorf("unexpected /proc/stat")
	}
	var busy float64
	for _, i := range []int{1, 2, 3, 6, 7} { // user nice system irq softirq
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return 0, err
		}
		busy += v / tick
	}
	return busy, nil
}

func cpuName() string {
	b, _ := os.ReadFile("/proc/cpuinfo")
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
