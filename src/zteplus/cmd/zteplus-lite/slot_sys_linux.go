//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func slotSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
}

func slotKillGroup(pid int, sig syscall.Signal) {
	if pid > 0 {
		_ = syscall.Kill(-pid, sig)
	}
}

// /proc/PID/stat fields 5 (pgrp) and 24 (rss in pages). The comm
// field may itself contain spaces and closing parentheses.
func slotProcessRSS(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	group := strconv.Itoa(pid)
	entries, _ := os.ReadDir("/proc")
	var pages int64
	for _, e := range entries {
		name := e.Name()
		if name[0] < '0' || name[0] > '9' {
			continue
		}
		raw, err := os.ReadFile("/proc/" + name + "/stat")
		if err != nil {
			continue
		}
		s := string(raw)
		idx := strings.LastIndexByte(s, ')')
		if idx < 0 {
			continue
		}
		fields := strings.Fields(s[idx+1:])
		if len(fields) > 21 && fields[2] == group {
			n, _ := strconv.ParseInt(fields[21], 10, 64)
			pages += n
		}
	}
	return pages * int64(os.Getpagesize())
}
