//go:build !linux

package main

import "syscall"

func slotSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func slotKillGroup(pid int, sig syscall.Signal) {
	if pid > 0 {
		_ = syscall.Kill(-pid, sig)
	}
}

func slotProcessRSS(_ int) int64 { return 0 }
