//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func configureDevCmdSys(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func killDevProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return nil
	}
	return syscall.Kill(-pid, sig)
}

func signalDevTerminate(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return killDevProcessGroup(cmd.Process.Pid, syscall.SIGTERM)
}

func signalDevKill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return killDevProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
}

func signalDevReload(cmd *exec.Cmd) (bool, error) {
	if cmd == nil || cmd.Process == nil {
		return false, nil
	}
	return true, syscall.Kill(cmd.Process.Pid, syscall.SIGHUP)
}
