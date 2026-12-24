//go:build windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

func configureDevCmdSys(_ *exec.Cmd) {}

func killDevProcessGroup(_ int, _ syscall.Signal) error { return nil }

func signalDevTerminate(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Signal(os.Interrupt); err == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalDevKill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalDevReload(_ *exec.Cmd) (bool, error) {
	return false, nil
}
