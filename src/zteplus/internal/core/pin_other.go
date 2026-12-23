//go:build !linux

package core

import "runtime"

// StartPinned executes start directly on non-Linux development hosts.
func StartPinned(_ int, start func() error) error { return start() }

func startPinned(cpu int, start func() error) error { return StartPinned(cpu, start) }

// PinCPU is a no-op on Windows/macOS development hosts.
func PinCPU(pid, cpu int) error { return nil }

// UnlockAllCPUs is a no-op on Windows/macOS development hosts.
func UnlockAllCPUs() error { return nil }

// OnlineCPUs returns runtime.NumCPU on non-Linux hosts.
func OnlineCPUs() int { return runtime.NumCPU() }
