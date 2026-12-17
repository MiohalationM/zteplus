//go:build !linux

package core

// PinCPU is a no-op on Windows/macOS development hosts.
func PinCPU(pid, cpu int) error { return nil }
