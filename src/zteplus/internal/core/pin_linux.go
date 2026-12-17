//go:build linux

package core

import (
	"syscall"
	"unsafe"
)

// PinCPU calls sched_setaffinity(2) directly, keeping the static binary free
// of golang.org/x/sys.  On-device benchmarks measured a small, positive CPU1 pinning gain.
func PinCPU(pid, cpu int) error {
	if pid <= 0 || cpu < 0 || cpu > 1023 {
		return nil
	}
	var mask [16]uint64 // 1024 CPUs, far beyond the 2-core A53
	mask[cpu/64] |= uint64(1) << uint(cpu%64)
	_, _, errno := syscall.RawSyscall6(
		syscall.SYS_SCHED_SETAFFINITY,
		uintptr(pid),
		unsafe.Sizeof(mask),
		uintptr(unsafe.Pointer(&mask[0])),
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
