//go:build linux

package clock

import (
	"syscall"
	"time"
)

// SetSystemTime applies settimeofday(2).  The caller (Guard) guarantees the
// target is strictly in the future.
func SetSystemTime(t time.Time) error {
	tv := syscall.NsecToTimeval(t.UnixNano())
	return syscall.Settimeofday(&tv)
}
