//go:build unix

package usbstore

import (
	"os"
	"syscall"
)

func sameDevice(a, b os.FileInfo) (same bool, known bool) {
	stA, okA := a.Sys().(*syscall.Stat_t)
	stB, okB := b.Sys().(*syscall.Stat_t)
	if !okA || !okB {
		return false, false
	}
	return stA.Dev == stB.Dev, true
}
