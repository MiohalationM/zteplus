//go:build unix

package workflow

import (
	"os"
	"syscall"
)

// A concurrent replacement with a FIFO must not block an import.
const backupReadFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func singleBackupLink(_ *os.File, info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
