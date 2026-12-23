//go:build !windows

package main

import (
	"os"
	"syscall"
)

// relaunchSelf replaces the current POSIX process image in place with the
// newly updated binary so macOS Terminal (.command) and Linux shell sessions
// stay attached without leaving orphan processes.
func relaunchSelf(exePath string, args []string) error {
	argv := make([]string, 0, len(args)+1)
	argv = append(argv, exePath)
	argv = append(argv, args...)
	return syscall.Exec(exePath, argv, os.Environ())
}
