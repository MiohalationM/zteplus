//go:build windows

package main

import (
	"os"
	"os/exec"
)

// relaunchSelf starts the updated Windows executable as a detached child
// process so the caller can exit immediately and release its .old file lock.
func relaunchSelf(exePath string, args []string) error {
	cmd := exec.Command(exePath, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}
