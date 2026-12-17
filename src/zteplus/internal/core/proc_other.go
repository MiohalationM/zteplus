//go:build !linux

package core

import (
	"os"
	"syscall"
)

// processAttrs is nil on the development host; --dev-mock never starts a core.
func processAttrs() *syscall.SysProcAttr { return nil }

func terminateProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}
