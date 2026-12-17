//go:build linux

package core

import (
	"os"
	"syscall"
)

// processAttrs makes the core die with zteplus.  The emergency BusyBox
// cleanup script is still the last line of defence if zteplus is SIGKILLed.
func processAttrs() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

func terminateProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return p.Kill()
	}
	return nil
}
