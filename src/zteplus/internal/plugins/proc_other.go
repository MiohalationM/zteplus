//go:build !linux

package plugins

import (
	"os"
	"syscall"
)

func pluginProcAttrs() *syscall.SysProcAttr { return nil }

func terminatePlugin(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}

func killPluginGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}
