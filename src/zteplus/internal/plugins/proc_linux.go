//go:build linux

package plugins

import (
	"errors"
	"os"
	"syscall"
)

func pluginProcAttrs() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
}

// terminatePlugin sends SIGTERM to the plugin's entire process group (-pid),
// falling back to the direct process if group signalling fails.
func terminatePlugin(p *os.Process) error {
	if p == nil {
		return nil
	}
	if p.Pid > 0 {
		err := syscall.Kill(-p.Pid, syscall.SIGTERM)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.ESRCH) {
			if serr := p.Signal(syscall.SIGTERM); serr != nil && !errors.Is(serr, os.ErrProcessDone) {
				return serr
			}
			return nil
		}
	}
	err := p.Signal(syscall.SIGTERM)
	if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

// killPluginGroup sends SIGKILL to the plugin's entire process group (-pid)
// and to the direct process so stubborn grandchildren cannot survive or hold
// stdout/stderr pipes open.
func killPluginGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	var groupErr error
	if p.Pid > 0 {
		if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			groupErr = err
		}
	}
	if err := p.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) && !errors.Is(err, syscall.ESRCH) {
		if groupErr == nil {
			return err
		}
	}
	return groupErr
}
