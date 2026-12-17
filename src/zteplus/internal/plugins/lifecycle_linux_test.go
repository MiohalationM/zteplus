//go:build linux

package plugins

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPluginProcAttrsSetsProcessGroupAndPdeathsig(t *testing.T) {
	attr := pluginProcAttrs()
	if attr == nil {
		t.Fatal("pluginProcAttrs returned nil on Linux")
	}
	if !attr.Setpgid {
		t.Fatal("expected Setpgid=true")
	}
	if attr.Pdeathsig != syscall.SIGTERM {
		t.Fatalf("Pdeathsig=%v want SIGTERM", attr.Pdeathsig)
	}
}

func waitForPIDFile(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for grandchild PID file %s", path)
	return 0
}

func assertProcessGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Clean up before failing so the test does not leak a background sleep.
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("grandchild pid %d is still alive after Stop()", pid)
}

func TestStopTerminatesProcessGroupWithGrandchildHoldingStdio(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires /bin/sh")
	}

	// Case 1: Plugin spawns a background grandchild inheriting stdout/stderr;
	// SIGTERM to -pid must kill both parent and grandchild quickly without
	// hanging on stdout/stderr pipes.
	t.Run("sigterm_kills_group", func(t *testing.T) {
		m := newManager(t, Options{RuntimeDir: t.TempDir()})
		gpidFile := filepath.Join(t.TempDir(), "grandchild.pid")
		script := "#!/bin/sh\nsleep 30 &\necho $! > " + gpidFile + "\nwait\n"
		installScriptPlugin(t, m, "pg-term", script)

		if err := m.Start(context.Background(), "pg-term"); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer m.StopAll(context.Background())

		gpid := waitForPIDFile(t, gpidFile, 2*time.Second)

		start := time.Now()
		if err := m.Stop(context.Background(), "pg-term"); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if elapsed := time.Since(start); elapsed > pluginStopGrace {
			t.Fatalf("Stop took %v (expected well within grace %v)", elapsed, pluginStopGrace)
		}
		assertProcessGone(t, gpid, time.Second)
	})

	// Case 2: Plugin ignores SIGTERM and spawns a grandchild inheriting
	// stdout/stderr; Stop() must escalate to SIGKILL on -pid and return well
	// within grace + kill timeout instead of blocking for 30s or forever.
	t.Run("sigkill_group_after_grace", func(t *testing.T) {
		origGrace := pluginStopGrace
		pluginStopGrace = 300 * time.Millisecond
		t.Cleanup(func() { pluginStopGrace = origGrace })

		m := newManager(t, Options{RuntimeDir: t.TempDir()})
		gpidFile := filepath.Join(t.TempDir(), "grandchild-stubborn.pid")
		script := "#!/bin/sh\ntrap '' TERM\nsleep 30 &\necho $! > " + gpidFile + "\nwhile :; do sleep 1; done\n"
		installScriptPlugin(t, m, "pg-kill", script)

		if err := m.Start(context.Background(), "pg-kill"); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer m.StopAll(context.Background())

		gpid := waitForPIDFile(t, gpidFile, 2*time.Second)

		start := time.Now()
		if err := m.Stop(context.Background(), "pg-kill"); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if elapsed := time.Since(start); elapsed > pluginStopGrace+pluginKillWait {
			t.Fatalf("Stop took %v (exceeded grace+kill budget)", elapsed)
		}
		assertProcessGone(t, gpid, time.Second)
	})
}
