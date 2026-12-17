package plugins

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"zteplus/internal/core"
)

func installScriptPlugin(t *testing.T, m *Manager, id, script string) Installed {
	t.Helper()
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{ID: id, Binary: bin, MemoryMB: 8})
	rec, err := install(t, m, cpk, bin)
	if err != nil {
		t.Fatalf("install %s: %v", id, err)
	}
	if err := os.WriteFile(filepath.Join(m.pluginDir(id), "bin"), []byte(script), 0o700); err != nil {
		t.Fatalf("write script %s: %v", id, err)
	}
	return rec
}

func TestCgroupMemoryLimitSuccessTrackedInStatus(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires /bin/sh")
	}
	cgRoot := filepath.Join(t.TempDir(), "cgroup-plugins")
	m := newManager(t, Options{
		RuntimeDir: t.TempDir(),
		Cgroup:     core.NewCgroup(cgRoot),
	})
	m.cfg.MemoryCapMB = 32

	installScriptPlugin(t, m, "cg-ok", "#!/bin/sh\nexec sleep 30\n")
	if err := m.Start(context.Background(), "cg-ok"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.StopAll(context.Background())

	rec, ok := m.Get("cg-ok")
	if !ok {
		t.Fatal("plugin missing from registry")
	}
	if !rec.Running || rec.PID <= 0 {
		t.Fatalf("expected running plugin, got %+v", rec)
	}
	if !rec.MemoryLimited || rec.MemoryLimitError != "" {
		t.Fatalf("expected MemoryLimited=true and empty error, got limited=%v err=%q", rec.MemoryLimited, rec.MemoryLimitError)
	}
	limitRaw, err := os.ReadFile(filepath.Join(cgRoot, "memory.limit_in_bytes"))
	if err != nil {
		t.Fatalf("read memory.limit_in_bytes: %v", err)
	}
	if got, want := strings.TrimSpace(string(limitRaw)), strconv.FormatInt(32*1024*1024, 10); got != want {
		t.Fatalf("memory.limit_in_bytes=%q want %q", got, want)
	}
	procsRaw, err := os.ReadFile(filepath.Join(cgRoot, "cgroup.procs"))
	if err != nil {
		t.Fatalf("read cgroup.procs: %v", err)
	}
	if got, want := strings.TrimSpace(string(procsRaw)), strconv.Itoa(rec.PID); got != want {
		t.Fatalf("cgroup.procs=%q want %q", got, want)
	}

	if err := m.Stop(context.Background(), "cg-ok"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	after, _ := m.Get("cg-ok")
	if after.Running || after.MemoryLimited {
		t.Fatalf("expected stopped & MemoryLimited=false after Stop, got %+v", after)
	}
}

func TestCgroupCreateFailureSurfacedNonStrictAndStrict(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires /bin/sh")
	}
	// A regular file as parent forces os.MkdirAll inside Cgroup.Create to fail.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badRoot := filepath.Join(blocker, "zteplus-plugins")

	// 1. Default non-strict mode: Start succeeds with MemoryLimited=false and
	// explicit MemoryLimitError surfaced in Get()/List() plus warning in log.
	runtimeDir := t.TempDir()
	m := newManager(t, Options{
		RuntimeDir: runtimeDir,
		Cgroup:     core.NewCgroup(badRoot),
	})
	m.cfg.MemoryCapMB = 32
	installScriptPlugin(t, m, "cg-warn", "#!/bin/sh\nexec sleep 30\n")

	if err := m.Start(context.Background(), "cg-warn"); err != nil {
		t.Fatalf("non-strict Start failed: %v", err)
	}
	defer m.StopAll(context.Background())

	rec, _ := m.Get("cg-warn")
	if !rec.Running || rec.MemoryLimited || rec.MemoryLimitError == "" {
		t.Fatalf("expected Running=true, MemoryLimited=false, MemoryLimitError!=empty; got %+v", rec)
	}
	if !strings.Contains(rec.MemoryLimitError, "create cgroup") {
		t.Fatalf("unexpected MemoryLimitError=%q", rec.MemoryLimitError)
	}
	listed := m.List()
	if len(listed) != 1 || listed[0].MemoryLimited || listed[0].MemoryLimitError == "" {
		t.Fatalf("List() did not surface cgroup failure: %+v", listed)
	}
	logBytes, err := os.ReadFile(filepath.Join(runtimeDir, "logs", "plugin-cg-warn.log"))
	if err != nil || !strings.Contains(string(logBytes), "WARNING") {
		t.Fatalf("expected WARNING in plugin log, err=%v log=%q", err, string(logBytes))
	}

	// 2. Strict mode: Start aborts BEFORE spawning the binary.
	strictMgr := newManager(t, Options{
		RuntimeDir:      t.TempDir(),
		Cgroup:          core.NewCgroup(badRoot),
		StrictMemoryCap: true,
	})
	strictMgr.cfg.MemoryCapMB = 32
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	installScriptPlugin(t, strictMgr, "cg-strict", "#!/bin/sh\necho ran > "+marker+"\nexec sleep 30\n")

	if err := strictMgr.Start(context.Background(), "cg-strict"); err == nil {
		t.Fatal("strict Start succeeded despite cgroup Create failure")
	}
	srec, _ := strictMgr.Get("cg-strict")
	if srec.Running || srec.MemoryLimited || srec.MemoryLimitError == "" {
		t.Fatalf("strict failure state wrong: %+v", srec)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("strict mode spawned plugin despite pre-start cgroup Create failure")
	}
}

func TestCgroupAttachFailureSurfacedNonStrictAndStrict(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires /bin/sh")
	}
	// Create succeeds (memory.limit_in_bytes written), but cgroup.procs is a
	// directory so Cgroup.Attach fails with EISDIR.
	cgRoot := filepath.Join(t.TempDir(), "cg-attach-fail")
	if err := os.MkdirAll(filepath.Join(cgRoot, "cgroup.procs"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Direct attachCgroup returns an error instead of discarding it.
	m := newManager(t, Options{
		RuntimeDir: t.TempDir(),
		Cgroup:     core.NewCgroup(cgRoot),
	})
	m.cfg.MemoryCapMB = 32
	if err := m.attachCgroup(12345); err == nil {
		t.Fatal("attachCgroup discarded Attach error")
	}

	// 2. Non-strict Start records MemoryLimited=false + MemoryLimitError.
	installScriptPlugin(t, m, "cg-attach-warn", "#!/bin/sh\nexec sleep 30\n")
	if err := m.Start(context.Background(), "cg-attach-warn"); err != nil {
		t.Fatalf("non-strict Start failed: %v", err)
	}
	defer m.StopAll(context.Background())

	rec, _ := m.Get("cg-attach-warn")
	if !rec.Running || rec.MemoryLimited || !strings.Contains(rec.MemoryLimitError, "attach pid") {
		t.Fatalf("unexpected non-strict attach failure state: %+v", rec)
	}

	// 3. Strict Start terminates the started plugin and returns an error.
	strictMgr := newManager(t, Options{
		RuntimeDir:      t.TempDir(),
		Cgroup:          core.NewCgroup(cgRoot),
		StrictMemoryCap: true,
	})
	strictMgr.cfg.MemoryCapMB = 32
	installScriptPlugin(t, strictMgr, "cg-attach-strict", "#!/bin/sh\nexec sleep 30\n")

	if err := strictMgr.Start(context.Background(), "cg-attach-strict"); err == nil {
		t.Fatal("strict Start succeeded despite cgroup Attach failure")
	}
	srec, _ := strictMgr.Get("cg-attach-strict")
	if srec.Running || srec.PID != 0 || srec.MemoryLimited || !strings.Contains(srec.MemoryLimitError, "attach pid") {
		t.Fatalf("unexpected strict attach failure state: %+v", srec)
	}
}

func TestStopReturnsTimeoutErrorWhenProcessNeverReaps(t *testing.T) {
	origGrace, origKill := pluginStopGrace, pluginKillWait
	pluginStopGrace = 40 * time.Millisecond
	pluginKillWait = 60 * time.Millisecond
	t.Cleanup(func() {
		pluginStopGrace = origGrace
		pluginKillWait = origKill
	})

	m := newManager(t, Options{RuntimeDir: t.TempDir()})
	// Simulate an unreapable process whose done channel never closes.
	// Pid=0 guarantees no OS syscall targets any real process or group.
	m.mu.Lock()
	m.running["stuck"] = &procHandle{
		cmd:  &exec.Cmd{Process: &os.Process{Pid: 0}},
		done: make(chan struct{}),
		pid:  0,
	}
	m.mu.Unlock()

	start := time.Now()
	err := m.Stop(context.Background(), "stuck")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected Stop to return timeout error for unreaped process")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unexpected Stop error: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Stop blocked too long: %v", elapsed)
	}
}
