package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"zteplus/internal/devmock"
	"zteplus/internal/server"
)

func TestPromoteNextBinary(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(binDir, "zteplus")
	next := filepath.Join(binDir, "zteplus.next")
	if err := os.WriteFile(current, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	got, err := promoteNextBinary(dir, current, logger)
	if err != nil {
		t.Fatalf("promoteNextBinary: %v", err)
	}
	if got != current {
		t.Fatalf("promoted path=%q want %q", got, current)
	}
	data, err := os.ReadFile(current)
	if err != nil || string(data) != "new-binary" {
		t.Fatalf("current binary=%q err=%v", data, err)
	}
	if _, err := os.Stat(next); !os.IsNotExist(err) {
		t.Fatalf("next binary still present: %v", err)
	}
	// Without .next the current executable path is retained without error.
	if got, err := promoteNextBinary(dir, current, logger); err != nil || got != current {
		t.Fatalf("no-next path=%q err=%v", got, err)
	}
}

func TestPromoteNextBinaryRenameFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(binDir, "zteplus")
	next := filepath.Join(binDir, "zteplus.next")
	if err := os.WriteFile(current, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	origRename := promoteRename
	promoteRename = func(string, string) error {
		return errors.New("injected EXDEV rename failure")
	}
	t.Cleanup(func() { promoteRename = origRename })

	logger := log.New(io.Discard, "", 0)
	got, err := promoteNextBinary(dir, current, logger)
	if err == nil || !strings.Contains(err.Error(), "activate zteplus.next") {
		t.Fatalf("expected rename error, got path=%q err=%v", got, err)
	}
	// Old binary remains intact on disk, and error forces non-zero exit so init.sh rolls back.
	if raw, rerr := os.ReadFile(current); rerr != nil || string(raw) != "old-binary" {
		t.Fatalf("current binary changed: %q err=%v", raw, rerr)
	}

	// Empty .next file must also fail instead of silently falling back.
	promoteRename = origRename
	if err := os.WriteFile(next, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := promoteNextBinary(dir, current, logger); err == nil {
		t.Fatal("empty zteplus.next should fail")
	}
}

func TestWaitDaemonPropagatesHTTPBindError(t *testing.T) {
	// Occupy an ephemeral loopback port so srv.Start fails with bind error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	logger := log.New(io.Discard, "", 0)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	srv := server.New(be, server.Config{
		Listen: ln.Addr().String(),
		Logger: logger,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx) }()

	restart := make(chan struct{}, 1)
	relaunch, runErr := waitDaemon(ctx, stop, restart, errCh, logger)
	if relaunch {
		t.Fatal("expected relaunch=false on HTTP bind error")
	}
	if runErr == nil {
		t.Fatal("expected non-nil error from HTTP bind failure so daemon exits non-zero")
	}
	if ctx.Err() == nil {
		t.Fatal("expected context to be cancelled after fatal HTTP error")
	}
}

func TestEnsureRuntimeTmpDir(t *testing.T) {
	logger := log.New(io.Discard, "", 0)

	// 1. Empty runtimeDir is a no-op.
	t.Setenv("TMPDIR", "")
	ensureRuntimeTmpDir("", logger)
	if got := os.Getenv("TMPDIR"); got != "" {
		t.Fatalf("TMPDIR=%q want empty for empty runtimeDir", got)
	}

	// 2. Unset TMPDIR creates <runtimeDir>/tmp (0700) and sets TMPDIR.
	rtDir := t.TempDir()
	ensureRuntimeTmpDir(rtDir, logger)
	want := filepath.Join(rtDir, "tmp")
	if got := os.Getenv("TMPDIR"); got != want {
		t.Fatalf("TMPDIR=%q want %q", got, want)
	}
	st, err := os.Stat(want)
	if err != nil || !st.IsDir() {
		t.Fatalf("tmp dir not created: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Fatalf("tmp dir perm=%o want 0700", st.Mode().Perm())
	}

	// 3. Existing TMPDIR is preserved untouched.
	custom := filepath.Join(t.TempDir(), "custom-tmp")
	t.Setenv("TMPDIR", custom)
	ensureRuntimeTmpDir(t.TempDir(), logger)
	if got := os.Getenv("TMPDIR"); got != custom {
		t.Fatalf("existing TMPDIR overwritten: got %q want %q", got, custom)
	}
}

func TestPrepareRelaunchWritesUptimeBeforePromoteFailure(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(binDir, "zteplus")
	next := filepath.Join(binDir, "zteplus.next")
	if err := os.WriteFile(current, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	origRename := promoteRename
	promoteRename = func(string, string) error {
		return errors.New("injected EXDEV rename failure")
	}
	t.Cleanup(func() { promoteRename = origRename })

	logger := log.New(io.Discard, "", 0)
	if _, err := prepareRelaunch(dir, func() (string, error) { return current, nil }, logger); err == nil {
		t.Fatal("expected prepareRelaunch to return promotion error")
	}

	uptimePath := filepath.Join(binDir, ".relaunch-uptime")
	raw, err := os.ReadFile(uptimePath)
	if err != nil {
		t.Fatalf(".relaunch-uptime must be written before promoteNextBinary fails: %v", err)
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || sec <= 0 {
		t.Fatalf("invalid .relaunch-uptime content %q: err=%v", string(raw), err)
	}

	// Even os.Executable failure must leave .relaunch-uptime on disk.
	if err := os.Remove(uptimePath); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareRelaunch(dir, func() (string, error) { return "", errors.New("exe lookup failed") }, logger); err == nil {
		t.Fatal("expected prepareRelaunch to return executable lookup error")
	}
	if _, err := os.Stat(uptimePath); err != nil {
		t.Fatalf(".relaunch-uptime missing after executable lookup error: %v", err)
	}
}
