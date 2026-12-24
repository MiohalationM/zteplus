package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"zteplus/internal/config"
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

func TestSelectGOMAXPROCS(t *testing.T) {
	cases := []struct {
		name        string
		envVal      string
		onlineCores int
		hwCores     int
		wantN       int
		wantOK      bool
	}{
		// Explicit positive GOMAXPROCS locks user preference.
		{"explicit_1", "1", 2, 2, 0, false},
		{"explicit_2", "2", 4, 4, 0, false},
		{"explicit_trimmed_positive", " 3 ", 4, 4, 0, false},

		// Invalid/non-positive GOMAXPROCS values must NOT lock GOMAXPROCS at 1.
		{"invalid_zero", "0", 2, 2, 2, true},
		{"invalid_negative", "-1", 2, 2, 2, true},
		{"invalid_alpha", "abc", 2, 2, 2, true},
		{"invalid_whitespace", "   ", 4, 2, 4, true},

		// Single-core, dual-core, quad-core normal cases.
		{"single_core", "", 1, 1, 1, true},
		{"dual_core", "", 2, 2, 2, true},
		{"quad_core", "", 4, 4, 4, true},

		// onlineCores in [1,1024] takes precedence over hwCores (respects cpuset & guards against bogus boardtype).
		{"online_preferred_over_larger_hw", "", 2, 8, 2, true},
		{"online_preferred_over_oversized_hw", "", 2, 9999, 2, true},
		{"online_max_boundary", "", 1024, 2, 1024, true},

		// Fallback to hwCores only when onlineCores is invalid/out-of-range.
		{"fallback_when_online_zero", "", 0, 2, 2, true},
		{"fallback_when_online_negative", "", -1, 4, 4, true},
		{"fallback_when_online_oversized", "", 1025, 2, 2, true},
		{"fallback_hw_max_boundary", "", 1025, 1024, 1024, true},

		// Reject when both are invalid or out of [1,1024].
		{"both_zero", "", 0, 0, 0, false},
		{"both_negative", "", -1, -2, 0, false},
		{"online_zero_hw_oversized", "", 0, 2048, 0, false},
		{"both_oversized", "", 1025, 1025, 0, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotN, gotOK := selectGOMAXPROCS(tc.envVal, tc.onlineCores, tc.hwCores)
			if gotN != tc.wantN || gotOK != tc.wantOK {
				t.Fatalf("selectGOMAXPROCS(%q, online=%d, hw=%d) = (%d, %v), want (%d, %v)",
					tc.envVal, tc.onlineCores, tc.hwCores, gotN, gotOK, tc.wantN, tc.wantOK)
			}
		})
	}
}

func TestCheckFlagHasZeroSideEffects(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nonexistent", "config.json")
	if _, err := config.ValidateFile(missing); err == nil {
		t.Fatal("ValidateFile should fail on missing config")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("ValidateFile created missing config: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Fatalf("ValidateFile created missing directory: %v", err)
	}

	// Empty / invalid JSON must also fail without modifying the file.
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(empty)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.ValidateFile(empty); err != nil {
		// `{}` has zero defaults filled in memory; whether valid or invalid, it must stay untouched.
		t.Logf("ValidateFile({}) returned %v", err)
	}
	afterRaw, err := os.ReadFile(empty)
	if err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(empty)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRaw) != "{}" || !afterInfo.ModTime().Equal(origInfo.ModTime()) {
		t.Fatalf("ValidateFile mutated %s: content=%q mod=%v vs %v", empty, string(afterRaw), afterInfo.ModTime(), origInfo.ModTime())
	}
}

func TestMaybeDispatchBuiltinApplet(t *testing.T) {
	orig := builtinApplets
	builtinApplets = map[string]func(){}
	t.Cleanup(func() { builtinApplets = orig })

	var gotArgs []string
	var called string
	registerBuiltinApplet("zeta", func() {
		called = "zeta"
		gotArgs = append([]string(nil), os.Args...)
	})
	registerBuiltinApplet("alpha", func() {
		called = "alpha"
		gotArgs = append([]string(nil), os.Args...)
	})
	registerBuiltinApplet("", func() {})
	registerBuiltinApplet("ignored", nil)

	// 1. BusyBox symlink argv[0] dispatch.
	var out, errBuf bytes.Buffer
	handled, code := maybeDispatchBuiltinApplet([]string{"/tmp/bin/alpha", "-flag", "1"}, &out, &errBuf)
	if !handled || code != 0 || called != "alpha" {
		t.Fatalf("symlink dispatch=(%v,%d) called=%q", handled, code, called)
	}

	// 2. --applet --list emits sorted names one per line.
	out.Reset()
	errBuf.Reset()
	handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet", "--list"}, &out, &errBuf)
	if !handled || code != 0 || out.String() != "alpha\nzeta\n" {
		t.Fatalf("--list=(%v,%d) out=%q err=%q", handled, code, out.String(), errBuf.String())
	}

	// 3. --applet --has hit / miss / missing arg.
	if handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet", "--has", "alpha"}, &out, &errBuf); !handled || code != 0 {
		t.Fatalf("--has hit=(%v,%d)", handled, code)
	}
	if handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet", "--has", "missing"}, &out, &errBuf); !handled || code != 1 {
		t.Fatalf("--has miss=(%v,%d)", handled, code)
	}
	if handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet", "--has"}, &out, &errBuf); !handled || code != 2 {
		t.Fatalf("--has missing arg=(%v,%d)", handled, code)
	}

	// 4. --applet alone prints usage and exits 2.
	errBuf.Reset()
	if handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet"}, &out, &errBuf); !handled || code != 2 || !strings.Contains(errBuf.String(), "usage:") {
		t.Fatalf("--applet alone=(%v,%d) err=%q", handled, code, errBuf.String())
	}

	// 5. --applet <unknown> prints error and exits 127.
	errBuf.Reset()
	if handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet", "nope"}, &out, &errBuf); !handled || code != 127 || !strings.Contains(errBuf.String(), "unknown applet") {
		t.Fatalf("--applet unknown=(%v,%d) err=%q", handled, code, errBuf.String())
	}

	// 6. --applet <name> [extra...] forwards os.Args cleanly and restores original os.Args.
	origOSArgs := append([]string(nil), os.Args...)
	called = ""
	gotArgs = nil
	handled, code = maybeDispatchBuiltinApplet([]string{"zteplus", "--applet", "zeta", "-listen", "127.0.0.1:0"}, &out, &errBuf)
	if !handled || code != 0 || called != "zeta" || !reflect.DeepEqual(gotArgs, []string{"zeta", "-listen", "127.0.0.1:0"}) {
		t.Fatalf("--applet forward=(%v,%d) called=%q gotArgs=%v", handled, code, called, gotArgs)
	}
	if !reflect.DeepEqual(os.Args, origOSArgs) {
		t.Fatalf("os.Args not restored: got %v want %v", os.Args, origOSArgs)
	}

	// 7. Standard CLI args pass through untouched.
	for _, argv := range [][]string{
		{"zteplus", "ctl", "status"},
		{"zteplus", "--version"},
		{"zteplus", "--check"},
		{"zteplus"},
	} {
		if handled, code = maybeDispatchBuiltinApplet(argv, &out, &errBuf); handled || code != 0 {
			t.Fatalf("passthrough %v = (%v,%d), want (false,0)", argv, handled, code)
		}
	}
}
