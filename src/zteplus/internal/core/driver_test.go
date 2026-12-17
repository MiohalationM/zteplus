package core

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestRotatingLogWriterBoundsSizeAndRotates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "core.log")
	const limit int64 = 1024

	w, err := newRotatingLogWriter(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	line := bytes.Repeat([]byte("a"), 100)
	for i := 0; i < 100; i++ { // 10 KiB total >> 1 KiB limit
		if n, err := w.Write(line); err != nil || n != len(line) {
			t.Fatalf("Write %d: n=%d err=%v", i, n, err)
		}
	}
	marker := []byte("TAIL_MARKER\n")
	if _, err := w.Write(marker); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := os.ReadFile(path + ".prev")
	if err != nil {
		t.Fatalf("expected .prev rotation backup: %v", err)
	}
	if int64(len(cur)) > limit || int64(len(prev)) > limit {
		t.Fatalf("sizes exceeded limit %d: cur=%d prev=%d", limit, len(cur), len(prev))
	}
	if !bytes.Contains(cur, marker) {
		t.Fatalf("latest marker missing from active log: %q", cur)
	}

	// Single oversized write (> limit) must still stay <= limit.
	w2, err := newRotatingLogWriter(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	giant := append(bytes.Repeat([]byte("X"), 3000), []byte("END_OF_GIANT")...)
	if n, err := w2.Write(giant); err != nil || n != len(giant) {
		t.Fatalf("giant Write: n=%d err=%v", n, err)
	}
	_ = w2.Close()
	cur2, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(cur2)) > limit || !bytes.HasSuffix(cur2, []byte("END_OF_GIANT")) {
		t.Fatalf("giant write violated cap: len=%d suffix=%q", len(cur2), cur2[max(0, len(cur2)-16):])
	}

	// Reopening when active log is already at/over limit rotates immediately.
	w3, err := newRotatingLogWriter(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w3.Write([]byte("fresh\n")); err != nil {
		t.Fatal(err)
	}
	_ = w3.Close()
	cur3, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur3) != "fresh\n" {
		t.Fatalf("expected immediate rotation on reopen, got %q", cur3)
	}
}

func TestRotatingLogWriterConcurrentWriteAndClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.log")
	w, err := newRotatingLogWriter(path, 512)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg := bytes.Repeat([]byte("logline\n"), 8)
			for j := 0; j < 40; j++ {
				_, _ = w.Write(msg)
			}
		}()
	}
	time.Sleep(time.Millisecond)
	_ = w.Close()
	wg.Wait()
	// Writing after Close must be a safe no-op.
	if n, err := w.Write([]byte("after close\n")); err != nil || n != 12 {
		t.Fatalf("write after close: n=%d err=%v", n, err)
	}
}

func TestDriverStartCapsCoreLogOnDisk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script core fixture runs on POSIX hosts")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Fake core binary that writes ~350 KiB (> 256 KiB cap) to stdout/stderr then exits.
	script := "#!/bin/sh\ni=0\nline='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n" +
		"while [ $i -lt 5600 ]; do\n  echo \"$line\"\n  i=$((i+1))\ndone\n"
	binPath := filepath.Join(binDir, "meow-rs")
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	d := New(DriverConfig{
		Name: "meow-rs", BinDir: binDir, ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: logDir, RuntimeDir: dir, PinCPU: -1,
	})
	if err := d.Start(context.Background(), []byte("mixed-port: 7890\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.Exited():
	case <-time.After(10 * time.Second):
		_ = d.Stop(context.Background())
		t.Fatal("fake core did not exit")
	}
	st, err := os.Stat(filepath.Join(logDir, "core.log"))
	if err != nil {
		t.Fatal(err)
	}
	prev, err := os.Stat(filepath.Join(logDir, "core.log.prev"))
	if err != nil {
		t.Fatalf("expected rotated core.log.prev: %v", err)
	}
	if st.Size() > coreLogMaxBytes || prev.Size() > coreLogMaxBytes {
		t.Fatalf("core log exceeded cap %d: cur=%d prev=%d", coreLogMaxBytes, st.Size(), prev.Size())
	}
}

func TestDriverStopDoesNotHangOnGrandchildHoldingPipe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixture runs on Unix hosts")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-exec shell wrapper spawns a grandchild (sleep) that inherits stdout/stderr.
	script := "#!/bin/sh\nsleep 30\n"
	if err := os.WriteFile(filepath.Join(binDir, "meow-rs"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	d := New(DriverConfig{
		Name: "meow-rs", BinDir: binDir, ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: logDir, RuntimeDir: dir, PinCPU: -1,
	})
	if err := d.Start(context.Background(), []byte("mixed-port: 7890\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := d.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Stop hung on grandchild pipe: elapsed=%v", elapsed)
	}
	if d.Alive() {
		t.Fatal("driver still reports Alive after Stop")
	}
	// Starting again immediately must succeed without "core: already running".
	if err := d.Start(context.Background(), []byte("mixed-port: 7890\n")); err != nil {
		t.Fatalf("restart after Stop failed: %v", err)
	}
	_ = d.Stop(context.Background())
}
