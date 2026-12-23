package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/server"
)

func TestSnapshotCommitUnderHostGate(t *testing.T) {
	a := newTestApp(t)
	checks := 0
	a.freeFunc = func(path string) (int64, error) {
		// The initial capacity check uses the config directory before
		// snapshots/ exists. Restore can also check unrelated feed space.
		_, stat := os.Stat(a.snapshotsDir())
		if path == a.snapshotsDir() || os.IsNotExist(stat) && path == filepath.Dir(a.store.Path()) {
			checks++
			if a.pluginHost.mu.TryLock() {
				a.pluginHost.mu.Unlock()
				t.Error("capacity read outside host transaction")
			}
		}
		return 64 << 20, nil
	}
	check := func(want int, err error) {
		t.Helper()
		if err != nil || checks != want {
			t.Fatalf("capacity checks=%d want=%d err=%v", checks, want, err)
		}
		checks = 0
		if !a.pluginHost.mu.TryLock() {
			t.Fatal("snapshot retained host lock")
		}
		a.pluginHost.mu.Unlock()
	}
	snap, err := a.CreateSnapshot(t.Context(), server.SnapshotCreateRequest{Name: "test"})
	check(2, err)
	_, err = a.PinSnapshot(snap.ID, true)
	check(1, err)
	_, err = a.PinSnapshot(snap.ID, true)
	check(0, err)
	_, err = a.RestoreSnapshot(t.Context(), snap.ID, "")
	check(2, err)
	list, err := a.ListSnapshots()
	if err != nil || list.Count != 2 || list.Snapshots[0].Name != "auto-before-restore" {
		t.Fatal("missing protection snapshot", err)
	}
	check(1, a.DeleteSnapshot(snap.ID, true))
}

func TestSnapshotCommitWaitsAfterCompression(t *testing.T) {
	a := newTestApp(t)
	var free atomic.Int64
	free.Store(64 << 20)
	a.freeFunc = func(string) (int64, error) { return free.Load(), nil }
	prepared := make(chan struct{})
	var once sync.Once
	// The snapshot timestamp is taken after compression. It must remain
	// reachable while a competing installation still holds the gate.
	a.opts.Now = func() time.Time {
		once.Do(func() { close(prepared) })
		return time.Now()
	}
	done := make(chan error, 1)
	a.pluginHost.mu.Lock()
	go func() {
		_, err := a.CreateSnapshot(t.Context(), server.SnapshotCreateRequest{Name: "test"})
		done <- err
	}()
	select {
	case <-prepared:
	case <-time.After(5 * time.Second):
		t.Error("compression blocked on host lock")
	}
	free.Store(snapshotMinFlashFloor)
	a.pluginHost.mu.Unlock()
	if err := <-done; !errors.Is(err, errSnapshotSpace) {
		t.Fatal("did not check remaining space after competing commit", err)
	}
	if _, err := os.Stat(a.snapshotIndexPath()); !os.IsNotExist(err) {
		t.Fatal("unexpected durable index", err)
	}
}

func TestSnapshotCommitProtectsOldFilesOnIndexShortfall(t *testing.T) {
	a := newTestApp(t)
	req := server.SnapshotCreateRequest{Name: "auto-before-push", Source: "auto"}
	original, err := a.CreateSnapshot(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	index := read(a.snapshotIndexPath())
	payload := read(a.snapshotFilePath(original.ID))
	reads := 0
	floor := max(a.store.Get().Plugins.FlashFloorBytes, snapshotMinFlashFloor)
	a.freeFunc = func(string) (int64, error) {
		reads++
		if reads == 1 {
			return 64 << 20, nil
		}
		return floor + snapshotFlashHeadroom, nil
	}
	if _, err = a.CreateSnapshot(t.Context(), req); !errors.Is(err, errSnapshotSpace) || reads != 2 {
		t.Fatal("index did not recheck after payload write", err)
	}
	if _, err = a.PinSnapshot(original.ID, true); !errors.Is(err, errSnapshotSpace) {
		t.Fatal("pin ignored index budget", err)
	}
	if err = a.DeleteSnapshot(original.ID, true); !errors.Is(err, errSnapshotSpace) || !strings.Contains(err.Error(), "未删除") {
		t.Fatal("delete must report unchanged snapshot", err)
	}
	files, err := os.ReadDir(a.snapshotsDir())
	if err != nil || len(files) != 2 || !bytes.Equal(index, read(a.snapshotIndexPath())) ||
		!bytes.Equal(payload, read(a.snapshotFilePath(original.ID))) {
		t.Fatal("failed transaction damaged old snapshot or leaked staged payload", err)
	}
	// At the exact budget, a shrinking index may still release its payload.
	empty, err := encodeSnapshotIndex(snapshotIndex{Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	a.freeFunc = func(string) (int64, error) { return floor + snapshotFlashHeadroom + int64(len(empty)), nil }
	if err := a.DeleteSnapshot(original.ID, false); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotCommitRollingTargetRetainedOnFinalIndexFailure(t *testing.T) {
	a := newTestApp(t)
	target, err := a.CreateSnapshot(t.Context(), server.SnapshotCreateRequest{Name: "auto-before-restore", Source: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	checks := 0
	a.freeFunc = func(dir string) (int64, error) {
		if dir == a.snapshotsDir() {
			checks++
			if checks == 3 {
				return snapshotMinFlashFloor, nil
			}
		}
		return 64 << 20, nil
	}
	result, err := a.RestoreSnapshot(t.Context(), target.ID, "")
	if err != nil || !result.Restored || !strings.Contains(strings.Join(result.Warnings, " "), "已保留原快照") {
		t.Fatalf("missing warning for failed rolling-index update: %v %v", err, result.Warnings)
	}
	list, err := a.ListSnapshots()
	if err != nil || list.Count != 2 || list.Snapshots[1].ID != target.ID {
		t.Fatal("old index still referenced a removed snapshot", err)
	}
}
