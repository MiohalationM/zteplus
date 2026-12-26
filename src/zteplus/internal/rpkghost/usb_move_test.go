package rpkghost

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

func usbMoveHost(t *testing.T) (*Manager, Options, *mockUSBState) {
	t.Helper()
	u := &mockUSBState{mountPoint: t.TempDir(), volumeID: "0123456789abcdef0123456789abcdef", freeBytes: 512 << 20}
	writeTestVolumeMarker(t, u.mountPoint, u.volumeID)
	o := Options{Root: t.TempDir(), Runtime: t.TempDir(), USBActiveVolume: u.active, USBFree: u.free, DisableCgroup: true}
	m, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.StopAll(context.Background()); _ = m.Close() })
	return m, o, u
}

func TestUSBRepeatInstallDoesNotRestartOrConsumeRollbackSlot(t *testing.T) {
	m, _, _ := usbMoveHost(t)
	pkg := packTestPlugin(t, rpkg.Manifest{Format: 1, ID: "keep-demo", Name: "Keep", Version: "1.0.0", Arch: "any", Kind: "service", Entry: "bin/run"}, map[string]string{"bin/run": "#!/bin/sh\nexec sleep 300\n"}, false)
	install := func() Item {
		it, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	one := install()
	running, err := m.Start(t.Context(), one.ID)
	if err != nil {
		t.Fatal(err)
	}
	two := install()
	if two.ETag != running.ETag || two.PID != running.PID || two.RollbackAvailable {
		t.Fatalf("duplicate replaced running plugin: %d -> %d, rollback=%t", running.PID, two.PID, two.RollbackAvailable)
	}
	// Same files, different gzip modification time.
	if !bytes.HasPrefix(pkg, []byte{0x1f, 0x8b}) {
		t.Fatal("expected gzip fixture")
	}
	pkg[4]++
	if again := install(); again.ETag != running.ETag || again.RollbackAvailable {
		t.Fatal("repackaged content created a second slot")
	}
}

func TestUSBMoveVerifiesBothSlotsAndPreservesData(t *testing.T) {
	m, o, u := usbMoveHost(t)
	ctx := t.Context()
	const id = "move-me"
	var it Item
	for _, v := range []string{"1.0.0", "2.0.0"} {
		body := buildShellPluginPkg(t, id, v, "#!/bin/sh\necho "+v+"\n")
		var err error
		it, err = m.Install(ctx, bytes.NewReader(body), int64(len(body)), nil, "", 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(o.Root, id)
	if err := os.WriteFile(filepath.Join(root, "data/db"), []byte("persist"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.MoveStorage(ctx, id, "bad", StorageUSB); !errors.Is(err, ErrBusy) {
		t.Fatalf("stale move: %v", err)
	}
	moved, err := m.MoveStorage(ctx, id, it.ETag, StorageUSB)
	if err != nil || moved.StorageLocation != StorageUSB || !moved.RollbackAvailable {
		t.Fatalf("move: %v %+v", err, moved)
	}
	for _, name := range []string{"pkg", "pkg.prev", "data"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("flash copy left: %s", name)
		}
	}
	usb := filepath.Join(u.mountPoint, ".zteplus/plugins", id)
	if _, err := os.Stat(filepath.Join(root, "config/config.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(usb, "data/db"), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	m2, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	it = m2.List().Items[0]
	if it.StorageLocation != StorageUSB || it.State == "failed" {
		t.Fatalf("reboot lost registration: %+v", it)
	}
	if _, err = m2.RunAction(ctx, id, "ping"); err != nil {
		t.Fatal(err)
	}
	it, err = m2.Rollback(ctx, id)
	if err != nil || it.Manifest.Version != "1.0.0" {
		t.Fatalf("rollback: %v %+v", err, it)
	}
	it, err = m2.MoveStorage(ctx, id, it.ETag, StorageInternal)
	if err != nil || it.StorageLocation != StorageInternal {
		t.Fatalf("return: %v %+v", err, it)
	}
	if b, err := os.ReadFile(filepath.Join(root, "data/db")); err != nil || string(b) != "modified" {
		t.Fatalf("database lost %q %v", b, err)
	}
	if f, _ := os.ReadDir(usb); len(f) != 0 {
		t.Fatalf("USB files not reclaimed: %v", f)
	}
	if r, err := m2.RunAction(ctx, id, "ping"); err != nil || !r.OK {
		t.Fatalf("action: %+v %v", r, err)
	}
}

func TestUSBMoveRefusesTamperBusyLowSpaceAndNestedLinks(t *testing.T) {
	m, o, u := usbMoveHost(t)
	ctx := t.Context()
	spec := ScriptSpec{ID: "safety-demo", RunScript: "exec sleep 300"}
	it, err := m.InstallScript(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(u.mountPoint, ".zteplus/plugins", it.ID)
	src := filepath.Join(o.Root, it.ID)
	move := func(target string) error {
		var e error
		it, _ = findItem(t, m, spec.ID)
		_, e = m.MoveStorage(ctx, it.ID, it.ETag, target)
		return e
	}
	u.freeBytes = USBFloorBytes
	if err = move(StorageUSB); !errors.Is(err, ErrSpace) {
		t.Fatalf("space: %v", err)
	}
	u.freeBytes = 512 << 20
	if _, err = m.Start(ctx, it.ID); err != nil {
		t.Fatal(err)
	}
	if err = move(StorageUSB); !errors.Is(err, ErrBusy) {
		t.Fatalf("live: %v", err)
	}
	if _, err = m.Stop(ctx, it.ID, true); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "data/link")
	if err = os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err = move(StorageUSB); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("copied symlink: %v", err)
	}
	if files, _ := os.ReadDir(dest); len(files) != 0 {
		t.Fatal("partial destination published")
	}
	if err = os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err = move(StorageUSB); err != nil {
		t.Fatal(err)
	}
	if _, err = m.InstallScript(ctx, spec); err == nil {
		t.Fatal("silently replaced a migrated script with a local install")
	}
	if _, err = os.Stat(filepath.Join(src, "data")); !os.IsNotExist(err) {
		t.Fatal("script edit recreated the internal database path")
	}
	if err = os.WriteFile(filepath.Join(dest, "pkg/bin/run.sh"), []byte("edited"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = move(StorageInternal); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("imported modified code: %v", err)
	}
	if _, err = os.Stat(filepath.Join(src, "pkg")); !os.IsNotExist(err) {
		t.Fatal("unverified slot published")
	}
	if err = m.EjectUSB(ctx); err != nil {
		t.Fatal(err)
	}
	if err = move(StorageInternal); !errors.Is(err, ErrUSBUnavailable) {
		t.Fatalf("access after eject: %v", err)
	}
}

func TestUSBMoveRechecksMountAfterCopy(t *testing.T) {
	_, o, u := usbMoveHost(t)
	o.USBFree = func(dir string) (int64, error) {
		// The mount cache still reports the former ID, but the marker changed.
		if _, err := os.Stat(filepath.Join(dir, ".zteplus/plugins/unplug-demo/pkg")); err == nil {
			writeTestVolumeMarker(t, dir, "fedcba9876543210fedcba9876543210")
		}
		return u.free(dir)
	}
	m, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	it, err := m.InstallScript(t.Context(), ScriptSpec{ID: "unplug-demo", RunScript: "exit 0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.MoveStorage(t.Context(), it.ID, it.ETag, StorageUSB); err == nil {
		t.Fatal("committed to a replaced disk")
	}
	if _, err = os.Stat(filepath.Join(o.Root, it.ID, "pkg/bin/run.sh")); err != nil {
		t.Fatal("lost the source", err)
	}
}

func TestUSBBusyProducerDoesNotStarveOtherLogs(t *testing.T) {
	m, _, _ := usbMoveHost(t)
	for _, s := range []ScriptSpec{
		{ID: "aa", RunScript: "i=0; while [ $i -lt 800 ]; do echo burst; i=$((i+1)); done; exec sleep 300"},
		{ID: "zz", RunScript: "echo once; exec sleep 300"},
	} {
		if _, err := m.InstallScript(t.Context(), s); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(t.Context(), s.ID); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	// Wait until the busy producer genuinely exceeds the single-batch line cap (256 lines * 6 bytes)
	// and the quiet producer has also flushed its line, so rotation is really exercised.
	const minBurstBytes = 260 * uint64(len("burst\n"))
	for time.Now().Before(deadline) {
		m.mu.Lock()
		aaLogs := m.plugins["aa"].logs
		zzLogs := m.plugins["zz"].logs
		m.mu.Unlock()
		aaLogs.mu.Lock()
		aaReady := aaLogs.written >= minBurstBytes
		aaLogs.mu.Unlock()
		zzLogs.mu.Lock()
		zzReady := zzLogs.written >= uint64(len("once\n"))
		zzLogs.mu.Unlock()
		if aaReady && zzReady {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.mu.Lock()
	aaFinal := m.plugins["aa"].logs
	zzFinal := m.plugins["zz"].logs
	m.mu.Unlock()
	aaFinal.mu.Lock()
	aaWritten := aaFinal.written
	aaFinal.mu.Unlock()
	zzFinal.mu.Lock()
	zzWritten := zzFinal.written
	zzFinal.mu.Unlock()
	if aaWritten < minBurstBytes || zzWritten < uint64(len("once\n")) {
		t.Fatalf("producers did not reach batch threshold in time: aa=%d zz=%d", aaWritten, zzWritten)
	}
	for range 2 {
		for _, d := range m.PendingLogs() {
			if d.ID == "zz" && len(d.Lines) == 1 && d.Lines[0] == "once" {
				return
			}
			d.Commit()
		}
	}
	t.Fatal("low-volume producer never received a turn")
}

func TestMovePreservesConcurrentUSBWrites(t *testing.T) {
	for _, when := range []string{"copy", "commit", "same-size"} {
		t.Run(when, func(t *testing.T) {
			m, o, u := usbMoveHost(t)
			ctx := t.Context()
			it, err := m.InstallScript(ctx, ScriptSpec{ID: "db-demo", RunScript: "exit 0"})
			if err != nil {
				t.Fatal(err)
			}
			it, err = m.MoveStorage(ctx, it.ID, it.ETag, StorageUSB)
			if err != nil {
				t.Fatal(err)
			}
			data := filepath.Join(u.mountPoint, ".zteplus/plugins", it.ID, "data")
			db := filepath.Join(data, "db")
			if err = os.WriteFile(db, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(db)
			if err != nil {
				t.Fatal(err)
			}
			free := m.o.Free
			changed := false
			m.o.Free = func(dir string) (int64, error) {
				_, copied := os.Stat(filepath.Join(o.Root, it.ID, "data/db"))
				duringSave := m.plugins[it.ID].rec.StorageLocation == StorageInternal
				if !changed && copied == nil && (when != "commit" || duringSave) {
					changed = true
					if e := os.WriteFile(db, []byte("new"), 0600); e != nil {
						t.Fatal(e)
					}
					if e := os.Chtimes(db, info.ModTime(), info.ModTime()); e != nil {
						t.Fatal(e)
					}
					if when != "same-size" {
						if e := os.WriteFile(filepath.Join(data, "wal"), []byte("pending"), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
				return free(dir)
			}
			_, err = m.MoveStorage(ctx, it.ID, it.ETag, StorageInternal)
			m.o.Free = free
			if !changed || !errors.Is(err, ErrUSBIntegrity) {
				t.Fatalf("mutation=%t err=%v", changed, err)
			}
			if b, e := os.ReadFile(db); e != nil || string(b) != "new" {
				t.Fatalf("lost database: %q %v", b, e)
			}
			if when != "same-size" {
				if b, e := os.ReadFile(filepath.Join(data, "wal")); e != nil || string(b) != "pending" {
					t.Fatalf("lost WAL: %q %v", b, e)
				}
			}
		})
	}
}

func TestMoveChecksInstalledFilesAndRecoversStage(t *testing.T) {
	m, o, u := usbMoveHost(t)
	ctx := t.Context()
	const id = "repair-demo"
	const script = "#!/bin/sh\nexit 0\n"
	pkg := packTestPlugin(t, rpkg.Manifest{Format: 1, ID: id, Name: "Repair", Version: "1.0.0", Arch: "any", Kind: "service", Entry: "bin/run"}, map[string]string{"bin/run": script}, false)
	install := func(storage string) Item {
		it, err := m.InstallWithOptions(ctx, bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: storage})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	it := install(StorageInternal)
	entry := filepath.Join(o.Root, id, "pkg/bin/run")
	if err := os.WriteFile(entry, []byte("corrupt"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.MoveStorage(ctx, id, it.ETag, StorageUSB); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("copied corrupt code: %v", err)
	}
	if err := os.WriteFile(entry, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(u.mountPoint, ".zteplus/plugins", id)
	for _, name := range []string{"pkg", moveStage + "/.pending", moveStage + "/pkg"} {
		if err := os.MkdirAll(filepath.Join(dst, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	moved, err := m.MoveStorage(ctx, id, it.ETag, StorageUSB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dst, moveStage)); !os.IsNotExist(err) {
		t.Fatal("stage retained")
	}
	entry = filepath.Join(dst, "pkg/bin/run")
	if err = os.WriteFile(entry, []byte("corrupt"), 0700); err != nil {
		t.Fatal(err)
	}
	repaired := install(StorageUSB)
	if repaired.ETag == moved.ETag {
		t.Fatal("skipped repair")
	}
	if b, e := os.ReadFile(entry); e != nil || string(b) != script {
		t.Fatalf("entry not repaired: %q %v", b, e)
	}
}
