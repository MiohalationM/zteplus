package rpkghost

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

type mockUSBState struct {
	mu          sync.Mutex
	mountPoint  string
	volumeID    string
	execCapable bool
	freeBytes   int64
}

func (u *mockUSBState) active() (string, string, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.mountPoint, u.volumeID, u.execCapable
}

func (u *mockUSBState) free(string) (int64, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.freeBytes, nil
}

func (u *mockUSBState) set(mount, volID string, execCap bool, free int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.mountPoint = mount
	u.volumeID = volID
	u.execCapable = execCap
	u.freeBytes = free
}

func (u *mockUSBState) detach() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.mountPoint = ""
	u.volumeID = ""
	u.execCapable = false
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func findItem(t *testing.T, m *Manager, id string) (Item, bool) {
	t.Helper()
	for _, it := range m.List().Items {
		if it.ID == id {
			return it, true
		}
	}
	return Item{}, false
}

func writeTestVolumeMarker(t *testing.T, mountPoint, volID string) {
	t.Helper()
	metaDir := filepath.Join(mountPoint, ".zteplus")
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metaDir, "volume-id"), []byte(volID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUSBInstallGateFloorNonExecCacheAndEnv(t *testing.T) {
	internalRoot := t.TempDir()
	runtimeRoot := t.TempDir()
	usbMount := t.TempDir()
	builtinBox := filepath.Join(t.TempDir(), "zteplus-box")
	const volID = "11223344556677889900aabbccddeeff"
	writeTestVolumeMarker(t, usbMount, volID)

	usb := &mockUSBState{
		mountPoint:  usbMount,
		volumeID:    volID,
		execCapable: false, // simulate exFAT / NTFS / vfat / noexec
		freeBytes:   256 << 20,
	}

	m, err := New(Options{
		Root:            internalRoot,
		Runtime:         runtimeRoot,
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		BuiltinBoxPath:  builtinBox,
		USBActiveVolume: usb.active,
		USBFree:         usb.free,
		Free:            func(string) (int64, error) { return 64 << 20, nil },
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// 1. requires.storage=usb_required rejects default/internal install.
	usbReqPkg := packTestPlugin(t, rpkg.Manifest{
		Format:   1,
		ID:       "usb-only",
		Name:     "USB Only",
		Version:  "1.0.0",
		Arch:     rpkg.ArchAny,
		Kind:     rpkg.KindTask,
		Entry:    "bin/run.sh",
		Requires: &rpkg.Requirements{Storage: rpkg.StorageUSBRequired},
		Actions: []rpkg.ActionSpec{
			{ID: "ping", Label: "Ping", Command: "bin/ping.sh", Timeout: 10},
		},
		ConfigFiles: []rpkg.ConfigFile{{Name: "app.conf", Default: "k=v"}},
	}, map[string]string{
		"bin/run.sh":  "#!/bin/sh\nprintf 'SELF=%s\\nTIER=%s\\nUSB=%s\\nBOX=%s\\nCFG=%s\\nDATA=%s\\n' \"$0\" \"$RPKG_STORAGE_TIER\" \"$RPKG_USB_DIR\" \"$RPKG_BUILTIN_BOX\" \"$RPKG_CONFIG_DIR\" \"$RPKG_DATA_DIR\" > \"$RPKG_DATA_DIR/env.txt\"\n",
		"bin/ping.sh": "#!/bin/sh\necho \"action-self=$0\"\n",
	}, false)

	if _, err := m.Install(context.Background(), bytes.NewReader(usbReqPkg), int64(len(usbReqPkg)), nil, "", 0); !errors.Is(err, ErrUSBRequired) {
		t.Fatalf("default Install of usb_required got %v, want ErrUSBRequired", err)
	}
	if _, err := m.InstallWithOptions(context.Background(), bytes.NewReader(usbReqPkg), int64(len(usbReqPkg)), nil, "", 0, InstallOptions{Storage: StorageInternal}); !errors.Is(err, ErrUSBRequired) {
		t.Fatalf("internal InstallWithOptions of usb_required got %v, want ErrUSBRequired", err)
	}

	// 2. USB free space below 64 MiB floor is rejected.
	usb.set(usbMount, volID, false, 63<<20)
	if _, err := m.InstallWithOptions(context.Background(), bytes.NewReader(usbReqPkg), int64(len(usbReqPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); !errors.Is(err, ErrSpace) {
		t.Fatalf("low USB space got %v, want ErrSpace", err)
	}
	usb.set(usbMount, volID, false, 256<<20)

	// 3. Install to USB succeeds; heavy dirs live on USB while config/values/registry stay on internal flash.
	it, err := m.InstallWithOptions(context.Background(), bytes.NewReader(usbReqPkg), int64(len(usbReqPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB})
	if err != nil {
		t.Fatalf("InstallWithOptions(USB): %v", err)
	}
	if it.StorageLocation != StorageUSB || it.USBVolumeID != volID {
		t.Fatalf("unexpected storage metadata: loc=%q vol=%q", it.StorageLocation, it.USBVolumeID)
	}
	usbRoot := filepath.Join(usbMount, ".zteplus", "plugins", "usb-only")
	for _, p := range []string{
		filepath.Join(usbRoot, "pkg", "bin", "run.sh"),
		filepath.Join(usbRoot, "data"),
		filepath.Join(internalRoot, "registry.json"),
		filepath.Join(internalRoot, "usb-only", "config", "app.conf"),
		filepath.Join(internalRoot, "usb-only", "values.json"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected path %q to exist: %v", p, err)
		}
	}
	for _, absent := range []string{
		filepath.Join(internalRoot, "usb-only", "pkg"),
		filepath.Join(internalRoot, "usb-only", "data"),
	} {
		if _, err := os.Stat(absent); !os.IsNotExist(err) {
			t.Fatalf("expected heavy path %q NOT on internal flash", absent)
		}
	}

	// Strip execute bits on the USB drive to verify .exec-cache staging executes transparently.
	usbEntry := filepath.Join(usbRoot, "pkg", "bin", "run.sh")
	usbAction := filepath.Join(usbRoot, "pkg", "bin", "ping.sh")
	if err := os.Chmod(usbEntry, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(usbAction, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := m.Start(context.Background(), "usb-only"); err != nil {
		t.Fatalf("Start non-exec USB plugin: %v", err)
	}
	envPath := filepath.Join(usbRoot, "data", "env.txt")
	waitForCondition(t, 3*time.Second, "usb-only env.txt", func() bool {
		_, err := os.Stat(envPath)
		return err == nil
	})
	rawEnv, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	envStr := string(rawEnv)
	execCachePrefix := "SELF=" + m.execCacheRoot() + string(filepath.Separator)
	if !strings.Contains(envStr, execCachePrefix) {
		t.Fatalf("expected entry to run from .exec-cache (%s), got:\n%s", execCachePrefix, envStr)
	}
	for _, want := range []string{
		"TIER=usb",
		"USB=" + usbRoot,
		"BOX=" + builtinBox,
		"CFG=" + filepath.Join(internalRoot, "usb-only", "config"),
		"DATA=" + filepath.Join(usbRoot, "data"),
	} {
		if !strings.Contains(envStr, want) {
			t.Fatalf("missing %q in env:\n%s", want, envStr)
		}
	}

	// Custom action also executes via .exec-cache on non-exec USB.
	actRes, err := m.RunAction(context.Background(), "usb-only", "ping")
	if err != nil || !actRes.OK {
		t.Fatalf("RunAction ping failed: err=%v res=%+v", err, actRes)
	}
	if !strings.Contains(actRes.Output, "action-self="+m.execCacheRoot()+string(filepath.Separator)) {
		t.Fatalf("expected action to run from .exec-cache, got %q", actRes.Output)
	}

	// 4. Internal flash plugin receives RPKG_STORAGE_TIER=flash, active USB mountpoint, and RPKG_BUILTIN_BOX.
	flashPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "flash-env",
		Name:    "Flash Env",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf 'TIER=%s\\nUSB=%s\\nBOX=%s\\n' \"$RPKG_STORAGE_TIER\" \"$RPKG_USB_DIR\" \"$RPKG_BUILTIN_BOX\" > \"$RPKG_DATA_DIR/env.txt\"\n",
	}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(flashPkg), int64(len(flashPkg)), nil, "", 0); err != nil {
		t.Fatalf("Install flash plugin: %v", err)
	}
	if _, err := m.Start(context.Background(), "flash-env"); err != nil {
		t.Fatalf("Start flash plugin: %v", err)
	}
	flashEnvPath := filepath.Join(internalRoot, "flash-env", "data", "env.txt")
	waitForCondition(t, 3*time.Second, "flash-env env.txt", func() bool {
		_, err := os.Stat(flashEnvPath)
		return err == nil
	})
	flashEnv, _ := os.ReadFile(flashEnvPath)
	for _, want := range []string{"TIER=flash", "USB=" + usbMount, "BOX=" + builtinBox} {
		if !strings.Contains(string(flashEnv), want) {
			t.Fatalf("missing %q in flash env:\n%s", want, flashEnv)
		}
	}

	// 5. USB static page plugin serves UI when mounted and returns 503 when detached.
	pagePkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-page",
		Name:    "USB Page",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindPage,
		WebUI:   &rpkg.WebUISpec{StaticDir: "web", Mount: "panel"},
	}, map[string]string{
		"web/index.html": "<h1>usb-static-ok</h1>",
	}, false)
	if _, err := m.InstallWithOptions(context.Background(), bytes.NewReader(pagePkg), int64(len(pagePkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatalf("Install usb-page: %v", err)
	}
	rec1 := httptest.NewRecorder()
	m.ServeUI(rec1, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/usb-page/", nil), "usb-page", "/")
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "usb-static-ok") {
		t.Fatalf("ServeUI mounted = %d %q", rec1.Code, rec1.Body.String())
	}

	// 6. Upgrade + rollback works across split USB pkg / internal config roots.
	usbV2 := packTestPlugin(t, rpkg.Manifest{
		Format:   1,
		ID:       "usb-only",
		Name:     "USB Only",
		Version:  "2.0.0",
		Arch:     rpkg.ArchAny,
		Kind:     rpkg.KindTask,
		Entry:    "bin/run.sh",
		Requires: &rpkg.Requirements{Storage: rpkg.StorageUSBRequired},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\necho v2 > \"$RPKG_DATA_DIR/ver.txt\"\n",
	}, false)
	itV2, err := m.InstallWithOptions(context.Background(), bytes.NewReader(usbV2), int64(len(usbV2)), nil, "", 0, InstallOptions{Storage: StorageUSB})
	if err != nil {
		t.Fatalf("upgrade usb-only to v2: %v", err)
	}
	if !itV2.RollbackAvailable || itV2.PreviousVersion != "1.0.0" {
		t.Fatalf("expected rollback to v1.0.0 on USB upgrade, got %+v", itV2)
	}
	itRB, err := m.Rollback(context.Background(), "usb-only")
	if err != nil {
		t.Fatalf("Rollback usb-only: %v", err)
	}
	if itRB.Manifest.Version != "1.0.0" || itRB.StorageLocation != StorageUSB {
		t.Fatalf("unexpected rollback result: ver=%s loc=%s", itRB.Manifest.Version, itRB.StorageLocation)
	}

	// 7. Detach -> ServeUI returns 503; Remove still cleans internal registry cleanly.
	usb.detach()
	rec2 := httptest.NewRecorder()
	m.ServeUI(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/usb-page/", nil), "usb-page", "/")
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("ServeUI detached = %d, want 503", rec2.Code)
	}
	if err := m.Remove(context.Background(), "usb-page"); err != nil {
		t.Fatalf("Remove usb-page while detached: %v", err)
	}
	if _, ok := findItem(t, m, "usb-page"); ok {
		t.Fatal("expected usb-page removed from registry")
	}

	// 8. Reattach -> Remove cleans heavy USB directory too.
	usb.set(usbMount, volID, false, 256<<20)
	if err := m.Remove(context.Background(), "usb-only"); err != nil {
		t.Fatalf("Remove usb-only while mounted: %v", err)
	}
	if _, err := os.Stat(usbRoot); !os.IsNotExist(err) {
		t.Fatalf("expected USB heavy root %q to be deleted on Remove", usbRoot)
	}
}

func TestUSBColdBootWaitingHotplugAndEject(t *testing.T) {
	internalRoot := t.TempDir()
	runtimeRoot := t.TempDir()
	usbMount := t.TempDir()
	const volID = "aabbccddeeff00112233445566778899"
	writeTestVolumeMarker(t, usbMount, volID)

	usb := &mockUSBState{
		mountPoint:  usbMount,
		volumeID:    volID,
		execCapable: true,
		freeBytes:   256 << 20,
	}

	// Install & enable autostart on a long-running USB service with graceful stop hook.
	svcPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-svc",
		Name:    "USB Service",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		Stop:    "bin/stop.sh",
		Restart: "on_failure",
	}, map[string]string{
		"bin/run.sh":  "#!/bin/sh\necho started >> \"$RPKG_DATA_DIR/lifecycle.log\"\nexec sleep 30\n",
		"bin/stop.sh": "#!/bin/sh\necho stopped >> \"$RPKG_DATA_DIR/lifecycle.log\"\n",
	}, false)

	m1, err := New(Options{
		Root:            internalRoot,
		Runtime:         runtimeRoot,
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree:         usb.free,
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m1.InstallWithOptions(context.Background(), bytes.NewReader(svcPkg), int64(len(svcPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	autostart := true
	if _, err := m1.Configure(context.Background(), "usb-svc", ConfigPatch{Autostart: &autostart}); err != nil {
		t.Fatal(err)
	}
	if err := m1.Close(); err != nil {
		t.Fatal(err)
	}

	// 1. Cold boot with USB detached: Autostart sets state="waiting_usb" (NOT failed).
	usb.detach()
	m, err := New(Options{
		Root:            internalRoot,
		Runtime:         runtimeRoot,
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree:         usb.free,
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	m.Autostart(context.Background())
	it, ok := findItem(t, m, "usb-svc")
	if !ok || it.State != "waiting_usb" || it.LastError != "" || it.CrashCount != 0 {
		t.Fatalf("cold-boot detached state = %+v, want waiting_usb with no error/crashes", it)
	}

	// 2. Mismatched USB volume ID keeps plugin waiting_usb.
	usb.set(usbMount, "other-volume-id", true, 256<<20)
	m.Tick(context.Background())
	it, _ = findItem(t, m, "usb-svc")
	if it.State != "waiting_usb" {
		t.Fatalf("mismatched volume ID transitioned state to %q, want waiting_usb", it.State)
	}

	// 3. Matching USB volume mounts -> Tick auto-starts plugin.
	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(context.Background())
	waitForCondition(t, 5*time.Second, "usb-svc auto-start", func() bool {
		cur, _ := findItem(t, m, "usb-svc")
		return cur.State == "running" && cur.Running
	})

	// 4. Hot-unplug -> Tick stops cleanly, sets usb_detached, does NOT enter crash backoff.
	usb.detach()
	m.Tick(context.Background())
	it, _ = findItem(t, m, "usb-svc")
	if it.State != "usb_detached" || it.Running || it.CrashCount != 0 || it.LastError != "" {
		t.Fatalf("after hot-unplug: state=%q running=%v crashes=%d err=%q", it.State, it.Running, it.CrashCount, it.LastError)
	}

	// 5. Reattach -> Tick auto-recovers back to running.
	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(context.Background())
	waitForCondition(t, 5*time.Second, "usb-svc auto-recovery", func() bool {
		cur, _ := findItem(t, m, "usb-svc")
		return cur.State == "running" && cur.Running
	})

	// 6. EjectUSB stops cleanly (running stop hook while still mounted), marks usb_detached,
	//    and prevents Tick from immediately restarting before physical detach+reattach.
	if err := m.EjectUSB(context.Background()); err != nil {
		t.Fatalf("EjectUSB: %v", err)
	}
	it, _ = findItem(t, m, "usb-svc")
	if it.State != "usb_detached" || it.Running {
		t.Fatalf("after EjectUSB: state=%q running=%v", it.State, it.Running)
	}
	logRaw, err := os.ReadFile(filepath.Join(usbMount, ".zteplus", "plugins", "usb-svc", "data", "lifecycle.log"))
	if err != nil || !strings.Contains(string(logRaw), "stopped") {
		t.Fatalf("expected graceful stop hook on EjectUSB, log=%q err=%v", string(logRaw), err)
	}
	m.Tick(context.Background())
	it, _ = findItem(t, m, "usb-svc")
	if it.State != "usb_detached" || it.Running {
		t.Fatalf("Tick immediately restarted ejected plugin while mounted: state=%q running=%v", it.State, it.Running)
	}

	// Detach then reattach clears eject latch and auto-recovers again.
	usb.detach()
	m.Tick(context.Background())
	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(context.Background())
	waitForCondition(t, 5*time.Second, "usb-svc recovery after eject+replug", func() bool {
		cur, _ := findItem(t, m, "usb-svc")
		return cur.State == "running" && cur.Running
	})
}

func TestOptionalRequiresPkgSoftReuseAndBuiltinBox(t *testing.T) {
	const boxPath = "/Plugin/zteplus/bin/zteplus"
	m, err := New(Options{
		Root:           t.TempDir(),
		Runtime:        t.TempDir(),
		LANIP:          netip.MustParseAddr("127.0.0.1"),
		BuiltinBoxPath: boxPath,
		DisableCgroup:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	optPkg := packTestPlugin(t, rpkg.Manifest{
		Format:      1,
		ID:          "soft-app",
		Name:        "Soft App",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindTask,
		Entry:       "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "opt-rt", MinVersion: "2.0.0", Optional: true},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf 'DEP_DIR=%s\\nDEP_BIN=%s\\nBOX=%s\\n' \"${RPKG_DEP_DIR:-}\" \"${RPKG_DEP_BIN:-}\" \"${RPKG_BUILTIN_BOX:-}\" > \"$RPKG_DATA_DIR/out.txt\"\n",
	}, false)

	// 1. Install and start cleanly with runtime absent.
	it, err := m.Install(context.Background(), bytes.NewReader(optPkg), int64(len(optPkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install soft-app: %v", err)
	}
	if it.MissingDependency != "" {
		t.Fatalf("optional dep must not set MissingDependency, got %q", it.MissingDependency)
	}
	if _, err := m.Start(context.Background(), "soft-app"); err != nil {
		t.Fatalf("start soft-app without runtime: %v", err)
	}
	outPath := filepath.Join(m.dataDir("soft-app"), "out.txt")
	waitForCondition(t, 3*time.Second, "soft-app standalone output", func() bool {
		b, err := os.ReadFile(outPath)
		return err == nil && strings.Contains(string(b), "BOX="+boxPath)
	})
	out1, _ := os.ReadFile(outPath)
	if !strings.Contains(string(out1), "DEP_DIR=\n") || !strings.Contains(string(out1), "DEP_BIN=\n") {
		t.Fatalf("expected empty dep vars without runtime, got:\n%s", out1)
	}

	// 2. Incompatible (too-old) runtime: still no MissingDependency, runs standalone.
	oldRT := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "opt-rt",
		Name:    "Opt Runtime",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindRuntime,
		Entry:   "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho old\n"}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(oldRT), int64(len(oldRT)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	it, _ = findItem(t, m, "soft-app")
	if it.MissingDependency != "" {
		t.Fatalf("incompatible optional dep must not set MissingDependency, got %q", it.MissingDependency)
	}
	_ = os.Remove(outPath)
	if _, err := m.Start(context.Background(), "soft-app"); err != nil {
		t.Fatalf("start soft-app with old runtime: %v", err)
	}
	waitForCondition(t, 3*time.Second, "soft-app old-rt output", func() bool {
		b, err := os.ReadFile(outPath)
		return err == nil && strings.Contains(string(b), "DEP_BIN=\n")
	})

	// 3. Upgrade runtime to compatible 2.1.0 -> auto-injects RPKG_DEP_DIR & RPKG_DEP_BIN.
	newRT := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "opt-rt",
		Name:    "Opt Runtime",
		Version: "2.1.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindRuntime,
		Entry:   "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho new\n"}, false)
	rtItem, err := m.Install(context.Background(), bytes.NewReader(newRT), int64(len(newRT)), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// Optional dependents must NOT appear in DependedBy or block runtime removal.
	if len(rtItem.DependedBy) != 0 {
		t.Fatalf("expected DependedBy to exclude optional dependent, got %v", rtItem.DependedBy)
	}

	_ = os.Remove(outPath)
	if _, err := m.Start(context.Background(), "soft-app"); err != nil {
		t.Fatalf("start soft-app with compatible runtime: %v", err)
	}
	wantDir := m.pkgDir("opt-rt")
	wantBin := filepath.Join(wantDir, "bin", "rt")
	waitForCondition(t, 3*time.Second, "soft-app reused runtime output", func() bool {
		b, err := os.ReadFile(outPath)
		return err == nil && strings.Contains(string(b), "DEP_BIN="+wantBin)
	})
	out3, _ := os.ReadFile(outPath)
	if !strings.Contains(string(out3), "DEP_DIR="+wantDir) || !strings.Contains(string(out3), "BOX="+boxPath) {
		t.Fatalf("expected injected dep vars and builtin box, got:\n%s", out3)
	}

	// 4. Removing runtime succeeds when only optional dependents exist.
	if err := m.Remove(context.Background(), "opt-rt"); err != nil {
		t.Fatalf("removing runtime with only optional dependent failed: %v", err)
	}
}
