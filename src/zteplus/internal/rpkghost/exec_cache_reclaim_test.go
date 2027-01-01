package rpkghost

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"zteplus/internal/rpkg"
	"zteplus/internal/util"
)

func TestInPlaceUpgradeReclaimsStoppedRuntimeCacheBeforeSpaceError(t *testing.T) {
	root := t.TempDir()
	runDir := t.TempDir()
	const floor int64 = 2560 * 1024

	var freeMu sync.Mutex
	rootFree := func() int64 { return 64 << 20 }
	tmpBudget := int64(0)
	freeFn := func(p string) (int64, error) {
		freeMu.Lock()
		defer freeMu.Unlock()
		if p == runDir || strings.HasPrefix(p, runDir+string(filepath.Separator)) {
			return tmpBudget - util.DirSizeBytes(runDir), nil
		}
		return rootFree(), nil
	}

	m, err := New(Options{
		Root:          root,
		Runtime:       runDir,
		Floor:         floor,
		DisableCgroup: true,
		Free:          freeFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	pkgV1, _ := buildSizedCustomPluginPkg(t, "inplace-reclaim", "1.0.0", "#!/bin/sh\nsleep 30\n", 512<<10)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkgV1), int64(len(pkgV1)), nil, "", 0); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	if _, err := m.Start(t.Context(), "inplace-reclaim"); err != nil {
		t.Fatalf("start v1: %v", err)
	}

	// Seed a stopped plugin's regenerable cache and an unreferenced .exec-cache entry.
	staleCache := filepath.Join(runDir, "stopped-other", "cache")
	if err := os.MkdirAll(staleCache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleCache, "blob.tmp"), bytes.Repeat([]byte("S"), 600<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	staleExec := filepath.Join(runDir, ".exec-cache", strings.Repeat("a", 64))
	if err := os.MkdirAll(staleExec, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleExec, "old-bin"), bytes.Repeat([]byte("E"), 600<<10), 0o755); err != nil {
		t.Fatal(err)
	}

	livePkgDir := filepath.Join(root, "inplace-reclaim", "pkg")
	liveConfigDir := filepath.Join(root, "inplace-reclaim", "config")
	liveValuesPath := filepath.Join(root, "inplace-reclaim", "values.json")
	oldSize := util.DirSizeBytes(livePkgDir)
	valInfo, err := os.Stat(liveValuesPath)
	if err != nil {
		t.Fatal(err)
	}
	totalLive := oldSize + util.DirSizeBytes(liveConfigDir) + valInfo.Size()
	usedBefore := util.DirSizeBytes(runDir)

	pkgV2, v2Exp := buildSizedCustomPluginPkg(t, "inplace-reclaim", "2.0.0", "#!/bin/sh\nsleep 30\n", 520<<10)
	const tightReserve int64 = 64 * 1024
	freeMu.Lock()
	rootFree = func() int64 {
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			return floor + tightReserve + v2Exp - oldSize/2
		}
		return floor + tightReserve + v2Exp + oldSize/2
	}
	// Tight enough to fail BEFORE reclaiming staleCache/staleExec, roomy AFTER reclaiming them.
	tmpBudget = usedBefore + totalLive + (4 << 20) - (512 << 10)
	freeMu.Unlock()

	item, err := m.Install(t.Context(), bytes.NewReader(pkgV2), int64(len(pkgV2)), nil, "", 0)
	if err != nil {
		t.Fatalf("expected in-place upgrade to succeed after reclaiming stopped cache, got: %v", err)
	}
	if item.Manifest.Version != "2.0.0" || !item.Running {
		t.Fatalf("expected v2.0.0 running after in-place upgrade, got %+v", item)
	}
	if _, statErr := os.Stat(staleCache); !os.IsNotExist(statErr) {
		t.Fatalf("expected stopped plugin cache reclaimed, stat err=%v", statErr)
	}
	if _, statErr := os.Stat(staleExec); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale .exec-cache reclaimed, stat err=%v", statErr)
	}
}

func TestResolveExecPathReclaimsStoppedPluginCacheOnTmpfsShortfall(t *testing.T) {
	root := t.TempDir()
	runDir := t.TempDir()

	// Seed a stopped plugin cache dir taking 512 KiB on the simulated tmpfs.
	stoppedCache := filepath.Join(runDir, "idle-plugin", "cache")
	if err := os.MkdirAll(stoppedCache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stoppedCache, "junk"), bytes.Repeat([]byte("J"), 512<<10), 0o600); err != nil {
		t.Fatal(err)
	}

	pkgDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	payload := append([]byte("#!/bin/sh\n# "), bytes.Repeat([]byte("P"), 64<<10)...)
	if err := os.WriteFile(filepath.Join(pkgDir, "bin", "run.sh"), payload, 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulated tmpfs capacity leaves only 8 MiB - 128 KiB free while stoppedCache is present,
	// so resolveExecPathLocked fails headroom check until stoppedCache is reclaimed.
	tmpTotal := util.DirSizeBytes(runDir) + execCacheHeadroomBytes - (128 << 10)
	m, err := New(Options{
		Root:              root,
		Runtime:           runDir,
		DisableCgroup:     true,
		MaxExecCacheBytes: 16 << 20,
		Free: func(string) (int64, error) {
			return tmpTotal - util.DirSizeBytes(runDir), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	m.mu.Lock()
	staged, dig, err := m.resolveExecPathLocked(t.Context(), pkgDir, "bin/run.sh", "", false)
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("resolveExecPathLocked should reclaim stopped plugin cache and succeed, got: %v", err)
	}
	if staged == "" || dig == "" {
		t.Fatalf("expected non-empty staged path and digest, got %q %q", staged, dig)
	}
	if _, statErr := os.Stat(stoppedCache); !os.IsNotExist(statErr) {
		t.Fatalf("expected stopped plugin cache removed, stat err=%v", statErr)
	}
}

func TestDynamicExecCacheBudgetAndMemAvailableGuard(t *testing.T) {
	cacheRoot := filepath.Join(t.TempDir(), ".exec-cache")

	// 1. Dynamic mode (maxBudget == 0) allows staging bounded by real tmpfs & MemAvailable
	// without being artificially clamped to the legacy 48 MiB static cap.
	info, err := execCacheCopyLimitInfoPolicy(cacheRoot, 40<<20, USBMaxExpanded, execCachePolicy{
		headroom:   8 << 20,
		memFloor:   80 << 20,
		freeFn:     func(string) (int64, error) { return 65 << 20, nil },
		memAvailFn: func() (int64, error) { return 280 << 20, nil },
		usbHint:    true,
	})
	if err != nil {
		t.Fatalf("dynamic budget with 65 MiB tmpfs & 280 MiB RAM failed: %v", err)
	}
	if info.allowed != 57<<20 {
		t.Fatalf("allowed = %d, want 57 MiB", info.allowed)
	}

	// 2. Real MemAvailable floor overrides ample tmpfs to prevent OOM and includes ext4 hint for USB.
	_, err = execCacheCopyLimitInfoPolicy(cacheRoot, 20<<20, USBMaxExpanded, execCachePolicy{
		headroom:   8 << 20,
		memFloor:   80 << 20,
		freeFn:     func(string) (int64, error) { return 65 << 20, nil },
		memAvailFn: func() (int64, error) { return 90 << 20, nil },
		usbHint:    true,
	})
	if !errors.Is(err, ErrSpace) {
		t.Fatalf("low MemAvailable got %v, want ErrSpace", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "系统可用内存不足") || !strings.Contains(msg, "ext4") || strings.Contains(msg, "可用闪存空间不足") {
		t.Fatalf("unexpected low-RAM error message: %s", msg)
	}

	// 3. Real MemAvailable read failure fails closed; ErrUnsupported gracefully falls back to tmpfs.
	if _, err := execCacheCopyLimitInfoPolicy(cacheRoot, 1<<20, USBMaxExpanded, execCachePolicy{
		headroom:   8 << 20,
		memFloor:   80 << 20,
		freeFn:     func(string) (int64, error) { return 65 << 20, nil },
		memAvailFn: func() (int64, error) { return 0, errors.New("procfs unreadable") },
	}); !errors.Is(err, ErrSpace) {
		t.Fatalf("MemAvailable error should fail closed with ErrSpace, got %v", err)
	}
	info, err = execCacheCopyLimitInfoPolicy(cacheRoot, 1<<20, USBMaxExpanded, execCachePolicy{
		headroom:   8 << 20,
		memFloor:   80 << 20,
		freeFn:     func(string) (int64, error) { return 65 << 20, nil },
		memAvailFn: func() (int64, error) { return 0, errors.ErrUnsupported },
	})
	if err != nil || info.allowed != 57<<20 {
		t.Fatalf("ErrUnsupported should defer to tmpfs watermark, got info=%+v err=%v", info, err)
	}

	// 4. Low MemAvailable recovers automatically when stopped plugin cache in tmpfs is reclaimed.
	root := t.TempDir()
	runDir := t.TempDir()
	stoppedCache := filepath.Join(runDir, "idle-other", "cache")
	if err := os.MkdirAll(stoppedCache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stoppedCache, "blob"), bytes.Repeat([]byte("M"), 512<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "bin", "run.sh"), append([]byte("#!/bin/sh\n# "), bytes.Repeat([]byte("P"), 128<<10)...), 0o755); err != nil {
		t.Fatal(err)
	}
	const memFloor int64 = 80 << 20
	baseAvail := memFloor + (64 << 10) + util.DirSizeBytes(runDir)
	m, err := New(Options{
		Root:                   root,
		Runtime:                runDir,
		DisableCgroup:          true,
		ExecCacheHeadroomBytes: 8 << 20,
		ExecCacheMemFloorBytes: memFloor,
		Free:                   func(string) (int64, error) { return 64 << 20, nil },
		MemAvailable:           func() (int64, error) { return baseAvail - util.DirSizeBytes(runDir), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	m.mu.Lock()
	staged, _, err := m.resolveExecPathLocked(t.Context(), pkgDir, "bin/run.sh", "", false)
	m.mu.Unlock()
	if err != nil || staged == "" {
		t.Fatalf("expected MemAvailable pressure to reclaim stopped cache and succeed, got path=%q err=%v", staged, err)
	}
	if _, statErr := os.Stat(stoppedCache); !os.IsNotExist(statErr) {
		t.Fatalf("expected stopped cache reclaimed under MemAvailable pressure, stat err=%v", statErr)
	}
}

func TestExplicitStopEvictsExecCacheWhileRestartPreservesAndUpgradePrePrunes(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz binary not available")
	}
	runDir := t.TempDir()
	// Budget allows one ~8 KiB binary at a time, NOT two simultaneously.
	m, err := New(Options{
		Root:              t.TempDir(),
		Runtime:           runDir,
		LANIP:             netip.MustParseAddr("127.0.0.1"),
		MaxExecCacheBytes: 12000,
		Free:              func(string) (int64, error) { return 64 << 20, nil },
		DisableCgroup:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	makePkg := func(id, ver, tag string) []byte {
		return packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: id, Name: id, Version: ver, Arch: rpkg.ArchAny,
			Kind: rpkg.KindService, Entry: "bin/run.sh", EntryMode: rpkg.EntryModeXZRuntime,
		}, map[string]string{
			"bin/run.sh": "#!/bin/sh\n# " + tag + " " + strings.Repeat("X", 8000) + "\nexec sleep 30\n",
		}, true)
	}

	// 1. Start plugin -> .exec-cache entry created.
	v1 := makePkg("dyn-app", "1.0.0", "v1")
	if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	if _, err := m.Start(t.Context(), "dyn-app"); err != nil {
		t.Fatalf("start v1: %v", err)
	}
	dig1 := m.plugins["dyn-app"].rec.EntrySHA256
	dir1 := filepath.Join(m.execCacheRoot(), dig1)
	if _, err := os.Stat(dir1); err != nil {
		t.Fatalf("expected v1 cached at %s: %v", dir1, err)
	}

	// 2. Restart keeps the entry intact (no unnecessary eviction on hot restart).
	if _, err := m.Restart(t.Context(), "dyn-app"); err != nil {
		t.Fatalf("restart v1: %v", err)
	}
	if _, err := os.Stat(dir1); err != nil {
		t.Fatalf("expected v1 cache preserved across Restart: %v", err)
	}

	// 3. Upgrade v1 -> v2 while running: pre-prune clears v1 before v2 starts so tight budget passes cleanly.
	v2 := makePkg("dyn-app", "2.0.0", "v2")
	item, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
	if err != nil {
		t.Fatalf("upgrade v1->v2 under tight exec-cache budget failed: %v", err)
	}
	if !item.Running || item.Manifest.Version != "2.0.0" {
		t.Fatalf("expected v2 running, got %+v", item)
	}
	dig2 := m.plugins["dyn-app"].rec.EntrySHA256
	if dig2 == dig1 {
		t.Fatal("expected distinct v2 digest")
	}
	if _, err := os.Stat(dir1); !os.IsNotExist(err) {
		t.Fatalf("expected old v1 cache %s pruned during upgrade, stat err=%v", dir1, err)
	}
	dir2 := filepath.Join(m.execCacheRoot(), dig2)
	if _, err := os.Stat(dir2); err != nil {
		t.Fatalf("expected v2 cached at %s: %v", dir2, err)
	}

	// 4. Explicit Stop immediately evicts v2's .exec-cache entry (freeing tmpfs RAM right away).
	if _, err := m.Stop(t.Context(), "dyn-app", false); err != nil {
		t.Fatalf("stop v2: %v", err)
	}
	if _, err := os.Stat(dir2); !os.IsNotExist(err) {
		t.Fatalf("expected explicit Stop to immediately evict %s, stat err=%v", dir2, err)
	}
}
