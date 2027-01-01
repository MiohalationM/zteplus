package rpkghost

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
