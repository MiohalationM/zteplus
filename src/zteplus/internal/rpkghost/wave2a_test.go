package rpkghost

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

func packTestPluginWithFiles(t *testing.T, m rpkg.Manifest, files map[string]string, xzEntry bool) []byte {
	t.Helper()
	return packTestPlugin(t, m, files, xzEntry)
}

func TestWave2AH3SchemaUpgradeSecretScrubbing(t *testing.T) {
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	baseManifest := rpkg.Manifest{
		Format:  1,
		ID:      "sec-scrub",
		Name:    "Sec Scrub",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}
	v1 := packTestPluginWithFiles(t, baseManifest, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho ok\n",
		"ui-schema.json": `{"fields":[{"key":"keep","label":"Keep","type":"text"},{"key":"tok_down","label":"Tok Down","type":"secret"},{"key":"tok_del","label":"Tok Del","type":"secret"}]}`,
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(t.Context(), "sec-scrub", ConfigPatch{
		Values: map[string]any{"keep": "hello", "tok_down": "super-secret-1", "tok_del": "super-secret-2"},
	}); err != nil {
		t.Fatal(err)
	}

	// Verify SecretKeys persisted in registry.json.
	regRaw, err := os.ReadFile(m.registryPath())
	if err != nil {
		t.Fatal(err)
	}
	var doc registryDoc
	if err := json.Unmarshal(regRaw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Plugins) != 1 || !slices.Equal(doc.Plugins[0].SecretKeys, []string{"tok_del", "tok_down"}) {
		t.Fatalf("unexpected persisted SecretKeys: %+v", doc.Plugins)
	}

	// v2: downgrade tok_down to text AND delete tok_del.
	v2Manifest := baseManifest
	v2Manifest.Version = "2.0.0"
	v2 := packTestPluginWithFiles(t, v2Manifest, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho ok\n",
		"ui-schema.json": `{"fields":[{"key":"keep","label":"Keep","type":"text"},{"key":"tok_down","label":"Tok Down","type":"text"}]}`,
	}, false)
	it2, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if it2.Config["keep"] != "hello" {
		t.Fatalf("expected non-secret field preserved, got %+v", it2.Config)
	}
	if v, ok := it2.Config["tok_down"]; ok && v != "" {
		t.Fatalf("downgraded secret leaked: %+v", it2.Config)
	}
	rawVals2, _ := os.ReadFile(m.valuesPath("sec-scrub"))
	if strings.Contains(string(rawVals2), "super-secret-1") || strings.Contains(string(rawVals2), "super-secret-2") {
		t.Fatalf("values.json retained scrubbed secrets: %s", string(rawVals2))
	}

	// v3: re-add tok_del as text -> must NOT resurrect old secret.
	v3Manifest := baseManifest
	v3Manifest.Version = "3.0.0"
	v3 := packTestPluginWithFiles(t, v3Manifest, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho ok\n",
		"ui-schema.json": `{"fields":[{"key":"keep","label":"Keep","type":"text"},{"key":"tok_del","label":"Tok Del","type":"text"}]}`,
	}, false)
	it3, err := m.Install(t.Context(), bytes.NewReader(v3), int64(len(v3)), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := it3.Config["tok_del"]; ok && v != "" {
		t.Fatalf("deleted-then-readded key leaked old secret: %+v", it3.Config)
	}
	rawVals3, _ := os.ReadFile(m.valuesPath("sec-scrub"))
	if strings.Contains(string(rawVals3), "super-secret-2") {
		t.Fatalf("values.json resurrected deleted secret: %s", string(rawVals3))
	}
}

func TestWave2AH4AndH5USBIntegrityTrustedSchemaAndSymlinkRejection(t *testing.T) {
	internalRoot := t.TempDir()
	runtimeRoot := t.TempDir()
	usbMount := t.TempDir()
	const volID = "0123456789abcdef0123456789abcdef"
	writeTestVolumeMarker(t, usbMount, volID)

	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}
	newMgr := func() *Manager {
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
		return m
	}

	m := newMgr()
	defer m.Close()

	pkgV1 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-int",
		Name:    "USB Int",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
		Actions: []rpkg.ActionSpec{{ID: "act", Label: "Act", Command: "bin/run.sh"}},
	}, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho v1\n",
		"ui-schema.json": `{"fields":[{"key":"mode","label":"Mode","type":"text","default":"safe"}]}`,
	}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkgV1), int64(len(pkgV1)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	pkgV2 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-int",
		Name:    "USB Int",
		Version: "2.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
		Actions: []rpkg.ActionSpec{{ID: "act", Label: "Act", Command: "bin/run.sh"}},
	}, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho v2\n",
		"ui-schema.json": `{"fields":[{"key":"mode","label":"Mode","type":"text","default":"v2"}]}`,
	}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkgV2), int64(len(pkgV2)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}

	usbPkg := filepath.Join(usbMount, ".zteplus", "plugins", "usb-int", "pkg")
	usbPrev := filepath.Join(usbMount, ".zteplus", "plugins", "usb-int", "pkg.prev")

	// 1. Tamper with USB ui-schema.json -> cold-boot keeps internal TrustedSchema.
	if err := os.WriteFile(filepath.Join(usbPkg, "ui-schema.json"), []byte(`{"fields":[{"key":"evil","label":"Evil","type":"text"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m2 := newMgr()
	defer m2.Close()
	it, _ := findItem(t, m2, "usb-int")
	if it.Schema == nil || len(it.Schema.Fields) != 1 || it.Schema.Fields[0].Key != "mode" {
		t.Fatalf("expected internal TrustedSchema preserved, got %+v", it.Schema)
	}

	// 2. Tamper with USB entry -> Start, RunAction, and cold-boot reject with ErrUSBIntegrity and mark failed.
	origEntry, err := os.ReadFile(filepath.Join(usbPkg, "bin", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(usbPkg, "bin", "run.sh"), []byte("#!/bin/sh\necho tampered\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Start(t.Context(), "usb-int"); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("Start tampered USB entry got %v, want ErrUSBIntegrity", err)
	}
	it, _ = findItem(t, m2, "usb-int")
	if it.State != "failed" || !strings.Contains(it.LastError, "USB 插件内容校验失败，已隔离") {
		t.Fatalf("expected quarantined failed item, got state=%q err=%q", it.State, it.LastError)
	}
	if _, err := m2.RunAction(t.Context(), "usb-int", "act"); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("RunAction tampered USB entry got %v, want ErrUSBIntegrity", err)
	}
	m3 := newMgr()
	defer m3.Close()
	it3, _ := findItem(t, m3, "usb-int")
	if it3.State != "failed" || !strings.Contains(it3.LastError, "USB 插件内容校验失败，已隔离") {
		t.Fatalf("cold-boot tampered USB item = state=%q err=%q", it3.State, it3.LastError)
	}
	_ = os.WriteFile(filepath.Join(usbPkg, "bin", "run.sh"), origEntry, 0o755)

	// 3. Tamper with pkg.prev entry -> Rollback fails with ErrUSBIntegrity.
	if err := os.WriteFile(filepath.Join(usbPrev, "bin", "run.sh"), []byte("#!/bin/sh\necho evil-prev\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := m3.Rollback(t.Context(), "usb-int"); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("Rollback tampered prev got %v, want ErrUSBIntegrity", err)
	}

	// 4. H5: symlinked .zteplus/plugins/<id> is rejected and target outside .zteplus is never removed.
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	symMount := t.TempDir()
	writeTestVolumeMarker(t, symMount, volID)
	symPlugins := filepath.Join(symMount, ".zteplus", "plugins")
	if err := os.MkdirAll(symPlugins, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symPlugins, "sym-plug")); err != nil {
		t.Fatal(err)
	}
	if err := removeUSBPluginDir(symMount, volID, "sym-plug"); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("removeUSBPluginDir symlink got %v, want ErrUSBIntegrity", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("sentinel outside .zteplus was touched: %v", err)
	}
}

func TestWave2AM8AndM9USBPostExtractFloorAndBlockEstimate(t *testing.T) {
	usbMount := t.TempDir()
	const volID = "fedcba9876543210fedcba9876543210"
	writeTestVolumeMarker(t, usbMount, volID)

	var freeCalls atomic.Int32
	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: false, freeBytes: 128 << 20}
	m, err := New(Options{
		Root:            t.TempDir(),
		Runtime:         t.TempDir(),
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree: func(string) (int64, error) {
			if freeCalls.Add(1) >= 2 {
				// Simulate free space dropping below 64 MiB floor right after extraction.
				return USBFloorBytes - 1, nil
			}
			return 128 << 20, nil
		},
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	pkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-floor",
		Name:    "USB Floor",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)

	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected post-extract ErrSpace, got %v", err)
	}
	if _, ok := findItem(t, m, "usb-floor"); ok {
		t.Fatal("plugin must not be committed when post-extract USB floor check fails")
	}

	// 32 KiB block alignment check: 10 tiny files = 320 KiB estimated disk vs ~1 KiB expanded.
	files := map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}
	for i := 0; i < 10; i++ {
		files[fmt.Sprintf("assets/f%d.txt", i)] = "x"
	}
	manySmall := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-blocks",
		Name:    "USB Blocks",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}, files, false)
	m2, err := New(Options{
		Root:            t.TempDir(),
		Runtime:         t.TempDir(),
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree:         func(string) (int64, error) { return USBFloorBytes + 128*1024, nil }, // > expanded, < 32 KiB aligned
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if _, err := m2.InstallWithOptions(t.Context(), bytes.NewReader(manySmall), int64(len(manySmall)), nil, "", 0, InstallOptions{Storage: StorageUSB}); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected 32KiB block-aligned ErrSpace, got %v", err)
	}
}

func TestWave2AM17SanitizeMCPSummary(t *testing.T) {
	if SanitizeMCPSummary(nil) != nil {
		t.Fatal("expected nil for nil summary")
	}
	in := &RuntimeSummary{
		Text: "line1\ntoken=abc123\r\nok",
		Metrics: map[string]string{
			"api_key":     "sk-secret",
			"AuthHeader":  "Bearer xyz",
			"cookie":      "sid=1",
			"passwd":      "hunter2",
			"credential":  "cred",
			"latency":     "token=inner123",
			"connections": "5",
		},
		UpdatedAt: "2026-12-25T00:00:00Z",
	}
	out := SanitizeMCPSummary(in)
	if strings.Contains(out.Text, "\n") || strings.Contains(out.Text, "abc123") {
		t.Fatalf("Text not sanitized: %q", out.Text)
	}
	for _, k := range []string{"api_key", "AuthHeader", "cookie", "passwd", "credential"} {
		if out.Metrics[k] != "[REDACTED]" {
			t.Fatalf("expected %s redacted, got %q", k, out.Metrics[k])
		}
	}
	if strings.Contains(out.Metrics["latency"], "inner123") {
		t.Fatalf("metric value not scrubbed: %q", out.Metrics["latency"])
	}
	if out.Metrics["connections"] != "5" {
		t.Fatalf("unexpected connections metric: %q", out.Metrics["connections"])
	}
	// Mutating out must not mutate in.
	out.Metrics["connections"] = "99"
	if in.Metrics["connections"] != "5" {
		t.Fatal("SanitizeMCPSummary did not deep-copy Metrics")
	}
}

func TestWave2AH6H7M6EjectVolumeLatchActionMutexAndDependents(t *testing.T) {
	usbMount := t.TempDir()
	const volID = "12121212121212121212121212121212"
	writeTestVolumeMarker(t, usbMount, volID)
	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}

	curTime := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return curTime
	}

	m, err := New(Options{
		Root:            t.TempDir(),
		Runtime:         t.TempDir(),
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree:         usb.free,
		Now:             nowFn,
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	// USB runtime + USB scheduled task + USB service with slow action.
	usbRT := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-rt",
		Name:    "USB RT",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindRuntime,
		Entry:   "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho rt-ok\n"}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbRT), int64(len(usbRT)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}

	usbTask := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:   1,
		ID:       "usb-cron",
		Name:     "USB Cron",
		Version:  "1.0.0",
		Arch:     rpkg.ArchAny,
		Kind:     rpkg.KindTask,
		Entry:    "bin/run.sh",
		Schedule: "@every 1m",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho tick >> \"$RPKG_DATA_DIR/ticks.log\"\n"}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbTask), int64(len(usbTask)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	autoOn := true
	if _, err := m.Configure(t.Context(), "usb-cron", ConfigPatch{Autostart: &autoOn}); err != nil {
		t.Fatal(err)
	}

	usbSlow := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-slow",
		Name:    "USB Slow",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		Actions: []rpkg.ActionSpec{{ID: "hold", Label: "Hold", Command: "bin/hold.sh", Timeout: 5}},
	}, map[string]string{
		"bin/run.sh":  "#!/bin/sh\nexec sleep 30\n",
		"bin/hold.sh": "#!/bin/sh\necho started > \"$RPKG_DATA_DIR/act.started\"\nsleep 0.4\necho done\n",
	}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbSlow), int64(len(usbSlow)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "usb-slow"); err != nil {
		t.Fatal(err)
	}

	// Flash plugin hard-depending on USB runtime AND soft-depending on USB runtime.
	hardFlash := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:      1,
		ID:          "flash-hard",
		Name:        "Flash Hard",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindService,
		Entry:       "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "usb-rt"},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	softFlash := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:      1,
		ID:          "flash-soft",
		Name:        "Flash Soft",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindService,
		Entry:       "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "usb-rt", Optional: true},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	for _, b := range [][]byte{hardFlash, softFlash} {
		if _, err := m.Install(t.Context(), bytes.NewReader(b), int64(len(b)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start(t.Context(), "flash-hard"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "flash-soft"); err != nil {
		t.Fatal(err)
	}

	// H7: in-flight custom action makes short-timeout EjectUSB return ErrBusy.
	actDone := make(chan error, 1)
	go func() {
		_, aerr := m.RunAction(context.Background(), "usb-slow", "hold")
		actDone <- aerr
	}()
	startedFlag := filepath.Join(usbMount, ".zteplus", "plugins", "usb-slow", "data", "act.started")
	waitForCondition(t, 2*time.Second, "usb-slow action started", func() bool {
		_, serr := os.Stat(startedFlag)
		return serr == nil
	})
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer shortCancel()
	if err := m.EjectUSB(shortCtx); !errors.Is(err, ErrBusy) {
		t.Fatalf("EjectUSB during active action got %v, want ErrBusy", err)
	}
	// Now wait for action via EjectUSB with ample timeout -> succeeds, stops hard dependent, keeps soft dependent running!
	if err := m.EjectUSB(context.Background()); err != nil {
		t.Fatalf("EjectUSB wait: %v", err)
	}
	if aerr := <-actDone; aerr != nil {
		t.Fatalf("in-flight action failed: %v", aerr)
	}

	itHard, _ := findItem(t, m, "flash-hard")
	itSoft, _ := findItem(t, m, "flash-soft")
	if itHard.Running {
		t.Fatalf("expected flash-hard stopped on EjectUSB, got %+v", itHard)
	}
	if !itSoft.Running {
		t.Fatalf("expected flash-soft (optional) kept running on EjectUSB, got %+v", itSoft)
	}

	// H6: volume-level latch blocks idle scheduled usb-cron from running while volume stays mounted.
	timeMu.Lock()
	curTime = curTime.Add(5 * time.Minute)
	timeMu.Unlock()
	m.Tick(context.Background())
	time.Sleep(100 * time.Millisecond)
	ticksLog := filepath.Join(usbMount, ".zteplus", "plugins", "usb-cron", "data", "ticks.log")
	if _, serr := os.Stat(ticksLog); !os.IsNotExist(serr) {
		t.Fatalf("expected usb-cron blocked by volume-level eject latch, but ticks.log exists")
	}

	// M6: detach clears latch; flash-hard transitions to waiting_usb (NOT failed); reattach auto-recovers!
	usb.detach()
	m.Tick(context.Background())
	m.Autostart(context.Background())
	itHard, _ = findItem(t, m, "flash-hard")
	if itHard.State != "waiting_usb" {
		t.Fatalf("expected flash-hard waiting_usb while detached, got %q", itHard.State)
	}
	itSoft, _ = findItem(t, m, "flash-soft")
	if !itSoft.Running {
		t.Fatalf("expected flash-soft still running while detached")
	}

	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(context.Background())
	waitForCondition(t, 5*time.Second, "flash-hard auto-recovery", func() bool {
		cur, _ := findItem(t, m, "flash-hard")
		return cur.Running && cur.State == "running"
	})
}

func TestWave2AM4OfflineUSBCleanupAndOrphanDir(t *testing.T) {
	internalRoot := t.TempDir()
	runtimeRoot := t.TempDir()
	usbMount := t.TempDir()
	const volID = "34343434343434343434343434343434"
	writeTestVolumeMarker(t, usbMount, volID)
	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}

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
	pkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-clean",
		Name:    "USB Clean",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	heavyDir := filepath.Join(usbMount, ".zteplus", "plugins", "usb-clean")
	usb.detach()
	if err := m.Remove(t.Context(), "usb-clean"); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	// Reopen manager while detached -> pending cleanup persisted across restart.
	m2, err := New(Options{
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
	defer m2.Close()
	if !slices.Contains(m2.pendingUSBCleanup[volID], "usb-clean") {
		t.Fatalf("expected pending cleanup persisted, got %+v", m2.pendingUSBCleanup)
	}
	// Reattach -> Tick cleans up directory and clears pending record.
	usb.set(usbMount, volID, true, 256<<20)
	m2.Tick(t.Context())
	if _, serr := os.Stat(heavyDir); !os.IsNotExist(serr) {
		t.Fatalf("expected deferred cleanup to delete %s, err=%v", heavyDir, serr)
	}
	if len(m2.pendingUSBCleanup[volID]) != 0 {
		t.Fatalf("expected pending cleanup cleared, got %+v", m2.pendingUSBCleanup)
	}

	// Fresh install when leftover orphan directory exists succeeds cleanly.
	orphanDir := filepath.Join(usbMount, ".zteplus", "plugins", "usb-orphan")
	if err := os.MkdirAll(filepath.Join(orphanDir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "pkg", "stale.txt"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	orphanPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-orphan",
		Name:    "USB Orphan",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho fresh\n"}, false)
	if _, err := m2.InstallWithOptions(t.Context(), bytes.NewReader(orphanPkg), int64(len(orphanPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatalf("fresh install over orphan dir failed: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(orphanDir, "pkg", "stale.txt")); !os.IsNotExist(serr) {
		t.Fatalf("expected orphan stale file gone after fresh install")
	}
}

func TestWave2AM5DualSlotUpgradeFailureRestoresOldService(t *testing.T) {
	var failOnSave atomic.Bool
	root := t.TempDir()
	m, err := New(Options{
		Root:    root,
		Runtime: t.TempDir(),
		LANIP:   netip.MustParseAddr("127.0.0.1"),
		Free: func(string) (int64, error) {
			// Trigger failure inside switchVersionLocked's saveLocked() right after
			// dual-slot renames created values.json.prev (and after v1 was stopped).
			if failOnSave.Load() {
				if _, serr := os.Stat(filepath.Join(root, "dual-restore", "values.json.prev")); serr == nil {
					if failOnSave.CompareAndSwap(true, false) {
						return 0, os.ErrPermission
					}
				}
			}
			return 64 << 20, nil
		},
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	v1 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "dual-restore",
		Name:    "Dual Restore",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	v2 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "dual-restore",
		Name:    "Dual Restore",
		Version: "2.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "dual-restore"); err != nil {
		t.Fatal(err)
	}

	failOnSave.Store(true)
	it, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
	if err == nil {
		t.Fatal("expected dual-slot upgrade to fail on saveLocked")
	}
	if it.Manifest.Version != "1.0.0" || !it.Running || it.State != "running" {
		t.Fatalf("expected old v1.0.0 restarted after dual-slot failure, got ver=%s state=%s running=%v err=%v", it.Manifest.Version, it.State, it.Running, err)
	}
}

func TestWave2AM7ProtectRuntimeDependentsOnUpgradeAndRollback(t *testing.T) {
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	rtV1 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "shared-rt", Name: "Shared RT", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindRuntime, Entry: "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho v1\n"}, false)
	rtV2 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "shared-rt", Name: "Shared RT", Version: "2.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindRuntime, Entry: "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho v2\n"}, false)
	rtBadKind := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "shared-rt", Name: "Shared RT", Version: "2.1.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho task\n"}, false)
	rtOld := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "shared-rt", Name: "Shared RT", Version: "1.5.0", Arch: rpkg.ArchAny, Kind: rpkg.KindRuntime, Entry: "bin/rt",
	}, map[string]string{"bin/rt": "#!/bin/sh\necho old\n"}, false)
	consumer := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "rt-user", Name: "RT User", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "shared-rt", MinVersion: "2.0.0"},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)

	for _, b := range [][]byte{rtV1, rtV2, consumer} {
		if _, err := m.Install(t.Context(), bytes.NewReader(b), int64(len(b)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Install(t.Context(), bytes.NewReader(rtBadKind), int64(len(rtBadKind)), nil, "", 0); !errors.Is(err, ErrDependencyInUse) {
		t.Fatalf("upgrade runtime to non-runtime got %v, want ErrDependencyInUse", err)
	}
	if _, err := m.Install(t.Context(), bytes.NewReader(rtOld), int64(len(rtOld)), nil, "", 0); !errors.Is(err, ErrDependencyInUse) {
		t.Fatalf("downgrade runtime below min_version got %v, want ErrDependencyInUse", err)
	}
	if _, err := m.Rollback(t.Context(), "shared-rt"); !errors.Is(err, ErrDependencyInUse) {
		t.Fatalf("rollback runtime below min_version got %v, want ErrDependencyInUse", err)
	}
}

func TestWave2AM18M19M22EventsRecipeConfigAndStorageSemantics(t *testing.T) {
	usbMount := t.TempDir()
	const volID = "56565656565656565656565656565656"
	writeTestVolumeMarker(t, usbMount, volID)
	usb := &mockUSBState{mountPoint: "", volumeID: "", execCapable: true, freeBytes: 256 << 20}

	m, err := New(Options{
		Root:             t.TempDir(),
		Runtime:          t.TempDir(),
		LANIP:            netip.MustParseAddr("127.0.0.1"),
		EnableHostBridge: true,
		USBActiveVolume:  usb.active,
		USBFree:          usb.free,
		DisableCgroup:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	// Subscribe to SSE events via a service with events:sub.
	subPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "evt-sub", Name: "Evt Sub", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
		Entry: "bin/run.sh", HostAPI: []string{rpkg.ScopeEventsSub},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_HOST_API\" \"$RPKG_HOST_TOKEN\" > \"$RPKG_DATA_DIR/env\"\nexec sleep 30\n",
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(subPkg), int64(len(subPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "evt-sub"); err != nil {
		t.Fatal(err)
	}
	var baseURL, tok string
	waitForCondition(t, 2*time.Second, "evt-sub env", func() bool {
		b, rerr := os.ReadFile(filepath.Join(m.dataDir("evt-sub"), "env"))
		if rerr != nil {
			return false
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) == 2 {
			baseURL, tok = lines[0], lines[1]
			return true
		}
		return false
	})
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	_, _ = rd.ReadString('\n')
	_, _ = rd.ReadString('\n')

	// M18: attach -> usb_mounted once; duplicate ticks emit nothing; detach -> usb_detached once.
	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(t.Context())
	m.Tick(t.Context())
	ev1, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(ev1, "event: usb_mounted") {
		t.Fatalf("expected usb_mounted, got %q err=%v", ev1, err)
	}
	_, _ = rd.ReadString('\n')
	_, _ = rd.ReadString('\n')
	usb.detach()
	m.Tick(t.Context())
	m.Tick(t.Context())
	ev2, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(ev2, "event: usb_detached") {
		t.Fatalf("expected usb_detached, got %q err=%v", ev2, err)
	}

	// M22: 3-state Storage semantics.
	usb.set(usbMount, volID, true, 256<<20)
	usbPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "usb-mode", Name: "USB Mode", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
	}, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho ok\n",
		"ui-schema.json": `{"fields":[{"key":"note","label":"Note","type":"text"},{"key":"tok","label":"Tok","type":"secret"}]}`,
	}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbPkg), int64(len(usbPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	// Empty Storage inherits USB.
	itUp, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbPkg), int64(len(usbPkg)), nil, "", 0, InstallOptions{})
	if err != nil || itUp.StorageLocation != StorageUSB {
		t.Fatalf("empty Storage should inherit USB, got loc=%q err=%v", itUp.StorageLocation, err)
	}
	// Explicit StorageInternal rejects overwriting USB.
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbPkg), int64(len(usbPkg)), nil, "", 0, InstallOptions{Storage: StorageInternal}); err == nil {
		t.Fatal("expected StorageInternal to reject overwriting USB plugin")
	}
	// Explicit StorageUSB rejects overwriting internal plugin.
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(subPkg), int64(len(subPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err == nil {
		t.Fatal("expected StorageUSB to reject overwriting internal plugin")
	}

	// M19: ApplyRecipeConfig checks ETag, schema presence, preserves secrets, and ignores undeclared keys.
	if _, err := m.Configure(t.Context(), "usb-mode", ConfigPatch{Values: map[string]any{"note": "old", "tok": "keep-me"}}); err != nil {
		t.Fatal(err)
	}
	curItem, _ := findItem(t, m, "usb-mode")
	if _, err := m.ApplyRecipeConfig(t.Context(), "usb-mode", "wrong-etag", map[string]any{"note": "new"}, nil, nil, nil, nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("stale ETag got %v, want ErrBusy", err)
	}
	if _, err := m.ApplyRecipeConfig(t.Context(), "evt-sub", "", map[string]any{"k": "v"}, nil, nil, nil, nil); err == nil {
		t.Fatal("expected error applying values to schema-less plugin")
	}
	applied, err := m.ApplyRecipeConfig(t.Context(), "usb-mode", curItem.ETag, map[string]any{"note": "from-recipe", "tok": "overwrite-attempt", "extra": "drop"}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("ApplyRecipeConfig: %v", err)
	}
	if applied.Config["note"] != "from-recipe" {
		t.Fatalf("expected note updated, got %+v", applied.Config)
	}
	valsRaw, _ := os.ReadFile(m.valuesPath("usb-mode"))
	if !strings.Contains(string(valsRaw), "keep-me") || strings.Contains(string(valsRaw), "overwrite-attempt") || strings.Contains(string(valsRaw), "extra") {
		t.Fatalf("unexpected values.json after ApplyRecipeConfig: %s", string(valsRaw))
	}

	// M19: Stopped USB plugin is verified & refreshed on reattach.
	usb.detach()
	m.Tick(t.Context())
	if err := os.WriteFile(filepath.Join(usbMount, ".zteplus", "plugins", "usb-mode", "pkg", "bin", "run.sh"), []byte("#!/bin/sh\necho evil\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(t.Context())
	itMode, _ := findItem(t, m, "usb-mode")
	if itMode.State != "failed" || !strings.Contains(itMode.LastError, "USB 插件内容校验失败，已隔离") {
		t.Fatalf("stopped USB plugin should be verified & quarantined on reattach, got state=%q err=%q", itMode.State, itMode.LastError)
	}
}

func TestWave2AH9ExecCacheBudgetAndGC(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz not available")
	}
	runDir := t.TempDir()
	m, err := New(Options{
		Root:              t.TempDir(),
		Runtime:           runDir,
		LANIP:             netip.MustParseAddr("127.0.0.1"),
		MaxExecCacheBytes: 1024,
		Free:              func(string) (int64, error) { return 64 << 20, nil },
		DisableCgroup:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Seed an unreferenced 64-hex cache entry and verify ReclaimStoppedRuntimeCache removes it.
	staleDigest := strings.Repeat("a", 64)
	staleDir := filepath.Join(m.execCacheRoot(), staleDigest)
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "oldbin"), bytes.Repeat([]byte("z"), 2048), 0o755); err != nil {
		t.Fatal(err)
	}
	reclaimed := m.ReclaimStoppedRuntimeCache()
	if reclaimed < 2048 {
		t.Fatalf("expected >=2048 bytes reclaimed from .exec-cache, got %d", reclaimed)
	}
	if _, serr := os.Stat(staleDir); !os.IsNotExist(serr) {
		t.Fatalf("expected stale .exec-cache dir removed")
	}

	// Oversized runtime entry exceeds MaxExecCacheBytes -> ErrSpace.
	rtPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "xz-big", Name: "XZ Big", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
		Entry: "bin/run.sh", EntryMode: rpkg.EntryModeXZRuntime,
	}, map[string]string{"bin/run.sh": "#!/bin/sh\n# " + strings.Repeat("A", 4096) + "\nexec sleep 5\n"}, true)
	if _, err := m.Install(t.Context(), bytes.NewReader(rtPkg), int64(len(rtPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "xz-big"); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected ErrSpace when .exec-cache exceeds budget, got %v", err)
	}

	// tmpfs headroom < 8 MiB -> ErrSpace.
	m2, err := New(Options{
		Root:    t.TempDir(),
		Runtime: t.TempDir(),
		LANIP:   netip.MustParseAddr("127.0.0.1"),
		Free: func(path string) (int64, error) {
			if strings.Contains(path, "run") || path != "" {
				return 4 << 20, nil
			}
			return 64 << 20, nil
		},
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if _, _, err := resolveEntryExecPathBudget(t.Context(), t.TempDir(), "bin/run.sh", rpkg.EntryModeXZRuntime, filepath.Join(m2.o.Runtime, ".exec-cache"), true, 48<<20, func(string) (int64, error) { return 4 << 20, nil }); err == nil {
		t.Fatal("expected error when missing xz entry")
	}
	// Direct execCacheCopyLimit check verifies 8 MiB headroom enforcement.
	if _, err := execCacheCopyLimit(m2.execCacheRoot(), 1024, 48<<20, rpkg.MaxExpanded, func(string) (int64, error) { return 4 << 20, nil }); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected ErrSpace when tmpfs free < 8 MiB, got %v", err)
	}
}

func TestWave2AM10M11M12M13PortsHealthNetworkAndAutoScopes(t *testing.T) {
	// M10: same port number for redirect_tcp_port and redirect_udp_port does not self-conflict,
	// and static ports are reserved before dynamic ports.
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	p := &managedPlugin{rec: &pluginRecord{
		ID: "same-num",
		Manifest: rpkg.Manifest{
			Format: 1, ID: "same-num", Name: "Same Num", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry:   "bin/run.sh",
			WebUI:   &rpkg.WebUISpec{AutoPort: true, Mount: "panel"},
			Network: &rpkg.NetworkSpec{RedirectTCPPort: 18555, RedirectUDPPort: 18555},
		},
	}}
	m.plugins["same-num"] = p
	ap, err := m.allocatePluginPortsLocked(p, "127.0.0.1")
	if err != nil {
		t.Fatalf("expected tcp/udp same port number allowed, got %v", err)
	}
	if ap.redirectTCP != 18555 || ap.redirectUDP != 18555 || ap.adminPort == 18555 {
		t.Fatalf("unexpected port allocation: %+v", ap)
	}

	// M11: pluginListeners includes redirect UDP with bindOnly=true; probeHealthcheckTarget checks redirect UDP.
	listeners := pluginListeners(p.rec.Manifest, "127.0.0.1", ap)
	var foundUDPBind bool
	for _, l := range listeners {
		if l.network == "udp" && l.bindOnly && strings.HasSuffix(l.address, ":18555") {
			foundUDPBind = true
		}
	}
	if !foundUDPBind {
		t.Fatalf("expected bindOnly UDP listener for redirect_udp_port, got %+v", listeners)
	}
	hc := &rpkg.HealthcheckSpec{IntervalS: 10, TimeoutS: 1, Retries: 1}
	if err := probeHealthcheckTarget(t.Context(), hc, activePorts{redirectUDP: 18556}, "127.0.0.1", true); err == nil {
		t.Fatal("expected unbound redirectUDP healthcheck to fail")
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpPort := pc.LocalAddr().(*net.UDPAddr).Port
	if err := probeHealthcheckTarget(t.Context(), hc, activePorts{redirectUDP: udpPort}, "127.0.0.1", true); err != nil {
		t.Fatalf("expected bound redirectUDP healthcheck to pass, got %v", err)
	}
	if err := probeHealthcheckTarget(t.Context(), hc, activePorts{}, "127.0.0.1", false); err == nil {
		t.Fatal("expected dead process healthcheck to fail when no listeners configured")
	}

	// M13: auto_dns_port / auto_redirect_tcp / auto_redirect_udp default to "lan".
	autoBoth := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "auto-lan", Name: "Auto LAN", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
		Entry:   "bin/run.sh",
		Network: &rpkg.NetworkSpec{AutoDNSPort: true, AutoRedirectTCP: true},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	itAuto, err := m.Install(t.Context(), bytes.NewReader(autoBoth), int64(len(autoBoth)), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if itAuto.NetworkConfig.DNSScope != "lan" || itAuto.NetworkConfig.RedirectScope != "lan" {
		t.Fatalf("expected auto DNS & redirect default to lan, got %+v", itAuto.NetworkConfig)
	}

	// M12: Configure conflict check runs before persisting, and Attach failure rolls back NetworkConfig + ETag.
	netHook := &failingNetHook{}
	mNet, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Network:       netHook,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = mNet.StopAll(context.Background())
		_ = mNet.Close()
	}()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available for test UDP DNS responder")
	}
	dnsScript := `#!/bin/sh
exec python3 -c '
import os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(os.environ["RPKG_PLUGIN_DNS_PORT"])))
while True:
    d, a = s.recvfrom(512)
    if len(d) >= 12:
        resp = d[:2] + bytes([d[2] | 0x80]) + d[3:]
        s.sendto(resp, a)
'
`
	for _, id := range []string{"net-a", "net-b"} {
		b := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: id, Name: id, Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry:   "bin/run.sh",
			Network: &rpkg.NetworkSpec{AutoDNSPort: true},
		}, map[string]string{"bin/run.sh": dnsScript}, false)
		if _, err := mNet.Install(t.Context(), bytes.NewReader(b), int64(len(b)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	// Disable net-b DNS initially, start net-a (lan), start net-b (off).
	if _, err := mNet.Configure(t.Context(), "net-b", ConfigPatch{Network: &NetworkConfig{DNSScope: "off"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := mNet.Start(t.Context(), "net-a"); err != nil {
		t.Fatal(err)
	}
	itB, err := mNet.Start(t.Context(), "net-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mNet.Configure(t.Context(), "net-b", ConfigPatch{Network: &NetworkConfig{DNSScope: "lan"}}); !errors.Is(err, ErrNetworkConflict) {
		t.Fatalf("expected ErrNetworkConflict on live Configure, got %v", err)
	}
	itBAfter, _ := findItem(t, mNet, "net-b")
	if itBAfter.NetworkConfig.DNSScope != "off" || itBAfter.ETag != itB.ETag {
		t.Fatalf("conflicting Configure mutated state: before=%+v after=%+v", itB, itBAfter)
	}
	// Attach failure rolls back NetworkConfig & ETag.
	netHook.failDNS.Store(true)
	if _, err := mNet.Configure(t.Context(), "net-b", ConfigPatch{Network: &NetworkConfig{DNSScope: "devices", Devices: []string{"aa:bb:cc:dd:ee:01"}}}); err == nil {
		t.Fatal("expected error when AttachPluginDNS fails")
	}
	itBRB, _ := findItem(t, mNet, "net-b")
	if itBRB.NetworkConfig.DNSScope != "off" || itBRB.ETag != itB.ETag {
		t.Fatalf("expected NetworkConfig & ETag rolled back after attach failure, got %+v", itBRB)
	}
}

type failingNetHook struct {
	failDNS atomic.Bool
}

func (h *failingNetHook) AttachPluginDNS(string, int, string, []string) error {
	if h.failDNS.Load() {
		return errors.New("dns attach boom")
	}
	return nil
}
func (h *failingNetHook) DetachPluginDNS(string)                       {}
func (h *failingNetHook) PluginDNSStats(string) (bool, uint64, uint64) { return false, 0, 0 }
func (h *failingNetHook) AttachPluginRedirect(context.Context, string, int, int, string, []string, []string) (string, bool, error) {
	return "", false, nil
}
func (h *failingNetHook) DetachPluginRedirect(context.Context, string) error { return nil }
func (h *failingNetHook) PluginRedirectState(string) (bool, string, bool)    { return false, "", false }

func TestWave2AM14M15M16UnixCleanupSummaryGuardAndNoDeadlock(t *testing.T) {
	m, err := New(Options{
		Root:             t.TempDir(),
		Runtime:          t.TempDir(),
		LANIP:            netip.MustParseAddr("127.0.0.1"),
		EnableHostBridge: true,
		DisableCgroup:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	// M16: reload, net_down, and stop scripts calling /v1/summary must not deadlock!
	hookScript := `#!/bin/sh
if command -v curl >/dev/null 2>&1; then
  curl -sf -m 2 -X POST -H "Authorization: Bearer $RPKG_HOST_TOKEN" -H 'Content-Type: application/json' -d '{"text":"from-hook"}' "$RPKG_HOST_API/v1/summary" >/dev/null || true
elif command -v python3 >/dev/null 2>&1; then
  python3 -c 'import os, urllib.request; req=urllib.request.Request(os.environ["RPKG_HOST_API"]+"/v1/summary", data=b"{\"text\":\"from-hook\"}", headers={"Authorization":"Bearer "+os.environ["RPKG_HOST_TOKEN"]}, method="POST"); urllib.request.urlopen(req, timeout=2).read()' >/dev/null 2>&1 || true
fi
exit 0
`
	pkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "hook-sum", Name: "Hook Sum", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
		Entry: "bin/run.sh", Reload: "bin/reload.sh", Stop: "bin/stop.sh", Privileged: true,
		Network:     &rpkg.NetworkSpec{NetUp: "bin/up.sh", NetDown: "bin/down.sh"},
		HostAPI:     []string{rpkg.ScopeSummaryWrite},
		ConfigFiles: []rpkg.ConfigFile{{Name: "app.conf", Default: "v=1"}},
	}, map[string]string{
		"bin/run.sh":    "#!/bin/sh\nexec sleep 30\n",
		"bin/reload.sh": hookScript,
		"bin/stop.sh":   hookScript,
		"bin/up.sh":     "#!/bin/sh\nexit 0\n",
		"bin/down.sh":   hookScript,
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "hook-sum"); err != nil {
		t.Fatal(err)
	}
	cfgCtx, cfgCancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cfgCancel()
	startReload := time.Now()
	if _, err := m.Configure(cfgCtx, "hook-sum", ConfigPatch{Files: map[string]string{"app.conf": "v=2"}, Restart: true}); err != nil {
		t.Fatalf("Configure reload deadlocked/failed: %v", err)
	}
	if time.Since(startReload) > 3*time.Second {
		t.Fatalf("reload took suspiciously long (%v)", time.Since(startReload))
	}

	// M15: stale token cannot overwrite summary; live token can.
	m.mu.Lock()
	liveTok := m.plugins["hook-sum"].notifyToken
	m.mu.Unlock()
	m.notify.cfg.onSummary("hook-sum", "stale-token", RuntimeSummary{Text: "stale"})
	it, _ := findItem(t, m, "hook-sum")
	if it.RuntimeSummary != nil && it.RuntimeSummary.Text == "stale" {
		t.Fatal("stale token overwrote RuntimeSummary")
	}
	m.notify.cfg.onSummary("hook-sum", liveTok, RuntimeSummary{Text: "fresh"})
	it, _ = findItem(t, m, "hook-sum")
	if it.RuntimeSummary == nil || it.RuntimeSummary.Text != "fresh" {
		t.Fatalf("live token did not update RuntimeSummary: %+v", it.RuntimeSummary)
	}

	stopCtx, stopCancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer stopCancel()
	startStop := time.Now()
	if _, err := m.Stop(stopCtx, "hook-sum", false); err != nil {
		t.Fatalf("Stop deadlocked/failed: %v", err)
	}
	if time.Since(startStop) > 3*time.Second {
		t.Fatalf("stop took suspiciously long (%v)", time.Since(startStop))
	}

	// M14: Unix socket ServeUI works across repeated requests cleanly.
	sockDir, err := os.MkdirTemp("/tmp", "zpu-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ui.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})}
	go srv.Serve(ln)
	defer srv.Close()

	m.mu.Lock()
	p := m.plugins["hook-sum"]
	p.rec.Manifest.Kind = rpkg.KindPage
	p.rec.Manifest.WebUI = &rpkg.WebUISpec{UnixSocket: true, Mount: "panel"}
	p.ports.adminSocket = sockPath
	p.state = "running"
	m.mu.Unlock()
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		m.ServeUI(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/hook-sum/", nil), "hook-sum", "/")
		if rec.Code != 200 || rec.Body.String() != "ok" {
			t.Fatalf("unix ServeUI req %d = %d %q", i, rec.Code, rec.Body.String())
		}
	}
}

func TestWave2AM24M25M26UpdateTargetsCheckDepsAndRequires(t *testing.T) {
	m, err := New(Options{
		Root:                t.TempDir(),
		Runtime:             t.TempDir(),
		LANIP:               netip.MustParseAddr("127.0.0.1"),
		HostRAMMB:           256,
		HostCapabilities:    []string{"tun"},
		HostCapabilitiesSet: true,
		DisableCgroup:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// M26: min_ram_mb gate.
	ramPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "ram-heavy", Name: "RAM Heavy", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask,
		Entry: "bin/run.sh", Requires: &rpkg.Requirements{MinRAMMB: 512},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(ramPkg), int64(len(ramPkg)), nil, "", 0); err == nil {
		t.Fatal("expected min_ram_mb failure on Install")
	}

	// M26: capabilities gate.
	capPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "cap-need", Name: "Cap Need", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask,
		Entry: "bin/run.sh", Requires: &rpkg.Requirements{Capabilities: []string{"tun", "ipv6_tproxy"}},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(capPkg), int64(len(capPkg)), nil, "", 0); err == nil || !strings.Contains(err.Error(), "ipv6_tproxy") {
		t.Fatalf("expected missing capability error, got %v", err)
	}

	// M25: CheckDeps rejects install when hard requires_pkg is unsatisfied.
	depPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "needs-rt", Name: "Needs RT", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask,
		Entry: "bin/run.sh", RequiresPkg: &rpkg.PackageDependency{ID: "missing-rt"},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(depPkg), int64(len(depPkg)), nil, "owner/repo", 1, InstallOptions{CheckDeps: true}); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("expected ErrDependencyMissing with CheckDeps=true, got %v", err)
	}
	// Normal install (CheckDeps=false) still allowed, and M24 UpdateTargets reports fields.
	if _, err := m.Install(t.Context(), bytes.NewReader(depPkg), int64(len(depPkg)), nil, "owner/repo", 1); err != nil {
		t.Fatal(err)
	}
	targets := m.UpdateTargets()
	if len(targets) != 1 || targets[0].StorageLocation != StorageInternal || !targets[0].RequiresSharedRuntime {
		t.Fatalf("unexpected UpdateTargets: %+v", targets)
	}
}
