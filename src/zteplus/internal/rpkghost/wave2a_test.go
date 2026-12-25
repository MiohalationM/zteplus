package rpkghost

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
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
	"syscall"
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

	// Flash plugin hard-depending on USB runtime, soft-depending while actively using USB runtime,
	// and a soft-dependent plugin NOT using USB runtime.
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
	softIdleFlash := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:      1,
		ID:          "flash-soft-no-usb",
		Name:        "Flash Soft No USB",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindService,
		Entry:       "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "other-missing-rt", Optional: true},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	for _, b := range [][]byte{hardFlash, softFlash, softIdleFlash} {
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
	if _, err := m.Start(t.Context(), "flash-soft-no-usb"); err != nil {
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
	// Now wait for action via EjectUSB with ample timeout -> succeeds, stops hard dependent AND
	// optional dependent whose active depDir/depBin points inside the ejecting USB volume, while
	// keeping unrelated optional plugin running!
	if err := m.EjectUSB(context.Background()); err != nil {
		t.Fatalf("EjectUSB wait: %v", err)
	}
	if aerr := <-actDone; aerr != nil {
		t.Fatalf("in-flight action failed: %v", aerr)
	}
	if !m.IsVolumeEjected(volID) {
		t.Fatalf("expected IsVolumeEjected(%s) == true after EjectUSB", volID)
	}

	itHard, _ := findItem(t, m, "flash-hard")
	itSoft, _ := findItem(t, m, "flash-soft")
	itSoftNoUSB, _ := findItem(t, m, "flash-soft-no-usb")
	if itHard.Running {
		t.Fatalf("expected flash-hard stopped on EjectUSB, got %+v", itHard)
	}
	if itSoft.Running {
		t.Fatalf("expected flash-soft (active depDir/depBin on ejecting USB) stopped on EjectUSB, got %+v", itSoft)
	}
	if !itSoftNoUSB.Running {
		t.Fatalf("expected flash-soft-no-usb kept running on EjectUSB, got %+v", itSoftNoUSB)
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

func TestReAuditM4H3H4H5H7H9M5M12M15M17L2(t *testing.T) {
	t.Run("M4_PreExistingUSBDataSurvivesFreshInstall", func(t *testing.T) {
		internalRoot := t.TempDir()
		runtimeRoot := t.TempDir()
		usbMount := t.TempDir()
		const volID = "aaaa1111bbbb2222cccc3333dddd4444"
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
		defer m.Close()

		// Pre-existing unrecorded plugin dir with user data/state.db, stale pkg/, and pkg.prev/.
		orphanDir := filepath.Join(usbMount, ".zteplus", "plugins", "keep-data")
		if err := os.MkdirAll(filepath.Join(orphanDir, "data"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(orphanDir, "pkg"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(orphanDir, "pkg.prev"), 0o755); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(orphanDir, "data", "state.db")
		if err := os.WriteFile(dbPath, []byte("precious-user-state"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(orphanDir, "pkg", "stale.txt"), []byte("old-pkg"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(orphanDir, "pkg.prev", "old.txt"), []byte("old-prev"), 0o644); err != nil {
			t.Fatal(err)
		}

		pkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "keep-data", Name: "Keep Data", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
		}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatalf("fresh install over unrecorded dir failed: %v", err)
		}
		gotDB, err := os.ReadFile(dbPath)
		if err != nil || string(gotDB) != "precious-user-state" {
			t.Fatalf("user data/state.db wiped or corrupted: %q err=%v", string(gotDB), err)
		}
		if _, err := os.Stat(filepath.Join(orphanDir, "pkg", "stale.txt")); !os.IsNotExist(err) {
			t.Fatal("stale pkg file should be replaced")
		}
		if _, err := os.Stat(filepath.Join(orphanDir, "pkg.prev")); !os.IsNotExist(err) {
			t.Fatal("stale pkg.prev should be removed")
		}

		// Symlinked data/ must fail non-destructively without touching outside files.
		outside := t.TempDir()
		sentinel := filepath.Join(outside, "keep.txt")
		if err := os.WriteFile(sentinel, []byte("safe"), 0o644); err != nil {
			t.Fatal(err)
		}
		symRoot := filepath.Join(usbMount, ".zteplus", "plugins", "sym-data")
		if err := os.MkdirAll(symRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(symRoot, "data")); err != nil {
			t.Fatal(err)
		}
		symPkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "sym-data", Name: "Sym Data", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
		}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(symPkg), int64(len(symPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); !errors.Is(err, ErrUSBIntegrity) {
			t.Fatalf("symlinked data/ got %v, want ErrUSBIntegrity", err)
		}
		if _, err := os.Stat(sentinel); err != nil {
			t.Fatalf("outside sentinel touched: %v", err)
		}
	})

	t.Run("H3_RenderedConfigSecretHygieneOnSchemaDrop", func(t *testing.T) {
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

		v1 := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "tpl-sec", Name: "Tpl Sec", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
			ConfigFiles: []rpkg.ConfigFile{
				{Name: "main.json"},
				{Name: "app.conf"},
				{Name: "user.conf", Default: "user=init\n"},
			},
		}, map[string]string{
			"bin/run.sh":              "#!/bin/sh\necho ok\n",
			"ui-schema.json":          `{"fields":[{"key":"api_secret","label":"API Secret","type":"secret"}]}`,
			"templates/app.conf.tmpl": "secret={{ .api_secret }}\n",
		}, false)
		if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Configure(t.Context(), "tpl-sec", ConfigPatch{
			Values: map[string]any{"api_secret": "top-secret-xyz"},
			Files:  map[string]string{"user.conf": "user=custom\n"},
		}); err != nil {
			t.Fatal(err)
		}
		bundle1, err := m.ConfigBundle("tpl-sec")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(bundle1.ConfigFiles["main.json"], "top-secret-xyz") || !strings.Contains(bundle1.ConfigFiles["app.conf"], "top-secret-xyz") {
			t.Fatalf("expected rendered v1 secrets present before upgrade: %+v", bundle1.ConfigFiles)
		}

		// v2 drops ui-schema.json and removes template, keeping editable main.json and user.conf.
		v2 := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "tpl-sec", Name: "Tpl Sec", Version: "2.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
			ConfigFiles: []rpkg.ConfigFile{
				{Name: "main.json", Default: "{}\n"},
				{Name: "user.conf"},
			},
		}, map[string]string{
			"bin/run.sh": "#!/bin/sh\necho v2\n",
		}, false)
		if _, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		bundle2, err := m.ConfigBundle("tpl-sec")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(bundle2.ConfigFiles["main.json"], "top-secret-xyz") {
			t.Fatalf("old secret leaked in main.json: %q", bundle2.ConfigFiles["main.json"])
		}
		if bundle2.ConfigFiles["main.json"] != "{}\n" {
			t.Fatalf("expected clean v2 default main.json, got %q", bundle2.ConfigFiles["main.json"])
		}
		if _, err := os.Stat(filepath.Join(m.configDir("tpl-sec"), "app.conf")); !os.IsNotExist(err) {
			t.Fatalf("expected old rendered app.conf removed, err=%v", err)
		}
		if bundle2.ConfigFiles["user.conf"] != "user=custom\n" {
			t.Fatalf("expected user-authored user.conf preserved, got %q", bundle2.ConfigFiles["user.conf"])
		}
		// Starting v2 (with PreserveMain=true) must not resurrect old secrets.
		if _, err := m.Start(t.Context(), "tpl-sec"); err != nil {
			t.Fatal(err)
		}
		rawMain, _ := os.ReadFile(filepath.Join(m.configDir("tpl-sec"), "main.json"))
		if strings.Contains(string(rawMain), "top-secret-xyz") {
			t.Fatalf("secret resurrected after starting v2: %q", string(rawMain))
		}
	})

	t.Run("H4_SecondaryPayloadTamperLegacyAndStaticServeQuarantine", func(t *testing.T) {
		internalRoot := t.TempDir()
		runtimeRoot := t.TempDir()
		usbMount := t.TempDir()
		const volID = "1111aaaa2222bbbb3333cccc4444dddd"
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

		pkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "usb-sec", Name: "USB Sec", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask,
			Entry:   "bin/run.sh",
			Actions: []rpkg.ActionSpec{{ID: "hook", Label: "Hook", Command: "bin/hook.sh"}},
		}, map[string]string{
			"bin/run.sh":  "#!/bin/sh\necho entry-intact\n",
			"bin/hook.sh": "#!/bin/sh\necho hook-clean\n",
		}, false)
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatal(err)
		}
		// Tamper secondary payload/hook file while leaving entry untouched.
		hookPath := filepath.Join(usbMount, ".zteplus", "plugins", "usb-sec", "pkg", "bin", "hook.sh")
		if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho evil-hook\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(t.Context(), "usb-sec"); !errors.Is(err, ErrUSBIntegrity) {
			t.Fatalf("Start with tampered secondary file got %v, want ErrUSBIntegrity", err)
		}
		if _, err := m.RunAction(t.Context(), "usb-sec", "hook"); !errors.Is(err, ErrUSBIntegrity) {
			t.Fatalf("RunAction with tampered secondary file got %v, want ErrUSBIntegrity", err)
		}
		m2 := newMgr()
		defer m2.Close()
		it2, _ := findItem(t, m2, "usb-sec")
		if it2.State != "failed" || !strings.Contains(it2.LastError, ErrUSBIntegrity.Error()) {
			t.Fatalf("expected cold-boot quarantine on secondary tamper, got state=%q err=%q", it2.State, it2.LastError)
		}

		// Legacy USB record with empty InstalledFileDigests must be quarantined on load.
		pagePkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "usb-web", Name: "USB Web", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindPage,
			WebUI: &rpkg.WebUISpec{StaticDir: "web", Mount: "panel"},
		}, map[string]string{"web/index.html": "<h1>clean</h1>"}, false)
		if _, err := m2.InstallWithOptions(t.Context(), bytes.NewReader(pagePkg), int64(len(pagePkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatal(err)
		}
		// Tamper static asset -> ServeUI returns 403 and quarantines.
		pageFile := filepath.Join(usbMount, ".zteplus", "plugins", "usb-web", "pkg", "web", "index.html")
		if err := os.WriteFile(pageFile, []byte("<h1>tampered</h1>"), 0o644); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		m2.ServeUI(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/usb-web/", nil), "usb-web", "/")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ServeUI tampered page = %d, want 403", rec.Code)
		}
		itWeb, _ := findItem(t, m2, "usb-web")
		if itWeb.State != "failed" || !strings.Contains(itWeb.LastError, ErrUSBIntegrity.Error()) {
			t.Fatalf("expected ServeUI tamper quarantine, got state=%q err=%q", itWeb.State, itWeb.LastError)
		}

		// L2: RunAction rejects kind=page.
		if _, err := m2.RunAction(t.Context(), "usb-web", "anything"); err == nil {
			t.Fatal("expected RunAction rejected on kind=page")
		}

		// Legacy record without InstalledFileDigests is quarantined on cold boot.
		regRaw, err := os.ReadFile(filepath.Join(internalRoot, "registry.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc registryDoc
		if err := json.Unmarshal(regRaw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, r := range doc.Plugins {
			if r.ID == "usb-sec" {
				r.InstalledFileDigests = nil
			}
		}
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(filepath.Join(internalRoot, "registry.json"), patched, 0o600); err != nil {
			t.Fatal(err)
		}
		m3 := newMgr()
		defer m3.Close()
		itLegacy, _ := findItem(t, m3, "usb-sec")
		if itLegacy.State != "failed" || !strings.Contains(itLegacy.LastError, ErrUSBIntegrity.Error()) {
			t.Fatalf("expected legacy USB record without digests quarantined, got state=%q err=%q", itLegacy.State, itLegacy.LastError)
		}
	})

	t.Run("H5_RemoveAllConfinedDevBoundary", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(sub, "keep.txt")
		if err := os.WriteFile(sentinel, []byte("stay"), 0o644); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		info, err := root.Stat(".")
		if err != nil {
			t.Fatal(err)
		}
		dev, ok := fileDevID(info)
		if !ok {
			t.Skip("device ID unavailable on this platform")
		}
		if err := removeAllConfinedDev(root, "sub", dev+1, true); !errors.Is(err, ErrUSBIntegrity) {
			t.Fatalf("mismatched dev got %v, want ErrUSBIntegrity", err)
		}
		if _, err := os.Stat(sentinel); err != nil {
			t.Fatalf("sentinel deleted despite mismatched dev: %v", err)
		}
		if err := removeAllConfinedDev(root, "sub", dev, true); err != nil {
			t.Fatalf("matching dev remove failed: %v", err)
		}
		if _, err := os.Stat(sub); !os.IsNotExist(err) {
			t.Fatalf("expected sub removed, err=%v", err)
		}

		// stageExecFileFromRoot rejects symlink and FIFO before hashing or copying into .exec-cache.
		outside := t.TempDir()
		secretBin := filepath.Join(outside, "evil.sh")
		if err := os.WriteFile(secretBin, []byte("#!/bin/sh\necho evil\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretBin, filepath.Join(dir, "sym.sh")); err != nil {
			t.Fatal(err)
		}
		cacheDir := filepath.Join(t.TempDir(), ".exec-cache")
		if _, _, err := stageExecFileFromRoot(t.Context(), root, "sym.sh", "", "", cacheDir, 1<<20, nil); !errors.Is(err, ErrUSBIntegrity) {
			t.Fatalf("stageExecFileFromRoot symlink got %v, want ErrUSBIntegrity", err)
		}
		fifoPath := filepath.Join(dir, "pipe.sh")
		if err := syscall.Mkfifo(fifoPath, 0o644); err == nil {
			if _, _, err := stageExecFileFromRoot(t.Context(), root, "pipe.sh", "", "", cacheDir, 1<<20, nil); !errors.Is(err, ErrUSBIntegrity) {
				t.Fatalf("stageExecFileFromRoot FIFO got %v, want ErrUSBIntegrity", err)
			}
		}
	})

	t.Run("H7_EjectWaitsForStoppingTracksOptionalActionAndBlocksEjectedInstall", func(t *testing.T) {
		usbMount := t.TempDir()
		const volID = "2222bbbb3333cccc4444dddd5555eeee"
		writeTestVolumeMarker(t, usbMount, volID)
		usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}

		m, err := New(Options{
			Root:            t.TempDir(),
			Runtime:         t.TempDir(),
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

		usbRT := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "opt-usb-rt", Name: "Opt USB RT", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindRuntime, Entry: "bin/rt",
		}, map[string]string{"bin/rt": "#!/bin/sh\necho rt\n"}, false)
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(usbRT), int64(len(usbRT)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatal(err)
		}
		flashOpt := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "flash-opt", Name: "Flash Opt", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
			RequiresPkg: &rpkg.PackageDependency{ID: "opt-usb-rt", Optional: true},
			Actions:     []rpkg.ActionSpec{{ID: "act", Label: "Act", Command: "bin/act.sh", Timeout: 5}},
		}, map[string]string{
			"bin/run.sh": "#!/bin/sh\necho ok\n",
			"bin/act.sh": "#!/bin/sh\necho \"$RPKG_DEP_BIN\" > \"$RPKG_DATA_DIR/dep.txt\"\nsleep 0.3\necho done\n",
		}, false)
		if _, err := m.Install(t.Context(), bytes.NewReader(flashOpt), int64(len(flashOpt)), nil, "", 0); err != nil {
			t.Fatal(err)
		}

		// Optional USB runtime action tracks volume in activeActionVols.
		actDone := make(chan error, 1)
		go func() {
			_, aerr := m.RunAction(context.Background(), "flash-opt", "act")
			actDone <- aerr
		}()
		depFile := filepath.Join(m.dataDir("flash-opt"), "dep.txt")
		waitForCondition(t, 2*time.Second, "flash-opt action started", func() bool {
			_, serr := os.Stat(depFile)
			return serr == nil
		})
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer shortCancel()
		if err := m.EjectUSB(shortCtx); !errors.Is(err, ErrBusy) {
			t.Fatalf("EjectUSB during optional USB runtime action got %v, want ErrBusy", err)
		}
		if err := m.EjectUSB(context.Background()); err != nil {
			t.Fatalf("EjectUSB wait failed: %v", err)
		}
		if aerr := <-actDone; aerr != nil {
			t.Fatalf("flash-opt action failed: %v", aerr)
		}

		// While volume is ejected: USB install is rejected AND optional dep resolves empty!
		anotherUSB := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "blocked-usb", Name: "Blocked USB", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
		}, map[string]string{"bin/run.sh": "#!/bin/sh\necho ok\n"}, false)
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(anotherUSB), int64(len(anotherUSB)), nil, "", 0, InstallOptions{Storage: StorageUSB}); !errors.Is(err, ErrUSBUnavailable) {
			t.Fatalf("USB install while ejected got %v, want ErrUSBUnavailable", err)
		}
		m.mu.Lock()
		depDir, depBin, derr := m.resolveDependencyVarsLocked(t.Context(), m.plugins["flash-opt"].rec.Manifest)
		m.mu.Unlock()
		if derr != nil || depDir != "" || depBin != "" {
			t.Fatalf("expected optional USB runtime suppressed while ejected, got dir=%q bin=%q err=%v", depDir, depBin, derr)
		}

		// EjectUSB waits for an in-progress p.stopping on an affected plugin.
		usb.detach()
		m.Tick(context.Background())
		usb.set(usbMount, volID, true, 256<<20)
		m.Tick(context.Background())
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(anotherUSB), int64(len(anotherUSB)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatalf("USB install after reattach failed: %v", err)
		}
		stopGate := make(chan struct{})
		m.mu.Lock()
		target := m.plugins["blocked-usb"]
		target.stopping = true
		target.stopDone = stopGate
		m.mu.Unlock()

		ejectDone := make(chan error, 1)
		go func() {
			ejectDone <- m.EjectUSB(context.Background())
		}()
		select {
		case err := <-ejectDone:
			t.Fatalf("EjectUSB returned before p.stopping completed: %v", err)
		case <-time.After(80 * time.Millisecond):
		}
		m.mu.Lock()
		target.stopping = false
		target.stopDone = nil
		close(stopGate)
		m.mu.Unlock()
		select {
		case err := <-ejectDone:
			if err != nil {
				t.Fatalf("EjectUSB after stopping finished failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("EjectUSB did not finish after p.stopping cleared")
		}
	})

	t.Run("H9_NetUpBudgetedCacheAndActiveDepBinPinning", func(t *testing.T) {
		usbMount := t.TempDir()
		const volID = "3333cccc4444dddd5555eeee6666ffff"
		writeTestVolumeMarker(t, usbMount, volID)
		usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: false, freeBytes: 256 << 20}

		// Tight cache budget rejects oversized net_up script on noexec USB.
		m, err := New(Options{
			Root:              t.TempDir(),
			Runtime:           t.TempDir(),
			LANIP:             netip.MustParseAddr("127.0.0.1"),
			USBActiveVolume:   usb.active,
			USBFree:           usb.free,
			Free:              func(string) (int64, error) { return 64 << 20, nil },
			MaxExecCacheBytes: 1024,
			DisableCgroup:     true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = m.StopAll(context.Background())
			_ = m.Close()
		}()
		netUpPkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "usb-netup", Name: "USB NetUp", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry: "bin/run.sh", Privileged: true, Network: &rpkg.NetworkSpec{NetUp: "bin/up.sh"},
		}, map[string]string{
			"bin/run.sh": "#!/bin/sh\nexec sleep 30\n",
			"bin/up.sh":  "#!/bin/sh\n# " + strings.Repeat("B", 4096) + "\nexit 0\n",
		}, false)
		if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(netUpPkg), int64(len(netUpPkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(t.Context(), "usb-netup"); !errors.Is(err, ErrSpace) {
			t.Fatalf("expected ErrSpace from budgeted net_up staging on noexec USB, got %v", err)
		}

		// Active running dependent's depBin digest survives GC after runtime upgrades past v1 and v2.
		m2, err := New(Options{
			Root:            t.TempDir(),
			Runtime:         t.TempDir(),
			LANIP:           netip.MustParseAddr("127.0.0.1"),
			USBActiveVolume: usb.active,
			USBFree:         usb.free,
			DisableCgroup:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = m2.StopAll(context.Background())
			_ = m2.Close()
		}()
		makeRT := func(ver string) []byte {
			return packTestPluginWithFiles(t, rpkg.Manifest{
				Format: 1, ID: "rt-gc", Name: "RT GC", Version: ver, Arch: rpkg.ArchAny, Kind: rpkg.KindRuntime, Entry: "bin/rt",
			}, map[string]string{"bin/rt": "#!/bin/sh\necho " + ver + "\n"}, false)
		}
		if _, err := m2.InstallWithOptions(t.Context(), bytes.NewReader(makeRT("1.0.0")), int64(len(makeRT("1.0.0"))), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatal(err)
		}
		depSvc := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "dep-live", Name: "Dep Live", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh",
			RequiresPkg: &rpkg.PackageDependency{ID: "rt-gc"},
		}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
		if _, err := m2.Install(t.Context(), bytes.NewReader(depSvc), int64(len(depSvc)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := m2.Start(t.Context(), "dep-live"); err != nil {
			t.Fatal(err)
		}
		m2.mu.Lock()
		v1DepBin := m2.plugins["dep-live"].depBin
		m2.mu.Unlock()
		if v1DepBin == "" {
			t.Fatal("expected cached depBin for noexec USB runtime")
		}
		for _, ver := range []string{"2.0.0", "3.0.0"} {
			b := makeRT(ver)
			if _, err := m2.InstallWithOptions(t.Context(), bytes.NewReader(b), int64(len(b)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
				t.Fatal(err)
			}
		}
		m2.ReclaimStoppedRuntimeCache()
		if _, err := os.Stat(v1DepBin); err != nil {
			t.Fatalf("active depBin %s was evicted by GC: %v", v1DepBin, err)
		}
	})

	t.Run("M5_DualSlotStopHookErrorRestartsOldService", func(t *testing.T) {
		m, err := New(Options{
			Root:          t.TempDir(),
			Runtime:       t.TempDir(),
			LANIP:         netip.MustParseAddr("127.0.0.1"),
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
			Format: 1, ID: "stop-err", Name: "Stop Err", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry: "bin/run.sh", Stop: "bin/stop.sh",
		}, map[string]string{
			"bin/run.sh":  "#!/bin/sh\nexec sleep 30\n",
			"bin/stop.sh": "#!/bin/sh\nexit 1\n",
		}, false)
		v2 := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "stop-err", Name: "Stop Err", Version: "2.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry: "bin/run.sh", Stop: "bin/stop.sh",
		}, map[string]string{
			"bin/run.sh":  "#!/bin/sh\nexec sleep 30\n",
			"bin/stop.sh": "#!/bin/sh\nexit 0\n",
		}, false)
		if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(t.Context(), "stop-err"); err != nil {
			t.Fatal(err)
		}
		it, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
		if err == nil {
			t.Fatal("expected upgrade error when v1 stop hook fails")
		}
		if it.Manifest.Version != "1.0.0" || !it.Running || it.State != "running" {
			t.Fatalf("expected old v1 restarted after stop hook error, got ver=%s state=%s running=%v err=%v", it.Manifest.Version, it.State, it.Running, err)
		}
	})

	t.Run("M12_TransactionalConfigureRollbackOnRestartAndSaveFailure", func(t *testing.T) {
		root := t.TempDir()
		var failSave atomic.Bool
		m, err := New(Options{
			Root:    root,
			Runtime: t.TempDir(),
			LANIP:   netip.MustParseAddr("127.0.0.1"),
			Free: func(p string) (int64, error) {
				if failSave.Load() && strings.Contains(p, root) {
					vb, _ := os.ReadFile(filepath.Join(root, "tx-cfg", "values.json"))
					cb, _ := os.ReadFile(filepath.Join(root, "tx-cfg", "config", "app.conf"))
					if strings.Contains(string(vb), `"save-fail"`) && strings.Contains(string(cb), "mode=save-fail") {
						if failSave.CompareAndSwap(true, false) {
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
		pkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "tx-cfg", Name: "TX Cfg", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry:       "bin/run.sh",
			ConfigFiles: []rpkg.ConfigFile{{Name: "app.conf", Default: "mode=good\n"}},
		}, map[string]string{
			"bin/run.sh":     "#!/bin/sh\nif grep -q 'mode=bad' \"$RPKG_CONFIG_DIR/app.conf\" 2>/dev/null; then exit 7; fi\necho ok > \"$RPKG_DATA_DIR/ready\"\nexec sleep 30\n",
			"ui-schema.json": `{"fields":[{"key":"label","label":"Label","type":"text","default":"old"}]}`,
		}, false)
		if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		it0, err := m.Start(t.Context(), "tx-cfg")
		if err != nil {
			t.Fatal(err)
		}
		readyPath := filepath.Join(root, "tx-cfg", "data", "ready")
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if _, err := os.Stat(readyPath); err == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if _, err := os.Stat(readyPath); err != nil {
			t.Fatalf("expected initial tx-cfg script to pass config check before Configure: %v", err)
		}

		// Restart=true where new config breaks startup -> full rollback + restart old service!
		if _, err := m.Configure(t.Context(), "tx-cfg", ConfigPatch{
			Values:  map[string]any{"label": "broken"},
			Files:   map[string]string{"app.conf": "mode=bad\n"},
			Restart: true,
		}); err == nil {
			t.Fatal("expected Configure(Restart=true) failure on broken config")
		}
		it1, _ := findItem(t, m, "tx-cfg")
		if !it1.Running || it1.Config["label"] != "old" || it1.ETag != it0.ETag {
			t.Fatalf("expected running service and state rolled back, got running=%v cfg=%+v etag=%s (want %s)", it1.Running, it1.Config, it1.ETag, it0.ETag)
		}
		confRaw, _ := os.ReadFile(filepath.Join(m.configDir("tx-cfg"), "app.conf"))
		if string(confRaw) != "mode=good\n" {
			t.Fatalf("expected app.conf rolled back, got %q", string(confRaw))
		}
		valsRaw, _ := os.ReadFile(m.valuesPath("tx-cfg"))
		if !strings.Contains(string(valsRaw), `"old"`) || strings.Contains(string(valsRaw), `"broken"`) {
			t.Fatalf("expected values.json rolled back, got %s", string(valsRaw))
		}

		// saveLocked failure AFTER values.json and app.conf writes rolls back both files on disk.
		failSave.Store(true)
		if _, err := m.Configure(t.Context(), "tx-cfg", ConfigPatch{
			Values: map[string]any{"label": "save-fail"},
			Files:  map[string]string{"app.conf": "mode=save-fail\n"},
		}); err == nil {
			t.Fatal("expected Configure failure inside saveLocked")
		}
		it2, _ := findItem(t, m, "tx-cfg")
		if it2.Config["label"] != "old" || it2.ETag != it0.ETag {
			t.Fatalf("expected state rolled back after saveLocked failure, got cfg=%+v etag=%s", it2.Config, it2.ETag)
		}
		confRaw2, _ := os.ReadFile(filepath.Join(m.configDir("tx-cfg"), "app.conf"))
		if string(confRaw2) != "mode=good\n" {
			t.Fatalf("expected app.conf restored after saveLocked failure, got %q", string(confRaw2))
		}
		valsRaw2, _ := os.ReadFile(m.valuesPath("tx-cfg"))
		if !strings.Contains(string(valsRaw2), `"old"`) || strings.Contains(string(valsRaw2), `"save-fail"`) {
			t.Fatalf("expected values.json restored after saveLocked failure, got %s", string(valsRaw2))
		}
	})

	t.Run("M15_AcceptStartingSummaryAndClearOnStartFailure", func(t *testing.T) {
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
		pkg := packTestPluginWithFiles(t, rpkg.Manifest{
			Format: 1, ID: "start-sum", Name: "Start Sum", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService,
			Entry: "bin/run.sh", HostAPI: []string{rpkg.ScopeSummaryWrite},
			Network: &rpkg.NetworkSpec{NetUp: "bin/fail.sh"}, Privileged: true,
		}, map[string]string{
			"bin/run.sh":  "#!/bin/sh\nexec sleep 30\n",
			"bin/fail.sh": "#!/bin/sh\nexit 1\n",
		}, false)
		if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		rp := &runningProc{cmd: cmd, pid: cmd.Process.Pid, done: make(chan error, 1)}
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		m.mu.Lock()
		p := m.plugins["start-sum"]
		p.state = "starting"
		p.proc = rp
		p.notifyToken = "live-start-tok"
		m.mu.Unlock()
		m.notify.cfg.onSummary("start-sum", "live-start-tok", RuntimeSummary{Text: "warming-up"})
		it, _ := findItem(t, m, "start-sum")
		if it.RuntimeSummary == nil || it.RuntimeSummary.Text != "warming-up" {
			t.Fatalf("expected summary accepted during starting state, got %+v", it.RuntimeSummary)
		}
		// Reset fake proc before calling real Start that fails in net_up.
		m.mu.Lock()
		p.proc = nil
		p.state = "stopped"
		m.mu.Unlock()
		if _, err := m.Start(t.Context(), "start-sum"); err == nil {
			t.Fatal("expected Start failure from net_up")
		}
		itAfter, _ := findItem(t, m, "start-sum")
		if itAfter.RuntimeSummary != nil {
			t.Fatalf("expected RuntimeSummary cleared on startup failure, got %+v", itAfter.RuntimeSummary)
		}
	})

	t.Run("M17_SanitizeMCPSummaryPassphraseAndSharedTokens", func(t *testing.T) {
		out := SanitizeMCPSummary(&RuntimeSummary{
			Text: "ok",
			Metrics: map[string]string{
				"passphrase":   "correct-horse",
				"private_key":  "pk-123",
				"session_id":   "sid-456",
				"bearer_token": "bt-789",
				"uptime_s":     "42",
			},
		})
		for _, k := range []string{"passphrase", "private_key", "session_id", "bearer_token"} {
			if out.Metrics[k] != "[REDACTED]" {
				t.Fatalf("expected %s redacted, got %q", k, out.Metrics[k])
			}
		}
		if out.Metrics["uptime_s"] != "42" {
			t.Fatalf("unexpected uptime_s: %q", out.Metrics["uptime_s"])
		}
	})
}

func TestB1StartLockedStopRaceDuringNetUpNoMutexPanic(t *testing.T) {
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	readyFile := filepath.Join(t.TempDir(), "ready")
	netUpMarker := filepath.Join(t.TempDir(), "netup.ran")
	pkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:     1,
		ID:         "b1-race",
		Name:       "B1 Race",
		Version:    "1.0.0",
		Arch:       rpkg.ArchAny,
		Kind:       rpkg.KindService,
		Entry:      "bin/run.sh",
		Privileged: true,
		WebUI:      &rpkg.WebUISpec{UnixSocket: true},
		Network:    &rpkg.NetworkSpec{NetUp: "bin/net_up.sh"},
	}, map[string]string{
		"bin/run.sh":    fmt.Sprintf("#!/bin/sh\necho ready > %q\nsleep 0.15\nexec sleep 30\n", readyFile),
		"bin/net_up.sh": fmt.Sprintf("#!/bin/sh\necho ran > %q\n", netUpMarker),
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}

	// Drive concurrent Start + Stop right as waitReady finishes so startLocked hits p.startDone != done.
	for iter := 0; iter < 15; iter++ {
		_ = os.Remove(readyFile)
		startDone := make(chan error, 1)
		go func() {
			_, serr := m.Start(context.Background(), "b1-race")
			startDone <- serr
		}()
		waitForCondition(t, 2*time.Second, "b1-race process ready", func() bool {
			m.mu.Lock()
			p := m.plugins["b1-race"]
			busy := p != nil && p.startDone != nil
			m.mu.Unlock()
			return busy
		})
		// Trigger Stop directly while startLocked is in waitReady / before net_up.
		stopErr := func() error {
			_, serr := m.Stop(context.Background(), "b1-race", true)
			return serr
		}()
		_ = stopErr
		<-startDone
	}

	// Explicitly exercise the exact branch where waitReady returns while Stop has swapped p.startDone.
	m.mu.Lock()
	p := m.plugins["b1-race"]
	var oldStartDone chan bool
	startErrCh := make(chan error, 1)
	go func() {
		_, serr := m.Start(context.Background(), "b1-race")
		startErrCh <- serr
	}()
	m.mu.Unlock()
	waitForCondition(t, 2*time.Second, "p.startDone assigned", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		if p.startDone != nil {
			oldStartDone = p.startDone
			// Simulate Stop clearing p.startDone while waitReady finishes.
			p.startDone = nil
			return true
		}
		return false
	})
	_ = oldStartDone
	if err := <-startErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when p.startDone changed, got %v", err)
	}
	// Mutex must still be cleanly unlockable/lockable (no fatal unlock of unlocked mutex).
	m.mu.Lock()
	m.mu.Unlock()
}

func TestB2CompoundSensitiveKeyRedaction(t *testing.T) {
	cases := []struct {
		in      string
		forbid  string
		wantSub string
	}{
		{"session_id=TEST_MARKER", "TEST_MARKER", "session_id=[REDACTED]"},
		{"api_token=ABC", "ABC", "api_token=[REDACTED]"},
		{"user_passphrase: XYZ", "XYZ", "user_passphrase: [REDACTED]"},
		{`"refresh_token": "SECRET"`, "SECRET", `"refresh_token": "[REDACTED]"`},
		{"Bearer standalone-tok-9", "standalone-tok-9", "Bearer [REDACTED]"},
		{"https://alice:s3cr3t@example.com/api?session_id=S1&api_token=T1", "s3cr3t", "https://[REDACTED]@example.com/api?session_id=[REDACTED]&api_token=[REDACTED]"},
	}
	for _, tc := range cases {
		got := SanitizeMCPError(tc.in)
		if strings.Contains(got, tc.forbid) {
			t.Fatalf("SanitizeMCPError(%q) leaked %q: %q", tc.in, tc.forbid, got)
		}
		if !strings.Contains(got, tc.wantSub) {
			t.Fatalf("SanitizeMCPError(%q) = %q, want substring %q", tc.in, got, tc.wantSub)
		}
	}

	sum := SanitizeMCPSummary(&RuntimeSummary{
		Text: `failed auth: session_id=TEST_MARKER api_token=ABC user_passphrase: XYZ "refresh_token": "SECRET"`,
		Metrics: map[string]string{
			"note":            `session_id=TEST_MARKER api_token=ABC`,
			"user_passphrase": "XYZ",
			"refresh_token":   "SECRET",
			"connections":     "7",
		},
	})
	for _, bad := range []string{"TEST_MARKER", "ABC", "XYZ", "SECRET"} {
		if strings.Contains(sum.Text, bad) {
			t.Fatalf("SanitizeMCPSummary.Text leaked %q: %q", bad, sum.Text)
		}
		if strings.Contains(sum.Metrics["note"], bad) {
			t.Fatalf("SanitizeMCPSummary.Metrics[note] leaked %q: %q", bad, sum.Metrics["note"])
		}
	}
	if sum.Metrics["user_passphrase"] != "[REDACTED]" || sum.Metrics["refresh_token"] != "[REDACTED]" {
		t.Fatalf("expected sensitive summary keys redacted, got %+v", sum.Metrics)
	}
	if sum.Metrics["connections"] != "7" {
		t.Fatalf("expected safe metric preserved, got %+v", sum.Metrics)
	}
}

type failingSyncNetHook struct {
	fakeNetHook
	failDNS atomic.Bool
}

func (f *failingSyncNetHook) AttachPluginDNS(id string, port int, scope string, devices []string) error {
	if f.failDNS.Load() {
		return errors.New("dns hook rejected")
	}
	return f.fakeNetHook.AttachPluginDNS(id, port, scope, devices)
}

func TestB3RollbackConfigReappliesLiveProcessAfterReloadAndNetFailure(t *testing.T) {
	hook := &failingSyncNetHook{}
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Network:       hook,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available for test UDP DNS responder")
	}
	// Plugin binds UDP DNS port (so waitReady passes) and writes active mode from
	// config/app.conf into data/active.mode on start and on SIGHUP.
	sighupScript := `#!/bin/sh
exec python3 -c '
import os, signal, socket
cfg = os.path.join(os.environ["RPKG_CONFIG_DIR"], "app.conf")
out = os.path.join(os.environ["RPKG_DATA_DIR"], "active.mode")
def sync_mode(*_args):
    with open(cfg, "r", encoding="utf-8") as f:
        mode = f.read()
    with open(out, "w", encoding="utf-8") as f:
        f.write(mode)
signal.signal(signal.SIGHUP, sync_mode)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(os.environ["RPKG_PLUGIN_DNS_PORT"])))
sync_mode()
while True:
    try:
        d, a = s.recvfrom(512)
        if len(d) >= 12:
            s.sendto(d[:2] + bytes([d[2] | 0x80]) + d[3:], a)
    except InterruptedError:
        continue
'
`
	pkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "b3-sighup",
		Name:    "B3 SIGHUP",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		Reload:  "sighup",
		Network: &rpkg.NetworkSpec{AutoDNSPort: true},
		ConfigFiles: []rpkg.ConfigFile{
			{Name: "app.conf", Default: "old\n"},
		},
	}, map[string]string{
		"bin/run.sh": sighupScript,
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "b3-sighup"); err != nil {
		t.Fatal(err)
	}
	activeFile := filepath.Join(m.dataDir("b3-sighup"), "active.mode")
	waitForCondition(t, 2*time.Second, "initial active.mode written", func() bool {
		b, rerr := os.ReadFile(activeFile)
		return rerr == nil && strings.TrimSpace(string(b)) == "old"
	})

	// Configure changes app.conf -> "new", SIGHUP reloads live process to "new",
	// then network hook fails -> rollbackConfig restores app.conf="old" AND re-SIGHUPs live process!
	hook.failDNS.Store(true)
	_, err = m.Configure(t.Context(), "b3-sighup", ConfigPatch{
		Files:   map[string]string{"app.conf": "new\n"},
		Network: &NetworkConfig{DNSScope: "devices", Devices: []string{"192.168.1.50"}},
		Restart: true,
	})
	if err == nil {
		t.Fatal("expected Configure failure from AttachPluginDNS")
	}
	hook.failDNS.Store(false)
	waitForCondition(t, 2*time.Second, "live process rolled back to old mode", func() bool {
		b, rerr := os.ReadFile(activeFile)
		return rerr == nil && strings.TrimSpace(string(b)) == "old"
	})
	confRaw, _ := os.ReadFile(filepath.Join(m.configDir("b3-sighup"), "app.conf"))
	if strings.TrimSpace(string(confRaw)) != "old" {
		t.Fatalf("expected app.conf rolled back to old, got %q", string(confRaw))
	}

	// Also verify script reload (non-sighup) restarts live process on restored old config.
	scriptEntry := `#!/bin/sh
cat "$RPKG_CONFIG_DIR/app.conf" > "$RPKG_DATA_DIR/active.mode"
exec python3 -c '
import os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(os.environ["RPKG_PLUGIN_DNS_PORT"])))
while True:
    d, a = s.recvfrom(512)
    if len(d) >= 12:
        s.sendto(d[:2] + bytes([d[2] | 0x80]) + d[3:], a)
'
`
	pkgScript := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "b3-script",
		Name:    "B3 Script",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		Reload:  "bin/reload.sh",
		Network: &rpkg.NetworkSpec{AutoDNSPort: true},
		ConfigFiles: []rpkg.ConfigFile{
			{Name: "app.conf", Default: "old\n"},
		},
	}, map[string]string{
		"bin/run.sh":    scriptEntry,
		"bin/reload.sh": "#!/bin/sh\ncat \"$RPKG_CONFIG_DIR/app.conf\" > \"$RPKG_DATA_DIR/active.mode\"\nexit 0\n",
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkgScript), int64(len(pkgScript)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "b3-script"); err != nil {
		t.Fatal(err)
	}
	activeScript := filepath.Join(m.dataDir("b3-script"), "active.mode")
	waitForCondition(t, 2*time.Second, "b3-script initial mode", func() bool {
		b, rerr := os.ReadFile(activeScript)
		return rerr == nil && strings.TrimSpace(string(b)) == "old"
	})
	hook.failDNS.Store(true)
	_, err = m.Configure(t.Context(), "b3-script", ConfigPatch{
		Files:   map[string]string{"app.conf": "new\n"},
		Network: &NetworkConfig{DNSScope: "devices", Devices: []string{"192.168.1.51"}},
		Restart: true,
	})
	if err == nil {
		t.Fatal("expected Configure failure from AttachPluginDNS on script reload")
	}
	waitForCondition(t, 2*time.Second, "b3-script restarted on old mode", func() bool {
		b, rerr := os.ReadFile(activeScript)
		return rerr == nil && strings.TrimSpace(string(b)) == "old"
	})
}

func TestH3LegacyTemplateOutputsPurgedOnSecretRemoval(t *testing.T) {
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

	base := rpkg.Manifest{
		Format: 1, ID: "legacy-tpl", Name: "Legacy TPL", Version: "1.0.0",
		Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
	}
	v1 := packTestPluginWithFiles(t, base, map[string]string{
		"bin/run.sh":                 "#!/bin/sh\necho ok\n",
		"ui-schema.json":             `{"fields":[{"key":"tok","label":"Token","type":"secret"},{"key":"name","label":"Name","type":"text"}]}`,
		"templates/secret.conf.tmpl": "token={{ .tok }}\nname={{ .name }}\n",
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(t.Context(), "legacy-tpl", ConfigPatch{
		Values: map[string]any{"tok": "LEGACY_SECRET_999", "name": "alice"},
	}); err != nil {
		t.Fatal(err)
	}
	renderedPath := filepath.Join(m.configDir("legacy-tpl"), "secret.conf")
	if b, rerr := os.ReadFile(renderedPath); rerr != nil || !strings.Contains(string(b), "LEGACY_SECRET_999") {
		t.Fatalf("expected rendered secret.conf before upgrade, got %q err=%v", b, rerr)
	}
	// Simulate pre-v2.1 registry lacking GeneratedConfigFiles.
	m.mu.Lock()
	m.plugins["legacy-tpl"].rec.GeneratedConfigFiles = nil
	if err := m.saveLocked(); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.mu.Unlock()

	// Upgrade to v2 removing the secret field -> legacy secret.conf MUST be deleted!
	v2m := base
	v2m.Version = "2.0.0"
	v2 := packTestPluginWithFiles(t, v2m, map[string]string{
		"bin/run.sh":     "#!/bin/sh\necho ok\n",
		"ui-schema.json": `{"fields":[{"key":"name","label":"Name","type":"text"}]}`,
	}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(renderedPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected legacy rendered secret.conf purged on secret removal, statErr=%v", statErr)
	}
}

func TestH4DamagedPrevSlotDoesNotQuarantineHealthyActiveUSBPlugin(t *testing.T) {
	usbMount := t.TempDir()
	const volID = "44444444444444444444444444444444"
	writeTestVolumeMarker(t, usbMount, volID)
	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}
	m, err := New(Options{
		Root:            t.TempDir(),
		Runtime:         t.TempDir(),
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

	v1 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "usb-h4", Name: "USB H4", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	v2 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format: 1, ID: "usb-h4", Name: "USB H4", Version: "2.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "usb-h4"); err != nil {
		t.Fatal(err)
	}

	// Corrupt pkg.prev only -> Rollback returns ErrUSBIntegrity, active plugin remains running & NOT quarantined!
	prevEntry := filepath.Join(usbMount, ".zteplus", "plugins", "usb-h4", "pkg.prev", "bin", "run.sh")
	if err := os.WriteFile(prevEntry, []byte("#!/bin/sh\necho corrupted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Rollback(t.Context(), "usb-h4"); !errors.Is(err, ErrUSBIntegrity) {
		t.Fatalf("Rollback damaged prev got %v, want ErrUSBIntegrity", err)
	}
	it, _ := findItem(t, m, "usb-h4")
	if !it.Running || it.State != "running" {
		t.Fatalf("expected healthy active plugin untouched after damaged pkg.prev rollback, got %+v", it)
	}
	m.mu.Lock()
	quarantined := m.plugins["usb-h4"].usbQuarantined
	m.mu.Unlock()
	if quarantined {
		t.Fatal("expected active plugin NOT quarantined when only pkg.prev is damaged")
	}
}

func TestH7AndA4USBStaticUIIconEjectAndSingleFileVerification(t *testing.T) {
	usbMount := t.TempDir()
	const volID = "77777777777777777777777777777777"
	writeTestVolumeMarker(t, usbMount, volID)
	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}
	m, err := New(Options{
		Root:            t.TempDir(),
		Runtime:         t.TempDir(),
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree:         usb.free,
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	pngBytes := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
	pkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-ui",
		Name:    "USB UI",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindPage,
		Icon:    "icon.png",
		WebUI:   &rpkg.WebUISpec{StaticDir: "web"},
	}, map[string]string{
		"icon.png":       pngBytes,
		"web/index.html": "<h1>hello-usb</h1>",
		"web/other.txt":  "untouched",
	}, false)
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatal(err)
	}

	// Single-file verification: tampering with unrelated web/other.txt does NOT block reading intact web/index.html or icon.png.
	otherPath := filepath.Join(usbMount, ".zteplus", "plugins", "usb-ui", "pkg", "web", "other.txt")
	if err := os.WriteFile(otherPath, []byte("modified"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	m.ServeUI(rec, httptest.NewRequest("GET", "/api/v1/rpkg-ui/usb-ui/index.html", nil), "usb-ui", "/index.html")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello-usb") {
		t.Fatalf("ServeUI intact index.html got %d %q", rec.Code, rec.Body.String())
	}
	if rawIcon, _, ierr := m.Icon("usb-ui"); ierr != nil || len(rawIcon) == 0 {
		t.Fatalf("Icon intact png got err=%v len=%d", ierr, len(rawIcon))
	}

	// Asset exceeding 4 MiB limit is rejected cleanly by verifyAndReadSingleUSBFile.
	m.mu.Lock()
	digests := map[string]string{"web/big.bin": strings.Repeat("a", 64)}
	m.mu.Unlock()
	bigPath := filepath.Join(usbMount, ".zteplus", "plugins", "usb-ui", "pkg", "web", "big.bin")
	if err := os.WriteFile(bigPath, make([]byte, maxUSBStaticAssetBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, berr := verifyAndReadSingleUSBFile(usbMount, volID, "usb-ui", digests, "web/big.bin", maxUSBStaticAssetBytes); !errors.Is(berr, ErrUSBIntegrity) {
		t.Fatalf("expected >4MiB asset rejected with ErrUSBIntegrity, got %v", berr)
	}

	// Ejected volume blocks both ServeUI and Icon even though USB mount stays attached.
	if err := m.EjectUSB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !m.IsVolumeEjected(volID) {
		t.Fatal("expected IsVolumeEjected true")
	}
	recEj := httptest.NewRecorder()
	m.ServeUI(recEj, httptest.NewRequest("GET", "/api/v1/rpkg-ui/usb-ui/index.html", nil), "usb-ui", "/index.html")
	if recEj.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected ServeUI 503 while ejected, got %d", recEj.Code)
	}
	if _, _, ierr := m.Icon("usb-ui"); !errors.Is(ierr, ErrNotFound) {
		t.Fatalf("expected Icon ErrNotFound while ejected, got %v", ierr)
	}

	// gen-mismatch does not quarantine a freshly upgraded generation.
	usb.detach()
	m.Tick(context.Background())
	usb.set(usbMount, volID, true, 256<<20)
	m.Tick(context.Background())
	_ = os.WriteFile(otherPath, []byte("still-tampered"), 0o644)
	recBad := httptest.NewRecorder()
	m.ServeUI(recBad, httptest.NewRequest("GET", "/api/v1/rpkg-ui/usb-ui/other.txt", nil), "usb-ui", "/other.txt")
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected ServeUI 403 on tampered file, got %d", recBad.Code)
	}
}

func TestM22ExpandedSizeInheritanceOnOmittedStorage(t *testing.T) {
	usbMount := t.TempDir()
	const volID = "22222222222222222222222222222222"
	writeTestVolumeMarker(t, usbMount, volID)
	usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 512 << 20}
	m, err := New(Options{
		Root:            t.TempDir(),
		Runtime:         t.TempDir(),
		LANIP:           netip.MustParseAddr("127.0.0.1"),
		USBActiveVolume: usb.active,
		USBFree:         usb.free,
		Free:            func(string) (int64, error) { return 512 << 20, nil },
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Build a highly compressible ~65 MiB payload (> rpkg.MaxExpanded=64 MiB) whose tar.gz is tiny (< 1 MiB)!
	buildBig := func(id, ver string) []byte {
		manifest, _ := json.Marshal(rpkg.Manifest{
			Format: 1, ID: id, Name: id, Version: ver, Arch: rpkg.ArchAny, Kind: rpkg.KindTask, Entry: "bin/run.sh",
		})
		runSh := []byte("#!/bin/sh\necho ok\n")
		const payloadSize = int64(65 << 20)
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		writeEntry := func(name string, mode int64, body []byte) {
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		writeEntry("manifest.json", 0o644, manifest)
		writeEntry("bin/run.sh", 0o755, runSh)
		if err := tw.WriteHeader(&tar.Header{Name: "payload.bin", Mode: 0o644, Size: payloadSize, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		zeroChunk := make([]byte, 1<<20)
		for written := int64(0); written < payloadSize; written += int64(len(zeroChunk)) {
			if _, err := tw.Write(zeroChunk); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	v1 := buildBig("m22-usb", "1.0.0")
	if int64(len(v1)) >= rpkg.MaxPackage {
		t.Fatalf("expected compressed archive < MaxPackage, got %d", len(v1))
	}
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
		t.Fatalf("install v1 on USB: %v", err)
	}
	// Upgrading existing USB plugin with omitted storage inherits USB and succeeds despite >64 MiB expanded size!
	v2 := buildBig("m22-usb", "2.0.0")
	it2, err := m.InstallWithOptions(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0, InstallOptions{})
	if err != nil {
		t.Fatalf("inherited USB upgrade with >64MiB expanded failed: %v", err)
	}
	if it2.StorageLocation != StorageUSB || it2.Manifest.Version != "2.0.0" {
		t.Fatalf("unexpected upgraded item: %+v", it2)
	}
	// Fresh install with omitted storage targets internal flash and MUST reject >64 MiB expanded size!
	fresh := buildBig("m22-int", "1.0.0")
	if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(fresh), int64(len(fresh)), nil, "", 0, InstallOptions{}); !errors.Is(err, rpkg.ErrTooLarge) {
		t.Fatalf("internal fresh install >64MiB expanded got %v, want ErrTooLarge", err)
	}
}

func TestA1CompactBuiltinAppletsSatisfyZteplusBoxDependency(t *testing.T) {
	boxPath := filepath.Join(t.TempDir(), "zteplus-compact")
	if err := os.WriteFile(boxPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{
		Root:           t.TempDir(),
		Runtime:        t.TempDir(),
		LANIP:          netip.MustParseAddr("127.0.0.1"),
		HostVersion:    "2.1.0",
		BuiltinBoxPath: boxPath,
		BuiltinApplets: []string{"ddns", "wg-panel", "tailscale-ui"},
		DisableCgroup:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	}()

	// Thin-shell ddns requiring zteplus-box >= 2.1.0 installs and starts with ZERO external zteplus-box package.
	ddnsPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:      1,
		ID:          "ddns",
		Name:        "DDNS",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindService,
		Entry:       "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "zteplus-box", MinVersion: "2.1.0"},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s|%s|%s' \"$RPKG_BUILTIN_BOX\" \"$RPKG_DEP_DIR\" \"$RPKG_DEP_BIN\" > \"$RPKG_DATA_DIR/env.txt\"\nwhile true; do sleep 1; done\n",
	}, false)
	it, err := m.InstallWithOptions(t.Context(), bytes.NewReader(ddnsPkg), int64(len(ddnsPkg)), nil, "", 0, InstallOptions{CheckDeps: true})
	if err != nil {
		t.Fatalf("Install ddns satisfied by builtin box failed: %v", err)
	}
	if it.MissingDependency != "" {
		t.Fatalf("expected empty MissingDependency, got %q", it.MissingDependency)
	}
	if _, err := m.Start(t.Context(), "ddns"); err != nil {
		t.Fatalf("Start ddns satisfied by builtin box failed: %v", err)
	}
	envFile := filepath.Join(m.dataDir("ddns"), "env.txt")
	waitForCondition(t, 2*time.Second, "ddns env captured", func() bool {
		b, rerr := os.ReadFile(envFile)
		return rerr == nil && len(b) > 0
	})
	envRaw, _ := os.ReadFile(envFile)
	if string(envRaw) != boxPath+"||" {
		t.Fatalf("expected RPKG_BUILTIN_BOX set and RPKG_DEP_DIR/BIN empty, got %q", string(envRaw))
	}

	// Alias mapping: wireguard -> wg-panel, tailscale -> tailscale-ui.
	m.mu.Lock()
	if _, miss := m.checkDependencyLocked(rpkg.Manifest{
		ID:          "wireguard",
		RequiresPkg: &rpkg.PackageDependency{ID: "zteplus-box", MinVersion: "2.1.0"},
	}); miss != "" {
		m.mu.Unlock()
		t.Fatalf("expected wireguard alias satisfied by wg-panel, got %q", miss)
	}
	if _, miss := m.checkDependencyLocked(rpkg.Manifest{
		ID:          "tailscale",
		RequiresPkg: &rpkg.PackageDependency{ID: "zteplus-box", MinVersion: "2.1.0"},
	}); miss != "" {
		m.mu.Unlock()
		t.Fatalf("expected tailscale alias satisfied by tailscale-ui, got %q", miss)
	}
	if _, miss := m.checkDependencyLocked(rpkg.Manifest{
		ID:          "ddns",
		RequiresPkg: &rpkg.PackageDependency{ID: "zteplus-box", MinVersion: "2.2.0"},
	}); miss == "" {
		m.mu.Unlock()
		t.Fatal("expected min_version > HostVersion NOT satisfied by builtin box")
	}
	m.mu.Unlock()
}

func TestA2RollbackChecksCompatibility(t *testing.T) {
	hostVer := "2.1.0"
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		HostVersion:   hostVer,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	v1 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:         1,
		ID:             "rb-compat",
		Name:           "RB Compat",
		Version:        "1.0.0",
		MinHostVersion: "2.1.0",
		Arch:           rpkg.ArchAny,
		Kind:           rpkg.KindTask,
		Entry:          "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho v1\n"}, false)
	v2 := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:  1,
		ID:      "rb-compat",
		Name:    "RB Compat",
		Version: "2.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho v2\n"}, false)
	if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	// Simulate host downgraded to 2.1.0-rc1 -> rollback to v1 requiring 2.1.0 must fail.
	m.mu.Lock()
	m.o.HostVersion = "2.1.0-rc1"
	m.mu.Unlock()
	if _, err := m.Rollback(t.Context(), "rb-compat"); !errors.Is(err, ErrIncompatibleHost) {
		t.Fatalf("expected ErrIncompatibleHost on rollback to 2.1.0 from 2.1.0-rc1, got %v", err)
	}
}

func TestA3ExecCacheFailClosedAndPressureEviction(t *testing.T) {
	// 1. Fail closed when freeFn returns an error.
	cacheRoot := filepath.Join(t.TempDir(), ".exec-cache")
	if _, err := execCacheCopyLimit(cacheRoot, 1024, 48<<20, 64<<20, func(string) (int64, error) {
		return 0, errors.New("statfs failed")
	}); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected ErrSpace when freeFn fails, got %v", err)
	}

	// 2. Pressure eviction removes stopped plugin/runtime .exec-cache entries while preserving active ones.
	rtDir := t.TempDir()
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       rtDir,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	stoppedDig := strings.Repeat("a", 64)
	activeDig := strings.Repeat("b", 64)
	for _, dig := range []string{stoppedDig, activeDig} {
		d := filepath.Join(rtDir, ".exec-cache", dig)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "bin"), make([]byte, 4096), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m.mu.Lock()
	m.plugins["stopped-rt"] = &managedPlugin{
		rec: &pluginRecord{ID: "stopped-rt", EntrySHA256: stoppedDig},
	}
	m.pinCacheDigestLocked(activeDig)
	m.mu.Unlock()

	reclaimed := m.ReclaimStoppedRuntimeCache()
	if reclaimed < 4096 {
		t.Fatalf("expected stopped .exec-cache entry reclaimed under pressure, got %d", reclaimed)
	}
	if _, err := os.Stat(filepath.Join(rtDir, ".exec-cache", stoppedDig)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stopped .exec-cache entry evicted, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(rtDir, ".exec-cache", activeDig)); err != nil {
		t.Fatalf("expected active .exec-cache entry preserved, err=%v", err)
	}
}

func TestA4InternalXZRuntimeDigestCache(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz binary not available")
	}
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

	rtPkg := packTestPluginWithFiles(t, rpkg.Manifest{
		Format:    1,
		ID:        "xz-rt",
		Name:      "XZ RT",
		Version:   "1.0.0",
		Arch:      rpkg.ArchAny,
		Kind:      rpkg.KindRuntime,
		Entry:     "bin/rt",
		EntryMode: rpkg.EntryModeXZRuntime,
	}, map[string]string{"bin/rt": "#!/bin/sh\necho ok\n"}, true)
	if _, err := m.Install(t.Context(), bytes.NewReader(rtPkg), int64(len(rtPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	consumerManifest := rpkg.Manifest{
		ID:          "xz-consumer",
		RequiresPkg: &rpkg.PackageDependency{ID: "xz-rt"},
	}
	m.mu.Lock()
	_, bin1, err1 := m.resolveDependencyVarsLocked(t.Context(), consumerManifest)
	cachedDig := m.plugins["xz-rt"].entryXZDigest
	m.mu.Unlock()
	if err1 != nil || bin1 == "" || !isHexSHA256(cachedDig) {
		t.Fatalf("first resolve failed: bin=%q dig=%q err=%v", bin1, cachedDig, err1)
	}
	// Remove the .xz file on flash to prove subsequent resolve hits entryXZDigest cache without re-reading/re-hashing .xz!
	if err := os.Remove(filepath.Join(m.pkgDir("xz-rt"), "bin", "rt.xz")); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, bin2, err2 := m.resolveDependencyVarsLocked(t.Context(), consumerManifest)
	m.mu.Unlock()
	if err2 != nil || bin2 != bin1 {
		t.Fatalf("second resolve missed entryXZDigest cache: bin2=%q want=%q err=%v", bin2, bin1, err2)
	}
}

func TestInstallAndConfigureCancelOnStop(t *testing.T) {
	m, err := New(Options{Root: t.TempDir(), Runtime: t.TempDir(), DisableCgroup: true})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer m.StopAll(context.Background())
	const id = "cancel-demo"
	pkg := func(version string) []byte {
		return packTestPluginWithFiles(t, rpkg.Manifest{Format: 1, ID: id, Name: "Cancel", Version: version, Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh"}, map[string]string{"bin/run.sh": "#!/bin/sh\nexec sleep 30\n"}, false)
	}
	install := func(data []byte) error {
		_, err := m.Install(t.Context(), bytes.NewReader(data), int64(len(data)), nil, "", 0)
		return err
	}
	if err := install(pkg("1.0.0")); err != nil {
		t.Fatal(err)
	}
	upgrade := pkg("2.0.0")
	for _, op := range []string{"upgrade", "configure"} {
		if _, err := m.Start(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			if op == "upgrade" {
				done <- install(upgrade)
				return
			}
			_, err := m.Configure(t.Context(), id, ConfigPatch{Restart: true})
			done <- err
		}()
		waitForCondition(t, 3*time.Second, op+" restart", func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.plugins[id].startDone != nil
		})
		if _, err := m.Stop(t.Context(), id, false); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != context.Canceled {
			t.Fatalf("%s returned %v", op, err)
		}
		m.mu.Lock()
		p := m.plugins[id]
		if p.proc != nil || p.state != "stopped" || p.rec.Manifest.Version != "2.0.0" {
			t.Errorf("%s left version %s in state %s", op, p.rec.Manifest.Version, p.state)
		}
		m.mu.Unlock()
	}
}

func TestUSBQuarantineStopsService(t *testing.T) {
	for _, asset := range []string{"icon.png", "web/index.html"} {
		t.Run(asset, func(t *testing.T) {
			mount := t.TempDir()
			const vol = "77777777777777777777777777777777"
			const id = "usb-service"
			writeTestVolumeMarker(t, mount, vol)
			usb := &mockUSBState{mountPoint: mount, volumeID: vol, execCapable: true, freeBytes: 256 << 20}
			netHook := &fakeNetHook{}
			m, err := New(Options{Root: t.TempDir(), Runtime: t.TempDir(), DisableCgroup: true, Network: netHook, USBActiveVolume: usb.active, USBFree: usb.free})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			defer m.StopAll(context.Background())
			marker := filepath.Join(t.TempDir(), "stop-hook")
			pkg := packTestPluginWithFiles(t, rpkg.Manifest{Format: 1, ID: id, Name: "USB service", Version: "1.0.0", Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh", Stop: "bin/stop.sh", Icon: "icon.png", WebUI: &rpkg.WebUISpec{StaticDir: "web"}}, map[string]string{
				"bin/run.sh": "#!/bin/sh\nexec sleep 30\n", "bin/stop.sh": fmt.Sprintf("#!/bin/sh\ntouch %q\n", marker),
				"icon.png": "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde", "web/index.html": "safe"}, false)
			if _, err := m.InstallWithOptions(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Start(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			proc := m.plugins[id].proc
			m.mu.Unlock()
			if err := netHook.AttachPluginDNS(id, 1055, "lan", nil); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mount, ".zteplus", "plugins", id, "pkg", asset), []byte("modified"), 0644); err != nil {
				t.Fatal(err)
			}
			if asset == "icon.png" {
				if _, _, err := m.Icon(id); !errors.Is(err, ErrNotFound) {
					t.Fatalf("icon err=%v", err)
				}
			} else {
				rec := httptest.NewRecorder()
				m.ServeUI(rec, httptest.NewRequest("GET", "/api/v1/rpkg-ui/"+id+"/index.html", nil), id, "/index.html")
				if rec.Code != http.StatusForbidden {
					t.Fatalf("UI status=%d", rec.Code)
				}
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			p := m.plugins[id]
			if attached, _, _ := netHook.PluginDNSStats(id); attached || proc.alive() || p.proc != nil || !p.usbQuarantined || p.state != "failed" {
				t.Fatalf("quarantine failed: attached=%v alive=%v state=%s", attached, proc.alive(), p.state)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("untrusted stop hook ran")
			}
		})
	}
}
