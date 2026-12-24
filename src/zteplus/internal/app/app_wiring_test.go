package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/platform"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type fakePlatformAdapter struct {
	name   string
	tuning bool
}

func (f fakePlatformAdapter) Name() string              { return f.name }
func (f fakePlatformAdapter) DisplayName() string       { return f.name }
func (f fakePlatformAdapter) SupportsStockTuning() bool { return f.tuning }
func (f fakePlatformAdapter) DefaultDataDir() string    { return "/data/zteplus" }
func (f fakePlatformAdapter) DefaultLANBridge() string  { return "br-lan" }
func (f fakePlatformAdapter) Detect(context.Context, hwprofile.FSReader) bool {
	return true
}
func (f fakePlatformAdapter) ProbeHardware(context.Context, hwprofile.FSReader, hwprofile.CmdRunner) hwprofile.Profile {
	return hwprofile.Profile{
		Tier:         hwprofile.TierStandard,
		WiFiVendor:   "generic",
		Capabilities: []string{},
		Limits:       hwprofile.LimitsForTier(hwprofile.TierStandard),
	}
}

func TestAppPlatformAndBuiltinAppletsWiring(t *testing.T) {
	boxPath := filepath.Join(t.TempDir(), "zteplus-compact")
	a, err := New(Options{
		DataDir:        filepath.Join(t.TempDir(), "data"),
		RuntimeDir:     filepath.Join(t.TempDir(), "run"),
		Plane:          &fakePlane{},
		Platform:       fakePlatformAdapter{name: "miwifi", tuning: false},
		BuiltinBoxPath: boxPath,
		BuiltinApplets: []string{"home-dns", "ddns"},
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()

	// BuiltinApplets returns a sorted defensive copy.
	got := a.BuiltinApplets()
	if !reflect.DeepEqual(got, []string{"ddns", "home-dns"}) {
		t.Fatalf("BuiltinApplets() = %v, want [ddns home-dns]", got)
	}
	got[0] = "mutated"
	if !reflect.DeepEqual(a.BuiltinApplets(), []string{"ddns", "home-dns"}) {
		t.Fatalf("BuiltinApplets() did not return a defensive copy")
	}

	// Custom platform vendor flows into SDK context and signedHostOptions.
	sdk := a.RPKGSDKContext()
	if sdk["vendor"] != "miwifi" {
		t.Fatalf("sdk[vendor] = %v, want miwifi", sdk["vendor"])
	}
	hostOpts := a.signedHostOptions()
	if hostOpts.HostVendor != "miwifi" {
		t.Fatalf("HostVendor = %q, want miwifi", hostOpts.HostVendor)
	}
	if hostOpts.BuiltinBoxPath != boxPath {
		t.Fatalf("BuiltinBoxPath = %q, want %q", hostOpts.BuiltinBoxPath, boxPath)
	}
	if snap, ok := hostOpts.NetworkSnapshot().(map[string]any); !ok || snap["host_vendor"] != "miwifi" {
		t.Fatalf("NetworkSnapshot host_vendor = %#v, want miwifi", snap)
	}

	// ActiveUSBFreeSpace returns (0, false) cleanly without bound USB volume.
	if free, ok := a.ActiveUSBFreeSpace(); ok || free != 0 {
		t.Fatalf("ActiveUSBFreeSpace() = (%d, %v), want (0, false)", free, ok)
	}

	// Default offline Plane without explicit Platform preserves ZTE baseline.
	b := newTestApp(t)
	if _, ok := b.plat.(platform.ZTEAdapter); !ok {
		t.Fatalf("default offline platform = %T, want platform.ZTEAdapter", b.plat)
	}
	if b.RPKGSDKContext()["vendor"] != "zte" {
		t.Fatalf("baseline vendor = %v, want zte", b.RPKGSDKContext()["vendor"])
	}
}

func TestGenericPlatformDisablesStockTuning(t *testing.T) {
	a, err := New(Options{
		DataDir:    filepath.Join(t.TempDir(), "data"),
		RuntimeDir: filepath.Join(t.TempDir(), "run"),
		Plane:      &fakePlane{},
		Platform:   platform.GenericAdapter{},
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()

	if a.stock != nil {
		t.Fatal("expected a.stock == nil on GenericAdapter platform")
	}
	if a.StockTuningSupported() {
		t.Fatal("expected StockTuningSupported() == false on GenericAdapter platform")
	}
	if a.AIAuthConfig().AllowStockTuning {
		t.Fatal("expected AIAuthConfig().AllowStockTuning == false on GenericAdapter platform")
	}
}

func TestSignedHostOptionsWiresHardwareRAMAndCapabilities(t *testing.T) {
	ctx := t.Context()

	// 1. BE5100-like profile rejects a plugin requiring "usb" capability.
	be5100, err := New(Options{
		DataDir:    filepath.Join(t.TempDir(), "data"),
		RuntimeDir: filepath.Join(t.TempDir(), "run"),
		Plane:      &fakePlane{},
		Hardware: &hwprofile.Profile{
			BoardType:    "SR7100",
			RAMMB:        512,
			Tier:         hwprofile.TierStandard,
			WiFiVendor:   "qualcomm",
			Capabilities: []string{},
		},
	})
	if err != nil {
		t.Fatalf("app.New be5100: %v", err)
	}
	defer func() { _ = be5100.Close(ctx) }()

	opts := be5100.signedHostOptions()
	if opts.HostRAMMB != 512 || !opts.HostCapabilitiesSet {
		t.Fatalf("unexpected be5100 signedHostOptions: RAM=%d CapSet=%v", opts.HostRAMMB, opts.HostCapabilitiesSet)
	}
	opts.DisableCgroup = true
	opts.Floor = 0
	opts.LANIP = netip.MustParseAddr("127.0.0.1")
	m1, err := rpkghost.New(opts)
	if err != nil {
		t.Fatalf("rpkghost.New be5100: %v", err)
	}
	defer m1.Close()
	usbPlug := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-cap-plug",
		Name:    "USB Cap Plug",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
		Requires: &rpkg.Requirements{
			Capabilities: []string{"usb"},
		},
	}, nil, map[string]string{"bin/run.sh": "#!/bin/sh\nexit 0\n"})
	if _, err := m1.Install(ctx, bytes.NewReader(usbPlug), int64(len(usbPlug)), nil, "", 0); err == nil {
		t.Fatal("expected BE5100 without usb capability to reject plugin requiring usb")
	}

	// 2. 256M compact profile rejects a plugin requiring min_ram_mb: 512.
	compact, err := New(Options{
		DataDir:    filepath.Join(t.TempDir(), "data"),
		RuntimeDir: filepath.Join(t.TempDir(), "run"),
		Plane:      &fakePlane{},
		Hardware: &hwprofile.Profile{
			BoardType:    "COMPACT",
			RAMMB:        256,
			Tier:         hwprofile.TierCompact,
			WiFiVendor:   "generic",
			Capabilities: []string{},
		},
	})
	if err != nil {
		t.Fatalf("app.New compact: %v", err)
	}
	defer func() { _ = compact.Close(ctx) }()
	cOpts := compact.signedHostOptions()
	cOpts.DisableCgroup = true
	cOpts.Floor = 0
	cOpts.LANIP = netip.MustParseAddr("127.0.0.1")
	m2, err := rpkghost.New(cOpts)
	if err != nil {
		t.Fatalf("rpkghost.New compact: %v", err)
	}
	defer m2.Close()
	ramPlug := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "ram-plug",
		Name:    "RAM Plug",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
		Requires: &rpkg.Requirements{
			MinRAMMB: 512,
		},
	}, nil, map[string]string{"bin/run.sh": "#!/bin/sh\nexit 0\n"})
	if _, err := m2.Install(ctx, bytes.NewReader(ramPlug), int64(len(ramPlug)), nil, "", 0); err == nil {
		t.Fatal("expected 256M compact tier to reject plugin requiring min_ram_mb=512")
	}

	// 3. Zeroed mock hardware keeps HostCapabilitiesSet=false for backward compatibility.
	zeroApp := newTestApp(t)
	if zeroApp.signedHostOptions().HostCapabilitiesSet {
		t.Fatal("expected zeroed mock hardware to keep HostCapabilitiesSet=false")
	}
}

func TestEjectAndUnbindUSBReturnBusyDuringPackageWork(t *testing.T) {
	ctx := t.Context()
	a := newTestApp(t)
	attachTestRPKGHost(t, a)

	// Unbound ActiveUSBStageDir returns ErrUSBUnavailable.
	if _, err := a.ActiveUSBStageDir(); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("ActiveUSBStageDir unbound err=%v, want ErrUSBUnavailable", err)
	}

	release, ok := a.TryPackageWork()
	if !ok {
		t.Fatal("TryPackageWork failed")
	}
	defer release()

	if err := a.EjectUSBVolume(ctx); !errors.Is(err, rpkghost.ErrBusy) {
		t.Fatalf("EjectUSBVolume during package work err=%v, want ErrBusy", err)
	}
	if _, err := a.UnbindUSBVolume(ctx); !errors.Is(err, rpkghost.ErrBusy) {
		t.Fatalf("UnbindUSBVolume during package work err=%v, want ErrBusy", err)
	}
}

func TestPublishHostEventsDeviceAndWANToSSE(t *testing.T) {
	ctx := t.Context()
	a := newTestApp(t)
	cfg := a.store.Get()
	m, err := rpkghost.New(rpkghost.Options{
		Root:             filepath.Join(cfg.Plugins.Dir, "rpkg-v1"),
		Runtime:          filepath.Join(cfg.RuntimeDir, "rpkg-v1"),
		Floor:            0,
		HostVersion:      model.Version,
		HostVendor:       "zte",
		LANIP:            netip.MustParseAddr("127.0.0.1"),
		EnableHostBridge: true,
		DisableCgroup:    true,
	})
	if err != nil {
		t.Fatalf("rpkghost.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	a.pluginHost.signed.Store(m)

	subPkg := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "evt-listener",
		Name:    "Event Listener",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		HostAPI: []string{rpkg.ScopeEventsSub},
	}, nil, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_HOST_API\" \"$RPKG_HOST_TOKEN\" > \"$RPKG_DATA_DIR/api.env\"\nexec sleep 30\n",
	})
	if _, err := m.Install(ctx, bytes.NewReader(subPkg), int64(len(subPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx, "evt-listener"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Stop(ctx, "evt-listener", false) }()

	envPath := filepath.Join(cfg.Plugins.Dir, "rpkg-v1", "evt-listener", "data", "api.env")
	var baseURL, tok string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(envPath); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) == 2 {
				baseURL, tok = lines[0], lines[1]
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if baseURL == "" || tok == "" {
		t.Fatal("timed out waiting for evt-listener api.env")
	}

	sseCtx, sseCancel := context.WithTimeout(ctx, 3*time.Second)
	defer sseCancel()
	req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE open failed: err=%v resp=%v", err, resp)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	_, _ = reader.ReadString('\n') // : connected
	_, _ = reader.ReadString('\n')

	readEvt := func() (string, string) {
		t.Helper()
		evLine, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read event line: %v", err)
		}
		dataLine, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read data line: %v", err)
		}
		_, _ = reader.ReadString('\n') // blank separator
		return strings.TrimSpace(evLine), strings.TrimSpace(dataLine)
	}

	// First calls seed state silently (no spurious startup events).
	a.publishDeviceEvents([]model.Device{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.0.2.10", Hostname: "phone", Online: false}})
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: time.Now()})

	// Device transitions online with a secret-like hostname -> sanitized device_online.
	online := []model.Device{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.0.2.10", Hostname: "token=canary-secret-1234", Online: true}}
	a.publishDeviceEvents(online)
	a.publishDeviceEvents(online) // duplicate must be suppressed
	ev, data := readEvt()
	if ev != "event: device_online" || !strings.Contains(data, "aa:bb:cc:dd:ee:01") || strings.Contains(data, "canary-secret-1234") {
		t.Fatalf("unexpected device_online SSE: ev=%q data=%q", ev, data)
	}

	// Device transitions offline -> device_offline.
	a.publishDeviceEvents([]model.Device{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.0.2.10", Hostname: "phone", Online: false}})
	ev, data = readEvt()
	if ev != "event: device_offline" || !strings.Contains(data, "aa:bb:cc:dd:ee:01") {
		t.Fatalf("unexpected device_offline SSE: ev=%q data=%q", ev, data)
	}

	// WAN iface changes -> wan_changed.
	wan2 := model.WANStatus{Iface: "eth0", UpdatedAt: time.Now()}
	a.publishWANEvent(wan2)
	a.publishWANEvent(wan2) // duplicate must be suppressed
	ev, data = readEvt()
	if ev != "event: wan_changed" || !strings.Contains(data, `"iface":"eth0"`) {
		t.Fatalf("unexpected wan_changed SSE: ev=%q data=%q", ev, data)
	}
}
