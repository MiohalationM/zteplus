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
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/platform"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/usbstore"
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
	} else {
		if _, ok := snap["model"].(string); !ok {
			t.Fatalf("NetworkSnapshot missing string model: %#v", snap["model"])
		}
		if ports, ok := snap["ports"].([]hwprofile.EthPort); !ok || ports == nil {
			t.Fatalf("NetworkSnapshot ports = %#v, want non-nil []hwprofile.EthPort", snap["ports"])
		}
		if radios, ok := snap["radios"].([]hwprofile.RadioSummary); !ok || radios == nil {
			t.Fatalf("NetworkSnapshot radios = %#v, want non-nil []hwprofile.RadioSummary", snap["radios"])
		}
		if _, hasMesh := snap["mesh"]; hasMesh {
			t.Fatalf("NetworkSnapshot unexpectedly included mesh without topology: %#v", snap["mesh"])
		}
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

	// Unbound ActiveUSBStageDir and OpenUSBStageRoot return ErrUSBUnavailable.
	if _, err := a.ActiveUSBStageDir(); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("ActiveUSBStageDir unbound err=%v, want ErrUSBUnavailable", err)
	}
	if root, _, err := a.OpenUSBStageRoot(); !errors.Is(err, rpkghost.ErrUSBUnavailable) || root != nil {
		t.Fatalf("OpenUSBStageRoot unbound=(%v,%v), want (nil,ErrUSBUnavailable)", root, err)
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

func TestWANLinkStateAndSameIfaceLossRecovery(t *testing.T) {
	if evalWANLinkState("br0", "1", "up", true, true, true) {
		t.Fatal("br0 must never report WAN up")
	}
	if evalWANLinkState("lo", "1", "up", true, true, true) {
		t.Fatal("lo must never report WAN up")
	}
	if evalWANLinkState("eth0", "0", "up", true, true, true) {
		t.Fatal("carrier=0 must report WAN down")
	}
	for _, st := range []string{"down", "lowerlayerdown", "notpresent", "dormant"} {
		if evalWANLinkState("eth0", "1", st, true, true, true) {
			t.Fatalf("operstate=%s must report WAN down", st)
		}
	}
	if evalWANLinkState("eth0", "1", "up", false, true, true) {
		t.Fatal("admin-down interface must report WAN down")
	}
	if evalWANLinkState("eth0", "1", "up", true, false, false) {
		t.Fatal("interface without default route or global IP must report WAN down")
	}
	if !evalWANLinkState("ppp0", "", "unknown", true, true, false) {
		t.Fatal("ppp0 with FlagUp and default route should report WAN up")
	}
	if !evalWANLinkState("nbif0", "1", "up", true, false, true) {
		t.Fatal("ZTE table-90 nbif0 with carrier=1 and global IP should report WAN up")
	}

	v4Route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n"
	if !procRouteHasDefault([]byte(v4Route), "eth0") || procRouteHasDefault([]byte(v4Route), "ppp0") {
		t.Fatal("procRouteHasDefault mismatch")
	}
	v4Down := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t0100A8C0\t0000\t0\t0\t0\t00000000\n"
	if procRouteHasDefault([]byte(v4Down), "eth0") {
		t.Fatal("RTF_UP=0 route should not count as active default route")
	}
	v6Route := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 ppp0\n"
	if !procIPv6RouteHasDefault([]byte(v6Route), "ppp0") || procIPv6RouteHasDefault([]byte(v6Route), "eth0") {
		t.Fatal("procIPv6RouteHasDefault mismatch")
	}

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
		ID:      "evt-wan-usb",
		Name:    "Event WAN USB",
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
	if _, err := m.Start(ctx, "evt-wan-usb"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Stop(ctx, "evt-wan-usb", false) }()

	envPath := filepath.Join(cfg.Plugins.Dir, "rpkg-v1", "evt-wan-usb", "data", "api.env")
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
		t.Fatal("timed out waiting for evt-wan-usb api.env")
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
	_, _ = reader.ReadString('\n')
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
		_, _ = reader.ReadString('\n')
		return strings.TrimSpace(evLine), strings.TrimSpace(dataLine)
	}

	linkUp := true
	a.hostEvents.wanLinkProbe = func(iface string) bool {
		return iface == "eth0" && linkUp
	}

	// Prime eth0 up silently.
	t0 := time.Now()
	a.publishWANEvent(model.WANStatus{Iface: "eth0", UpdatedAt: t0})
	// UpdatedAt advancing without link change emits nothing.
	a.publishWANEvent(model.WANStatus{Iface: "eth0", UpdatedAt: t0.Add(2 * time.Second)})

	// Same-interface WAN link loss emits wan_changed with up=false; duplicate suppressed.
	linkUp = false
	a.publishWANEvent(model.WANStatus{Iface: "eth0", UpdatedAt: t0.Add(4 * time.Second)})
	a.publishWANEvent(model.WANStatus{Iface: "eth0", UpdatedAt: t0.Add(6 * time.Second)})
	ev, data := readEvt()
	if ev != "event: wan_changed" || !strings.Contains(data, `"iface":"eth0"`) || !strings.Contains(data, `"up":false`) {
		t.Fatalf("expected wan_changed down on eth0, got ev=%q data=%q", ev, data)
	}

	// Same-interface WAN recovery emits wan_changed with up=true.
	linkUp = true
	a.publishWANEvent(model.WANStatus{Iface: "eth0", UpdatedAt: t0.Add(8 * time.Second)})
	ev, data = readEvt()
	if ev != "event: wan_changed" || !strings.Contains(data, `"iface":"eth0"`) || !strings.Contains(data, `"up":true`) {
		t.Fatalf("expected wan_changed up on eth0, got ev=%q data=%q", ev, data)
	}

	// Duplicate usb_mounted is suppressed, and busy EjectUSBVolume must NOT emit usb_detached.
	a.publishUSBMounted("/mnt/usb1", "vol-1", true)
	a.publishUSBMounted("/mnt/usb1", "vol-1", true)
	ev, data = readEvt()
	if ev != "event: usb_mounted" || !strings.Contains(data, `"volume_id":"vol-1"`) {
		t.Fatalf("expected usb_mounted vol-1, got ev=%q data=%q", ev, data)
	}

	release, ok := a.TryPackageWork()
	if !ok {
		t.Fatal("TryPackageWork failed")
	}
	if err := a.EjectUSBVolume(ctx); !errors.Is(err, rpkghost.ErrBusy) {
		release()
		t.Fatalf("expected ErrBusy, got %v", err)
	}
	release()

	// Successful eject emits usb_detached and resets mount dedupe so re-bind emits again.
	if err := a.EjectUSBVolume(ctx); err != nil {
		t.Fatalf("EjectUSBVolume failed: %v", err)
	}
	ev, data = readEvt()
	if ev != "event: usb_detached" || !strings.Contains(data, `"ejected":true`) {
		t.Fatalf("expected usb_detached (failed busy eject must be suppressed), got ev=%q data=%q", ev, data)
	}
	a.publishUSBMounted("/mnt/usb1", "vol-1", true)
	ev, data = readEvt()
	if ev != "event: usb_mounted" || !strings.Contains(data, `"volume_id":"vol-1"`) {
		t.Fatalf("expected re-mounted usb_mounted vol-1 after eject, got ev=%q data=%q", ev, data)
	}
}

func TestSignedHostOptionsTierExecCacheAndBuiltinApplets(t *testing.T) {
	cases := []struct {
		name         string
		tier         hwprofile.Tier
		wantHeadroom int64
		wantMemFloor int64
	}{
		{name: "compact", tier: hwprofile.TierCompact, wantHeadroom: 4 << 20, wantMemFloor: 48 << 20},
		{name: "standard", tier: hwprofile.TierStandard, wantHeadroom: 8 << 20, wantMemFloor: 80 << 20},
		{name: "pro", tier: hwprofile.TierPro, wantHeadroom: 8 << 20, wantMemFloor: 128 << 20},
		{name: "ultra", tier: hwprofile.TierUltra, wantHeadroom: 8 << 20, wantMemFloor: 192 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New(Options{
				DataDir:        filepath.Join(t.TempDir(), "data"),
				RuntimeDir:     filepath.Join(t.TempDir(), "run"),
				Plane:          &fakePlane{},
				BuiltinApplets: []string{"wg-panel", "ddns"},
			})
			if err != nil {
				t.Fatalf("app.New: %v", err)
			}
			defer func() { _ = a.Close(context.Background()) }()
			a.hw.Tier = tc.tier

			opts := a.signedHostOptions()
			if opts.MaxExecCacheBytes != 0 {
				t.Fatalf("tier %s MaxExecCacheBytes = %d, want 0 (dynamic)", tc.tier, opts.MaxExecCacheBytes)
			}
			if opts.ExecCacheHeadroomBytes != tc.wantHeadroom || opts.ExecCacheMemFloorBytes != tc.wantMemFloor {
				t.Fatalf("tier %s exec-cache watermarks = (headroom=%d, memFloor=%d), want (%d, %d)",
					tc.tier, opts.ExecCacheHeadroomBytes, opts.ExecCacheMemFloorBytes, tc.wantHeadroom, tc.wantMemFloor)
			}
			if opts.MemAvailable == nil {
				t.Fatalf("tier %s MemAvailable reader must be wired", tc.tier)
			}
			if !reflect.DeepEqual(opts.BuiltinApplets, []string{"ddns", "wg-panel"}) {
				t.Fatalf("tier %s BuiltinApplets = %v, want [ddns wg-panel]", tc.tier, opts.BuiltinApplets)
			}
		})
	}
}

func TestUSBStorageBindEjectEventsAndGuards(t *testing.T) {
	ctx := t.Context()
	a := newTestApp(t)
	a.pluginIP = netip.MustParseAddr("127.0.0.1")

	evalDir := func() string {
		t.Helper()
		d, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	vol1Dir := evalDir()
	vol2Dir := evalDir()
	vol3Dir := evalDir()

	var volsMu sync.Mutex
	var vols []usbstore.Volume
	setVols := func(next ...usbstore.Volume) {
		volsMu.Lock()
		vols = append([]usbstore.Volume(nil), next...)
		volsMu.Unlock()
		a.invalidateUSBCache()
	}
	a.usbProbe.discover = func() ([]usbstore.Volume, error) {
		volsMu.Lock()
		out := append([]usbstore.Volume(nil), vols...)
		volsMu.Unlock()
		for i := range out {
			if raw, err := os.ReadFile(filepath.Join(out[i].MountPoint, usbstore.MetaDir, usbstore.VolumeIDFile)); err == nil {
				out[i].VolumeID = strings.TrimSpace(string(raw))
			}
		}
		return out, nil
	}

	opts := a.signedHostOptions()
	opts.Floor = 0
	opts.DisableCgroup = true
	m, err := rpkghost.New(opts)
	if err != nil {
		t.Fatalf("rpkghost.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	a.pluginHost.signed.Store(m)

	// Install event subscriber plugin on internal flash.
	cfg := a.store.Get()
	subPkg := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "evt-usb-m18",
		Name:    "Event USB M18",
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
	if _, err := m.Start(ctx, "evt-usb-m18"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Stop(ctx, "evt-usb-m18", false) }()

	envPath := filepath.Join(cfg.Plugins.Dir, "rpkg-v1", "evt-usb-m18", "data", "api.env")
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
		t.Fatal("timed out waiting for evt-usb-m18 api.env")
	}

	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE open failed: err=%v resp=%v", err, resp)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	_, _ = reader.ReadString('\n')
	_, _ = reader.ReadString('\n')

	type sseEvt struct{ name, data string }
	evtCh := make(chan sseEvt, 16)
	go func() {
		for {
			evLine, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			dataLine, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = reader.ReadString('\n')
			evtCh <- sseEvt{name: strings.TrimSpace(evLine), data: strings.TrimSpace(dataLine)}
		}
	}()

	makeVol := func(dir, vid string) usbstore.Volume {
		return usbstore.Volume{
			MountPoint:  dir,
			Device:      "/dev/sda1",
			FSType:      "ext4",
			TotalBytes:  1 << 30,
			FreeBytes:   512 << 20,
			ExecCapable: true,
			VolumeID:    vid,
		}
	}

	// M18: bind -> tick -> tick -> eject -> tick -> eject produces exactly 1 usb_mounted and 1 usb_detached.
	setVols(makeVol(vol1Dir, ""))
	st, err := a.BindUSBVolume(vol1Dir)
	if err != nil {
		t.Fatalf("BindUSBVolume(vol1Dir): %v", err)
	}
	vol1ID := st.BoundVolumeID
	if vol1ID == "" {
		t.Fatal("expected non-empty BoundVolumeID")
	}

	m.Tick(ctx)
	m.Tick(ctx)
	if err := a.EjectUSBVolume(ctx); err != nil {
		t.Fatalf("EjectUSBVolume: %v", err)
	}
	m.Tick(ctx)
	if err := a.EjectUSBVolume(ctx); err != nil {
		t.Fatalf("repeat EjectUSBVolume: %v", err)
	}

	// H7: OpenUSBStageRoot must fail closed after eject even though volume remains mounted & writable.
	if root, _, err := a.OpenUSBStageRoot(); !errors.Is(err, rpkghost.ErrUSBUnavailable) || root != nil {
		if root != nil {
			_ = root.Close()
		}
		t.Fatalf("OpenUSBStageRoot after eject = (%v, %v), want (nil, ErrUSBUnavailable)", root, err)
	}

	var gotMounted, gotDetached []sseEvt
	collectTimer := time.NewTimer(250 * time.Millisecond)
	defer collectTimer.Stop()
collectLoop:
	for {
		select {
		case e := <-evtCh:
			switch e.name {
			case "event: usb_mounted":
				gotMounted = append(gotMounted, e)
			case "event: usb_detached":
				gotDetached = append(gotDetached, e)
			}
		case <-collectTimer.C:
			break collectLoop
		}
	}
	if len(gotMounted) != 1 || !strings.Contains(gotMounted[0].data, vol1ID) {
		t.Fatalf("usb_mounted events = %+v, want exactly 1 for %s", gotMounted, vol1ID)
	}
	if len(gotDetached) != 1 || !strings.Contains(gotDetached[0].data, `"ejected":true`) {
		t.Fatalf("usb_detached events = %+v, want exactly 1 ejected:true", gotDetached)
	}

	// A5: BindUSBVolume returns ErrBusy while packageWork is held.
	release, ok := a.TryPackageWork()
	if !ok {
		t.Fatal("TryPackageWork failed")
	}
	if _, err := a.BindUSBVolume(vol1Dir); !errors.Is(err, rpkghost.ErrBusy) {
		release()
		t.Fatalf("BindUSBVolume while busy = %v, want ErrBusy", err)
	}
	release()

	// A5: Re-binding the SAME volume ID remains idempotent.
	if st2, err := a.BindUSBVolume(vol1Dir); err != nil || st2.BoundVolumeID != vol1ID {
		t.Fatalf("idempotent re-bind failed: st=%+v err=%v", st2, err)
	}

	// A5: Switching to a different volume while vol1 is still mounted is rejected without touching vol2.
	setVols(makeVol(vol1Dir, vol1ID), makeVol(vol2Dir, ""))
	if _, err := a.BindUSBVolume(vol2Dir); err == nil || !strings.Contains(err.Error(), "请先解除当前 USB 扩展盘绑定") {
		t.Fatalf("expected error switching away from live mounted volume, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(vol2Dir, usbstore.MetaDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected BindUSBVolume must not stamp .zteplus on vol2Dir: %v", err)
	}

	// Unmounting vol1 with no installed plugin on vol1 allows binding vol2.
	setVols(makeVol(vol2Dir, ""))
	st2, err := a.BindUSBVolume(vol2Dir)
	if err != nil {
		t.Fatalf("BindUSBVolume(vol2Dir) after vol1 detached: %v", err)
	}
	vol2ID := st2.BoundVolumeID
	setVols(makeVol(vol2Dir, vol2ID), makeVol(vol3Dir, ""))

	// Installing a USB plugin on vol2 protects vol2 even when vol2 is detached.
	usbPkg := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "usb-guard-plug",
		Name:    "USB Guard Plug",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindPage,
		WebUI:   &rpkg.WebUISpec{StaticDir: "web"},
	}, nil, map[string]string{
		"web/index.html": "<html><body>ok</body></html>",
	})
	if _, err := m.InstallWithOptions(ctx, bytes.NewReader(usbPkg), int64(len(usbPkg)), nil, "", 0, rpkghost.InstallOptions{Storage: rpkghost.StorageUSB}); err != nil {
		t.Fatalf("InstallWithOptions USB: %v", err)
	}
	setVols(makeVol(vol3Dir, ""))
	if _, err := a.BindUSBVolume(vol3Dir); err == nil || !strings.Contains(err.Error(), "请先解除当前 USB 扩展盘绑定") {
		t.Fatalf("expected error switching away from detached volume with installed plugin, got %v", err)
	}
}

func TestPreparePowerActionGuardsAndTimeline(t *testing.T) {
	a := newTestApp(t)

	if err := a.PreparePowerAction("shutdown"); err == nil {
		t.Fatal("expected error for invalid power action")
	}

	a.updatePendingFlag.Store(true)
	if err := a.PreparePowerAction("restart"); err == nil {
		t.Fatal("expected error while update pending")
	}
	a.updatePendingFlag.Store(false)

	a.updateOpMu.Lock()
	if err := a.PreparePowerAction("reboot"); err == nil {
		a.updateOpMu.Unlock()
		t.Fatal("expected error while updateOpMu held")
	}
	a.updateOpMu.Unlock()

	if a.pluginHost.restarting.Load() {
		t.Fatal("restarting flag set after rejected power actions")
	}

	if err := a.PreparePowerAction("reboot"); err != nil {
		t.Fatalf("PreparePowerAction(reboot): %v", err)
	}
	if !a.pluginHost.restarting.Load() || !a.powerStopping.Load() {
		t.Fatal("expected restarting and powerStopping latched after PreparePowerAction")
	}
	if _, ok := a.TryPackageWork(); ok {
		t.Fatal("TryPackageWork must reject new package work after PreparePowerAction")
	}
	if _, err := a.ApplyUpdate(t.Context(), "any-token"); err == nil {
		t.Fatal("ApplyUpdate must be rejected after PreparePowerAction")
	}
	page, err := a.TimelinePage(10, "")
	if err != nil {
		t.Fatalf("TimelineEvents: %v", err)
	}
	found := false
	for _, ev := range page.Events {
		if ev.Kind == "system.reboot" && ev.Result == "pending" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected system.reboot pending event in timeline, got %+v", page.Events)
	}
}

func TestIPv6GuardStewardStatusAndReconcile(t *testing.T) {
	a := newTestApp(t)
	findV6 := func() model.StewardStatus {
		for _, s := range a.Status().Stewards {
			if s.ID == "ipv6-guard" {
				return s
			}
		}
		t.Fatal("ipv6-guard steward missing from Status()")
		return model.StewardStatus{}
	}

	// No rules -> ready.
	if got := findV6(); got.State != "ready" {
		t.Fatalf("empty rules state = %q, want ready", got.State)
	}

	// Persist enabled rule without ip6tables applied -> degraded.
	rule := config.IPv6Rule{ID: "nas", Name: "NAS", Suffix: "::1234", Ports: []int{443}, Proto: "tcp", Enabled: true}
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = []config.IPv6Rule{rule}; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := findV6(); got.State != "degraded" {
		t.Fatalf("unapplied enabled rule state = %q, want degraded", got.State)
	}

	// Reconcile repairs missing ip6tables chain -> active.
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.reconcileIPv6(t.Context())
	if got := findV6(); got.State != "active" {
		t.Fatalf("after reconcile state = %q (%q), want active", got.State, got.Summary)
	}

	// Runner error -> degraded.
	a.ip6 = stewards.NewIPv6Guard(&errIPv6Runner{err: errors.New("ip6tables failed")})
	a.reconcileIPv6(t.Context())
	if got := findV6(); got.State != "degraded" {
		t.Fatalf("after failed reconcile state = %q, want degraded", got.State)
	}
}

type errIPv6Runner struct{ err error }

func (r *errIPv6Runner) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	return nil, nil, r.err
}

func TestStartupLANSyncAndDiagnosticsFields(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")
	pluginDir := filepath.Join(tmp, "plugins")

	// Simulate user changing router LAN gateway from default 192.168.5.1/24 to 192.168.10.23/24 (AP/bridge or custom subnet).
	a, err := New(Options{
		ConfigPath:      cfgPath,
		RuntimeDir:      runDir,
		PluginDir:       pluginDir,
		PluginConfigDir: filepath.Join(tmp, "plugin-cfg"),
		Plane:           &fakePlane{},
		FreeSpace:       func(string) (int64, error) { return 16 << 20, nil },
		LANProbe: func(iface string) (string, string, bool) {
			return "192.168.10.23", "192.168.10.0/24", true
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gotCfg := a.Store().Get()
	if gotCfg.Dataplane.BindAddress != "192.168.10.23" || gotCfg.Dataplane.LanCIDR != "192.168.10.0/24" {
		t.Fatalf("synced Dataplane = (%q, %q), want (192.168.10.23, 192.168.10.0/24)",
			gotCfg.Dataplane.BindAddress, gotCfg.Dataplane.LanCIDR)
	}
	if a.pluginIP.String() != "192.168.10.23" {
		t.Fatalf("pluginIP = %q, want 192.168.10.23", a.pluginIP.String())
	}

	// Export diagnostics and verify runtime_total_bytes + live_br_cidr + mismatch detection.
	diag, err := a.ExportDiagnostics(t.Context(), false)
	if err != nil {
		t.Fatalf("ExportDiagnostics: %v", err)
	}
	if !strings.Contains(diag.Content, `"runtime_total_bytes"`) {
		t.Fatalf("diagnostics missing runtime_total_bytes:\n%s", diag.Content)
	}
	if !strings.Contains(diag.Content, `"live_br_cidr": "192.168.10.0/24"`) || !strings.Contains(diag.Content, `"live_lan_mismatch": false`) {
		t.Fatalf("diagnostics missing live_br_cidr / live_lan_mismatch=false:\n%s", diag.Content)
	}

	// Public WAN IP on bridge must be rejected (never open SecGuard to public subnet).
	tmp2 := t.TempDir()
	a2, err := New(Options{
		ConfigPath:      filepath.Join(tmp2, "config.json"),
		RuntimeDir:      filepath.Join(tmp2, "run"),
		PluginDir:       filepath.Join(tmp2, "plugins"),
		PluginConfigDir: filepath.Join(tmp2, "plugin-cfg"),
		Plane:           &fakePlane{},
		FreeSpace:       func(string) (int64, error) { return 16 << 20, nil },
		LANProbe: func(iface string) (string, string, bool) {
			return "203.0.113.10", "203.0.113.0/24", true
		},
	})
	if err != nil {
		t.Fatalf("New(public): %v", err)
	}
	if got := a2.Store().Get().Dataplane.LanCIDR; got != "192.168.5.0/24" {
		t.Fatalf("public IP unexpectedly changed LanCIDR to %q", got)
	}
}

func TestTrimDaemonLogFileRotatesAndResetsAppendFD(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "daemon.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// Write 600 KiB with a distinct tail marker.
	prefix := bytes.Repeat([]byte("A"), 590<<10)
	tailMarker := []byte("TAIL-MARKER-END\n")
	if _, err := f.Write(prefix); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(tailMarker); err != nil {
		t.Fatal(err)
	}

	if !trimDaemonLogFile(logPath, daemonLogMaxBytes, daemonLogKeepBytes) {
		t.Fatal("expected trimDaemonLogFile to rotate oversized daemon.log")
	}
	prev, err := os.ReadFile(logPath + ".prev")
	if err != nil {
		t.Fatalf("read daemon.log.prev: %v", err)
	}
	if int64(len(prev)) != daemonLogKeepBytes || !bytes.HasSuffix(prev, tailMarker) {
		t.Fatalf("daemon.log.prev size=%d suffixOK=%v", len(prev), bytes.HasSuffix(prev, tailMarker))
	}
	// Subsequent write via existing O_APPEND fd must start at offset 0 (no sparse hole).
	if _, err := f.WriteString("fresh-line\n"); err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(live) != "fresh-line\n" {
		t.Fatalf("post-truncate O_APPEND content = %q, want %q", string(live), "fresh-line\n")
	}
	// Under limit -> no-op.
	if trimDaemonLogFile(logPath, daemonLogMaxBytes, daemonLogKeepBytes) {
		t.Fatal("small daemon.log must not rotate")
	}
}

func TestUpdateDeviceClearsLegacyUUCoexistWhenLeavingDirectClean(t *testing.T) {
	a := newTestApp(t)
	mac := "02:11:22:33:44:99"
	direct := model.RoleDirectClean
	uu := true
	if _, err := a.UpdateDevice(mac, server.DevicePatch{Role: &direct, UUCoexist: &uu}); err != nil {
		t.Fatalf("seed direct_clean + uu_coexist: %v", err)
	}
	adblock := model.RoleAdblockOnly
	dev, err := a.UpdateDevice(mac, server.DevicePatch{Role: &adblock})
	if err != nil {
		t.Fatalf("switch back to adblock_only: %v", err)
	}
	if dev.Role != model.RoleAdblockOnly || dev.UUCoexist {
		t.Fatalf("expected role=adblock_only and uu_coexist=false, got %+v", dev)
	}
	if got := a.Store().Get().Devices[mac]; got.Role != model.RoleAdblockOnly || got.UUCoexist {
		t.Fatalf("persisted override still keeps legacy uu_coexist: %+v", got)
	}
}
