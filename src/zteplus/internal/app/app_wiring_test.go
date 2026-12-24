package app

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"zteplus/internal/hwprofile"
	"zteplus/internal/platform"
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
