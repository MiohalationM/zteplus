package app

import (
	"context"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/hwprofile"
	"zteplus/internal/server"
)

func TestAppAdaptiveHardwareTierLimits(t *testing.T) {
	proHW := hwprofile.Profile{
		BoardType:    "SR7410",
		CPUName:      "ZX279133",
		CPUCores:     2,
		RAMMB:        1024,
		FlashMB:      256,
		Tier:         hwprofile.TierPro,
		ConntrackMax: 60000,
		FFEMaxFlows:  120000,
		WiFiVendor:   "qualcomm",
		HasMLO:       true,
		USB:          hwprofile.USBInfo{Present: true, Ports: 1},
		Capabilities: []string{hwprofile.Cap25G, hwprofile.CapMLO, hwprofile.CapProRAM, hwprofile.CapUSB, hwprofile.CapWiFiQualcomm},
		Limits:       hwprofile.LimitsForTier(hwprofile.TierPro),
	}

	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		Hardware:           &proHW,
		FreeSpace:          func(string) (int64, error) { return 30 << 20, nil },
	})
	if err != nil {
		t.Fatalf("New Pro app: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	hw := a.Hardware()
	if hw.Tier != hwprofile.TierPro {
		t.Fatalf("Tier = %q, want pro", hw.Tier)
	}
	if hw.Limits.CoreMemoryLimitMB != 256 || hw.Limits.GoMemoryLimitMB != 128 || hw.Limits.PluginMemoryCapMB != 96 || hw.Limits.AdblockMaxRules != 1_500_000 || hw.Limits.AdblockFlashBudget != 14<<20 {
		t.Fatalf("effective Pro limits wrong: %+v", hw.Limits)
	}
	if adMeta := a.AdFeedMeta(); adMeta.MaxRules != 1_500_000 || adMeta.FlashBudgetBytes != 14<<20 {
		t.Fatalf("Pro AdFeedMeta = (%d, %d), want (1500000, %d)", adMeta.MaxRules, adMeta.FlashBudgetBytes, 14<<20)
	}
	if got := a.plugs.Summary().MemoryCapMB; got != 96 {
		t.Fatalf("plugin manager MemoryCapMB = %d, want 96", got)
	}

	list, err := a.ListSnapshots()
	if err != nil {
		t.Fatalf("ListSnapshots: %v", err)
	}
	if list.MaxCount != 10 || list.MaxBytes != 2<<20 {
		t.Fatalf("Pro snapshot limits = (%d, %d), want (10, %d)", list.MaxCount, list.MaxBytes, 2<<20)
	}

	dnsView := a.DNS()
	if dnsView.CacheCeiling != 24576 {
		t.Fatalf("Pro DNS CacheCeiling = %d, want 24576", dnsView.CacheCeiling)
	}

	// Pro tier accepts 24576 DNS cache entries, rejects 24577.
	okSize := 24576
	if err := a.UpdateDNS(context.Background(), server.DNSPatch{CacheSize: &okSize}); err != nil {
		t.Fatalf("Pro UpdateDNS 24576 failed: %v", err)
	}
	tooBigPro := 24577
	if err := a.UpdateDNS(context.Background(), server.DNSPatch{CacheSize: &tooBigPro}); err == nil {
		t.Fatal("Pro UpdateDNS accepted 24577 above tier ceiling")
	}

	// Standard BE5100 baseline still caps DNS cache at 8192, Adblock at 800k / 8 MiB, and snapshots at 5 / 512 KiB.
	stdApp := newTestApp(t)
	if adMeta := stdApp.AdFeedMeta(); adMeta.MaxRules != 800_000 || adMeta.FlashBudgetBytes != 8<<20 {
		t.Fatalf("Standard AdFeedMeta = (%d, %d), want (800000, %d)", adMeta.MaxRules, adMeta.FlashBudgetBytes, 8<<20)
	}
	if stdApp.DNS().CacheCeiling != 8192 {
		t.Fatalf("Standard DNS CacheCeiling = %d, want 8192", stdApp.DNS().CacheCeiling)
	}
	tooBigStd := 8193
	if err := stdApp.UpdateDNS(context.Background(), server.DNSPatch{CacheSize: &tooBigStd}); err == nil {
		t.Fatal("Standard UpdateDNS accepted 8193 above BE5100 ceiling")
	}
	// Cross-tier safety: if a standard host loaded a Pro-tier cache_size (24576),
	// resolverConfig clamps to 8192 and unrelated DNS edits still succeed & clamp.
	if err := stdApp.Store().Update(func(c *config.Config) error {
		c.DNS.CacheSize = 24576
		return nil
	}); err != nil {
		t.Fatalf("seed cross-tier cache size: %v", err)
	}
	if rc := stdApp.resolverConfig(stdApp.Store().Get()); rc.CacheSize != 8192 {
		t.Fatalf("resolverConfig did not clamp cross-tier cache size: got %d, want 8192", rc.CacheSize)
	}
	antiPol := true
	if err := stdApp.UpdateDNS(context.Background(), server.DNSPatch{AntiPollution: &antiPol}); err != nil {
		t.Fatalf("unrelated UpdateDNS blocked by cross-tier cache_size: %v", err)
	}
	if got := stdApp.Store().Get().DNS.CacheSize; got != 8192 {
		t.Fatalf("unrelated UpdateDNS did not clamp persisted cache_size: got %d, want 8192", got)
	}
}
