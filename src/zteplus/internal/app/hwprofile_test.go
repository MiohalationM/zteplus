package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/hwprofile"
	"zteplus/internal/server"
	"zteplus/internal/stocktune"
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
	if got := a.pluginSummary().MemoryCapMB; got != 96 {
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

	// Cross-tier DNS() view must ALSO return clamped CacheSize and allow full-config
	// PATCH when patch.CacheSize equals the persisted (pre-clamp) oversized value.
	if err := stdApp.Store().Update(func(c *config.Config) error {
		c.DNS.CacheSize = 24576
		return nil
	}); err != nil {
		t.Fatalf("re-seed cross-tier cache size: %v", err)
	}
	if got := stdApp.DNS().Config.CacheSize; got != 8192 {
		t.Fatalf("DNS().Config.CacheSize not clamped: got %d, want 8192", got)
	}
	sameOversized := 24576
	antiPol2 := false
	if err := stdApp.UpdateDNS(context.Background(), server.DNSPatch{CacheSize: &sameOversized, AntiPollution: &antiPol2}); err != nil {
		t.Fatalf("unrelated UpdateDNS with unchanged oversized CacheSize failed: %v", err)
	}
	if got := stdApp.Store().Get().DNS.CacheSize; got != 8192 {
		t.Fatalf("UpdateDNS did not clamp unchanged oversized CacheSize: got %d, want 8192", got)
	}

	// Pro-tier checkBackup must inherit a.hwLimits so >800k adblock lists succeed on Pro.
	var gzBuf bytes.Buffer
	gzw, _ := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
	_, _ = gzw.Write([]byte("# zteplus-rev-v1\n"))
	for i := 0; i < 800_005; i++ {
		_, _ = fmt.Fprintf(gzw, "b.a.d%06d\n", i)
	}
	_ = gzw.Close()
	proBackup := portableSettings{
		Created: time.Now().UTC(),
		Lists: []snapshot{
			{Normalized: true, SortedRev: true, Packed: gzBuf.Bytes()},
		},
	}
	if _, err := a.checkBackup(context.Background(), &proBackup, "192.168.5.20"); err != nil {
		t.Fatalf("Pro checkBackup rejected 800,005 adblock rules: %v", err)
	}
}

func TestUpdateAIDisableWriteClearsAllowStockTuningAndRouterIPResolution(t *testing.T) {
	// resolveStockRouterIP rejects wildcard/loopback and accepts concrete LAN gateway.
	if got := resolveStockRouterIP("nonexistent-br-test0", "0.0.0.0", "192.168.5.0/24"); got != "" {
		t.Fatalf("wildcard bind address should not be accepted as RouterIP, got %q", got)
	}
	if got := resolveStockRouterIP("nonexistent-br-test0", "127.0.0.1", "192.168.5.0/24"); got != "" {
		t.Fatalf("loopback bind address should not be accepted as RouterIP, got %q", got)
	}
	if got := resolveStockRouterIP("nonexistent-br-test0", "192.168.5.1", "192.168.5.0/24"); got != "192.168.5.1" {
		t.Fatalf("concrete LAN IP should be accepted, got %q", got)
	}

	// Disabling allow_write must automatically clear persisted AllowStockTuning so
	// re-enabling allow_write later never silently re-activates Level-3.
	a := newTestApp(t)
	attDir := filepath.Dir(a.Store().Path())
	attJSON := `{"schema_version":1,"attested_by":"ZTEPlus-Tool","attested_at":"2026-12-18T00:00:00Z","firmware":"V1.0.0.4B8.8000","backup_sha256":"` + strings.Repeat("a", 64) + `","clean_stock":true,"external_exported":true,"ssh_verified":true}`
	a.stock = stocktune.NewEngine(stocktune.Options{
		ConfigDir:             attDir,
		FallbackFirmware:      "V1.0.0.4B8.8000",
		AllowFallbackFirmware: true,
		RouterIP:              "192.168.5.1",
		LanCIDR:               "192.168.5.0/24",
		SkipProbe:             true,
		FreeSpace:             func(string) (int64, error) { return 30 << 20, nil },
	})
	if err := os.WriteFile(stocktune.AttestationPath(attDir), []byte(attJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	enTrue, enFalse := true, false
	if _, err := a.UpdateAI(server.AIPatch{Enabled: &enTrue, AllowWrite: &enTrue, AllowStockTuning: &enTrue}); err != nil {
		t.Fatalf("enable AllowStockTuning: %v", err)
	}
	if !a.Store().Get().AI.AllowStockTuning {
		t.Fatal("expected AllowStockTuning=true after opt-in")
	}
	if _, err := a.UpdateAI(server.AIPatch{AllowWrite: &enFalse}); err != nil {
		t.Fatalf("disable AllowWrite: %v", err)
	}
	if a.Store().Get().AI.AllowStockTuning {
		t.Fatal("disabling AllowWrite must clear persisted AllowStockTuning")
	}
	st, err := a.UpdateAI(server.AIPatch{AllowWrite: &enTrue})
	if err != nil {
		t.Fatalf("re-enable AllowWrite: %v", err)
	}
	if st.AllowStockTuning {
		t.Fatal("re-enabling AllowWrite silently reactivated AllowStockTuning")
	}
}

func TestDisplayModelNameMultiDevice(t *testing.T) {
	cases := []struct {
		board   string
		cfgName string
		want    string
	}{
		{"SR7100", "BE5100 / ZXSLC SR7100", "BE5100 / ZXSLC SR7100"},
		{"SR7310", "BE5100 / ZXSLC SR7100", "BE6800 Pro+ / ZXSLC SR7310"},
		{"SR7310", "", "BE6800 Pro+ / ZXSLC SR7310"},
		{"E3710P", "BE5100 / ZXSLC SR7100", "BE5100 Pro+ / ZXSLC SR7110"},
		{"E3710P", "", "BE5100 Pro+ / ZXSLC SR7110"},
		{"SR7110", "BE5100 / ZXSLC SR7100", "BE5100 Pro+ / ZXSLC SR7110"},
		{"SR7410", "BE5100 / ZXSLC SR7100", "BE7200 Pro+ / ZXSLC SR7410"},
		{"SR7420", "BE5100 / ZXSLC SR7100", "BE7200 Max / ZXSLC SR7420"},
		{"SR7420", "", "BE7200 Max / ZXSLC SR7420"},
		{"SR7420", "Custom Model Label", "Custom Model Label"},
		{"SR7420A", "", "SR7420A"},
		{"SR1010", "BE5100 / ZXSLC SR7100", "星云全屋主路由MAX / ZXSLC SR1010"},
		{"SR1010", "", "星云全屋主路由MAX / ZXSLC SR1010"},
		{"SR1010", "Custom Model Label", "Custom Model Label"},
		{"SR1010A", "", "SR1010A"},
		{"SR7011", "BE5100 / ZXSLC SR7100", "BE3600 Pro / ZXSLC SR7011"},
		{"SR7011", "", "BE3600 Pro / ZXSLC SR7011"},
		{"SR7010", "BE5100 / ZXSLC SR7100", "BE3600 / ZXSLC SR7010"},
		{"SR9999", "BE5100 / ZXSLC SR7100", "SR9999"},
		{"SR7310", "Custom Model Label", "Custom Model Label"},
	}
	for _, tc := range cases {
		a := &App{hw: hwprofile.Profile{BoardType: tc.board}}
		got := a.displayModelName(config.Config{ModelName: tc.cfgName})
		if got != tc.want {
			t.Errorf("displayModelName(board=%q, cfg=%q) = %q, want %q", tc.board, tc.cfgName, got, tc.want)
		}
	}
}

func TestSR7420DiagnosticFirmwareBaseline(t *testing.T) {
	a := newTestApp(t)
	a.hwMu.Lock()
	a.hw.BoardType = "SR7420"
	a.hwMu.Unlock()
	bundle, err := a.ExportDiagnostics(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Meta struct {
			Model    string `json:"model"`
			Baseline string `json:"firmware_baseline"`
		} `json:"meta"`
	}
	if err := json.Unmarshal([]byte(bundle.Content), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Meta.Model != "BE7200 Max / ZXSLC SR7420" || doc.Meta.Baseline != "V1.0.0.2B4.8000" {
		t.Fatalf("unexpected SR7420 diagnostics: %+v", doc.Meta)
	}
}

func TestSR1010DiagnosticFirmwareBaseline(t *testing.T) {
	a := newTestApp(t)
	a.hwMu.Lock()
	a.hw.BoardType = "SR1010"
	a.hwMu.Unlock()
	bundle, err := a.ExportDiagnostics(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Meta struct {
			Model    string `json:"model"`
			Baseline string `json:"firmware_baseline"`
		} `json:"meta"`
	}
	if err := json.Unmarshal([]byte(bundle.Content), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Meta.Model != "星云全屋主路由MAX / ZXSLC SR1010" || doc.Meta.Baseline != "V1.0.0.2B7.8000" {
		t.Fatalf("unexpected SR1010 diagnostics: %+v", doc.Meta)
	}
}

func TestAppCompactTierLimitsSR7011(t *testing.T) {
	compactHW := hwprofile.Profile{
		BoardType:    "SR7011",
		CPUName:      "ZX279129",
		CPUCores:     2,
		RAMMB:        256,
		FlashMB:      128,
		Tier:         hwprofile.TierCompact,
		ConntrackMax: 16384,
		WiFiVendor:   "mediatek",
		Capabilities: []string{hwprofile.Cap25G, hwprofile.CapWiFiMediaTek},
		Limits:       hwprofile.LimitsForTier(hwprofile.TierCompact),
	}

	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		Hardware:           &compactHW,
		FreeSpace:          func(string) (int64, error) { return 14 << 20, nil },
	})
	if err != nil {
		t.Fatalf("New compact app: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	hw := a.Hardware()
	if hw.Tier != hwprofile.TierCompact {
		t.Fatalf("Tier = %q, want compact", hw.Tier)
	}
	if hw.Limits.CoreMemoryLimitMB != 64 || hw.Limits.GoMemoryLimitMB != 24 || hw.Limits.PluginMemoryCapMB != 16 || hw.Limits.DNSCacheCeiling != 4096 || hw.Limits.MaxSnapshots != 3 || hw.Limits.AdblockMaxRules != 250_000 {
		t.Fatalf("effective compact limits wrong: %+v", hw.Limits)
	}
	if got := a.displayModelName(a.Store().Get()); got != "BE3600 Pro / ZXSLC SR7011" {
		t.Fatalf("displayModelName = %q, want BE3600 Pro / ZXSLC SR7011", got)
	}
	if a.DNS().CacheCeiling != 4096 {
		t.Fatalf("compact DNS CacheCeiling = %d, want 4096", a.DNS().CacheCeiling)
	}
	if got := a.pluginSummary().MemoryCapMB; got != 16 {
		t.Fatalf("compact plugin MemoryCapMB = %d, want 16", got)
	}
	if adMeta := a.AdFeedMeta(); adMeta.MaxRules != 250_000 || adMeta.FlashBudgetBytes != 8<<20 {
		t.Fatalf("compact AdFeedMeta = (%d, %d), want (250000, %d)", adMeta.MaxRules, adMeta.FlashBudgetBytes, 8<<20)
	}
}
