package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// dnsTestConfig returns a config with one domestic DoH upstream enabled.
func dnsTestConfig() config.DNSConfig {
	d := config.DefaultDNS()
	d.Upstreams = []config.DNSUpstream{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		{ID: "cf-doh", Name: "Cloudflare (DoH)", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: false},
	}
	return d
}

func TestDNSStatusExposesConfigPresetsAndHealth(t *testing.T) {
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error { c.DNS = dnsTestConfig(); return nil }); err != nil {
		t.Fatal(err)
	}
	st := a.DNS()
	if st.Config.Strategy != "fastest" || !st.Config.StockFallback || !st.Config.CacheEnabled {
		t.Fatalf("config=%+v", st.Config)
	}
	if len(st.Config.Upstreams) != 2 {
		t.Fatalf("upstreams=%+v", st.Config.Upstreams)
	}
	if len(st.Presets) != 25 {
		t.Fatalf("presets=%d, want 25", len(st.Presets))
	}
	wantCore := map[string]string{
		"alidns-doh":     "https://223.5.5.5/dns-query",
		"alidns-doh-bak": "https://223.6.6.6/dns-query",
		"alidns-dot":     "tls://223.5.5.5:853",
		"alidns-dot-bak": "tls://223.6.6.6:853",
		"dnspod-doh":     "https://1.12.12.12/dns-query",
		"dnspod-doh-bak": "https://120.53.53.53/dns-query",
		"dnspod-dot":     "tls://1.12.12.12:853",
		"dnspod-dot-bak": "tls://120.53.53.53:853",
		"360-doh":        "https://doh.360.cn/dns-query",
		"360-dot":        "tls://dot.360.cn:853",
		"onedns-doh":     "https://doh-pure.onedns.net/dns-query",
		"onedns-dot":     "tls://dot.onedns.net:853",
		"114dns-udp":     "114.114.114.114:53",
		"volc-udp":       "180.184.1.1:53",
		"baidu-udp":      "180.76.76.76:53",
		"alidns-udp":     "223.5.5.5:53",
		"dnspod-udp":     "119.29.29.29:53",
	}
	seenIDs := map[string]string{}
	var domEncCount, domUDPCount, overseasCount int
	for _, p := range st.Presets {
		seenIDs[p.ID] = p.Address
		if p.Provider == "" || p.Protocol == "" || p.Group == "" || len(p.Tags) == 0 {
			t.Fatalf("preset %s missing metadata: %+v", p.ID, p)
		}
		switch p.Group {
		case "domestic_encrypted":
			domEncCount++
			if p.Role != "domestic" || (p.Protocol != "doh" && p.Protocol != "dot") {
				t.Fatalf("preset %s invalid domestic_encrypted metadata: %+v", p.ID, p)
			}
		case "domestic_udp":
			domUDPCount++
			if p.Role != "domestic" || p.Protocol != "udp" {
				t.Fatalf("preset %s invalid domestic_udp metadata: %+v", p.ID, p)
			}
		case "overseas":
			overseasCount++
			if p.Role != "overseas" || (p.Protocol != "doh" && p.Protocol != "dot") {
				t.Fatalf("preset %s invalid overseas metadata: %+v", p.ID, p)
			}
		default:
			t.Fatalf("preset %s unexpected group=%q", p.ID, p.Group)
		}
	}
	for id, addr := range wantCore {
		if seenIDs[id] != addr {
			t.Fatalf("preset %s = %q, want %q", id, seenIDs[id], addr)
		}
	}
	if domEncCount != 12 || domUDPCount != 13 || overseasCount != 0 {
		t.Fatalf("preset split domEnc=%d domUDP=%d overseas=%d, want 12/13/0", domEncCount, domUDPCount, overseasCount)
	}
	if st.ProxyReady {
		t.Fatal("proxy_ready should be false when core is not running")
	}
	if st.ProxyMode != string(model.ModeBypass) {
		t.Fatalf("proxy_mode=%q, want bypass", st.ProxyMode)
	}
	if st.ActiveScope != "local_resolver" {
		t.Fatalf("active_scope=%q, want local_resolver when core stopped", st.ActiveScope)
	}
	if st.EffectiveStock != "192.168.5.1:53" {
		t.Fatalf("effective stock=%q", st.EffectiveStock)
	}
	if !st.ResolverActive {
		t.Fatal("optimiser not active")
	}
	if st.Cache.Capacity != 2048 {
		t.Fatalf("cache capacity=%d", st.Cache.Capacity)
	}
	// A new App does not bind sockets until Start, so Running is false here.
	if st.Running {
		t.Fatal("unbound resolver reported running")
	}
}

func TestUpdateDNSPersistsAndApplies(t *testing.T) {
	a := newTestApp(t)
	strategy := "race"
	enabled := true
	err := a.UpdateDNS(context.Background(), server.DNSPatch{
		Strategy:      &strategy,
		StockFallback: &enabled,
		Upstreams: &[]server.DNSUpstreamView{
			{ID: "alidns-doh", Name: "阿里", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
			{ID: "dnspod-doh", Name: "腾讯", Address: "https://1.12.12.12/dns-query", Role: "domestic", Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := a.Store().Get()
	if got.DNS.Strategy != "race" || len(got.DNS.Upstreams) != 2 {
		t.Fatalf("persisted=%+v", got.DNS)
	}
	if !a.dns.ResolverEnabled() {
		t.Fatal("resolver not applied")
	}
	health := a.dns.UpstreamHealth()
	var domestic int
	for _, h := range health {
		if !h.Stock {
			domestic++
		}
	}
	if domestic != 2 {
		t.Fatalf("health=%+v", health)
	}
}

func TestUpdateDNSRejectsUnsafeConfigAndLeavesStateIntact(t *testing.T) {
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error { c.DNS = dnsTestConfig(); return nil }); err != nil {
		t.Fatal(err)
	}
	before := a.Store().Get().DNS
	off := false
	// Turning off both the domestic upstream and the stock fallback must fail.
	err := a.UpdateDNS(context.Background(), server.DNSPatch{
		StockFallback: &off,
		Upstreams: &[]server.DNSUpstreamView{
			{ID: "cf-doh", Name: "CF", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
		},
	})
	if err == nil {
		t.Fatal("unsafe DNS config accepted")
	}
	after := a.Store().Get().DNS
	if !equalDNSConfig(before, after) {
		t.Fatalf("config changed after rejection: %+v -> %+v", before, after)
	}
	if !a.dns.ResolverEnabled() {
		t.Fatal("resolver torn down by a rejected update")
	}
}

func equalDNSConfig(a, b config.DNSConfig) bool {
	if a.Strategy != b.Strategy || a.StockFallback != b.StockFallback || a.CacheEnabled != b.CacheEnabled ||
		a.CacheSize != b.CacheSize || a.MinTTL != b.MinTTL || a.MaxTTL != b.MaxTTL ||
		a.AntiPollution != b.AntiPollution || len(a.Upstreams) != len(b.Upstreams) {
		return false
	}
	for i := range a.Upstreams {
		if a.Upstreams[i] != b.Upstreams[i] {
			return false
		}
	}
	return true
}

func TestClearDNSCacheEndpoint(t *testing.T) {
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error { c.DNS = dnsTestConfig(); return nil }); err != nil {
		t.Fatal(err)
	}
	if n := a.ClearDNSCache(); n != 0 {
		t.Fatalf("cleared=%d", n)
	}
}

func TestProbeDNSWithoutNetworkUsesInjectedTargets(t *testing.T) {
	a := newTestApp(t)
	// A loopback upstream that never answers exercises the timeout path.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := a.ProbeDNS(ctx, server.DNSProbeRequest{
		Upstreams: []server.DNSUpstreamView{{ID: "x", Name: "x", Address: "127.0.0.1:1", Role: "domestic"}},
	})
	if err != nil {
		t.Fatalf("probe returned error: %v", err)
	}
	if len(result.Results) != 1 || result.Results[0].OK {
		t.Fatalf("results=%+v", result.Results)
	}
}

func TestProbeTargetsIncludesPresets(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	stockAddr := a.effectiveStock(cfg)
	// Even if stockAddr is saved in EnabledUpstreams, default probeTargets must
	// exclude local stock dnsmasq so it never produces a meaningless 0 ms card.
	cfg.DNS.Upstreams = append(cfg.DNS.Upstreams, config.DNSUpstream{
		ID: "local-stock", Name: "本地", Address: stockAddr, Role: "domestic", Enabled: true,
	})
	targets, err := a.probeTargets(cfg, server.DNSProbeRequest{})
	if err != nil {
		t.Fatalf("probeTargets: %v", err)
	}
	if len(targets) != 25 {
		t.Fatalf("targets=%d want 25 external presets (no local stock)", len(targets))
	}
	seen := map[string]dnsguard.ProbeTarget{}
	for _, tg := range targets {
		if tg.Stock || tg.ID == "stock" || tg.Address == stockAddr {
			t.Fatalf("local stock unexpectedly included in default probeTargets: %+v", tg)
		}
		seen[tg.Address] = tg
	}
	for _, p := range dnsPresets() {
		if _, ok := seen[p.Address]; !ok {
			t.Fatalf("preset %s (%s) missing from default probeTargets", p.ID, p.Address)
		}
	}
}

type guardRecordingPlane struct {
	fakePlane
	calls [][2]bool
}

func (g *guardRecordingPlane) SetBypassGuards(_ context.Context, antiDOT, quicReject bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, [2]bool{antiDOT, quicReject})
	return nil
}

func TestResolverExcludesOverseasUpstreams(t *testing.T) {
	a := newTestApp(t)
	anti := true
	err := a.UpdateDNS(context.Background(), server.DNSPatch{
		AntiPollution: &anti,
		Upstreams: &[]server.DNSUpstreamView{
			{ID: "alidns-doh", Name: "阿里", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
			{ID: "cf-doh", Name: "Cloudflare", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range a.dns.UpstreamHealth() {
		if h.Role == "overseas" || h.ID == "cf-doh" {
			t.Fatalf("overseas upstream leaked into direct :1054 resolver: %+v", h)
		}
	}
	rc := resolverConfigFor(a.Store().Get())
	for _, u := range rc.Upstreams {
		if u.Role == "overseas" {
			t.Fatalf("resolverConfigFor included overseas upstream: %+v", u)
		}
	}
}

func TestProbeDNSRejectsSSRFAndTooManyTargets(t *testing.T) {
	a := newTestApp(t)
	for _, bad := range []string{
		"https://192.168.5.1/dns-query",
		"tls://127.0.0.1:853",
		"8.8.8.8:5353",
		"255.255.255.255:53",
		"224.0.0.1:53",
		"0.0.0.0:53",
		"http://1.1.1.1/dns-query",
	} {
		if _, err := a.ProbeDNS(context.Background(), server.DNSProbeRequest{
			Upstreams: []server.DNSUpstreamView{{ID: "bad", Name: "bad", Address: bad, Role: "domestic"}},
		}); err == nil {
			t.Fatalf("ProbeDNS accepted unsafe address %q", bad)
		}
	}
	// Overseas plaintext UDP must be rejected even on port 53.
	if _, err := a.ProbeDNS(context.Background(), server.DNSProbeRequest{
		Upstreams: []server.DNSUpstreamView{{ID: "ov-udp", Name: "ov-udp", Address: "8.8.8.8:53", Role: "overseas"}},
	}); err == nil {
		t.Fatal("ProbeDNS accepted overseas plaintext UDP")
	}
	// Public domestic UDP :53 is accepted by probeTargets.
	udpTargets, err := a.probeTargets(a.Store().Get(), server.DNSProbeRequest{Upstreams: []server.DNSUpstreamView{
		{ID: "114dns-udp", Name: "114DNS", Address: "114.114.114.114:53", Role: "domestic"},
	}})
	if err != nil || len(udpTargets) != 1 || udpTargets[0].Protocol != "udp" || udpTargets[0].Group != "domestic_udp" {
		t.Fatalf("public domestic UDP :53 rejected or mistyped: %+v err=%v", udpTargets, err)
	}
	ok64 := make([]server.DNSUpstreamView, 64)
	for i := range ok64 {
		ok64[i] = server.DNSUpstreamView{ID: "u", Name: "u", Address: "https://223.5.5.5/dns-query", Role: "domestic"}
	}
	if _, err := a.probeTargets(a.Store().Get(), server.DNSProbeRequest{Upstreams: ok64}); err != nil {
		t.Fatalf("probeTargets rejected 64 targets: %v", err)
	}
	many := make([]server.DNSUpstreamView, 65)
	for i := range many {
		many[i] = server.DNSUpstreamView{ID: "u", Name: "u", Address: "https://223.5.5.5/dns-query", Role: "domestic"}
	}
	if _, err := a.ProbeDNS(context.Background(), server.DNSProbeRequest{Upstreams: many}); err == nil {
		t.Fatal("ProbeDNS accepted more than 64 targets")
	}
	// Caller cannot spoof Stock flag via requested upstreams.
	custom, err := a.probeTargets(a.Store().Get(), server.DNSProbeRequest{Upstreams: []server.DNSUpstreamView{
		{ID: "stock", Name: "spoof", Address: "https://223.5.5.5/dns-query", Role: "domestic"},
	}})
	if err != nil || len(custom) != 1 || custom[0].Stock {
		t.Fatalf("caller spoofed stock flag: %+v err=%v", custom, err)
	}
}

func TestDNSAllPresetsValidate(t *testing.T) {
	for _, p := range dnsPresets() {
		if err := config.ValidateDNSAddress(p.Address); err != nil {
			t.Fatalf("preset %s failed config.ValidateDNSAddress: %v", p.ID, err)
		}
	}
}

func TestDNSRecommendExcludesStockUnlessOnlyDomesticWinner(t *testing.T) {
	results := []dnsguard.ProbeResult{
		{ID: "stock", Address: "192.168.5.1:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Stock: true, OK: true, RTTMS: 3},
		{ID: "volc-udp", Address: "180.184.1.1:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", OK: true, RTTMS: 7},
		{ID: "114dns-udp", Address: "114.114.114.114:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", OK: true, RTTMS: 11},
		{ID: "alidns-doh", Address: "https://223.5.5.5/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", OK: true, RTTMS: 14},
		{ID: "dnspod-doh", Address: "https://1.12.12.12/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", OK: true, RTTMS: 19},
		{ID: "cf-doh", Address: "https://1.1.1.1/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", OK: false, Skipped: true, ViaProxy: true},
	}
	// Domestic recommendation prefers encrypted DoH/DoT even when UDP is faster.
	dom := recommend(results, "domestic")
	if len(dom) != 2 || dom[0] != "alidns-doh" || dom[1] != "dnspod-doh" {
		t.Fatalf("recommended domestic=%v, want [alidns-doh dnspod-doh]", dom)
	}
	// Domestic UDP recommendation picks top 2 non-stock UDP resolvers.
	udpRec := recommendDomesticUDP(results)
	if len(udpRec) != 2 || udpRec[0] != "volc-udp" || udpRec[1] != "114dns-udp" {
		t.Fatalf("recommended domestic udp=%v, want [volc-udp 114dns-udp]", udpRec)
	}
	ov := recommend(results, "overseas")
	if len(ov) != 0 {
		t.Fatalf("recommended overseas=%v, want empty", ov)
	}

	// If encrypted domestic fails, recommend falls back to non-stock domestic UDP.
	onlyUDP := []dnsguard.ProbeResult{
		{ID: "stock", Address: "192.168.5.1:53", Role: "domestic", Protocol: "udp", Stock: true, OK: true, RTTMS: 3},
		{ID: "volc-udp", Address: "180.184.1.1:53", Role: "domestic", Protocol: "udp", OK: true, RTTMS: 8},
		{ID: "alidns-doh", Address: "https://223.5.5.5/dns-query", Role: "domestic", Protocol: "doh", OK: false, RTTMS: 3500},
	}
	dom = recommend(onlyUDP, "domestic")
	if len(dom) != 1 || dom[0] != "volc-udp" {
		t.Fatalf("UDP fallback domestic=%v, want [volc-udp]", dom)
	}

	// Only if every other domestic resolver fails does stock become recommended.
	onlyStock := []dnsguard.ProbeResult{
		{ID: "stock", Address: "192.168.5.1:53", Role: "domestic", Protocol: "udp", Stock: true, OK: true, RTTMS: 3},
		{ID: "alidns-doh", Address: "https://223.5.5.5/dns-query", Role: "domestic", Protocol: "doh", OK: false, RTTMS: 3500},
	}
	dom = recommend(onlyStock, "domestic")
	if len(dom) != 1 || dom[0] != "stock" {
		t.Fatalf("stock fallback domestic=%v, want [stock]", dom)
	}
}

func TestDNSActiveScope(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	if got := a.dnsActiveScope(cfg); got != "local_resolver" {
		t.Fatalf("dnsActiveScope(default)=%q, want local_resolver", got)
	}

	stockCfg := a.Store().Get()
	stockCfg.Adblock.Enabled = false
	stockCfg.DNS.Upstreams = nil
	stockCfg.DNS.Hosts = nil
	if got := a.dnsActiveScope(stockCfg); got != "stock" {
		t.Fatalf("dnsActiveScope(disabled)=%q, want stock", got)
	}

	// SafeMode always reports "stock".
	a.safeMode.Store(true)
	if got := a.dnsActiveScope(cfg); got != "stock" {
		t.Fatalf("dnsActiveScope(safeMode)=%q, want stock", got)
	}
}

func TestProbeDNSSkipsOverseasWhenNoProxy(t *testing.T) {
	a := newTestApp(t)
	result, err := a.ProbeDNS(context.Background(), server.DNSProbeRequest{
		Upstreams: []server.DNSUpstreamView{
			{ID: "cf-doh", Name: "Cloudflare (DoH)", Address: "https://1.1.1.1/dns-query", Role: "overseas"},
		},
	})
	if err != nil {
		t.Fatalf("ProbeDNS error: %v", err)
	}
	if result.ProxyReady {
		t.Fatal("expected ProxyReady=false")
	}
	if len(result.Results) != 1 {
		t.Fatalf("results=%+v", result.Results)
	}
	r := result.Results[0]
	if r.OK || !r.Skipped || !r.ViaProxy || r.Error != "已跳过非本地直连测速目标" {
		t.Fatalf("unexpected skipped overseas probe result: %+v", r)
	}
}

// TestLegacyConfigBootsIntoStockResolver proves a pre-0.4.15 config.json (no
// "dns" key) still yields a working resolver: the stock factory resolver is the
// single upstream, caching is on, and nothing is left nil.
func TestLegacyConfigBootsIntoStockResolver(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `{"schema_version":1,"listen":"0.0.0.0:9099",
		"core":{"driver":"legacy-core","xz_path":"/Plugin/zteplus/core/legacy-core.xz","api_secret":"x"},
		"proxy":{"mode":"hybrid","tun_stack":"system","fake_ip_cidr":"198.18.0.0/16"},
		"dataplane":{"lan_cidr":"192.168.5.0/24"},
		"adblock":{"enabled":true,"block_mode":"nxdomain","lists":[]}}`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{
		ConfigPath: filepath.Join(cfgDir, "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		PluginDir:  filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatalf("legacy config rejected: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	got := a.Store().Get().DNS
	if !got.StockFallback || !got.CacheEnabled {
		t.Fatalf("legacy upgrade lost safe defaults: %+v", got)
	}
	if !a.dns.ResolverEnabled() {
		t.Fatal("legacy install did not activate the stock resolver")
	}
	rc := resolverConfigFor(a.Store().Get())
	if rc == nil || rc.StockAddress == "" {
		t.Fatalf("stock resolver missing: %+v", rc)
	}
	if len(rc.Upstreams) != 0 {
		t.Fatalf("legacy install invented upstreams: %+v", rc.Upstreams)
	}
	if st := a.DNS(); st.Cache.Capacity != 2048 {
		t.Fatalf("cache capacity=%d", st.Cache.Capacity)
	}
}

func TestDNSAutoProbePartialPatchResetsAutoApply(t *testing.T) {
	a := newTestApp(t)
	hrs12, on := 12, true
	if err := a.UpdateDNS(context.Background(), server.DNSPatch{AutoProbeHours: &hrs12, AutoApply: &on}); err != nil {
		t.Fatalf("enable auto_probe failed: %v", err)
	}
	if st := a.DNS(); st.Config.AutoProbeHours != 12 || !st.Config.AutoApply {
		t.Fatalf("auto_probe not enabled: %+v", st.Config)
	}
	hrs0 := 0
	if err := a.UpdateDNS(context.Background(), server.DNSPatch{AutoProbeHours: &hrs0}); err != nil {
		t.Fatalf("disable auto_probe failed: %v", err)
	}
	if st := a.DNS(); st.Config.AutoProbeHours != 0 || st.Config.AutoApply || st.NextAutoProbeAt != "" {
		t.Fatalf("partial PATCH auto_probe_hours=0 did not reset auto_apply=false: %+v next=%q", st.Config, st.NextAutoProbeAt)
	}
}

func TestUpdateDNSRollbackWhenBypassGuardsFailKeepsStateConsistent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	runner := newMemIPTablesRunner()
	dpOpts := dataplane.DefaultOptions()
	dpOpts.AntiDOT = false
	dpOpts.QuicReject = true
	dpOpts.StateFile = filepath.Join(dir, "run", "ipforward-owned")
	dp := dataplane.New(runner, noopSysctl{}, dpOpts)

	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              dp,
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "pconf"),
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, "br0")
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = dnsTestConfig()
		c.Dataplane.AntiDOT = false
		c.Dataplane.QuicReject = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.dns.Start(); err != nil {
		t.Fatalf("start ephemeral dns listener: %v", err)
	}
	if err := dp.Apply(ctx, model.ModeBypass, dataplane.Policy{StandaloneDNS: true, DefaultRole: model.RoleSmart}); err != nil {
		t.Fatalf("initial dp.Apply: %v", err)
	}

	// Fail the first attempt to populate ZTEPLUS_FWD_GUARD during SetBypassGuards
	// so SetBypassGuards fails and atomically restores both in-memory options and rules.
	failedOnce := false
	runner.mu.Lock()
	runner.failHook = func(name string, args []string) error {
		if !failedOnce && name == "iptables" && strings.Contains(strings.Join(args, " "), "-A "+dataplane.ChainFwdGuard) {
			failedOnce = true
			return errors.New("injected fwd guard failure")
		}
		return nil
	}
	runner.mu.Unlock()

	on := true
	race := "race"
	if err := a.UpdateDNS(ctx, server.DNSPatch{
		Strategy: &race,
		AntiDOT:  &on,
	}); err == nil {
		t.Fatal("expected UpdateDNS to fail when SetBypassGuards fails")
	}

	// Config, resolver, and kernel dataplane rules must all stay on before state.
	got := a.Store().Get()
	if got.DNS.Strategy != "fastest" || got.Dataplane.AntiDOT || !got.Dataplane.QuicReject {
		t.Fatalf("config not rolled back cleanly: dns=%+v dp=%+v", got.DNS, got.Dataplane)
	}
	if chk := dp.Check(ctx); !chk.OK {
		t.Fatalf("dataplane unhealthy after SetBypassGuards rollback: %+v", chk)
	}
	fwdJoined := strings.Join(runner.chainRules("filter", dataplane.ChainFwdGuard), "\n")
	if strings.Contains(fwdJoined, "--dport 853") {
		t.Fatalf("stale AntiDOT rule present after failed UpdateDNS:\n%s", fwdJoined)
	}

	// Subsequent retry to enable AntiDOT MUST actually apply rules (proving
	// dataplane in-memory options were reverted, not stuck at AntiDOT=true).
	if err := a.UpdateDNS(ctx, server.DNSPatch{AntiDOT: &on}); err != nil {
		t.Fatalf("retry UpdateDNS(AntiDOT=true) failed: %v", err)
	}
	fwdJoined = strings.Join(runner.chainRules("filter", dataplane.ChainFwdGuard), "\n")
	if !strings.Contains(fwdJoined, "--dport 853") {
		t.Fatalf("retry UpdateDNS(AntiDOT=true) did not install AntiDOT rule (stale in-memory option?):\n%s", fwdJoined)
	}
}

func TestPluginOnlyDNSListener(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error {
		c.Adblock.Enabled = false
		c.DNS.Upstreams = nil
		c.DNS.Hosts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns = dnsguard.New(dnsguard.Config{Listen: "127.0.0.1:0"})
	a.live.Store(true)
	defer a.live.Store(false)
	h := appPluginNetwork{a}
	if err := h.AttachPluginDNS("test", 10053, "lan", nil); err != nil {
		t.Fatal(err)
	}
	if !a.dns.Running() || !a.localDNSNeeded(a.store.Get()) {
		t.Fatal("plugin route did not start listener")
	}
	h.DetachPluginDNS("test")
	if a.dns.Running() || a.localDNSNeeded(a.store.Get()) {
		t.Fatal("last route did not release listener")
	}
}

func TestWAN2CustomFallbackAndMasterSwitch(t *testing.T) {
	a := newTestApp(t)
	mode := "custom"
	if err := a.UpdateDNS(t.Context(), server.DNSPatch{DualWANMode: &mode}); err == nil || !strings.Contains(err.Error(), "WAN2") || a.Store().Get().DNS.DualWANMode == mode {
		t.Fatalf("invalid custom update: %v", err)
	}
	cfg := a.Store().Get()
	cfg.DNS = dnsTestConfig()
	cfg.DNS.DualWANMode = mode
	cfg.DNS.StockFallback = false
	route := stewards.DualWANDNSRoute{Active: true, WAN2Mark: 3, WAN2StockDNS: []string{"192.0.2.1:53"}}
	cfg.DNS.WAN2Upstreams = []config.DNSUpstream{{Enabled: true, Role: "domestic", Address: "stock"}}
	if rc := a.wan2ResolverConfig(cfg, route); rc != nil {
		t.Fatalf("unexpected fallback: %+v", rc)
	}
	cfg.DNS.WAN2Upstreams[0].Address = "tls://dns.example:853"
	if rc := a.wan2ResolverConfig(cfg, route); rc == nil || rc.StockAddress != "" || len(rc.Upstreams) != 1 {
		t.Fatalf("custom: %+v", rc)
	}
	cfg.DNS.StockFallback = true
	cfg.DNS.Upstreams[0].Enabled = false
	cfg.Adblock.Enabled = true
	if a.wan2ResolverConfig(cfg, route) != nil || hasDNSOptimizer(cfg) || a.resolverConfig(cfg).StockAddress == "" {
		t.Fatal("master switch did not restore stock")
	}
}

func TestWAN2RefreshRetryAndCacheBudget(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	cfg.DNS = dnsTestConfig()
	cfg.DNS.CacheSize = 513
	route := stewards.DualWANDNSRoute{Active: true, WAN1Mark: 2, WAN2Mark: 3, PolicyMarks: []uint32{2, 3}}
	a.dualWANDNS = stewards.NewDualWANDNSObserver(func(context.Context, []string) stewards.DualWANDNSRoute { return route }, nil)
	cfg.DNS.DualWANMode = "stock"
	if marks := a.buildDevicePolicy(cfg, true).DualWANMarks; len(marks) != 1 || marks[0] != 2 {
		t.Fatal(marks)
	}
	cfg.DNS.DualWANMode = "auto"
	if marks := a.buildDevicePolicy(cfg, true).DualWANMarks; len(marks) != 2 || marks[1] != 3 {
		t.Fatal(marks)
	}
	for _, tier := range []hwprofile.Tier{hwprofile.TierCompact, hwprofile.TierStandard} {
		a.hwLimits = hwprofile.LimitsForTier(tier)
		primary, secondary := a.resolverConfig(cfg), a.wan2ResolverConfig(cfg, route)
		if secondary == nil || secondary.CacheSize != 256 || primary.CacheSize != 257 || primary.CacheMaxBytes != a.hwLimits.DNSCacheMaxBytes/2 || secondary.CacheMaxBytes != primary.CacheMaxBytes {
			t.Fatalf("%v: %+v %+v", tier, primary, secondary)
		}
	}
	if err := a.dns.Close(); err != nil {
		t.Fatal(err)
	}
	a.dns = dnsguard.New(dnsguard.Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	if err := a.dns.Start(); err != nil {
		t.Fatal(err)
	}
	dp := a.dp.(*fakePlane)
	dp.err = errors.New("policy failed")
	if err := a.refreshDualWANDNSLocked(t.Context(), cfg); !errors.Is(err, dp.err) || a.dualWANRoute.Active {
		t.Fatalf("policy failure committed: %v", err)
	}
	dp.err = nil
	bad := cfg
	bad.DNS.Strategy = "invalid"
	if err := a.refreshDualWANDNSLocked(t.Context(), bad); err == nil || a.dualWANRoute.Active {
		t.Fatalf("resolver failure committed: %v", err)
	}
	if err := a.refreshDualWANDNSLocked(t.Context(), cfg); err != nil || !a.dualWANRoute.Equal(route) || dp.applied != 1 {
		t.Fatalf("retry failed: %v", err)
	}
	if !a.DNS().DualWANDNS.WAN2Active || a.dns.CacheStats().Capacity != 257 || a.dns.WAN2CacheStats().Capacity != 256 {
		t.Fatal("dual WAN runtime state")
	}
	if err := a.dns.Stop(); err != nil {
		t.Fatal(err)
	}
	if a.DNS().DualWANDNS.WAN2Active {
		t.Fatal("stopped listener advertised active WAN2")
	}
	a.dualWANDNS = nil
	if err := a.refreshDualWANDNSLocked(t.Context(), cfg); err != nil || a.dns.CacheStats().Capacity != 513 || a.dns.WAN2ResolverEnabled() {
		t.Fatalf("single WAN budget not restored: %v", err)
	}
}

func TestWAN2ProbeTargets(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	cfg.DNS = dnsTestConfig()
	cfg.DNS.Upstreams[0].Address = "tls://primary.example:853"
	cfg.DNS.WAN2Upstreams = []config.DNSUpstream{{ID: "secondary", Enabled: true, Address: "tls://secondary.example:853"}, {Enabled: false, Address: "tls://disabled.example:853"}, {Enabled: true, Address: dnsPresets()[0].Address}}
	req := server.DNSProbeRequest{WAN: "wan2"}
	for _, mode := range []string{"auto", "custom"} {
		cfg.DNS.DualWANMode = mode
		got, err := a.probeTargets(cfg, req)
		want := cfg.DNS.Upstreams[0].Address
		if mode == "custom" {
			want = cfg.DNS.WAN2Upstreams[0].Address
		}
		if err != nil || len(got) != len(dnsPresets())+1 || got[0].Address != want {
			t.Fatalf("%s: %v %v", mode, got, err)
		}
	}
	req.Upstreams = []server.DNSUpstreamView{{Address: "tls://explicit.example:853"}}
	if got, err := a.probeTargets(cfg, req); err != nil || len(got) != 1 || got[0].Address != req.Upstreams[0].Address {
		t.Fatalf("explicit: %v %v", got, err)
	}
}
