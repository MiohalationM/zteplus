package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/supervisor"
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
	if len(st.Presets) != 39 {
		t.Fatalf("presets=%d, want 39", len(st.Presets))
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
		"cf-doh":         "https://1.1.1.1/dns-query",
		"cf-dot":         "tls://1.1.1.1:853",
		"google-doh":     "https://8.8.8.8/dns-query",
		"google-dot":     "tls://8.8.8.8:853",
		"quad9-doh":      "https://9.9.9.9/dns-query",
		"adguard-doh":    "https://dns.adguard-dns.com/dns-query",
		"opendns-doh":    "https://doh.opendns.com/dns-query",
		"controld-doh":   "https://freedns.controld.com/p0",
		"nextdns-doh":    "https://dns.nextdns.io/dns-query",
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
	if domEncCount != 12 || domUDPCount != 13 || overseasCount != 14 {
		t.Fatalf("preset split domEnc=%d domUDP=%d overseas=%d, want 12/13/14", domEncCount, domUDPCount, overseasCount)
	}
	if st.ProxyReady {
		t.Fatal("proxy_ready should be false when core is not running")
	}
	if st.ProxyMode != string(model.ModeHybrid) {
		t.Fatalf("proxy_mode=%q", st.ProxyMode)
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

// TestUpdateDNSRollsBackWhenCoreValidationFails is the transactional redline:
// a meow-rs rejection must restore both config.json and the resolver state.
func TestUpdateDNSRollsBackWhenCoreValidationFails(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		PluginDir:  filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		DNSCoreActive:      func() bool { return true },
		DNSValidateCore:    func(context.Context, []byte) error { return errors.New("meow-rs rejected the document") },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = dnsTestConfig()
		c.Proxy.Mode = model.ModeHybrid
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := a.Store().Get()
	anti := true
	err = a.UpdateDNS(context.Background(), server.DNSPatch{AntiPollution: &anti})
	if err == nil {
		t.Fatal("expected a meow-rs validation failure")
	}
	after := a.Store().Get()
	if after.DNS.AntiPollution {
		t.Fatal("anti_pollution persisted despite a core rejection")
	}
	if !equalDNSConfig(before.DNS, after.DNS) {
		t.Fatalf("config not rolled back: %+v", after.DNS)
	}
	if !a.dns.ResolverEnabled() {
		t.Fatal("resolver not restored after rollback")
	}
	// The dataplane switches must also survive a rollback.
	if after.Dataplane.AntiDOT != before.Dataplane.AntiDOT {
		t.Fatal("anti_dot not rolled back")
	}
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
	targets, err := a.probeTargets(cfg, nil)
	if err != nil {
		t.Fatalf("probeTargets: %v", err)
	}
	if len(targets) != 39 {
		t.Fatalf("targets=%d want 39 external presets (no local stock)", len(targets))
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
	udpTargets, err := a.probeTargets(a.Store().Get(), []server.DNSUpstreamView{
		{ID: "114dns-udp", Name: "114DNS", Address: "114.114.114.114:53", Role: "domestic"},
	})
	if err != nil || len(udpTargets) != 1 || udpTargets[0].Protocol != "udp" || udpTargets[0].Group != "domestic_udp" {
		t.Fatalf("public domestic UDP :53 rejected or mistyped: %+v err=%v", udpTargets, err)
	}
	ok64 := make([]server.DNSUpstreamView, 64)
	for i := range ok64 {
		ok64[i] = server.DNSUpstreamView{ID: "u", Name: "u", Address: "https://223.5.5.5/dns-query", Role: "domestic"}
	}
	if _, err := a.probeTargets(a.Store().Get(), ok64); err != nil {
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
	custom, err := a.probeTargets(a.Store().Get(), []server.DNSUpstreamView{
		{ID: "stock", Name: "spoof", Address: "https://223.5.5.5/dns-query", Role: "domestic"},
	})
	if err != nil || len(custom) != 1 || custom[0].Stock {
		t.Fatalf("caller spoofed stock flag: %+v err=%v", custom, err)
	}
}

func TestDNSAllPresetsValidateAndPassMeowRS(t *testing.T) {
	var domestic, overseas []string
	for _, p := range dnsPresets() {
		if err := config.ValidateDNSAddress(p.Address); err != nil {
			t.Fatalf("preset %s failed config.ValidateDNSAddress: %v", p.ID, err)
		}
		if err := core.ValidateDNSUpstream(p.Address); err != nil {
			t.Fatalf("preset %s failed core.ValidateDNSUpstream: %v", p.ID, err)
		}
		if p.Role == "overseas" {
			if err := core.ValidateDNSUpstream(p.Address + "?proxy=PROXY"); err != nil {
				t.Fatalf("overseas preset %s?proxy=PROXY failed core.ValidateDNSUpstream: %v", p.ID, err)
			}
			if err := core.ValidateDNSUpstream(p.Address + "#PROXY"); err == nil {
				t.Fatalf("overseas preset %s#PROXY should be rejected (SNI trap in meow-rs)", p.ID)
			}
			overseas = append(overseas, p.Address)
		} else {
			domestic = append(domestic, p.Address)
		}
	}
	// Verify real meow-rs -t under QEMU accepts all 39 presets with zero warnings.
	t.Run("meow_rs_qemu", func(t *testing.T) {
		binary := findRepoWorkArtifact("ZTEPLUS_MEOW_RAW", "work/lab0012/out/meow-raw")
		if binary == "" {
			t.Skip("optional meow-rs reference binary not available")
		}
		qemu, err := exec.LookPath("qemu-aarch64")
		if err != nil {
			t.Skip("qemu-aarch64 not available")
		}
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub.yaml")
		if err := os.WriteFile(sub, []byte("proxies: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := core.BuildConfig(core.Spec{
			Core: "meow-rs", Mode: "hybrid", MixedPort: 7890, RedirPort: 7892,
			APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "127.0.0.1:53",
			FakeIPCIDR: "198.18.0.0/16", TunName: "tun0", TunStack: "system",
			BindAddress: "192.168.5.1", AllowLAN: true, APISecret: "test-secret",
			Subscription: sub, SubscriptionReady: true, MultiSource: true, IPv6: true,
			DNSUpstreams:     domestic,
			DNSFallback:      overseas,
			DNSAntiPollution: true,
			DNSProxyDomains:  []string{"google.com", "youtube.com", "openai.com"},
			DNSStockFallback: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(qemu, binary, "-d", dir, "-t", "-f", cfgPath).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Configuration test passed") {
			t.Fatalf("meow-rs rejected 39-preset config: %v\n%s\n%s", err, out, raw)
		}
		if strings.Contains(string(out), "meow_dns") || strings.Contains(string(out), "did you mean '?proxy=") {
			t.Fatalf("meow-rs emitted DNS warnings for 39-preset config:\n%s\n%s", out, raw)
		}
	})
}

func findRepoWorkArtifact(envVar string, relPaths ...string) string {
	if envVar != "" {
		if p := strings.TrimSpace(os.Getenv(envVar)); p != "" {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
			return ""
		}
	}
	var starts []string
	if _, file, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(file))
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	var root string
	for _, start := range starts {
		dir := filepath.Clean(start)
		for {
			if _, err := os.Stat(filepath.Join(dir, "src", "zteplus", "go.mod")); err == nil {
				root = dir
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		if root != "" {
			break
		}
	}
	if root == "" {
		return ""
	}
	for _, rel := range relPaths {
		cand := filepath.Join(root, filepath.FromSlash(rel))
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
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

func TestDNSProxySelectorActiveAndActiveScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		sel  core.Selector
		err  error
		want bool
	}{
		{"real node", core.Selector{Now: "[S1] 香港 01"}, nil, true},
		{"chain", core.Selector{Now: "ZTEPLUS-R1"}, nil, true},
		{"direct", core.Selector{Now: "DIRECT"}, nil, false},
		{"reject", core.Selector{Now: "REJECT"}, nil, false},
		{"empty", core.Selector{Now: ""}, nil, false},
		{"error", core.Selector{Now: "[S1] 香港 01"}, errors.New("down"), false},
	} {
		got := proxySelectorActive(context.Background(), func(context.Context) (core.Selector, error) {
			return tc.sel, tc.err
		})
		if got != tc.want {
			t.Fatalf("proxySelectorActive(%s)=%v, want %v", tc.name, got, tc.want)
		}
	}

	dir := t.TempDir()
	coreActive := true
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		DNSCoreActive:      func() bool { return coreActive },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	for _, tc := range []struct {
		mode   model.Mode
		active bool
		want   string
	}{
		{model.ModeHybrid, true, "core_hybrid"},
		{model.ModeTunOnly, true, "core_hybrid"},
		{model.ModeExplicit, true, "local_resolver"},
		{model.ModeBypass, true, "local_resolver"},
		{model.ModeHybrid, false, "local_resolver"},
	} {
		coreActive = tc.active
		cfg := a.Store().Get()
		cfg.Proxy.Mode = tc.mode
		if got := a.dnsActiveScope(cfg); got != tc.want {
			t.Fatalf("dnsActiveScope(%s, active=%v)=%q, want %q", tc.mode, tc.active, got, tc.want)
		}
	}

	// When all local DNS features are disabled, bypass/explicit report "stock"
	// while active hybrid still reports "core_hybrid".
	coreActive = true
	stockCfg := a.Store().Get()
	stockCfg.Adblock.Enabled = false
	stockCfg.DNS.Upstreams = nil
	stockCfg.DNS.Hosts = nil
	for _, tc := range []struct {
		mode model.Mode
		want string
	}{
		{model.ModeBypass, "stock"},
		{model.ModeExplicit, "stock"},
		{model.ModeHybrid, "core_hybrid"},
		{model.ModeTunOnly, "core_hybrid"},
	} {
		stockCfg.Proxy.Mode = tc.mode
		if got := a.dnsActiveScope(stockCfg); got != tc.want {
			t.Fatalf("stock dnsActiveScope(%s)=%q, want %q", tc.mode, got, tc.want)
		}
	}

	// SafeMode always reports "stock".
	for range 3 {
		a.sup.SimulateFailure(context.Background(), "test")
	}
	if !a.sup.SafeMode() {
		t.Fatal("expected safe mode")
	}
	for _, mode := range []model.Mode{model.ModeHybrid, model.ModeTunOnly, model.ModeExplicit, model.ModeBypass} {
		cfg := a.Store().Get()
		cfg.Proxy.Mode = mode
		if got := a.dnsActiveScope(cfg); got != "stock" {
			t.Fatalf("safemode dnsActiveScope(%s)=%q, want stock", mode, got)
		}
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
	if r.OK || !r.Skipped || !r.ViaProxy || r.Error != "未配置代理节点，已跳过直连测速" {
		t.Fatalf("unexpected skipped overseas probe result: %+v", r)
	}
}

func TestDNSProxyURLResolvesReachableMixedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := config.Default()
	cfg.Proxy.MixedPort = port
	cfg.Proxy.AllowLAN = false
	if got := dnsProxyURL(context.Background(), cfg); got != "http://"+ln.Addr().String() {
		t.Fatalf("dnsProxyURL=%q, want %q", got, "http://"+ln.Addr().String())
	}
}

func TestUpdateDNSRollbackRevertsBypassGuards(t *testing.T) {
	dir := t.TempDir()
	plane := &guardRecordingPlane{fakePlane: fakePlane{guard: true}}
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              plane,
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		DNSCoreActive:      func() bool { return true },
		DNSValidateCore:    func(context.Context, []byte) error { return errors.New("reject") },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = dnsTestConfig()
		c.Proxy.Mode = model.ModeHybrid
		c.Dataplane.AntiDOT = false
		c.Dataplane.QuicReject = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	on := true
	if err := a.UpdateDNS(context.Background(), server.DNSPatch{
		AntiPollution: &on,
		AntiDOT:       &on,
		QuicReject:    &on,
	}); err == nil {
		t.Fatal("expected core rejection")
	}
	if len(plane.calls) != 2 {
		t.Fatalf("SetBypassGuards calls=%v want apply+rollback", plane.calls)
	}
	if plane.calls[0] != [2]bool{true, true} || plane.calls[1] != [2]bool{false, false} {
		t.Fatalf("unexpected SetBypassGuards sequence: %v", plane.calls)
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
		"core":{"driver":"meow-rs","xz_path":"/Plugin/zteplus/core/meow-rs.xz","api_secret":"x"},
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

func TestDNSProxyDomainsIncludesUserSites(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	cfg.Proxy.Sites.Proxy = "mybank.example\nGoogle.com"
	domains := a.dnsProxyDomains(cfg)
	seen := map[string]bool{}
	for _, d := range domains {
		seen[d] = true
	}
	if !seen["google.com"] || !seen["mybank.example"] {
		t.Fatalf("domains=%v", domains)
	}
	if !seen["youtube.com"] {
		t.Fatal("built-in daily domains missing")
	}
}

func TestBuildCoreConfigRendersDNSSections(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	cfg.DNS = dnsTestConfig()
	cfg.DNS.AntiPollution = true
	cfg.DNS.Upstreams[1].Enabled = true
	cfg.Core.SubscriptionURL = "https://example.com/sub"
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = cfg.DNS
		c.Core.SubscriptionURL = cfg.Core.SubscriptionURL
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg = a.Store().Get()
	// Pretend the provider file exists so the fallback block is emitted.
	raw, err := a.buildCoreConfigWithProvider(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, want := range []string{
		"https://223.5.5.5/dns-query",
		"https://1.1.1.1/dns-query?proxy=PROXY",
		"fallback-filter:",
		"geoip: false",
	} {
		if !contains(doc, want) {
			t.Fatalf("missing %q\n%s", want, doc)
		}
	}
	if contains(doc, "#PROXY") {
		t.Fatalf("encrypted fallback must use ?proxy=PROXY, not #PROXY:\n%s", doc)
	}
	// Without a subscription the fallback block must be suppressed.
	raw, err = a.buildCoreConfigWithProvider(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if contains(string(raw), "fallback-filter:") {
		t.Fatalf("fallback emitted without a subscription:\n%s", raw)
	}
}

// buildCoreConfigWithProvider renders with an explicit provider readiness bit.
func (a *App) buildCoreConfigWithProvider(cfg config.Config, ready bool) ([]byte, error) {
	sub := ""
	if cfg.Core.Driver == "meow-rs" || cfg.Core.SubscriptionURL != "" {
		sub = filepath.Join(cfg.RuntimeDir, "rules", "sub.yaml")
	}
	var chains [4]bool
	for i, r := range cfg.Proxy.Chains {
		chains[i] = r.Label != ""
	}
	return core.BuildConfig(core.Spec{
		Chains: chains,
		Daily:  dailyEnabled(cfg), Routing: cfg.Proxy.Sites.Routing, ExtraRules: siteRules(cfg),
		Core: cfg.Core.Driver, Mode: string(cfg.Proxy.Mode),
		MixedPort: cfg.Proxy.MixedPort, RedirPort: cfg.Proxy.RedirPort,
		APIPort: cfg.Proxy.APIPort, FakeDNSPort: cfg.Proxy.FakeDNSPort,
		DNSUpstream: cfg.Proxy.DNSUpserver, FakeIPCIDR: cfg.Proxy.FakeIPCIDR,
		TunName: cfg.Proxy.TunName, TunStack: cfg.Proxy.TunStack,
		BindAddress: cfg.Proxy.BindAddress, AllowLAN: cfg.Proxy.AllowLAN,
		APISecret: cfg.Core.APISecret, LogLevel: cfg.Core.LogLevel,
		Subscription: sub, SubscriptionReady: ready, MultiSource: cfg.Core.Driver == "meow-rs",
		AdsEnabled:   false,
		GeoIPPath:    cfg.Core.GeoIPPath,
		ResponseRule: cfg.Proxy.ResponseRules, IPv6: true,
		DNSUpstreams:     dnsDomesticUpstreams(cfg),
		DNSFallback:      dnsFallbackUpstreams(cfg),
		DNSAntiPollution: cfg.DNS.AntiPollution && cfg.Core.Driver == "meow-rs",
		DNSProxyDomains:  a.dnsProxyDomains(cfg),
		DNSStockFallback: cfg.DNS.StockFallback,
	})
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func TestSplitDNSDirectDomainsRoutesAndExtractUpstreams(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	cfg.Proxy.Sites.Direct = "direct.example.cn\n"
	cfg.Proxy.Sites.Proxy = "proxy.example.com\n"
	cfg.Proxy.Sites.Routes[0] = "chain1.example.org\n"
	cfg.Proxy.Sites.Scenes = config.SiteScenes{Apple: "", Microsoft: "", Steam: ""}

	direct := a.dnsDirectDomains(cfg)
	if !contains(strings.Join(direct, "\n"), "direct.example.cn") {
		t.Fatalf("dnsDirectDomains missing Sites.Direct: %v", direct)
	}
	if !contains(strings.Join(direct, "\n"), "icloud.com") {
		t.Fatalf("dnsDirectDomains missing default direct scene domains: %v", direct)
	}
	proxied := a.dnsProxyDomains(cfg)
	if !contains(strings.Join(proxied, "\n"), "chain1.example.org") {
		t.Fatalf("dnsProxyDomains missing Sites.Routes domains: %v", proxied)
	}

	// extractDNSUpstreams must parse direct-nameserver alongside nameserver/fallback.
	sampleYAML := "dns:\n  direct-nameserver:\n    - https://223.5.5.5/dns-query\n  nameserver:\n    - https://1.1.1.1/dns-query\n"
	got := extractDNSUpstreams(sampleYAML)
	if len(got) != 2 || got[0] != "https://223.5.5.5/dns-query" || got[1] != "https://1.1.1.1/dns-query" {
		t.Fatalf("extractDNSUpstreams missed direct-nameserver: %v", got)
	}

	// Toggling auto_probe_hours / auto_apply must NOT trigger core reload,
	// and partial PATCH auto_probe_hours=0 must reset auto_apply=false.
	next := cfg.Clone()
	next.DNS.AutoProbeHours = 12
	next.DNS.AutoApply = true
	if dnsNeedsCoreReload(cfg, next) {
		t.Fatal("toggling auto_probe_hours/auto_apply must not trigger core reload")
	}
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
		c.Proxy.Mode = model.ModeHybrid
		c.DNS = dnsTestConfig()
		c.Dataplane.AntiDOT = false
		c.Dataplane.QuicReject = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := dp.Apply(ctx, model.ModeHybrid, dataplane.Policy{DefaultRole: model.RoleSmart}); err != nil {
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

	on, off := true, false
	race := "race"
	if err := a.UpdateDNS(ctx, server.DNSPatch{
		Strategy:   &race,
		AntiDOT:    &on,
		QuicReject: &off,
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
	if !strings.Contains(fwdJoined, "--dport 443") {
		t.Fatalf("original QuicReject rule lost after failed UpdateDNS:\n%s", fwdJoined)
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

type failOnceApplyPlane struct {
	*decouplePlane
	failNext atomic.Int32
}

func (p *failOnceApplyPlane) Apply(ctx context.Context, mode model.Mode, policy dataplane.Policy) error {
	if p.failNext.Load() > 0 && p.failNext.Add(-1) >= 0 {
		return errors.New("injected step5 sync failure")
	}
	return p.decouplePlane.Apply(ctx, mode, policy)
}

func TestUpdateDNSRollbackReloadsPreviousCoreConfigOnStep5Failure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX /bin/sh dummy core helper process")
	}

	for _, mode := range []model.Mode{model.ModeHybrid, model.ModeExplicit} {
		t.Run(string(mode), func(t *testing.T) {
			ctx := context.Background()
			a, basePlane := newDecoupleApp(t)
			plane := &failOnceApplyPlane{decouplePlane: basePlane}
			a.dp = plane

			var (
				ctrlMu       sync.Mutex
				reloadYAMLs  []string
				selectedNode = "[S1] HK"
				selectCalls  []string
			)
			cfgFile := filepath.Join(a.Store().Get().RuntimeDir, "core", "core.yaml")
			ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/version":
					_, _ = w.Write([]byte(`{"version":"v0.31.1","meta":true}`))
				case r.URL.Path == "/configs" && r.Method == http.MethodPut:
					raw, _ := os.ReadFile(cfgFile)
					ctrlMu.Lock()
					reloadYAMLs = append(reloadYAMLs, string(raw))
					selectedNode = "REJECT" // simulate meow-rs resetting selectors on reload
					ctrlMu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				case r.URL.Path == "/configs":
					_, _ = w.Write([]byte(`{"tun":{"stack":"system"}}`))
				case r.URL.Path == "/proxies/PROXY" && r.Method == http.MethodPut:
					ctrlMu.Lock()
					selectedNode = "[S1] HK"
					selectCalls = append(selectCalls, "[S1] HK")
					ctrlMu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				case r.URL.Path == "/proxies/PROXY":
					ctrlMu.Lock()
					now := selectedNode
					ctrlMu.Unlock()
					_, _ = w.Write([]byte(`{"all":["REJECT","DIRECT","[S1] HK"],"now":"` + now + `"}`))
				default:
					w.WriteHeader(http.StatusNoContent)
				}
			}))
			defer ctrl.Close()

			var port int
			if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
				t.Fatal(err)
			}
			cfg := a.Store().Get()
			binPath := filepath.Join(cfg.RuntimeDir, "bin", "meow-rs")
			if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			a.drv = core.New(core.DriverConfig{
				Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
				ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
				RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
				PinCPU: -1, Runner: noopCoreRunner{}, HTTPClient: ctrl.Client(),
			})
			a.sup = supervisor.New(supervisor.Options{
				Runtime: &runtimeAdapter{drv: a.drv}, Dataplane: &dataplaneAdapter{dp: a.dp, a: a},
				OnReady: a.onCoreReady, RuntimeDir: cfg.RuntimeDir, ConfigDir: filepath.Join(cfg.RuntimeDir, "core"),
				ConfirmWindow: 80 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
				CoreVersion: "meow-rs", SkipInitialLKG: true,
			})
			t.Cleanup(func() { _ = a.sup.Stop(context.Background()) })

			// Seed initial DNS config (223.5.5.5) and start the core with it.
			if err := a.Store().Update(func(c *config.Config) error {
				c.Proxy.Mode = mode
				c.Proxy.Selected = "[S1] HK"
				c.DNS = dnsTestConfig()
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			initialYAML, err := a.buildCoreConfig(a.Store().Get())
			if err != nil {
				t.Fatal(err)
			}
			a.sup.SetActiveMode(string(mode))
			if err := a.sup.Start(ctx, initialYAML); err != nil {
				t.Fatalf("sup.Start(%s): %v", mode, err)
			}
			if err := a.applyDNS(a.Store().Get()); err != nil {
				t.Fatal(err)
			}

			// Fail the next dp.Apply (step 5 syncLocalDNSLocked) ONCE so step 4
			// reloads core successfully, step 5 fails, and rollback must reload
			// the previous core config back into meow-rs!
			plane.failNext.Store(1)
			err = a.UpdateDNS(ctx, server.DNSPatch{
				Upstreams: &[]server.DNSUpstreamView{
					{ID: "dnspod-doh", Name: "腾讯", Address: "https://1.12.12.12/dns-query", Role: "domestic", Enabled: true},
				},
			})
			if err == nil || !strings.Contains(err.Error(), "injected step5 sync failure") {
				t.Fatalf("UpdateDNS(%s) err=%v, want injected step5 sync failure", mode, err)
			}

			ctrlMu.Lock()
			reloads := append([]string(nil), reloadYAMLs...)
			sels := append([]string(nil), selectCalls...)
			ctrlMu.Unlock()
			if len(reloads) < 2 {
				t.Fatalf("%s expected >=2 core reloads (apply + rollback), got %d", mode, len(reloads))
			}
			if !strings.Contains(reloads[0], "1.12.12.12") {
				t.Fatalf("%s first reload did not contain candidate upstream:\n%s", mode, reloads[0])
			}
			lastReload := reloads[len(reloads)-1]
			if !strings.Contains(lastReload, "223.5.5.5") || strings.Contains(lastReload, "1.12.12.12") {
				t.Fatalf("%s rollback reload did not restore previous core DNS config:\n%s", mode, lastReload)
			}
			activeDoc := string(a.sup.ActiveConfig())
			if !strings.Contains(activeDoc, "223.5.5.5") || strings.Contains(activeDoc, "1.12.12.12") {
				t.Fatalf("%s supervisor ActiveConfig was not rolled back:\n%s", mode, activeDoc)
			}
			diskDoc, err := os.ReadFile(cfgFile)
			if err != nil || !strings.Contains(string(diskDoc), "223.5.5.5") || strings.Contains(string(diskDoc), "1.12.12.12") {
				t.Fatalf("%s on-disk core config was not rolled back: err=%v\n%s", mode, err, diskDoc)
			}
			if got := a.Store().Get().DNS.Upstreams; len(got) != 2 || got[0].Address != "https://223.5.5.5/dns-query" {
				t.Fatalf("%s persisted DNS config not rolled back: %+v", mode, got)
			}
			if mode == model.ModeExplicit && len(sels) < 2 {
				t.Fatalf("explicit rollback did not restore live PROXY selector (selectCalls=%v)", sels)
			}
		})
	}
}
