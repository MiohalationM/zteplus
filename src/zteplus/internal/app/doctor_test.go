package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/supervisor"
)

func TestUpdateDNSHostsAppliedAndShared(t *testing.T) {
	a := newTestApp(t)
	hosts := []server.DNSHostView{{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: "书房 NAS"}}
	if err := a.UpdateDNS(context.Background(), server.DNSPatch{Hosts: &hosts}); err != nil {
		t.Fatal(err)
	}
	got := a.Store().Get().DNS.Hosts
	if len(got) != 1 || got[0].Domain != "nas.lan" || got[0].IP != "192.168.5.10" {
		t.Fatalf("hosts not persisted: %+v", got)
	}
	if n := a.dns.HostCount(); n != 1 {
		t.Fatalf("resolver host count=%d", n)
	}
	view := a.DNS()
	if len(view.Config.Hosts) != 1 || view.Config.Hosts[0].Note != "书房 NAS" {
		t.Fatalf("view hosts=%+v", view.Config.Hosts)
	}
	// Editing only hosts must not require a meow-rs reload.
	before := a.Store().Get()
	next := before.Clone()
	next.DNS.Hosts = append(next.DNS.Hosts, config.DNSHost{Domain: "ha.lan", IP: "192.168.5.20", Enabled: true})
	if dnsNeedsCoreReload(before, next) {
		t.Fatal("hosts-only edit requested a core reload")
	}
}

func TestUpdateDNSHostsRolledBackWithCoreRejection(t *testing.T) {
	a := newTestAppWithCore(t, errors.New("meow-rs rejected"))
	anti := true
	hosts := []server.DNSHostView{{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true}}
	err := a.UpdateDNS(context.Background(), server.DNSPatch{AntiPollution: &anti, Hosts: &hosts})
	if err == nil {
		t.Fatal("expected a core rejection")
	}
	if got := a.Store().Get().DNS.Hosts; len(got) != 0 {
		t.Fatalf("hosts persisted despite rollback: %+v", got)
	}
	if n := a.dns.HostCount(); n != 0 {
		t.Fatalf("resolver hosts not rolled back: %d", n)
	}
}

func TestUpdateDNSRejectsInvalidHost(t *testing.T) {
	a := newTestApp(t)
	for _, h := range [][2]string{
		{"nas lan", "192.168.5.10"},
		{"nas.lan", "0.0.0.0"},
		{"192.168.5.10", "192.168.5.10"},
		{"nas.lan", "not-an-ip"},
	} {
		hosts := []server.DNSHostView{{Domain: h[0], IP: h[1], Enabled: true}}
		if err := a.UpdateDNS(context.Background(), server.DNSPatch{Hosts: &hosts}); err == nil {
			t.Fatalf("invalid host %v accepted", h)
		}
	}
	if got := a.Store().Get().DNS.Hosts; len(got) != 0 {
		t.Fatalf("invalid host persisted: %+v", got)
	}
}

func TestClockStatusAndSync(t *testing.T) {
	epoch := clock.BuildEpoch()
	now := epoch.Add(-24 * time.Hour)
	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		PluginDir:  filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		Now:                func() time.Time { return now },
		ClockSync: func(context.Context) clock.StartupResult {
			now = epoch // the guard moved the clock forward
			return clock.StartupResult{Before: epoch.Add(-24 * time.Hour), After: epoch, Epoch: epoch, Clamped: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	st := a.Status()
	if st.Clock == nil {
		t.Fatal("status.clock missing")
	}
	if !st.Clock.Suspect || st.Clock.BuildEpoch != epoch.Format(time.RFC3339) {
		t.Fatalf("clock=%+v", st.Clock)
	}

	// A 1970 clock must raise the clock_unsynced condition.
	a.inspectHealth()
	a.health.mu.Lock()
	bad := a.health.active["clock_unsynced"]
	a.health.mu.Unlock()
	if !bad {
		t.Fatal("clock_unsynced condition not raised")
	}

	res, err := a.SyncClock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Clamped {
		t.Fatalf("sync result=%+v", res)
	}
	if got := a.ClockResult(); !got.Clamped || got.After != epoch {
		t.Fatalf("clockRes not updated: %+v", got)
	}
	a.health.mu.Lock()
	bad = a.health.active["clock_unsynced"]
	a.health.mu.Unlock()
	if bad {
		t.Fatal("clock_unsynced condition not cleared after sync")
	}
}

func TestDoctorOfflineAllChecks(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		PluginDir:  filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		// Keep the whole run offline: every network probe is injected.
		DoctorDial:  func(context.Context, string, time.Duration) error { return errors.New("no route") },
		DoctorDNS:   func(context.Context) ([]string, error) { return nil, errors.New("resolver down") },
		DoctorProbe: func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = dnsTestConfig()
		c.Proxy.Mode = model.ModeBypass
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	report, err := a.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Checks) != 5 {
		t.Fatalf("checks=%+v", report.Checks)
	}
	for i, want := range []string{"clock", "wan", "dns", "proxy", "rules"} {
		c := report.Checks[i]
		if c.ID != want {
			t.Fatalf("check %d = %q want %q", i, c.ID, want)
		}
		if c.Label == "" || c.Summary == "" {
			t.Fatalf("check %q incomplete: %+v", want, c)
		}
		switch c.Status {
		case "ok", "warn", "fail":
		default:
			t.Fatalf("check %q bad status %q", want, c.Status)
		}
	}
	switch report.Overall {
	case "ok", "warn", "fail":
	default:
		t.Fatalf("overall=%q", report.Overall)
	}
	// The failing injected probes must surface as actionable failures, not
	// silently pass or downgrade a dead WAN to warn.
	if report.Checks[1].Status != "fail" {
		t.Fatalf("failed WAN dial reported %q, want fail", report.Checks[1].Status)
	}
	if report.Checks[2].Status != "fail" {
		t.Fatalf("failed DNS probe reported %q", report.Checks[2].Status)
	}
	if report.Checks[2].Suggestion == "" {
		t.Fatal("failed DNS check has no suggestion")
	}
}

// TestDoctorInjection proves every probe can be replaced so unit tests never
// touch the network.
func TestDoctorInjection(t *testing.T) {
	dir := t.TempDir()
	var dialed, dnsProbed, coreProbed bool
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		PluginDir:  filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		DoctorDial: func(context.Context, string, time.Duration) error {
			dialed = true
			return nil
		},
		DoctorDNS: func(context.Context) ([]string, error) {
			dnsProbed = true
			return []string{"110.242.68.66"}, nil
		},
		DoctorProbe: func(context.Context) error {
			coreProbed = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		// The resolver listeners are not bound in a unit test; disable adblock
		// so the DNS check exercises the injected probe instead of the
		// "filter entry not running" branch (covered by TestDoctorOfflineAllChecks).
		c.Adblock.Enabled = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	report, err := a.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !dialed || !dnsProbed || !coreProbed {
		t.Fatalf("injected probes not used: dial=%v dns=%v core=%v", dialed, dnsProbed, coreProbed)
	}
	for _, c := range report.Checks {
		if c.ID == "dns" && c.Status != "ok" {
			t.Fatalf("injected DNS probe should be ok: %+v", c)
		}
		if c.ID == "proxy" && c.Status != "ok" {
			t.Fatalf("injected proxy probe should be ok: %+v", c)
		}
	}
}

// TestDiagnosticBundleRedactsSecrets is the canary test: none of these
// secrets may appear anywhere in the exported content.
func TestDiagnosticBundleRedactsSecrets(t *testing.T) {
	const (
		canaryPassword = "canary-password-hash-9f2c"
		canaryHAToken  = "canary-ha-token-5b81"
		canaryAPI      = "canary-api-secret-77aa"
		canarySubURL   = "https://sub.canary-secret.example/path?token=canary-query-42"
		canaryNotify   = "https://hooks.canary-secret.example/T000/canary-notify-token"
		canarySite     = "canary-bank.example"
		canaryHost     = "canary-nas.lan"
		canaryHostIP   = "192.168.5.77"
		canaryDomain   = "canary-query-log.example"
		canaryMAC      = "02:de:ad:be:ef:11"
		canaryIP       = "192.168.5.55"
		canaryNode     = "canary-node-name"
	)
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Auth.PasswordHash = "pbkdf2-sha256$210000$c2FsdA==$" + canaryPassword
		c.Auth.HAToken = canaryHAToken
		c.Core.APISecret = canaryAPI
		c.Core.SubscriptionURL = canarySubURL
		c.Proxy.Sites.Proxy = canarySite
		c.Proxy.Selected = canaryNode
		c.DNS.Hosts = []config.DNSHost{{Domain: canaryHost, IP: canaryHostIP, Enabled: true, Note: canaryNode}}
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "custom-canary-secret-slug", Name: canaryNode, Address: "https://dns.canary-secret.example/dns-query", Role: "domestic", Enabled: true},
			{ID: "alidns-doh", Name: canaryNode, Address: "https://spoof.canary-secret.example/dns-query", Role: "domestic", Enabled: true},
		}
		c.Notifications.Webhook = config.ChannelConfig{Enabled: true, URL: canaryNotify}
		c.Devices = map[string]config.DeviceOverride{
			canaryMAC: {Role: model.RoleSmart, Alias: canaryNode},
		}
		c.WOL = []config.WOLDevice{{ID: "canary", Name: canaryNode, MAC: canaryMAC, Broadcast: canaryIP}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Publish the resolver so the custom upstream appears in the health view
	// and its address masking is actually exercised.
	if err := a.applyDNS(a.Store().Get()); err != nil {
		t.Fatal(err)
	}
	// Seed a query log and an alert that carry sensitive strings.
	a.dns.Process(buildAQueryForTest(canaryDomain), canaryIP, "udp")
	a.raiseAlert(model.Alert{Code: "test", Level: "warn", Message: "probe " + canarySubURL + " from " + canaryIP})

	bundle, err := a.ExportDiagnostics(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Filename == "" || !strings.HasPrefix(bundle.Filename, "zteplus-diag-") || !strings.HasSuffix(bundle.Filename, ".json") {
		t.Fatalf("filename=%q", bundle.Filename)
	}
	if bundle.SizeBytes <= 0 || bundle.SizeBytes > diagMaxBytes || bundle.SizeBytes != len(bundle.Content) {
		t.Fatalf("size=%d content=%d", bundle.SizeBytes, len(bundle.Content))
	}
	if bundle.GeneratedAt == "" {
		t.Fatal("generated_at missing")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(bundle.Content), &doc); err != nil {
		t.Fatalf("content is not valid JSON: %v", err)
	}
	for _, section := range []string{"meta", "clock", "status", "dns", "feeds", "adblock", "devices_summary", "self_update", "china_ip_rules", "recent_alerts", "doctor"} {
		if _, ok := doc[section]; !ok {
			t.Fatalf("section %q missing", section)
		}
	}
	if !containsString(bundle.RedactedFields, "dns.hosts") || !containsString(bundle.RedactedFields, "auth") {
		t.Fatalf("redacted_fields=%v", bundle.RedactedFields)
	}
	// The strict canary sweep covers the whole document, keys included.
	for _, secret := range []string{
		canaryPassword, canaryHAToken, canaryAPI, canarySubURL, "canary-query-42",
		canaryNotify, "canary-notify-token", canarySite, canaryHost, canaryHostIP,
		canaryDomain, canaryMAC, canaryIP, canaryNode, "canary-secret.example",
		"canary-secret-slug", "spoof.canary-secret.example",
	} {
		if strings.Contains(bundle.Content, secret) {
			t.Fatalf("diagnostic bundle leaked %q", secret)
		}
	}
	// hosts_count is allowed, the domains are not.
	dnsSection := doc["dns"].(map[string]any)
	if dnsSection["hosts_count"] != float64(1) {
		t.Fatalf("dns.hosts_count=%v", dnsSection["hosts_count"])
	}
	// Every upstream address must be a built-in preset, "stock", or a masked
	// custom label.  A canary URL must never survive.
	presetAddresses := map[string]bool{}
	for _, p := range dnsPresets() {
		presetAddresses[p.Address] = true
	}
	ups := dnsSection["upstreams"].([]any)
	for _, raw := range ups {
		u := raw.(map[string]any)
		addr, _ := u["address"].(string)
		switch addr {
		case "stock", "custom-doh", "custom-dot", "custom-plain":
		default:
			if !presetAddresses[addr] {
				t.Fatalf("unexpected upstream address in bundle: %q", addr)
			}
		}
	}

	// include_doctor=false must drop the optional section.
	light, err := a.ExportDiagnostics(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var lightDoc map[string]any
	if err := json.Unmarshal([]byte(light.Content), &lightDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := lightDoc["doctor"]; ok {
		t.Fatal("doctor included despite include_doctor=false")
	}
}

func TestDiagnosticsBundleCapsSize(t *testing.T) {
	a := newTestApp(t)
	a.log = log.New(io.Discard, "", 0)
	// 50 alerts (the ring capacity) of 20 KiB each far exceeds the 512 KiB cap.
	for i := 0; i < 50; i++ {
		a.raiseAlert(model.Alert{
			Code: "bulk", Level: "warn", Message: strings.Repeat("x", 20*1024), Time: time.Now(),
		})
	}
	bundle, err := a.ExportDiagnostics(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.SizeBytes > diagMaxBytes {
		t.Fatalf("bundle exceeded cap: %d", bundle.SizeBytes)
	}
}

// ---- small helpers ----

func buildAQueryForTest(domain string) []byte {
	raw := make([]byte, 12, 12+len(domain)+6)
	raw[0], raw[1] = 0x2a, 0x2a
	raw[2], raw[3] = 0x01, 0x00
	raw[5] = 1
	start := 0
	for i := 0; i <= len(domain); i++ {
		if i == len(domain) || domain[i] == '.' {
			raw = append(raw, byte(i-start))
			raw = append(raw, domain[start:i]...)
			start = i + 1
		}
	}
	raw = append(raw, 0, 0, 1, 0, 1)
	return raw
}

// newTestAppWithCore builds an App whose meow-rs reload always fails so the
// DNS rollback path is exercised.
func newTestAppWithCore(t *testing.T, coreErr error) *App {
	t.Helper()
	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		PluginDir:  filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		DNSCoreActive:      func() bool { return true },
		DNSValidateCore:    func(context.Context, []byte) error { return coreErr },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = dnsTestConfig()
		c.Proxy.Mode = model.ModeHybrid
		c.DNS.AntiPollution = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return a
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestDoctorChinaIPMissingSuggestionUsesProxyTab(t *testing.T) {
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Core.ChinaIPRulesPath = filepath.Join(t.TempDir(), "missing-china-ip.mrs")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	chk := a.checkRules(a.Store().Get())
	if chk.Status != "warn" {
		t.Fatalf("status=%q want warn", chk.Status)
	}
	want := "在「代理分流 → 分流规则库」安装大陆 IP 规则库"
	if chk.Suggestion != want {
		t.Fatalf("suggestion=%q want %q", chk.Suggestion, want)
	}
	if strings.Contains(chk.Suggestion, "系统状态") {
		t.Fatalf("stale navigation path still present: %q", chk.Suggestion)
	}
}

func TestDoctorCopyAndStaleLabelsCleaned(t *testing.T) {
	dir := t.TempDir()
	freeBytes := int64(50 * 1024 * 1024)
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		FreeSpace:          func(string) (int64, error) { return freeBytes, nil },
		DoctorDial:         func(context.Context, string, time.Duration) error { return nil },
		DoctorDNS:          func(context.Context) ([]string, error) { return []string{"1.2.3.4"}, nil },
		DoctorProbe:        func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	// 1. Bypass mode proxy check uses "原厂硬件直连", not "旁路".
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	proxyChk := a.checkProxy(context.Background(), a.Store().Get())
	if !strings.Contains(proxyChk.Summary, "原厂硬件直连") || strings.Contains(proxyChk.Summary, "旁路") {
		t.Fatalf("bypass checkProxy summary=%q", proxyChk.Summary)
	}

	// 2. Rules check uses "可用存储空间" / "扩展存储区" (never "/Plugin") and "在「DNS 与去广告」页".
	chinaFile := filepath.Join(dir, "china-ip.mrs")
	if err := os.WriteFile(chinaFile, []byte("mrs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Store().Update(func(c *config.Config) error {
		c.Core.ChinaIPRulesPath = chinaFile
		c.Plugins.FlashFloorBytes = 10 * 1024 * 1024
		c.Adblock.Lists = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.ReloadLists(nil)
	rulesOK := a.checkRules(a.Store().Get())
	if rulesOK.Status != "ok" || !strings.Contains(rulesOK.Detail, "可用存储空间") || strings.Contains(rulesOK.Detail, "/Plugin") {
		t.Fatalf("checkRules ok=%+v", rulesOK)
	}

	// Low flash floor branch.
	freeBytes = 1024 * 1024
	rulesLow := a.checkRules(a.Store().Get())
	if rulesLow.Status != "fail" || !strings.Contains(rulesLow.Summary, "扩展存储区") || strings.Contains(rulesLow.Summary, "/Plugin") {
		t.Fatalf("low flash checkRules=%+v", rulesLow)
	}

	// Adblock error branch (missing list file triggers ads.LastError).
	freeBytes = 50 * 1024 * 1024
	a.dns.ReloadLists([]string{filepath.Join(dir, "missing-ads.txt")})
	rulesAdErr := a.checkRules(a.Store().Get())
	if rulesAdErr.Status != "warn" || !strings.Contains(rulesAdErr.Suggestion, "在「DNS 与去广告」页") {
		t.Fatalf("adblock error checkRules=%+v", rulesAdErr)
	}
}

func TestUpdateNotificationsRejectsSSRFURLsAndAllowsLAN(t *testing.T) {
	a := newTestApp(t)
	badURLs := []string{
		"http://127.0.0.1:9090/configs",
		"http://localhost:9099/api/v1/status",
		"http://sub.localhost:8080/hook",
		"http://[::1]:8085/",
		"http://169.254.169.254/latest/meta-data",
		"http://0.0.0.0:9099/",
		"http://192.168.5.1:9090/configs",
		"http://192.168.5.1:9099/api/v1/status",
		"http://192.168.5.1:8085/",
		"file:///etc/passwd",
		"ftp://example.com/hook",
		"javascript:alert(1)",
	}
	for _, u := range badURLs {
		for _, ch := range []string{"webhook", "bark", "wecom"} {
			err := a.UpdateNotifications(server.NotificationPatch{
				Channels: map[string]config.ChannelConfig{
					ch: {Enabled: true, URL: u},
				},
			})
			if err == nil {
				t.Fatalf("%s accepted unsafe URL %q", ch, u)
			}
		}
	}

	goodURLs := []struct {
		ch  string
		url string
	}{
		{"wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"},
		{"webhook", "http://192.168.5.10:8080/notify"},
		{"bark", "http://192.168.5.10:9090/mykey"},
	}
	for _, tc := range goodURLs {
		if err := a.UpdateNotifications(server.NotificationPatch{
			Channels: map[string]config.ChannelConfig{
				tc.ch: {Enabled: true, URL: tc.url},
			},
		}); err != nil {
			t.Fatalf("%s rejected valid URL %q: %v", tc.ch, tc.url, err)
		}
	}
}

func TestNotifyHTTPClientBlocksRedirectsAndLoopback(t *testing.T) {
	client := notifyHTTPClient(filepath.Join(t.TempDir(), "absent.crt"))
	if client.CheckRedirect == nil {
		t.Fatal("notifyHTTPClient missing CheckRedirect guard")
	}
	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:9090/configs", nil)
	if err := client.CheckRedirect(req, []*http.Request{req}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect err=%v want http.ErrUseLastResponse", err)
	}
	// Direct dial to loopback must be refused by the SSRF dialer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("notifyHTTPClient allowed dialing loopback httptest server")
	}
}

type noopCoreRunner struct{}

func (noopCoreRunner) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	return []byte("Configuration test passed"), nil, nil
}

func TestApplyCoreConfigLockedHotReloadRestoresSelectionsAndConfirmsLKG(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX /bin/sh dummy helper process")
	}
	a := newTestApp(t)
	cfg := a.Store().Get()
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Selected = "[S1] HK-01"
		c.Core.Driver = "meow-rs"
		c.Devices = map[string]config.DeviceOverride{
			"02:11:22:33:44:55": {Role: model.RoleSmart, Route: "[S1] US-01", RouteSlot: 1},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg = a.Store().Get()

	var mu sync.Mutex
	proxyNow := "[S1] JP-01" // live failover node different from flash-saved HK-01
	d1Now := "[S1] US-01"
	d1Port := 43846
	nextD1Port := 0
	var reloadCalls atomic.Int32
	allNodes := []string{"REJECT", "DIRECT", "[S1] HK-01", "[S1] JP-01", "[S1] US-01"}

	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"v0.31.1","meta":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"tun":{"stack":"system"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			reloadCalls.Add(1)
			// Reproduce real meow-rs v0.31.1 behavior: PUT /configs?force=true resets selectors to REJECT.
			proxyNow = "REJECT"
			d1Now = "REJECT"
			if nextD1Port > 0 {
				d1Port = nextD1Port
				nextD1Port = 0
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/listeners":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"name": "ZTEPLUS-D1", "listen": "127.0.0.1", "port": d1Port},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
			_ = json.NewEncoder(w).Encode(map[string]any{"all": allNodes, "now": proxyNow})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			proxyNow = body.Name
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/ZTEPLUS-D1":
			_ = json.NewEncoder(w).Encode(map[string]any{"all": allNodes, "now": d1Now})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/ZTEPLUS-D1":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			d1Now = body.Name
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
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
		RuntimeDir: cfg.RuntimeDir, ConfigDir: filepath.Join(cfg.RuntimeDir, "core"),
		ConfirmWindow: 80 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
		CoreVersion: "meow-rs", SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = a.sup.Stop(context.Background()) })

	baseYAML := []byte("mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"x\"\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"127.0.0.1:53\"\nrules:\n  - MATCH,DIRECT\n")
	if err := a.sup.Start(context.Background(), baseYAML); err != nil {
		t.Fatalf("sup.Start: %v", err)
	}
	// Reset live failover selection and dataplane counter after startup attach.
	mu.Lock()
	proxyNow = "[S1] JP-01"
	d1Now = "[S1] US-01"
	mu.Unlock()
	plane := a.dp.(*fakePlane)
	plane.mu.Lock()
	appliedBefore := plane.applied
	plane.mu.Unlock()
	pidBefore := a.drv.PID()

	// 1. Hot-reloadable change (DNS + rules): must use PUT /configs?force=true without restarting.
	nextYAML := []byte("mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"x\"\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"https://223.5.5.5/dns-query\"\nrules:\n  - DOMAIN-SUFFIX,example.org,PROXY\n  - MATCH,DIRECT\n")
	a.modeMu.Lock()
	err := a.applyCoreConfigLocked(context.Background(), nextYAML)
	a.modeMu.Unlock()
	if err != nil {
		t.Fatalf("applyCoreConfigLocked hot-reload: %v", err)
	}
	if reloadCalls.Load() != 1 {
		t.Fatalf("reloadCalls=%d want 1", reloadCalls.Load())
	}
	if a.drv.PID() != pidBefore {
		t.Fatalf("process restarted during hot-reload: pid %d -> %d", pidBefore, a.drv.PID())
	}
	mu.Lock()
	gotProxy, gotD1 := proxyNow, d1Now
	mu.Unlock()
	if gotProxy != "[S1] JP-01" {
		t.Fatalf("PROXY not restored to live failover node: got %q", gotProxy)
	}
	if gotD1 != "[S1] US-01" {
		t.Fatalf("ZTEPLUS-D1 not restored after hot-reload: got %q", gotD1)
	}
	plane.mu.Lock()
	appliedAfterSamePort := plane.applied
	plane.mu.Unlock()
	if appliedAfterSamePort != appliedBefore {
		t.Fatalf("dataplane re-applied despite unchanged dynamic ports: %d -> %d", appliedBefore, appliedAfterSamePort)
	}
	// Verify async LKG promotion completes in background.
	deadline := time.Now().Add(2 * time.Second)
	promoted := false
	for time.Now().Before(deadline) {
		if lkg, _, err := a.sup.LKGStore().Load(); err == nil && string(lkg) == string(nextYAML) {
			promoted = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !promoted {
		t.Fatal("hot-reloaded config was not promoted to LKG asynchronously")
	}

	// 2. If dynamic device port changes during reload, applyDevicePolicy must re-apply dataplane.
	mu.Lock()
	nextD1Port = 43999
	mu.Unlock()
	nextYAML2 := []byte("mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"x\"\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"https://1.12.12.12/dns-query\"\nrules:\n  - DOMAIN-SUFFIX,example.net,PROXY\n  - MATCH,DIRECT\n")
	a.modeMu.Lock()
	err = a.applyCoreConfigLocked(context.Background(), nextYAML2)
	a.modeMu.Unlock()
	if err != nil {
		t.Fatalf("second hot-reload: %v", err)
	}
	plane.mu.Lock()
	appliedAfterPortChange := plane.applied
	plane.mu.Unlock()
	if appliedAfterPortChange != appliedAfterSamePort+1 {
		t.Fatalf("dataplane not re-applied after dynamic port change: %d -> %d", appliedAfterSamePort, appliedAfterPortChange)
	}

	// 3. Listener/port change (redir-port 7892 -> 7893) must fall back to fast full restart.
	portChangedYAML := []byte("mixed-port: 7890\nredir-port: 7893\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"x\"\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"127.0.0.1:53\"\nrules:\n  - MATCH,DIRECT\n")
	reloadsBeforeRestart := reloadCalls.Load()
	a.modeMu.Lock()
	err = a.applyCoreConfigLocked(context.Background(), portChangedYAML)
	a.modeMu.Unlock()
	if err != nil {
		t.Fatalf("fallback restart: %v", err)
	}
	if reloadCalls.Load() != reloadsBeforeRestart {
		t.Fatal("redir-port change used PUT /configs instead of full restart")
	}
	if a.drv.PID() == pidBefore {
		t.Fatal("fallback restart did not spawn a new core process")
	}
}

func TestAppWiresWOLLANBroadcastAndNotifyProxyFallback(t *testing.T) {
	a := newTestApp(t)
	if got := a.wol.DefaultBroadcast(); got != "192.168.5.255" {
		t.Fatalf("wol default broadcast=%q want 192.168.5.255", got)
	}
	// Core not running -> notifyProxyClient returns nil.
	if c := a.notifyProxyClient(context.Background()); c != nil {
		t.Fatalf("expected nil proxy client when core is stopped, got %v", c)
	}
	cfg := a.Store().Get()
	cfg.Proxy.AllowLAN = true
	if got := localProxyAddr(cfg); got != "192.168.5.1:7890" {
		t.Fatalf("localProxyAddr(allow_lan=true)=%q want 192.168.5.1:7890", got)
	}
	cfg.Proxy.AllowLAN = false
	if got := localProxyAddr(cfg); got != "127.0.0.1:7890" {
		t.Fatalf("localProxyAddr(allow_lan=false)=%q want 127.0.0.1:7890", got)
	}
	cfg.Proxy.AllowLAN = true
	cfg.Proxy.BindAddress = "0.0.0.0"
	if got := localProxyAddr(cfg); got != "127.0.0.1:7890" {
		t.Fatalf("localProxyAddr(0.0.0.0)=%q want 127.0.0.1:7890", got)
	}
}

func TestReloadChinaIPViaConfigRestoresProxySelection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX /bin/sh dummy helper process")
	}
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Selected = "[S1] HK-01"
		c.Core.Driver = "meow-rs"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get()

	// Stage a dummy china-ip.mrs so buildCoreConfig emits the china-ip rule-provider.
	chinaPath := filepath.Join(cfg.RuntimeDir, "rules", "china-ip.mrs")
	if err := os.WriteFile(chinaPath, []byte("mrs-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.setChinaIPRuntime(chinaPath)

	var mu sync.Mutex
	proxyNow := "[S1] HK-01"
	ruleCount := 0
	var reloadCalls atomic.Int32
	allNodes := []string{"REJECT", "DIRECT", "[S1] HK-01"}

	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"v0.31.1","meta":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"tun":{"stack":"system"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			reloadCalls.Add(1)
			proxyNow = "REJECT"
			ruleCount = 5431
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{"china-ip": map[string]any{"ruleCount": ruleCount}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
			_ = json.NewEncoder(w).Encode(map[string]any{"all": allNodes, "now": proxyNow})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			proxyNow = body.Name
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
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
		RuntimeDir: cfg.RuntimeDir, ConfigDir: filepath.Join(cfg.RuntimeDir, "core"),
		ConfirmWindow: 80 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
		CoreVersion: "meow-rs", SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = a.sup.Stop(context.Background()) })

	// Start with config matching buildCoreConfig minus china-ip (same listeners/bindings).
	initial, err := a.buildCoreConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.sup.Start(context.Background(), initial); err != nil {
		t.Fatal(err)
	}

	if err := a.reloadRuleSetViaConfig(context.Background(), cfg, ruleSetChinaIP); err != nil {
		t.Fatalf("reloadRuleSetViaConfig: %v", err)
	}
	if reloadCalls.Load() != 1 {
		t.Fatalf("reloadCalls=%d want 1", reloadCalls.Load())
	}
	mu.Lock()
	gotProxy := proxyNow
	mu.Unlock()
	if gotProxy != "[S1] HK-01" {
		t.Fatalf("PROXY left on %q after reloadChinaIPViaConfig, want [S1] HK-01", gotProxy)
	}
}
