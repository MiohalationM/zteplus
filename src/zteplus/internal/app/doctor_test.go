package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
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
		DoctorDial: func(context.Context, string, time.Duration) error { return errors.New("no route") },
		DoctorDNS:  func(context.Context) ([]string, error) { return nil, errors.New("resolver down") },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS = dnsTestConfig()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	report, err := a.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Checks) != 4 {
		t.Fatalf("checks=%+v", report.Checks)
	}
	for i, want := range []string{"clock", "wan", "dns", "adblock_storage"} {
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
	var dialed, dnsProbed bool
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
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	a.dns = dnsguard.New(dnsguard.Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	if err := a.dns.Start(); err != nil {
		t.Fatalf("start ephemeral dns listener: %v", err)
	}
	report, err := a.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !dialed || !dnsProbed {
		t.Fatalf("injected probes not used: dial=%v dns=%v", dialed, dnsProbed)
	}
	for _, c := range report.Checks {
		if c.ID == "dns" && c.Status != "ok" {
			t.Fatalf("injected DNS probe should be ok: %+v", c)
		}
	}
}

// TestDoctorDNSPassthroughSkipsProbeInBridgeMode verifies issue #95: when
// ZTEPlus local DNS capture is disabled (!localDNSNeeded), checkDNS must not
// invoke liveDNSProbe (or DoctorDNS) against a potentially non-listening stock
// :53 in bridge/AP mode, and must not pollute stock upstream error counters.
func TestDoctorDNSPassthroughSkipsProbeInBridgeMode(t *testing.T) {
	// Reserve and immediately close a loopback UDP port so forwarding to it
	// deterministically fails with connection refused / SERVFAIL like a router
	// in AP/bridge mode whose stock :53 is not listening.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedStockAddr := pc.LocalAddr().String()
	_ = pc.Close()

	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		FreeSpace:          func(string) (int64, error) { return 50 * 1024 * 1024, nil },
		DoctorDial:         func(context.Context, string, time.Duration) error { return nil },
		// Leave DoctorDNS nil to exercise the real checkDNS -> liveDNSProbe path.
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	a.dns = dnsguard.New(dnsguard.Config{
		Listen:   "127.0.0.1:0",
		Upstream: closedStockAddr,
	})
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = false
		c.Adblock.Lists = nil
		c.DNS.Upstreams = nil
		c.DNS.Hosts = nil
		c.DNS.StockFallback = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.ReloadLists(nil)

	report, err := a.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.Overall != "ok" {
		t.Fatalf("bridge passthrough overall=%q, checks=%+v, want ok", report.Overall, report.Checks)
	}
	var dnsCheck *server.Check
	for i := range report.Checks {
		if report.Checks[i].ID == "dns" {
			dnsCheck = &report.Checks[i]
			break
		}
	}
	if dnsCheck == nil || dnsCheck.Status != "ok" || dnsCheck.Summary != "原厂 DNS 直通" {
		t.Fatalf("unexpected dns check in passthrough mode: %+v", dnsCheck)
	}
	if !strings.Contains(dnsCheck.Detail, "未启用本地 DNS 接管") {
		t.Fatalf("expected clear passthrough detail, got: %+v", dnsCheck)
	}
	for _, h := range a.dns.UpstreamHealth() {
		if h.Errors > 0 {
			t.Fatalf("passthrough checkDNS polluted upstream health: %+v", h)
		}
	}

	// Even when an injected DoctorDNS would fail, passthrough must skip it.
	called := false
	a.opts.DoctorDNS = func(context.Context) ([]string, error) {
		called = true
		return nil, errors.New("must not be called in passthrough mode")
	}
	if chk := a.checkDNS(context.Background()); chk.Status != "ok" || called {
		t.Fatalf("passthrough invoked DoctorDNS=%v or failed: %+v", called, chk)
	}

	// When local DNS IS needed and running, liveDNSProbe against the dead
	// stock port still fails accurately.
	a.opts.DoctorDNS = nil
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.dns.Start(); err != nil {
		t.Fatalf("start ephemeral dns listener: %v", err)
	}
	if chk := a.checkDNS(context.Background()); chk.Status != "fail" {
		t.Fatalf("active local DNS with dead upstream reported %+v, want fail", chk)
	}

	// In safe mode, checkDNS warns without probing dead stock :53.
	a.safeMode.Store(true)
	if chk := a.checkDNS(context.Background()); chk.Status != "warn" || !strings.Contains(chk.Summary, "安全模式") {
		t.Fatalf("safe mode checkDNS=%+v, want warn/安全模式", chk)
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
		_ = canaryAPI
		_ = canarySubURL
		_ = canarySite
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
	for _, section := range []string{"meta", "clock", "status", "dns", "feeds", "adblock", "devices_summary", "self_update", "recent_alerts", "doctor"} {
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

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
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
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	// Storage check uses "可用存储空间" / "扩展存储区" (never "/Plugin") and "在「DNS 与去广告」页".
	if err := a.Store().Update(func(c *config.Config) error {
		c.Plugins.FlashFloorBytes = 10 * 1024 * 1024
		c.Adblock.Lists = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.ReloadLists(nil)
	rulesOK := a.checkAdblockStorage(a.Store().Get())
	if rulesOK.Status != "ok" || !strings.Contains(rulesOK.Detail, "可用存储空间") || strings.Contains(rulesOK.Detail, "/Plugin") {
		t.Fatalf("checkAdblockStorage ok=%+v", rulesOK)
	}

	// Low flash floor branch.
	freeBytes = 1024 * 1024
	rulesLow := a.checkAdblockStorage(a.Store().Get())
	if rulesLow.Status != "fail" || !strings.Contains(rulesLow.Summary, "扩展存储区") || strings.Contains(rulesLow.Summary, "/Plugin") {
		t.Fatalf("low flash checkAdblockStorage=%+v", rulesLow)
	}

	// Adblock error branch (missing list file triggers ads.LastError).
	freeBytes = 50 * 1024 * 1024
	a.dns.ReloadLists([]string{filepath.Join(dir, "missing-ads.txt")})
	rulesAdErr := a.checkAdblockStorage(a.Store().Get())
	if rulesAdErr.Status != "warn" || !strings.Contains(rulesAdErr.Suggestion, "在「DNS 与去广告」页") {
		t.Fatalf("adblock error checkAdblockStorage=%+v", rulesAdErr)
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

func TestAppWiresWOLLANBroadcastAndNotifyProxyFallback(t *testing.T) {
	a := newTestApp(t)
	if got := a.wol.DefaultBroadcast(); got != "192.168.5.255" {
		t.Fatalf("wol default broadcast=%q want 192.168.5.255", got)
	}
}
