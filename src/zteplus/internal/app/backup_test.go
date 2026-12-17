package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func TestBackupRoundtrip(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	const mac = "02:00:00:00:00:01"
	const url = "https://example.org/sub/private-test"
	if err := a.store.Update(func(c *config.Config) error {
		c.Devices = map[string]config.DeviceOverride{mac: {Alias: "TV", Role: model.RoleSmart, Route: "region:JP", RouteSlot: 1}}
		c.Core.SubscriptionURL = url
		c.Core.SubscriptionIntervalHours = 12
		c.Proxy.Sites = config.SiteRules{Routing: model.RoutingSelective, Proxy: "example.org"}
		c.Adblock.Blacklist = []string{"manual.example.net"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.commitAd(2, &snapshot{Text: "ads.example.net"}, true, false); err != nil {
		t.Fatal(err)
	}
	req := server.BackupRequest{Action: "export", Password: "private test password"}
	file, err := a.Backup(ctx, req)
	if err != nil || bytes.Contains(file.Data, []byte(url)) {
		t.Fatal("encrypted export", err)
	}
	req.Data = file.Data
	var plain json.RawMessage
	if err = req.Open(&plain); err != nil || !bytes.Contains(plain, []byte(url)) || bytes.Contains(plain, []byte(a.store.Get().Core.APISecret)) {
		t.Fatal("backup scope", err)
	}
	b := newTestApp(t)
	old := b.store.Get()
	req.Action = "preview"
	bad := req
	bad.Password = "incorrect password"
	if _, err = b.Backup(ctx, bad); err == nil {
		t.Fatal("incorrect key accepted")
	}
	preview, err := b.Backup(ctx, req)
	if err != nil || preview.Routing != "selective" || preview.SiteCount != 1 || preview.Sources != 1 || preview.Devices != 1 || preview.Lists != 1 || preview.Rules != 1 || len(b.store.Get().Devices) != 0 {
		t.Fatal(preview, err)
	}
	req.Action = "restore"
	if _, err = b.Backup(ctx, req); err == nil {
		t.Fatal("missing confirmation accepted")
	}
	req.Confirm = preview.Confirm
	if _, err = b.Backup(ctx, req); err != nil {
		t.Fatal(err)
	}
	reopened, err := config.Open(b.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	cfg := reopened.Get()
	if cfg.Proxy.Sites != a.store.Get().Proxy.Sites {
		t.Fatal("routing strategy or site overrides lost on restore")
	}
	if cfg.Devices[mac].Route != "region:JP" || cfg.Core.APISecret != old.Core.APISecret || cfg.Auth.HAToken != old.Auth.HAToken || cfg.RuntimeDir != old.RuntimeDir {
		t.Fatal("wrong settings after restart")
	}
	b.restoreFeeds(cfg)
	decision, err := b.lookupAd("ads.example.net")
	if err != nil || decision.Decision != "blocked" || b.feeds[0].url != url {
		t.Fatal("feeds not restored", err)
	}
}
func TestInterruptedBackupRestore(t *testing.T) {
	a := newTestApp(t)
	dir := a.restoreDir()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j := restoreJournal{ID: "pending", Changed: [5]bool{true, true}, Existed: [5]bool{true}}
	raw, _ := json.Marshal(j)
	for file, data := range map[string][]byte{filepath.Join(dir, "journal"): raw, filepath.Join(dir, "proxy.old"): []byte("original"), a.feedPath("proxy"): []byte("replacement"), a.feedPath("proxy2"): []byte("new")} {
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.recoverRestore(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(a.feedPath("proxy")); string(got) != "original" {
		t.Fatal("original file lost")
	}
	if _, err := os.Stat(a.feedPath("proxy2")); !os.IsNotExist(err) {
		t.Fatal("new file left behind")
	}
}
func TestDeviceBindings(t *testing.T) {
	cfg := config.Default()
	cfg.Devices = map[string]config.DeviceOverride{}
	for i, name := range []string{"region:JP", "region:HK", "region:US", "[S1] test"} {
		cfg.Devices[string(rune('a'+i))] = config.DeviceOverride{Role: model.RoleSmart, Route: name, RouteSlot: i + 1}
	}
	if slot, e := deviceSlot(cfg, "extra", "region:HK"); e != nil || slot != 2 {
		t.Fatal(slot, e)
	}
	if _, e := deviceSlot(cfg, "extra", "region:SG"); e == nil {
		t.Fatal("accepted fifth assignment")
	}
	if slot, e := deviceSlot(cfg, "a", "region:SG"); e != nil || slot != 1 {
		t.Fatal(slot, e)
	}
	p := config.OutletPolicy{Nodes: map[string]config.NodePreference{"[S1] hidden": {Region: "JP", Disabled: true}}}
	p.Sources[1].Usage = "manual"
	got := regionPeers([]string{"[S1] hidden", "[S1] 🇯🇵 Tokyo", "[S2] JP", "[S4] JP", "[S1] HK", "DIRECT", "ZTEPLUS-R1"}, "region:JP", p)
	if len(got) != 1 || got[0] != "[S1] 🇯🇵 Tokyo" {
		t.Fatal(got)
	}
}

func TestBackupZTEP0PlaintextAndShortPassword(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	// 1. Empty password exports ZTEP0 unencrypted format with SHA-256 integrity header.
	plainRes, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: ""})
	if err != nil {
		t.Fatalf("plaintext export failed: %v", err)
	}
	if plainRes.Encrypted {
		t.Fatal("expected Encrypted=false for empty password export")
	}
	if !bytes.HasPrefix(plainRes.Data, []byte("ZTEP0")) || len(plainRes.Data) < 37 {
		t.Fatalf("expected ZTEP0 header, got prefix=%q len=%d", plainRes.Data[:min(5, len(plainRes.Data))], len(plainRes.Data))
	}

	// Open ZTEP0 with empty password AND with a non-empty password (both must succeed).
	var p1, p2 portableSettings
	if err := (server.BackupRequest{Data: plainRes.Data}).Open(&p1); err != nil {
		t.Fatalf("ZTEP0 open with empty password failed: %v", err)
	}
	if err := (server.BackupRequest{Data: plainRes.Data, Password: "ignored-password"}).Open(&p2); err != nil {
		t.Fatalf("ZTEP0 open with non-empty password failed: %v", err)
	}

	// Tampered ZTEP0 payload must fail checksum verification.
	tampered := append([]byte(nil), plainRes.Data...)
	tampered[len(tampered)-1] ^= 0xff
	if err := (server.BackupRequest{Data: tampered}).Open(&p1); err == nil {
		t.Fatal("tampered ZTEP0 accepted")
	}
	// Truncated ZTEP0 must fail.
	if err := (server.BackupRequest{Data: plainRes.Data[:20]}).Open(&p1); err == nil {
		t.Fatal("truncated ZTEP0 accepted")
	}
	// Unknown header must fail.
	if err := (server.BackupRequest{Data: []byte("ZTEP9" + string(make([]byte, 64)))}).Open(&p1); err == nil {
		t.Fatal("unknown backup header accepted")
	}

	// 2. Short password (<10 chars, e.g. 3 chars) now works cleanly for ZTEP1.
	shortRes, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: "abc"})
	if err != nil {
		t.Fatalf("short password export failed: %v", err)
	}
	if !shortRes.Encrypted || !bytes.HasPrefix(shortRes.Data, []byte("ZTEP1")) {
		t.Fatalf("expected ZTEP1 encrypted export, got encrypted=%v", shortRes.Encrypted)
	}
	// Opening ZTEP1 with empty password must return the clear Chinese error.
	if err := (server.BackupRequest{Data: shortRes.Data, Password: ""}).Open(&p1); err == nil || err.Error() != "该备份已加密，请输入备份口令" {
		t.Fatalf("empty password on ZTEP1 err=%v want 该备份已加密，请输入备份口令", err)
	}
	// Opening ZTEP1 with the short password succeeds.
	if err := (server.BackupRequest{Data: shortRes.Data, Password: "abc"}).Open(&p1); err != nil {
		t.Fatalf("short password open failed: %v", err)
	}

	// 3. Password > 512 bytes must be rejected with clear error.
	tooLong := string(bytes.Repeat([]byte("x"), 513))
	if _, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: tooLong}); err == nil || err.Error() != "备份口令不能超过 512 字节" {
		t.Fatalf("oversized password err=%v want 备份口令不能超过 512 字节", err)
	}
}

func TestBackupExpandedPortableSettingsAndLegacyCompat(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	autoFalse := false
	if err := a.store.Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeExplicit
		c.Proxy.LastActiveMode = model.ModeExplicit
		c.DNS.Strategy = "race"
		c.DNS.AntiPollution = true
		c.DNS.CacheSize = 4096
		c.DNS.AutoProbeHours = 12
		c.DNS.AutoApply = true
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "alidns-doh", Name: "阿里 DNS", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		}
		c.DNS.Hosts = []config.DNSHost{
			{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: "Home NAS"},
		}
		c.Dataplane.AntiDOT = true
		c.Dataplane.QuicReject = false
		c.Adblock.Enabled = false
		c.Adblock.RefreshHours = 12
		c.Adblock.AutoRefresh = &autoFalse
		c.Core.ChinaIPPresetID = "metacubex-github"
		c.Core.ChinaIPIntervalHours = 48
		c.Core.CustomRuleSets = []config.CustomRuleSet{
			{ID: "ai", Name: "AI Services", Behavior: "domain", PresetID: "ai", Action: "proxy", Enabled: true},
		}
		c.IPv6 = []config.IPv6Rule{
			{ID: "v6-nas", Name: "NAS", Suffix: "::1a2b:3c4d", Ports: []int{443, 8443}, Proto: "tcp", Enabled: true},
		}
		c.SideStore.Enabled = true
		// Populate sensitive fields that MUST NOT appear in backups.
		c.Auth.PasswordHash = "secret-password-hash-canary"
		c.AI.Enabled = true
		c.AI.Token = "secret-ai-token-canary-1234567890"
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Export plaintext ZTEP0 and verify zero secret leakage.
	exported, err := a.Backup(ctx, server.BackupRequest{Action: "export"})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	for _, secret := range []string{
		"secret-password-hash-canary",
		"secret-ai-token-canary-1234567890",
		a.store.Get().Auth.HAToken,
		a.store.Get().Core.APISecret,
		a.store.Get().RuntimeDir,
	} {
		if secret != "" && bytes.Contains(exported.Data, []byte(secret)) {
			t.Fatalf("backup leaked sensitive field %q", secret)
		}
	}

	// Preview + restore onto a fresh App.
	b := newTestApp(t)
	origB := b.store.Get()
	preview, err := b.Backup(ctx, server.BackupRequest{Action: "preview", Data: exported.Data})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.Encrypted || preview.ProxyMode != string(model.ModeExplicit) ||
		preview.ProxyEnabled == nil || !*preview.ProxyEnabled ||
		preview.DNSEnabled == nil || !*preview.DNSEnabled ||
		preview.AdblockEnabled == nil || *preview.AdblockEnabled ||
		preview.IPv6Rules != 1 ||
		preview.SideStoreEnabled == nil || !*preview.SideStoreEnabled {
		t.Fatalf("unexpected expanded BackupResult summary: %+v", preview)
	}
	if _, err := b.Backup(ctx, server.BackupRequest{Action: "restore", Data: exported.Data, Confirm: preview.Confirm}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	reopened, err := config.Open(b.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	got := reopened.Get()
	if got.Proxy.Mode != model.ModeExplicit || got.DNS.Strategy != "race" || !got.DNS.AntiPollution ||
		got.DNS.CacheSize != 4096 || got.DNS.AutoProbeHours != 12 || !got.DNS.AutoApply ||
		len(got.DNS.Upstreams) != 1 || len(got.DNS.Hosts) != 1 || got.DNS.Hosts[0].Domain != "nas.lan" ||
		!got.Dataplane.AntiDOT || got.Dataplane.QuicReject ||
		got.Adblock.Enabled || got.Adblock.RefreshHours != 12 || got.Adblock.AutoRefreshEnabled() ||
		got.Core.ChinaIPPresetID != "metacubex-github" || got.Core.ChinaIPIntervalHours != 48 ||
		len(got.Core.CustomRuleSets) != 1 || got.Core.CustomRuleSets[0].ID != "ai" ||
		len(got.IPv6) != 1 || got.IPv6[0].ID != "v6-nas" || !got.SideStore.Enabled {
		t.Fatalf("expanded settings did not roundtrip cleanly: %+v", got)
	}
	// Destination router's secrets, auth, AI, paths, and listeners stay untouched.
	if got.Core.APISecret != origB.Core.APISecret || got.Auth.HAToken != origB.Auth.HAToken ||
		got.Auth.PasswordHash != origB.Auth.PasswordHash || got.AI.Token != origB.AI.Token ||
		got.RuntimeDir != origB.RuntimeDir || got.Listen != origB.Listen {
		t.Fatal("restore overwrote destination-only router secrets or paths")
	}

	// Legacy backward compatibility: an older backup JSON without the new optional
	// pointer fields restores cleanly and preserves destination's extended settings.
	legacyPayload := map[string]any{
		"Created":   "2026-12-01T00:00:00Z",
		"Daily":     true,
		"Automatic": true,
		"Sites":     map[string]any{"routing": "selective", "proxy": "legacy.example"},
		"Allow":     []string{"allow-legacy.example"},
	}
	sealedLegacy, err := (server.BackupRequest{Action: "export", Password: "legacy-backup-pass"}).Seal(legacyPayload)
	if err != nil {
		t.Fatal(err)
	}
	c := newTestApp(t)
	if err := c.store.Update(func(cfg *config.Config) error {
		cfg.Proxy.Mode = model.ModeBypass
		cfg.DNS.Strategy = "failover"
		cfg.SideStore.Enabled = true
		cfg.IPv6 = []config.IPv6Rule{{ID: "keep-v6", Name: "Keep", Suffix: "::1", Ports: []int{443}, Proto: "tcp", Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	legPrev, err := c.Backup(ctx, server.BackupRequest{Action: "preview", Password: "legacy-backup-pass", Data: sealedLegacy.Data})
	if err != nil {
		t.Fatalf("legacy preview failed: %v", err)
	}
	if !legPrev.Encrypted || legPrev.ProxyMode != "" || legPrev.DNSEnabled != nil || legPrev.SideStoreEnabled != nil {
		t.Fatalf("legacy preview should keep optional fields empty: %+v", legPrev)
	}
	if _, err := c.Backup(ctx, server.BackupRequest{Action: "restore", Password: "legacy-backup-pass", Data: sealedLegacy.Data, Confirm: legPrev.Confirm}); err != nil {
		t.Fatalf("legacy restore failed: %v", err)
	}
	reC, err := config.Open(c.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	gotC := reC.Get()
	if gotC.Proxy.Sites.Proxy != "legacy.example" || len(gotC.Adblock.Whitelist) != 1 || gotC.Adblock.Whitelist[0] != "allow-legacy.example" {
		t.Fatalf("legacy fields not restored: %+v", gotC.Proxy.Sites)
	}
	if gotC.Proxy.Mode != model.ModeBypass || gotC.DNS.Strategy != "failover" || !gotC.SideStore.Enabled || len(gotC.IPv6) != 1 {
		t.Fatalf("legacy restore clobbered untouched extended settings: mode=%s dns=%s ss=%v ipv6=%d",
			gotC.Proxy.Mode, gotC.DNS.Strategy, gotC.SideStore.Enabled, len(gotC.IPv6))
	}
}
