package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestDefaultsAreValid(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	if c.Plugins.FlashFloorBytes != DefaultFlashFloorBytes {
		t.Fatal("flash floor must be 2.5 MiB")
	}
	if c.PCDN.Enabled {
		t.Fatal("PCDN alarm must ship opt-in")
	}
	if c.AI.AllowWriteEnabled() {
		t.Fatal("AI AllowWrite must default to false (read-only)")
	}
}

func TestPluginBudgetUpgrade(t *testing.T) {
	if Default().Plugins.MemoryCapMB != 32 {
		t.Fatal("unexpected new install budget")
	}
	for old, want := range map[int]int{0: 32, 16: 16, 64: 64, 128: 128, 300: MaxPluginMemoryCapMB} {
		cfg := Default()
		cfg.Plugins.MemoryCapMB = old
		path := filepath.Join(t.TempDir(), "config.json")
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		store, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		loaded := store.Get()
		if loaded.Plugins.MemoryCapMB != want {
			t.Fatalf("upgrade from %d MiB returned wrong budget %d (want %d)", old, loaded.Plugins.MemoryCapMB, want)
		}
	}
}

func TestValidateRejectsRedlineViolations(t *testing.T) {
	cases := []func(*Config){
		func(c *Config) { c.Plugins.FlashFloorBytes = 1024 },
		func(c *Config) { c.Plugins.MemoryCapMB = MaxPluginMemoryCapMB + 1 },
		func(c *Config) { c.Adblock.BlockMode = "drop" },
		func(c *Config) { c.Dataplane.LanCIDR = "192.168.5.0/33" },
		func(c *Config) { c.Auth.SetupComplete = true; c.Auth.PasswordHash = "" },
		func(c *Config) { c.PCDN.RatioThreshold = 0 },
		func(c *Config) { c.PCDN.WindowMinutes = 5000 },
		func(c *Config) {
			c.Devices = map[string]DeviceOverride{"aa:bb:cc:dd:ee:01": {Role: "bogus"}}
		},
		func(c *Config) {
			c.Devices = map[string]DeviceOverride{"aa:bb:cc:dd:ee:01": {Role: model.RoleSmart, Icon: "spaceship"}}
		},
		func(c *Config) { c.Dataplane.DefaultRole = "bogus" },
		func(c *Config) { c.IPv6 = []IPv6Rule{{ID: "x", Suffix: "::1", Ports: []int{80}, Proto: "sctp"}} },
	}
	for i, mutate := range cases {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestOpenCreatesDefaultsWithSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Get()
	if c.Auth.HAToken == "" || c.Auth.SessionSecret == "" {
		t.Fatal("secrets not generated")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("config permissions too open: %v", st.Mode())
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Get().Auth.HAToken != c.Auth.HAToken {
		t.Fatal("secret not stable across reopen")
	}

	// Downgrade resilience: unknown future device icon key resets to "" on Open().
	rawCfg, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawCfg, &doc); err != nil {
		t.Fatal(err)
	}
	doc["devices"] = map[string]any{
		"aa:bb:cc:dd:ee:02": map[string]any{"role": "adblock_only", "alias": "EV", "icon": "car"},
	}
	patched, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, patched, 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := Open(path)
	if err != nil {
		t.Fatalf("Open with unknown future icon failed: %v", err)
	}
	if got := s3.Get().Devices["aa:bb:cc:dd:ee:02"]; got.Alias != "EV" || got.Icon != "" {
		t.Fatalf("unknown future icon should reset to empty, got %+v", got)
	}
}

func TestOpenIgnoresLegacyProxyCoreFeedKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	legacy := `{
		"schema_version": 1,
		"listen": "0.0.0.0:9099",
		"core": {"driver": "legacy-core", "xz_path": "/Plugin/zteplus/core/legacy-core.xz", "api_secret": "x"},
		"proxy": {"mode": "hybrid", "tun_stack": "system", "fake_ip_cidr": "198.18.0.0/16", "daily": true},
		"feed": {"sources": [{"url": "https://example.invalid/sub"}]},
		"dataplane": {"lan_cidr": "192.168.5.0/24"},
		"devices": {"aa:bb:cc:dd:ee:01": {"role": "adblock_only", "route": "ZTEPLUS-R1", "route_slot": 1}}
	}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("legacy config rejected: %v", err)
	}
	c := s.Get()
	if err := c.Validate(); err != nil {
		t.Fatalf("loaded legacy config invalid: %v", err)
	}
	if c.PCDN.RatioThreshold != Default().PCDN.RatioThreshold || c.PCDN.WindowMinutes == 0 {
		t.Fatalf("pcdn defaults missing: %+v", c.PCDN)
	}
	if c.PCDN.Enabled {
		t.Fatal("pcdn alert must default to disabled")
	}
	if c.Notifications.CooldownMinutes == 0 || len(c.Notifications.Preferences) == 0 {
		t.Fatalf("notification defaults missing: %+v", c.Notifications)
	}
	if c.DNS.EffectiveRealDNSPort() != DefaultRealDNSPort || c.DNS.EffectiveFilteredDNSPort() != DefaultFilteredDNSPort {
		t.Fatalf("DNS ports not defaulted: %+v", c.DNS)
	}
	if c.Dataplane.EffectiveBindAddress() != "192.168.5.1" {
		t.Fatalf("bind address not defaulted: %q", c.Dataplane.EffectiveBindAddress())
	}
	if c.Update != (UpdateConfig{}) || c.Plugins.PublicKeyPath != "" || c.Auth.OnboardingDone || c.Auth.OnboardingDismissed {
		t.Fatalf("new optional fields should default empty/false: %+v %+v", c.Update, c.Auth)
	}
}

func TestValidateFileHasZeroSideEffects(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if _, err := ValidateFile(missing); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("ValidateFile created missing config file")
	}

	emptyObj := filepath.Join(dir, "empty.json")
	orig := []byte("{}")
	if err := os.WriteFile(emptyObj, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFile(emptyObj); err != nil {
		t.Fatalf("ValidateFile empty object: %v", err)
	}
	after, err := os.ReadFile(emptyObj)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(orig) {
		t.Fatalf("ValidateFile modified %s: got %q", emptyObj, after)
	}

	invalid := filepath.Join(dir, "bad.json")
	bad := []byte("{not-json")
	if err := os.WriteFile(invalid, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFile(invalid); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	afterBad, _ := os.ReadFile(invalid)
	if string(afterBad) != string(bad) {
		t.Fatal("ValidateFile modified invalid config file")
	}
}

func TestOpenNewOptionalFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Default()
	cfg.Update = UpdateConfig{ManifestURL: "https://example.com/manifest.json", PublicKeyPath: "/Plugin/zteplus/release.pub"}
	cfg.Plugins.PublicKeyPath = "/Plugin/zteplus/plugin.pub"
	cfg.Auth.OnboardingDone = true
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("new config fields rejected: %v", err)
	}
	got := store.Get()
	if got.Update.ManifestURL != cfg.Update.ManifestURL || got.Update.PublicKeyPath != cfg.Update.PublicKeyPath ||
		got.Plugins.PublicKeyPath != cfg.Plugins.PublicKeyPath || !got.Auth.OnboardingDone {
		t.Fatalf("new fields lost on reload: %+v %+v %+v", got.Update, got.Plugins, got.Auth)
	}
}

func TestUpdateIsAtomicAndValidated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Get()
	err = s.Update(func(c *Config) error {
		c.Adblock.BlockMode = "drop"
		return nil
	})
	if err == nil {
		t.Fatal("invalid update accepted")
	}
	if s.Get().Adblock.BlockMode != before.Adblock.BlockMode {
		t.Fatal("in-memory config mutated on failed update")
	}
	if err := s.Update(func(c *Config) error {
		c.Adblock.BlockMode = "refused"
		c.Devices["aa:bb:cc:dd:ee:01"] = DeviceOverride{Role: model.RoleAdblockOnly}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got := s2.Get()
	if got.Adblock.BlockMode != "refused" || got.Devices["aa:bb:cc:dd:ee:01"].Role != model.RoleAdblockOnly {
		t.Fatalf("persisted config wrong: %+v", got)
	}
}

func TestUpdateErrorPropagates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s, _ := Open(path)
	want := "nope"
	err := s.Update(func(c *Config) error { return &testErr{want} })
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err=%v", err)
	}
}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }

func TestCloneIsDeep(t *testing.T) {
	c := Default()
	c.Devices["aa:bb:cc:dd:ee:01"] = DeviceOverride{Role: model.RoleAdblockOnly}
	c.Adblock.Whitelist = []string{"allowed.example"}
	c.Adblock.Blacklist = []string{"blocked.example"}
	c.Auth.TrustedKeys = []string{"test"}
	c.WOL = []WOLDevice{{Name: "desktop"}}
	c.IPv6 = []IPv6Rule{{Name: "test", Ports: []int{443}}}
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	clone := c.Clone()
	clone.Devices["aa:bb:cc:dd:ee:01"] = DeviceOverride{Role: model.RoleDirectClean}
	clone.Dataplane.UUDPorts[0]++
	clone.Adblock.Lists[0] = ""
	clone.Adblock.Whitelist[0] = ""
	clone.Adblock.Blacklist[0] = ""
	clone.Auth.TrustedKeys[0] = ""
	clone.Notifications.Preferences["test"] = true
	clone.WOL[0].Name = ""
	clone.IPv6[0].Name = ""
	clone.IPv6[0].Ports[0]++
	after, err := json.Marshal(c)
	if err != nil || string(before) != string(after) {
		t.Fatal("editing clone changed original config")
	}
}

func TestRoleLabels(t *testing.T) {
	for _, r := range []model.Role{model.RoleSmart, model.RoleAdblockOnly, model.RoleDirectClean, model.RoleGlobal} {
		if r.Label() == "" {
			t.Fatalf("role %s has no label", r)
		}
		if !r.Valid() {
			t.Fatalf("role %s invalid", r)
		}
	}
	if model.Role("x").Valid() {
		t.Fatal("unknown role accepted")
	}
}

func TestAdblockRefreshConfigDefaultsValidateAndClone(t *testing.T) {
	c := Default()
	if !c.Adblock.AutoRefreshEnabled() {
		t.Fatal("adblock auto_refresh must default to enabled")
	}
	if c.Adblock.EffectiveRefreshHours() != DefaultAdblockRefreshHours {
		t.Fatalf("default refresh_hours=%d, want %d", c.Adblock.EffectiveRefreshHours(), DefaultAdblockRefreshHours)
	}

	for _, bad := range []int{-1, 169} {
		b := Default()
		b.Adblock.RefreshHours = bad
		if err := b.Validate(); err == nil {
			t.Fatalf("refresh_hours=%d accepted", bad)
		}
	}

	zero := Default()
	zero.Adblock.RefreshHours = 0
	if err := zero.Validate(); err != nil {
		t.Fatalf("refresh_hours=0 rejected: %v", err)
	}
	if zero.Adblock.EffectiveRefreshHours() != DefaultAdblockRefreshHours {
		t.Fatalf("zero refresh_hours effective=%d", zero.Adblock.EffectiveRefreshHours())
	}

	off := false
	c.Adblock.AutoRefresh = &off
	c.Adblock.RefreshHours = 12
	clone := c.Clone()
	*clone.Adblock.AutoRefresh = true
	if c.Adblock.AutoRefreshEnabled() {
		t.Fatal("cloning Adblock.AutoRefresh mutated original")
	}
}

func TestCustomWAN2RequiresRunnableDomestic(t *testing.T) {
	d := DefaultDNS()
	d.DualWANMode = "custom"
	if err := d.Validate(); err == nil {
		t.Fatal("empty custom list accepted")
	}
	for _, tc := range []struct {
		addr, role     string
		enabled, valid bool
	}{
		{"stock", "domestic", true, false}, {"", "domestic", true, false}, {"bad", "domestic", true, false},
		{"tls://dns.example:853", "overseas", true, false}, {"tls://dns.example:853", "domestic", false, false}, {"tls://dns.example:853", "domestic", true, true},
	} {
		d.WAN2Upstreams = []DNSUpstream{{ID: "test", Name: "test", Address: tc.addr, Role: tc.role, Enabled: tc.enabled}}
		if err := d.Validate(); (err == nil) != tc.valid || (len(d.EnabledWAN2Upstreams()) > 0) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
