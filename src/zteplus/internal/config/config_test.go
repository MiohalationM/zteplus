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
	if c.Proxy.Mode != model.ModeHybrid {
		t.Fatal("default mode must be hybrid")
	}
	if c.Proxy.TunStack != "system" {
		t.Fatal("default tun stack must be system")
	}
	if c.Core.Driver != "meow-rs" {
		t.Fatal("default core must be meow-rs")
	}
	if c.Plugins.FlashFloorBytes != DefaultFlashFloorBytes {
		t.Fatal("flash floor must be 2.5 MiB")
	}
	if c.PCDN.Enabled {
		t.Fatal("PCDN alarm must ship opt-in")
	}
}

func TestPluginBudgetUpgrade(t *testing.T) {
	if Default().Plugins.MemoryCapMB != 32 {
		t.Fatal("unexpected new install budget")
	}
	for old, want := range map[int]int{0: 32, 16: 16, 64: 64, 128: 128, 300: MaxPluginMemoryCapMB} {
		cfg := Default()
		cfg.Plugins.MemoryCapMB = old
		cfg.Proxy.Selected = "Tokyo"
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
		if loaded.Plugins.MemoryCapMB != want || loaded.Proxy.Selected != cfg.Proxy.Selected {
			t.Fatalf("upgrade from %d MiB changed selection or returned wrong budget", old)
		}
	}
}

func TestValidateRejectsRedlineViolations(t *testing.T) {
	cases := []func(*Config){
		func(c *Config) { c.Proxy.TunStack = "gvisor" },
		func(c *Config) { c.Core.Driver = "sing-box" },
		func(c *Config) { c.Proxy.Mode = "transparent" },
		func(c *Config) { c.Plugins.FlashFloorBytes = 1024 },
		func(c *Config) { c.Plugins.MemoryCapMB = MaxPluginMemoryCapMB + 1 },
		func(c *Config) { c.Adblock.BlockMode = "drop" },
		func(c *Config) { c.Proxy.FakeIPCIDR = "not-a-cidr" },
		func(c *Config) { c.Dataplane.LanCIDR = "192.168.5.0/33" },
		func(c *Config) { c.Proxy.MixedPort = 70000 },
		func(c *Config) { c.Auth.SetupComplete = true; c.Auth.PasswordHash = "" },
		func(c *Config) { c.PCDN.RatioThreshold = 0 },
		func(c *Config) { c.PCDN.WindowMinutes = 5000 },
		func(c *Config) {
			c.Devices = map[string]DeviceOverride{"aa:bb:cc:dd:ee:01": {Role: "bogus"}}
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
	if c.Core.APISecret == "" || c.Auth.HAToken == "" {
		t.Fatal("secrets not generated")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("config permissions too open: %v", st.Mode())
	}
	// Reopen preserves secrets.
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Get().Core.APISecret != c.Core.APISecret {
		t.Fatal("secret not stable across reopen")
	}
	if !s2.Get().Proxy.Daily {
		t.Fatal("fresh install lost daily routing")
	}
}

func TestOpenMinimalJSONFillsDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	// A setup helper such as zteplus_setup.py may write a minimal document that
	// omits pcdn/notifications entirely.
	minimal := `{"schema_version":1,"listen":"0.0.0.0:9099","core":{"driver":"meow-rs","xz_path":"/Plugin/zteplus/core/meow-rs.xz","api_secret":"x"},"proxy":{"mode":"hybrid","tun_stack":"system","fake_ip_cidr":"198.18.0.0/16"},"dataplane":{"lan_cidr":"192.168.5.0/24"}}`
	if err := os.WriteFile(path, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("minimal config rejected: %v", err)
	}
	c := s.Get()
	if err := c.Validate(); err != nil {
		t.Fatalf("loaded config invalid: %v", err)
	}
	if c.Proxy.Daily {
		t.Fatal("upgrade changed legacy routing")
	}
	if c.Core.ChinaIPRulesPath != DefaultChinaIPRulesPath {
		t.Fatalf("missing China IP rules path not defaulted: %q", c.Core.ChinaIPRulesPath)
	}
	if c.PCDN.RatioThreshold != Default().PCDN.RatioThreshold || c.PCDN.WindowMinutes == 0 {
		t.Fatalf("pcdn defaults missing: %+v", c.PCDN)
	}
	// The shipped default is opt-in: normal iCloud / NAS uploads must never
	// raise a false PCDN alarm.
	if c.PCDN.Enabled {
		t.Fatal("pcdn alert must default to disabled")
	}
	if c.Notifications.CooldownMinutes == 0 || len(c.Notifications.Preferences) == 0 {
		t.Fatalf("notification defaults missing: %+v", c.Notifications)
	}
	if c.Proxy.MixedPort == 0 || c.Proxy.FakeDNSPort == 0 {
		t.Fatalf("proxy ports not defaulted: %+v", c.Proxy)
	}
	if c.Update != (UpdateConfig{}) || c.Plugins.PublicKeyPath != "" || c.Auth.OnboardingDone || c.Auth.OnboardingDismissed {
		t.Fatalf("new optional fields should default empty/false: %+v %+v", c.Update, c.Auth)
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
		c.Proxy.Mode = "bogus"
		return nil
	})
	if err == nil {
		t.Fatal("invalid update accepted")
	}
	if s.Get().Proxy.Mode != before.Proxy.Mode {
		t.Fatal("in-memory config mutated on failed update")
	}
	if err := s.Update(func(c *Config) error {
		c.Proxy.Mode = model.ModeExplicit
		c.Devices["aa:bb:cc:dd:ee:01"] = DeviceOverride{Role: model.RoleGlobal}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got := s2.Get()
	if got.Proxy.Mode != model.ModeExplicit || got.Devices["aa:bb:cc:dd:ee:01"].Role != model.RoleGlobal {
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
	c.Devices["aa:bb:cc:dd:ee:01"] = DeviceOverride{Role: model.RoleGlobal}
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
	clone.Devices["aa:bb:cc:dd:ee:01"] = DeviceOverride{Role: model.RoleSmart}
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

func TestCustomRuleSetsValidationAndClone(t *testing.T) {
	c := Default()
	c.Proxy.Chains[0] = Chain{Label: "住宅链", Exit: "[S1] exit"}
	c.Core.CustomRuleSets = []CustomRuleSet{
		{ID: "ai", Name: "AI 服务", Behavior: "domain", PresetID: "ai", URL: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs", Action: "region:US", Enabled: true},
		{ID: "tiktok", Name: "TikTok", Behavior: "domain", Action: "ZTEPLUS-R1", Enabled: true},
		{ID: "corp", Name: "公司网段", Behavior: "ipcidr", Action: "direct", Enabled: true},
		{ID: "node", Name: "单节点", Behavior: "domain", Action: "[S1] hk-01", Enabled: false},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid custom rulesets rejected: %v", err)
	}
	gfwAuto := false
	c.Core.GFWAutoUpdate = &gfwAuto
	clone := c.Clone()
	*clone.Core.GFWAutoUpdate = true
	clone.Core.CustomRuleSets[0].Name = "mutated"
	if c.Core.GFWAutoUpdateEnabled() {
		t.Fatal("cloning GFWAutoUpdate mutated original")
	}
	if c.Core.CustomRuleSets[0].Name != "AI 服务" {
		t.Fatal("cloning CustomRuleSets mutated original")
	}

	// Reject deleting chain still referenced by custom ruleset.
	badChain := c.Clone()
	badChain.Proxy.Chains[0] = Chain{}
	if err := badChain.Validate(); err == nil {
		t.Fatal("dangling chain reference in CustomRuleSets accepted")
	}
	// Reject reserved IDs.
	badID := Default()
	badID.Core.CustomRuleSets = []CustomRuleSet{{ID: "gfw", Name: "GFW", Behavior: "domain", Action: "proxy", Enabled: true}}
	if err := badID.Validate(); err == nil {
		t.Fatal("reserved ID accepted")
	}
	// Reject > MaxCustomRuleSets custom rulesets.
	tooMany := Default()
	for i := 0; i <= MaxCustomRuleSets; i++ {
		tooMany.Core.CustomRuleSets = append(tooMany.Core.CustomRuleSets, CustomRuleSet{
			ID: "rs-" + string(rune('a'+i)), Name: "RS", Behavior: "domain", Action: "proxy", Enabled: true,
		})
	}
	if err := tooMany.Validate(); err == nil {
		t.Fatalf("more than %d custom rulesets accepted", MaxCustomRuleSets)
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

	// Reject out-of-range refresh_hours.
	for _, bad := range []int{-1, 169} {
		b := Default()
		b.Adblock.RefreshHours = bad
		if err := b.Validate(); err == nil {
			t.Fatalf("refresh_hours=%d accepted", bad)
		}
	}

	// Zero means fallback to default (legacy config compat).
	zero := Default()
	zero.Adblock.RefreshHours = 0
	if err := zero.Validate(); err != nil {
		t.Fatalf("refresh_hours=0 rejected: %v", err)
	}
	if zero.Adblock.EffectiveRefreshHours() != DefaultAdblockRefreshHours {
		t.Fatalf("zero refresh_hours effective=%d", zero.Adblock.EffectiveRefreshHours())
	}

	// Clone isolates *bool AutoRefresh.
	off := false
	c.Adblock.AutoRefresh = &off
	c.Adblock.RefreshHours = 12
	clone := c.Clone()
	*clone.Adblock.AutoRefresh = true
	if c.Adblock.AutoRefreshEnabled() {
		t.Fatal("cloning Adblock.AutoRefresh mutated original")
	}
}

func TestLastActiveModeValidationAndPreferredMode(t *testing.T) {
	c := Default()
	if got := c.Proxy.PreferredMode(); got != model.ModeHybrid {
		t.Fatalf("empty LastActiveMode PreferredMode=%q, want hybrid", got)
	}
	for _, valid := range []model.Mode{"", model.ModeHybrid, model.ModeExplicit, model.ModeTunOnly} {
		cfg := Default()
		cfg.Proxy.LastActiveMode = valid
		if err := cfg.Validate(); err != nil {
			t.Fatalf("valid LastActiveMode %q rejected: %v", valid, err)
		}
		want := valid
		if want == "" {
			want = model.ModeHybrid
		}
		if got := cfg.Proxy.PreferredMode(); got != want {
			t.Fatalf("LastActiveMode=%q PreferredMode=%q, want %q", valid, got, want)
		}
	}
	for _, bad := range []model.Mode{model.ModeBypass, "bogus"} {
		cfg := Default()
		cfg.Proxy.LastActiveMode = bad
		if err := cfg.Validate(); err == nil {
			t.Fatalf("invalid LastActiveMode %q accepted", bad)
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(c *Config) error {
		c.Proxy.Mode = model.ModeBypass
		c.Proxy.LastActiveMode = model.ModeTunOnly
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Get().Proxy; got.Mode != model.ModeBypass || got.LastActiveMode != model.ModeTunOnly || got.PreferredMode() != model.ModeTunOnly {
		t.Fatalf("persisted proxy mode state wrong: %+v", got)
	}
}

func TestCoreMemoryLimitValidation(t *testing.T) {
	for _, okMB := range []int{0, 128, 256, 1024} {
		c := Default()
		c.Core.MemoryLimitMB = okMB
		if err := c.Validate(); err != nil {
			t.Fatalf("MemoryLimitMB=%d should be valid: %v", okMB, err)
		}
	}
	for _, badMB := range []int{-1, 1025} {
		c := Default()
		c.Core.MemoryLimitMB = badMB
		if err := c.Validate(); err == nil {
			t.Fatalf("MemoryLimitMB=%d should be rejected", badMB)
		}
	}
}
