package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultWithDataDir(t *testing.T) {
	t.Setenv(EnvDataDir, "")

	const root = "/tmp/custom-root"
	cfg := DefaultWithDataDir(root)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultWithDataDir invalid: %v", err)
	}
	if got := cfg.EffectiveDataDir(); got != filepath.Clean(root) {
		t.Fatalf("EffectiveDataDir = %q, want %q", got, filepath.Clean(root))
	}
	checks := map[string]string{
		"config":        ConfigPathForDataDir(root),
		"config_dir":    cfg.ConfigDir(),
		"bin":           cfg.BinDir(),
		"rules":         cfg.RulesDir(),
		"rule_list":     cfg.Adblock.Lists[0],
		"plugins":       cfg.Plugins.Dir,
		"plugin_config": cfg.Plugins.ConfigDir,
		"snapshots":     cfg.SnapshotsDir(),
	}
	wantPrefixes := map[string]string{
		"config":        filepath.Join(root, "config", "config.json"),
		"config_dir":    filepath.Join(root, "config"),
		"bin":           filepath.Join(root, "bin"),
		"rules":         filepath.Join(root, "rules"),
		"rule_list":     filepath.Join(root, "rules", "ads.txt"),
		"plugins":       filepath.Join(root, "plugins"),
		"plugin_config": filepath.Join(root, "plugin-config"),
		"snapshots":     filepath.Join(root, "config", "snapshots"),
	}
	for name, got := range checks {
		want := wantPrefixes[name]
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		if strings.Contains(got, "/Plugin") {
			t.Errorf("%s leaked /Plugin: %q", name, got)
		}
	}
}

func TestEnvDataDirAndOpenWithDataDir(t *testing.T) {
	root := filepath.Join(t.TempDir(), "custom-root")
	t.Setenv(EnvDataDir, root)

	if got := DefaultConfigPath(); got != filepath.Join(root, "config", "config.json") {
		t.Fatalf("DefaultConfigPath with %s = %q", EnvDataDir, got)
	}
	store, err := OpenWithDataDir("", "")
	if err != nil {
		t.Fatalf("OpenWithDataDir: %v", err)
	}
	if store.Path() != filepath.Join(root, "config", "config.json") {
		t.Fatalf("store.Path = %q, want under %q", store.Path(), root)
	}
	if _, err := os.Stat(store.Path()); err != nil {
		t.Fatalf("config file not created at %s: %v", store.Path(), err)
	}
	cfg := store.Get()
	for _, p := range []string{cfg.DataDir, cfg.Plugins.Dir, cfg.Plugins.ConfigDir, cfg.Adblock.Lists[0], cfg.BinDir(), cfg.SnapshotsDir()} {
		if !strings.HasPrefix(p, root) {
			t.Fatalf("derived path %q escaped root %q", p, root)
		}
		if strings.Contains(p, "/Plugin") {
			t.Fatalf("derived path %q leaked /Plugin", p)
		}
	}
}

func TestExplicitPlatformPathsBeforeFirstWrite(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv(EnvDataDir, "")
	raw := `{"data_dir":"/data/zteplus","dataplane":{"br_iface":"br-lan","bind_address":"192.0.2.1","lan_cidr":"192.0.2.0/24"}}`
	for _, directory := range []string{"relative", root, DefaultDataDir} {
		if err := os.WriteFile("config.json", []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		options := FileOptions{ExplicitPlatform: true, DataDir: directory}
		if _, err := options.ValidateFile("config.json"); err == nil {
			t.Errorf("check accepted inconsistent data directory %q", directory)
		}
		if _, err := options.Open("config.json"); err == nil {
			t.Errorf("open accepted inconsistent data directory %q", directory)
		}
		if data, err := os.ReadFile("config.json"); err != nil || string(data) != raw {
			t.Errorf("initial write before validating %q", directory)
		}
	}
	options := FileOptions{ExplicitPlatform: true, DataDir: "/data/zteplus"}
	store, err := options.Open("config.json")
	if err != nil {
		t.Fatal(err)
	}
	if store.Path() != filepath.Join(root, "config.json") {
		t.Fatalf("config path not resolved before first write: %q", store.Path())
	}
}

func TestExplicitPlatformFileOptions(t *testing.T) {
	t.Setenv(EnvDataDir, "")
	root := t.TempDir()
	path := filepath.Join(root, "config.json")
	raw := `{"dataplane":{"br_iface":"br-lan","bind_address":"192.0.2.1","lan_cidr":"192.0.2.0/24"},"adblock":{"enabled":true}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	options := FileOptions{ExplicitPlatform: true}
	if _, err := options.ValidateFile(path); err == nil {
		t.Error("explicit platform mode silently inherited /Plugin")
	}
	t.Setenv(EnvDataDir, root)
	checked, err := options.ValidateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != raw {
		t.Fatal("validation modified the config")
	}
	store, err := options.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []Config{checked, store.Get()} {
		if !cfg.Adblock.Enabled || cfg.Listen != "127.0.0.1:9099" || cfg.Plugins.Dir != filepath.Join(root, "plugins") {
			t.Errorf("unexpected defaults: adblock=%v listen=%q plugins=%q", cfg.Adblock.Enabled, cfg.Listen, cfg.Plugins.Dir)
		}
		if cfg.Update.OnlineEnabledOrDefault() || cfg.Update.AutoCheckOrDefault() {
			t.Errorf("explicit platform mode enabled online updates by default: online=%v auto=%v", cfg.Update.OnlineEnabledOrDefault(), cfg.Update.AutoCheckOrDefault())
		}
	}
	for _, bridge := range []string{"", "lo", "br+", "br lan", "br-lan/other"} {
		if err := store.UpdateHotRestore(func(cfg *Config) error {
			cfg.Dataplane.BrIface = bridge
			return nil
		}); err == nil {
			t.Errorf("restored invalid bridge %q", bridge)
		}
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateFile(); err == nil {
		t.Error("store revalidation accepted missing explicit LAN settings")
	}
}

func TestDefaultBE5100BaselineUnchanged(t *testing.T) {
	t.Setenv(EnvDataDir, "")
	if DefaultDataDir != "/Plugin/zteplus" {
		t.Fatalf("DefaultDataDir = %q, want /Plugin/zteplus", DefaultDataDir)
	}
	cfg := Default()
	if cfg.DataDir != "/Plugin/zteplus" {
		t.Fatalf("cfg.DataDir = %q, want /Plugin/zteplus", cfg.DataDir)
	}
	if cfg.Plugins.Dir != "/Plugin/zteplus/plugins" {
		t.Fatalf("cfg.Plugins.Dir = %q, want /Plugin/zteplus/plugins", cfg.Plugins.Dir)
	}
	if cfg.Plugins.ConfigDir != "/Plugin/zteplus/plugin-config" {
		t.Fatalf("cfg.Plugins.ConfigDir = %q, want /Plugin/zteplus/plugin-config", cfg.Plugins.ConfigDir)
	}
	if len(cfg.Adblock.Lists) != 1 || cfg.Adblock.Lists[0] != "/Plugin/zteplus/rules/ads.txt" {
		t.Fatalf("cfg.Adblock.Lists = %v, want [/Plugin/zteplus/rules/ads.txt]", cfg.Adblock.Lists)
	}
}
