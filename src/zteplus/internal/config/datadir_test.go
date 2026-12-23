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
