package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAIConfigDefaultsAndLazySecret(t *testing.T) {
	cfg := Default()
	if cfg.AI.Enabled {
		t.Fatal("default AI.Enabled should be false")
	}
	if cfg.AI.Token != "" {
		t.Fatalf("default AI.Token should be empty, got %q", cfg.AI.Token)
	}
	if !cfg.AI.AllowWriteEnabled() {
		t.Fatal("default AllowWriteEnabled() should be true when pointer is nil")
	}

	// EnsureSecrets stays completely inert for AI when disabled.
	cfg.Core.APISecret = "existing-api-secret"
	cfg.Auth.HAToken = "existing-ha-token"
	cfg.Auth.SessionSecret = "existing-session-secret"
	cfg.Auth.SessionEpoch = 1
	changed, err := cfg.EnsureSecrets()
	if err != nil {
		t.Fatalf("EnsureSecrets: %v", err)
	}
	if changed {
		t.Fatal("EnsureSecrets changed config when AI is disabled")
	}
	if cfg.AI.Token != "" {
		t.Fatalf("EnsureSecrets minted AI token while disabled: %q", cfg.AI.Token)
	}

	// Enabling AI with empty token lazily mints a 32-byte RawURLEncoding token (43 chars).
	cfg.AI.Enabled = true
	changed, err = cfg.EnsureSecrets()
	if err != nil {
		t.Fatalf("EnsureSecrets(enabled): %v", err)
	}
	if !changed {
		t.Fatal("EnsureSecrets should report changed when minting AI token")
	}
	if len(cfg.AI.Token) != 43 {
		t.Fatalf("minted AI token len=%d want 43 (%q)", len(cfg.AI.Token), cfg.AI.Token)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate after EnsureSecrets: %v", err)
	}

	// Second call is idempotent and preserves existing token.
	prevTok := cfg.AI.Token
	changed, err = cfg.EnsureSecrets()
	if err != nil {
		t.Fatalf("second EnsureSecrets: %v", err)
	}
	if changed || cfg.AI.Token != prevTok {
		t.Fatalf("second EnsureSecrets mutated token: changed=%v tok=%q", changed, cfg.AI.Token)
	}
}

func TestAIConfigValidation(t *testing.T) {
	base := Default()
	if _, err := base.EnsureSecrets(); err != nil {
		t.Fatal(err)
	}

	// Enabled without token is rejected.
	c := base.Clone()
	c.AI.Enabled = true
	c.AI.Token = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error when AI enabled with empty token")
	}

	// Enabled with whitespace-only token is rejected.
	c = base.Clone()
	c.AI.Enabled = true
	c.AI.Token = "                    "
	if err := c.Validate(); err == nil {
		t.Fatal("expected error when AI enabled with whitespace token")
	}

	// Short token rejected even when disabled.
	c = base.Clone()
	c.AI.Enabled = false
	c.AI.Token = "too-short-15chr"
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for token shorter than 16 bytes")
	}

	// Overlong token rejected.
	c = base.Clone()
	c.AI.Enabled = true
	c.AI.Token = strings.Repeat("a", 129)
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for token longer than 128 bytes")
	}

	// Whitespace / control chars rejected.
	for _, bad := range []string{
		"abcdefghijklmnop qrst",
		"abcdefghijklmnop\nqrst",
		"abcdefghijklmnop\tqrst",
		"abcdefghijklmnop\x00qrst",
	} {
		c = base.Clone()
		c.AI.Enabled = true
		c.AI.Token = bad
		if err := c.Validate(); err == nil {
			t.Fatalf("expected error for bad token %q", bad)
		}
	}

	// Disabling keeps a valid token intact.
	c = base.Clone()
	c.AI.Enabled = false
	c.AI.Token = strings.Repeat("a", 32)
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled with valid token rejected: %v", err)
	}

	// DisabledTools validation & Clone deep copy.
	c = base.Clone()
	c.AI.DisabledTools = []string{"net_capture", "config_push"}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid disabled_tools rejected: %v", err)
	}
	cloned := c.Clone()
	cloned.AI.DisabledTools[0] = "mutated"
	if c.AI.DisabledTools[0] != "net_capture" {
		t.Fatalf("Clone() did not deep-copy AI.DisabledTools")
	}
	c.AI.DisabledTools = []string{"bad tool"}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for disabled_tools entry with whitespace")
	}
	c.AI.DisabledTools = []string{""}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for empty disabled_tools entry")
	}
}

func TestAIConfigCloneAndAllowWrite(t *testing.T) {
	f := false
	cfg := Default()
	cfg.AI.AllowWrite = &f
	if cfg.AI.AllowWriteEnabled() {
		t.Fatal("AllowWriteEnabled() should be false when *AllowWrite == false")
	}

	cloned := cfg.Clone()
	if cloned.AI.AllowWrite == nil || cloned.AI.AllowWrite == cfg.AI.AllowWrite {
		t.Fatal("Clone() did not deep-copy AI.AllowWrite pointer")
	}
	*cloned.AI.AllowWrite = true
	if cfg.AI.AllowWriteEnabled() {
		t.Fatal("mutating cloned AI.AllowWrite affected original")
	}
}

func TestAIConfigStoreOpenAndUpdateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// Fresh install omits zero AI block ("omitzero") and never mints an AI token.
	if _, exists := doc["ai"]; exists {
		t.Fatalf("expected fresh config to omit zero ai block, got: %s", raw)
	}

	// Enabling via Store.Update lazily mints token and persists allow_write.
	readOnly := false
	if err := store.Update(func(c *Config) error {
		c.AI.Enabled = true
		c.AI.AllowWrite = &readOnly
		return nil
	}); err != nil {
		t.Fatalf("Update(enable): %v", err)
	}
	got := store.Get()
	if !got.AI.Enabled || len(got.AI.Token) != 43 || got.AI.AllowWriteEnabled() {
		t.Fatalf("unexpected AI config after enable: %+v", got.AI)
	}

	// Re-opening preserves AI config verbatim.
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got2 := reopened.Get()
	if got2.AI.Enabled != got.AI.Enabled || got2.AI.Token != got.AI.Token || got2.AI.AllowWriteEnabled() != got.AI.AllowWriteEnabled() {
		t.Fatalf("reopened AI config mismatch: %+v vs %+v", got2.AI, got.AI)
	}
}
