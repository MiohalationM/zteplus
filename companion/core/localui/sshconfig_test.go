package localui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildSSHCommand(t *testing.T) {
	cmd := BuildSSHCommand("192.168.5.1", "Z500_w9bZ", `/Users/demo/Documents/ZTEPlus/keys/zteplus_ed25519`)
	want := `ssh -i "/Users/demo/Documents/ZTEPlus/keys/zteplus_ed25519" -o IdentitiesOnly=yes Z500_w9bZ@192.168.5.1`
	if cmd != want {
		t.Fatalf("BuildSSHCommand = %q, want %q", cmd, want)
	}
	if got := BuildSSHCommand("", "", ""); got != "ssh Z500_w9bZ@192.168.5.1" {
		t.Fatalf("BuildSSHCommand default = %q", got)
	}
}

func TestWriteSSHConfigEntryIdempotentPreservesExisting(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".ssh", "config")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "Host github.com\n    User git\n    IdentityFile ~/.ssh/id_github\n"
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	gotPath, err := WriteSSHConfigEntry(cfgPath, "zteplus-router", "192.168.5.1", "Z500_w9bZ", `/tmp/my keys/zteplus_ed25519`)
	if err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	if gotPath != cfgPath {
		t.Fatalf("gotPath = %q, want %q", gotPath, cfgPath)
	}
	raw1, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1 := string(raw1)
	if !strings.Contains(s1, "Host github.com") || !strings.Contains(s1, "Host zteplus-router") || !strings.Contains(s1, `IdentityFile "/tmp/my keys/zteplus_ed25519"`) {
		t.Fatalf("unexpected first ssh config:\n%s", s1)
	}

	// Update host and verify idempotent replacement without duplicating the block.
	if _, err := WriteSSHConfigEntry(cfgPath, "zteplus-router", "192.168.10.1", "root", `/tmp/zteplus_ed25519`); err != nil {
		t.Fatalf("second write failed: %v", err)
	}
	raw2, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2 := string(raw2)
	if strings.Count(s2, "Host zteplus-router") != 1 {
		t.Fatalf("managed block duplicated:\n%s", s2)
	}
	if !strings.Contains(s2, "HostName 192.168.10.1") || !strings.Contains(s2, "User root") || !strings.Contains(s2, "Host github.com") {
		t.Fatalf("unexpected updated ssh config:\n%s", s2)
	}

	// Reject bad alias or injection.
	if _, err := WriteSSHConfigEntry(cfgPath, "bad alias\nHost *", "192.168.5.1", "root", "/tmp/k"); err == nil {
		t.Fatalf("expected invalid alias to fail")
	}
}
