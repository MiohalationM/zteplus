package localui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus-companion/core/workflow"
)

func TestProfileVaultRoundTripAndNoPlaintextOnDisk(t *testing.T) {
	dir := t.TempDir()
	const secretPW = "StockAdmin#2026!"
	p := savedProfile{
		Host:             "192.168.5.1",
		WorkDir:          dir,
		SSHKeyPath:       filepath.Join(dir, "keys", "zteplus_ed25519"),
		RememberPassword: true,
		AutoBackup:       true,
	}
	if err := saveProfileToDisk(dir, p, secretPW); err != nil {
		t.Fatalf("saveProfileToDisk: %v", err)
	}
	raw, err := os.ReadFile(profileFilePath(dir))
	if err != nil {
		t.Fatalf("read profile.json: %v", err)
	}
	if strings.Contains(string(raw), secretPW) {
		t.Fatalf("plaintext password leaked into profile.json: %s", string(raw))
	}

	loaded, pw := loadSavedProfile(dir)
	if pw != secretPW {
		t.Fatalf("loaded password = %q, want %q", pw, secretPW)
	}
	if loaded.Host != "192.168.5.1" || !loaded.RememberPassword || !loaded.AutoBackup {
		t.Fatalf("loaded profile mismatch: %+v", loaded)
	}

	// Clearing remember_password removes the sealed password from disk.
	loaded.RememberPassword = false
	if err := saveProfileToDisk(dir, loaded, ""); err != nil {
		t.Fatalf("clear password: %v", err)
	}
	loaded2, pw2 := loadSavedProfile(dir)
	if pw2 != "" || loaded2.ProtectedPassword != "" {
		t.Fatalf("password was not cleared: pw=%q sealed=%q", pw2, loaded2.ProtectedPassword)
	}
}

func TestFindExistingVerifiedBackup(t *testing.T) {
	wd := t.TempDir()
	if _, _, ok := findExistingVerifiedBackup(wd, "192.168.5.1"); ok {
		t.Fatal("found backup in empty dir")
	}
	bdir := filepath.Join(wd, "backups", "20261216-010203-stock")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(bdir, "config.bin")
	if err := os.WriteFile(cfgPath, []byte("verified-backup-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, sz, err := workflow.FileDigest(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := workflow.WriteManifest(bdir, workflow.Manifest{
		Host:      "192.168.5.1",
		ProfileID: "be5100",
		Files:     []workflow.ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
	}); err != nil {
		t.Fatal(err)
	}
	gotDir, _, ok := findExistingVerifiedBackup(wd, "192.168.5.1")
	if !ok || gotDir != bdir {
		t.Fatalf("findExistingVerifiedBackup = (%q, %v), want (%q, true)", gotDir, ok, bdir)
	}
	if _, _, ok := findExistingVerifiedBackup(wd, "192.168.5.2"); ok {
		t.Fatal("matched backup belonging to another host")
	}
}

func TestLegacyProfileMigrationAndNoticeFile(t *testing.T) {
	legacyDir := t.TempDir()
	newProfileDir := t.TempDir()
	dataDir := t.TempDir()

	// Seed a legacy profile in ~/.zteplus-companion style directory.
	const pw = "LegacyRouter#99"
	if err := saveProfileToDisk(legacyDir, savedProfile{
		Host:             "192.168.5.1",
		RememberPassword: true,
		AutoBackup:       true,
	}, pw); err != nil {
		t.Fatalf("seed legacy profile: %v", err)
	}

	srv := newTestServer(t)
	srv.enableProfileStoreWithLegacy(newProfileDir, legacyDir)

	if srv.config().WebPassword != pw {
		t.Fatalf("migrated password = %q, want %q", srv.config().WebPassword, pw)
	}
	if _, err := os.Stat(profileFilePath(newProfileDir)); err != nil {
		t.Fatalf("new profile.json was not written on migration: %v", err)
	}
	if _, err := os.Stat(profileFilePath(legacyDir)); err != nil {
		t.Fatalf("legacy profile.json was unexpectedly removed: %v", err)
	}

	// Ensure data dir notice is written once and never overwrites user edits.
	EnsureDataDirNotice(dataDir)
	noticePath := filepath.Join(dataDir, dataDirNoticeName)
	raw, err := os.ReadFile(noticePath)
	if err != nil {
		t.Fatalf("notice missing: %v", err)
	}
	if !strings.Contains(string(raw), "请勿随意删除") {
		t.Fatalf("unexpected notice content: %q", string(raw))
	}
	if err := os.WriteFile(noticePath, []byte("custom-user-note"), 0o600); err != nil {
		t.Fatal(err)
	}
	EnsureDataDirNotice(dataDir)
	raw2, _ := os.ReadFile(noticePath)
	if string(raw2) != "custom-user-note" {
		t.Fatalf("EnsureDataDirNotice overwrote user file: %q", string(raw2))
	}
}

func TestDefaultPathsSplitWorkAndProfile(t *testing.T) {
	wd := DefaultWorkDir("")
	pd := DefaultProfileDir()
	if wd == "" || pd == "" {
		t.Fatalf("empty default dirs: work=%q profile=%q", wd, pd)
	}
	if strings.EqualFold(filepath.Clean(wd), filepath.Clean(pd)) {
		t.Fatalf("workDir and profileDir should be separated: both %q", wd)
	}
	if filepath.Base(wd) != "ZTEPlus" {
		t.Fatalf("default workDir base = %q, want ZTEPlus (full=%q)", filepath.Base(wd), wd)
	}
	if filepath.Base(pd) != "ZTEPlus-Tool" {
		t.Fatalf("default profileDir base = %q, want ZTEPlus-Tool (full=%q)", filepath.Base(pd), pd)
	}
}

func TestProfilePersistsSSHHostKeyPerRouter(t *testing.T) {
	dir := t.TempDir()
	p := savedProfile{
		Host:             "192.168.5.1",
		RememberPassword: false,
	}
	p.setHostKey("192.168.5.1", "SHA256:router-a-fingerprint")
	p.setHostKey("192.168.10.1", "SHA256:router-b-fingerprint")
	if err := saveProfileToDisk(dir, p, ""); err != nil {
		t.Fatalf("saveProfileToDisk: %v", err)
	}
	loaded, _ := loadSavedProfile(dir)
	if got := loaded.hostKeyFor("192.168.5.1"); got != "SHA256:router-a-fingerprint" {
		t.Fatalf("router A host key = %q", got)
	}
	if got := loaded.hostKeyFor("192.168.10.1"); got != "SHA256:router-b-fingerprint" {
		t.Fatalf("router B host key = %q", got)
	}
	if got := loaded.hostKeyFor("192.168.99.1"); got != "" {
		t.Fatalf("unknown router host key = %q, want empty", got)
	}
	creds := LoadSavedCredentials(dir)
	if creds.SSHHostKey != "SHA256:router-a-fingerprint" {
		t.Fatalf("LoadSavedCredentials.SSHHostKey = %q", creds.SSHHostKey)
	}
	loaded.clearHostKey("192.168.5.1")
	if loaded.hostKeyFor("192.168.5.1") != "" || loaded.hostKeyFor("192.168.10.1") != "SHA256:router-b-fingerprint" {
		t.Fatalf("clearHostKey affected wrong host: %+v", loaded)
	}
}
