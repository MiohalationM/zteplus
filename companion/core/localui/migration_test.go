package localui

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func buildSyntheticConfigBin(t *testing.T, withZTEPlus bool) []byte {
	t.Helper()
	prof, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	pluginRows := `<Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="PluginName" val="uu"/></Row></Tbl>`
	if withZTEPlus {
		pluginRows = `<Tbl name="PluginInfo" RowCount="2"><Row No="0"><DM name="PluginName" val="uu"/></Row><Row No="1"><DM name="PluginName" val="zteplus"/></Row></Tbl>`
	}
	xml := `<?xml version="1.0"?><DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>` + pluginRows + `</DB>`
	blob, err := ztecfg.Encode([]byte(xml), prof.Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode synthetic config.bin: %v", err)
	}
	return blob
}

func TestMigrationExportAndImportRoundTripAndDedup(t *testing.T) {
	srcDir := t.TempDir()
	cleanBlob := buildSyntheticConfigBin(t, false)
	dirtyBlob := buildSyntheticConfigBin(t, true)

	cleanTrue := true
	cleanFalse := false
	seedBackupDir(t, srcDir, "20260417-100000-stock", cleanBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		CleanStock:    &cleanTrue,
	}, true)
	seedBackupDir(t, srcDir, "20260417-110000-snapshot", dirtyBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 4, 17, 11, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		CleanStock:    &cleanFalse,
	}, true)

	kp, err := sshclient.GenerateEd25519Keypair("test-migration")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(filepath.Join(srcDir, "keys", "zteplus_ed25519"), kp.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "keys", "zteplus_ed25519.pub"), []byte(kp.PublicKeyLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Default export includes only clean stock backups + keys (excludes snapshot).
	zipBytes, manifest, err := ExportMigrationBundle(srcDir, "1.0.0", false)
	if err != nil {
		t.Fatalf("ExportMigrationBundle: %v", err)
	}
	if len(manifest.BackupDirs) != 1 || manifest.BackupDirs[0] != "20260417-100000-stock" {
		t.Fatalf("manifest.BackupDirs = %v, want only clean stock", manifest.BackupDirs)
	}
	if len(manifest.KeyFiles) != 2 {
		t.Fatalf("manifest.KeyFiles = %v, want private+pub", manifest.KeyFiles)
	}

	// Import into fresh workDir.
	dstDir := t.TempDir()
	imp1, err := ImportMigrationBundle(dstDir, zipBytes)
	if err != nil {
		t.Fatalf("ImportMigrationBundle first: %v", err)
	}
	if len(imp1.ImportedBackups) != 1 || len(imp1.ImportedKeys) != 2 {
		t.Fatalf("unexpected first import result: %+v", imp1)
	}

	// Second import of identical bundle must deduplicate without duplicating files.
	imp2, err := ImportMigrationBundle(dstDir, zipBytes)
	if err != nil {
		t.Fatalf("ImportMigrationBundle second: %v", err)
	}
	if len(imp2.ImportedBackups) != 0 || len(imp2.SkippedBackups) != 1 || len(imp2.ImportedKeys) != 0 || len(imp2.SkippedKeys) != 2 {
		t.Fatalf("expected second import to skip identical items, got %+v", imp2)
	}

	// Colliding key with different content must NOT overwrite existing key.
	srcDir2 := t.TempDir()
	kp2, err := sshclient.GenerateEd25519Keypair("other-device")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir2, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(filepath.Join(srcDir2, "keys", "zteplus_ed25519"), kp2.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	zipBytes2, _, err := ExportMigrationBundle(srcDir2, "1.0.0", false)
	if err != nil {
		t.Fatal(err)
	}
	imp3, err := ImportMigrationBundle(dstDir, zipBytes2)
	if err != nil {
		t.Fatalf("ImportMigrationBundle collision: %v", err)
	}
	if len(imp3.ImportedKeys) != 1 || imp3.ImportedKeys[0] == "zteplus_ed25519" {
		t.Fatalf("expected non-colliding imported key name, got %+v", imp3.ImportedKeys)
	}
	// Original key in dstDir must remain untouched.
	origAfter, err := os.ReadFile(filepath.Join(dstDir, "keys", "zteplus_ed25519"))
	if err != nil || string(origAfter) != string(kp.PrivateKeyPEM) {
		t.Fatalf("existing key was overwritten!")
	}
}

func TestImportMigrationBundleRejectsZipSlip(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("backups/../../evil/config.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()

	if _, err := ImportMigrationBundle(t.TempDir(), buf.Bytes()); err == nil {
		t.Fatalf("expected zip-slip path to be rejected")
	}
}
