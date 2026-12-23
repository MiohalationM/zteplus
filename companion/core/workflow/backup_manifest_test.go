package workflow

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testBackupEntry(name string, data []byte) ManifestEntry {
	return ManifestEntry{Path: name, SHA256: AssetDigest(data), Size: int64(len(data))}
}

func testBackupWrite(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testBackupManifest(t *testing.T, dir string, entries ...ManifestEntry) {
	t.Helper()
	if err := WriteManifest(dir, Manifest{Files: entries}); err != nil {
		t.Fatal(err)
	}
}

func TestManifestRejectsAmbiguousPaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backup")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("sample contents")
	testBackupWrite(t, filepath.Join(dir, "config.bin"), payload)
	testBackupWrite(t, filepath.Join(dir, "..", "outside.bin"), payload)
	entry := testBackupEntry("config.bin", payload)
	for _, path := range []string{
		"", ".", "..", "../outside.bin", "./config.bin", "tmp/../config.bin", "tmp//config.bin",
		"config.bin", "CONFIG.BIN", "config.bin.", "config.bin ", " config.bin", "config.bin\x00",
		"C:/outside.bin", `C:\outside.bin`, `..\outside.bin`, `\\host\outside.bin`, "/config.bin",
		"config.bin:stream", "CON.bin", "lpt1", "manifest.json", "MANIFEST.SHA256",
	} {
		testBackupManifest(t, dir, entry, testBackupEntry(path, payload))
		if err := VerifyManifest(dir); err == nil {
			t.Errorf("accepted ambiguous second path %q", path)
		}
	}
	// Only the matching digest outside the directory is available.
	testBackupManifest(t, dir, testBackupEntry("../outside.bin", payload))
	if err := VerifyManifest(dir); err == nil {
		t.Error("accepted a sibling of the backup directory")
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	testBackupManifest(t, dir, testBackupEntry("subdir", nil))
	if err := VerifyManifest(dir); err == nil {
		t.Error("accepted a non-regular file")
	}
}

func TestManifestRejectsLinksIncludingMetadata(t *testing.T) {
	for _, name := range []string{"config.bin", "manifest.json", "manifest.sha256"} {
		for _, kind := range []string{"inside", "outside", "hard", "broken"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				parent := t.TempDir()
				dir := filepath.Join(parent, "backup")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				data := []byte("sample contents")
				testBackupWrite(t, filepath.Join(dir, "config.bin"), data)
				testBackupManifest(t, dir, testBackupEntry("config.bin", data))
				src, dst := filepath.Join(dir, name), filepath.Join(parent, "original")
				if kind == "inside" {
					dst = filepath.Join(dir, "original")
				}
				if err := os.Rename(src, dst); err != nil {
					t.Fatal(err)
				}
				link := os.Symlink
				if kind == "hard" {
					link = os.Link
				} else if kind == "broken" {
					dst += ".absent"
				}
				if err := link(dst, src); err != nil {
					t.Skipf("filesystem link support unavailable: %v", err)
				}
				if err := VerifyManifest(dir); err == nil {
					t.Fatal("accepted linked backup data or metadata")
				}
				if _, blob, err := VerifiedBackupConfig(dir); err == nil || blob != nil {
					t.Fatal("returned data from a linked backup")
				}
			})
		}
	}
}

func TestVerifiedBackupConfigBoundToManifest(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.bin")
	devicePath := filepath.Join(dir, "device.json")
	payload := bytes.Repeat([]byte{7}, maxBackupConfigSize)
	metadata := []byte("{}")
	testBackupWrite(t, configPath, payload)
	testBackupWrite(t, devicePath, metadata)
	device := testBackupEntry("device.json", metadata)
	testBackupManifest(t, dir, device)
	if _, got, err := VerifiedBackupConfig(dir); err == nil || got != nil {
		t.Fatal("returned an unlisted config.bin")
	}
	testBackupManifest(t, dir, testBackupEntry("config.bin", payload), device)
	if err := os.Remove(filepath.Join(dir, "manifest.sha256")); err != nil {
		t.Fatal(err)
	}
	m, got, err := VerifiedBackupConfig(dir)
	if err != nil || len(m.Files) != 2 || !bytes.Equal(got, payload) {
		t.Fatalf("legacy manifest without optional checksum: %v", err)
	}
	testBackupWrite(t, devicePath, []byte("[]"))
	if _, data, err := VerifiedBackupConfig(dir); err == nil || data != nil {
		t.Fatal("returned config despite a digest mismatch in another member")
	}
	for _, size := range []int{0, maxBackupConfigSize + 1} {
		blob := bytes.Repeat([]byte{9}, size)
		testBackupWrite(t, configPath, blob)
		testBackupManifest(t, dir, testBackupEntry("config.bin", blob))
		if _, data, err := VerifiedBackupConfig(dir); err == nil || data != nil {
			t.Errorf("returned invalid config of size %d", size)
		}
	}
}

func TestManifestRejectsInvalidMetadata(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("sample contents")
	entry := testBackupEntry("config.bin", payload)
	testBackupWrite(t, filepath.Join(dir, entry.Path), payload)
	digest := filepath.Join(dir, "manifest.sha256")
	manifest := filepath.Join(dir, "manifest.json")
	testBackupManifest(t, dir, entry)
	sum, _, err := FileDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{sum + "  other.json", sum + "\n" + sum, sum + strings.Repeat(" ", 4096)} {
		testBackupWrite(t, digest, []byte(value))
		if err := VerifyManifest(dir); err == nil {
			t.Error("accepted ambiguous or oversized checksum file")
		}
	}
	if err := os.Remove(digest); err != nil {
		t.Fatal(err)
	}
	member := fmt.Sprintf(`{"path":"config.bin","size":%d,"sha256":"%s"}`, entry.Size, entry.SHA256)
	for _, value := range []string{
		`{"files":[` + member + `]}` + strings.Repeat(" ", 1<<20),
		`{"files":[],"Files":[` + member + `]}`,
		`{"files":[` + strings.Replace(member, `"path":`, `"path":"other.bin","path":`, 1) + `]}`,
	} {
		testBackupWrite(t, manifest, []byte(value))
		if err := VerifyManifest(dir); err == nil {
			t.Error("accepted ambiguous or oversized manifest")
		}
	}
}

func TestRestoreRejectsDanglingChecksumBeforeDeviceWork(t *testing.T) {
	env := newTestEnv(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "config.bin")
	testBackupWrite(t, bin, env.configBin)
	if err := os.Symlink(filepath.Join(dir, "absent"), filepath.Join(dir, "manifest.sha256")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: bin,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "校验清单") || len(env.shell.seen) != 0 || len(env.probes()) != 0 {
		t.Fatalf("restore treated broken checksum as an external file: %v", err)
	}
}
