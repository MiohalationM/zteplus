package workflow

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflinePackageBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{base64.StdEncoding.EncodeToString(pub)}
	for _, lite := range []bool{false, true} {
		name, kind := "zteplus.xz", "zteplus"
		if lite {
			name, kind = "zteplus-lite-arm5.xz", "zteplus-lite"
		}
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		raw := []byte{0xfd, '7', 'z', 'X', 'Z', 0, 1, 2, 3}
		m := releaseManifest{Version: "2.0.0", LiteVersion: "1.0.0", SHA256: shaHex(raw), URL: "https://example.invalid/full", Size: int64(len(raw)), Files: []releaseEntry{{Name: name, Kind: kind, Version: "1.0.0", SHA256: shaHex(raw), URL: "https://example.invalid/pkg"}}}
		if !lite {
			m.Files[0].Version = m.Version
		}
		signed := signTestManifest(t, m, priv)
		manifest, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		if os.WriteFile(path, raw, 0600) != nil || os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0600) != nil {
			t.Fatal("fixture")
		}
		if !inspectPackage(path, lite, raw, keys).Official || inspectPackage(path, !lite, raw, keys).Official || inspectPackage(path, lite, raw[:7], keys).Official {
			t.Fatal("package mismatch")
		}
		opts := InstallOptions{ZteplusXZPath: path, RequireLocalReview: true, ReviewedSHA256: m.SHA256}
		if _, err := readInstallPackage(opts, lite); err == nil {
			t.Fatal("untrusted publisher")
		}
		opts.AcceptCustomPackage = true
		if got, err := readInstallPackage(opts, lite); err != nil || !bytes.Equal(got, raw) {
			t.Fatal("manual selection")
		}
		if err := os.WriteFile(path, raw[:7], 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readInstallPackage(opts, lite); err == nil {
			t.Fatal("replaced after preview")
		}
	}
}
