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
	for _, tc := range []struct {
		product string
		other   string
		name    string
		isLite  bool
	}{
		{"zteplus", "zteplus-lite", "zteplus.xz", false},
		{"zteplus-lite", "zteplus-lite-arm64", "zteplus-lite-arm5.xz", true},
		{"zteplus-lite-arm64", "zteplus-lite", "zteplus-lite-arm64.xz", true},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, tc.name)
		raw := []byte{0xfd, '7', 'z', 'X', 'Z', 0, 1, 2, 3}
		m := releaseManifest{Version: "2.0.0", LiteVersion: "1.0.0", SHA256: shaHex(raw), URL: "https://example.invalid/full", Size: int64(len(raw)), Files: []releaseEntry{{Name: tc.name, Kind: tc.product, Version: "1.0.0", SHA256: shaHex(raw), URL: "https://example.invalid/pkg"}}}
		if !tc.isLite {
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
		if !inspectPackageForProduct(path, tc.product, raw, keys).Official ||
			inspectPackageForProduct(path, tc.other, raw, keys).Official ||
			inspectPackageForProduct(path, tc.product, raw[:7], keys).Official {
			t.Fatalf("package mismatch for %s", tc.product)
		}
		opts := InstallOptions{ZteplusXZPath: path, RequireLocalReview: true, ReviewedSHA256: m.SHA256}
		if _, err := readInstallPackageForProduct(opts, tc.product); err == nil {
			t.Fatalf("untrusted publisher (%s)", tc.product)
		}
		opts.AcceptCustomPackage = true
		if got, err := readInstallPackageForProduct(opts, tc.product); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("manual selection (%s)", tc.product)
		}
		if err := os.WriteFile(path, raw[:7], 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readInstallPackageForProduct(opts, tc.product); err == nil {
			t.Fatalf("replaced after preview (%s)", tc.product)
		}
	}
}
