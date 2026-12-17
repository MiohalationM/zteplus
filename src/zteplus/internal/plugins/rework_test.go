package plugins

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUISchemaRejectsSecretDefault(t *testing.T) {
	bad := [][]byte{
		[]byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"password","default":"hunter2"}]}`),
		[]byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"text","secret":true,"default":"leak"}]}`),
	}
	for i, raw := range bad {
		if _, err := ParseUISchema(raw); err == nil {
			t.Fatalf("case %d accepted a secret default", i)
		}
	}
	ok := []byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"password","default":""}]}`)
	if _, err := ParseUISchema(ok); err != nil {
		t.Fatalf("empty secret default rejected: %v", err)
	}
}

func TestSanitizeInstalledFailsClosed(t *testing.T) {
	values := map[string]any{"token": "super-secret", "port": float64(8080)}
	// Missing schema with non-empty config: every value must be blanked.
	got := sanitizeInstalled(Installed{Config: values})
	if got.Config["token"] != "" || got.Config["port"] != "" {
		t.Fatalf("missing schema leaked values: %v", got.Config)
	}
	// Broken schema must fail closed too.
	got = sanitizeInstalled(Installed{UI: []byte("{not-json"), Config: values})
	if got.Config["token"] != "" {
		t.Fatalf("broken schema leaked the secret: %v", got.Config)
	}
	// A valid schema only blanks declared secrets.
	ui := []byte(`{"version":1,"fields":[{"key":"token","label":"Token","type":"password"},{"key":"port","label":"Port","type":"number"}]}`)
	got = sanitizeInstalled(Installed{UI: ui, Config: values})
	if got.Config["token"] != "" || got.Config["port"] != float64(8080) {
		t.Fatalf("valid schema masking wrong: %v", got.Config)
	}
}

func TestRotateLogStaysBounded(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plugin.log")
	w, err := newRotateLog(path, 256)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if _, err := w.Write([]byte("0123456789")); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	st, err := os.Stat(path)
	if err != nil || st.Size() > 256 {
		t.Fatalf("log not bounded: %v %v", st, err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotation file missing: %v", err)
	}
}

func TestAutostartSkipsIncompleteRequiredConfig(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	schema := []byte(`{"version":1,"fields":[
		{"key":"private_key","label":"Key","type":"password","required":true,"secret":true}
	]}`)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, Schema: schema})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.registry["test-plugin"].Autostart = true
	m.mu.Unlock()
	if started := m.Autostart(context.Background()); len(started) != 0 {
		t.Fatalf("unconfigured plugin autostarted: %v", started)
	}
}

func TestDecodeEd25519KeyFormats(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeEd25519Key(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("raw base64 rejected: %v", err)
	}
	// OpenSSH wire blob: uint32 len + "ssh-ed25519" + uint32 len + key.
	blob := make([]byte, 0, 51)
	blob = append(blob, 0, 0, 0, 11)
	blob = append(blob, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	blob = append(blob, pub...)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " test@host"
	if _, err := decodeEd25519Key(line); err != nil {
		t.Fatalf("OpenSSH key rejected: %v", err)
	}
	if _, err := decodeEd25519Key(base64.StdEncoding.EncodeToString([]byte{1, 2, 3})); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := decodeEd25519Key(base64.StdEncoding.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("all-zero key accepted")
	}
}

func TestManifestRejectsSecretConfigDefault(t *testing.T) {
	bin := fakeELF(t, false)
	schema := []byte(`{"version":1,"fields":[{"key":"private_key","label":"Key","type":"password","secret":true}]}`)
	raw := []byte(`{"id":"test-plugin","name":"T","version":"1.0.0","firmware_min":"V1.0.0.4B8.8000",
		"arch":"aarch64","memory_mb":1,"entry":"bin","binary_sha256":"` + shaHex(bin) + `",
		"config_defaults":{"private_key":"leaked"}}`)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, Schema: schema, Manifest: raw})
	if _, err := ParseArchive(p, t.TempDir()); err == nil || !strings.Contains(err.Error(), "must not ship") {
		t.Fatalf("manifest secret default accepted: %v", err)
	}
}

func TestInstallGatesRunBeforeFlashStaging(t *testing.T) {
	m := newManager(t, Options{})
	m.cfg.FlashFloorBytes = 1 << 50 // force the space gate to fail
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	if _, err := install(t, m, p, bin); err == nil {
		t.Fatal("expected the space gate to reject")
	}
	entries, err := os.ReadDir(m.cfg.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".install-") {
			t.Fatalf("/Plugin was staged before the gates passed: %s", e.Name())
		}
	}
}
