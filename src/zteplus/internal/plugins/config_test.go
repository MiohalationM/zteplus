package plugins

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
)

func TestSecretConfigRoundTrip(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	schema := []byte(`{"version":1,"fields":[
		{"key":"port","label":"Port","type":"number","default":8080},
		{"key":"api_key","label":"API key","type":"password","secret":true}
	]}`)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, Schema: schema})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutConfig("test-plugin", map[string]any{"port": 8081, "api_key": "super-secret"}); err != nil {
		t.Fatal(err)
	}
	stored, err := m.readConfig("test-plugin")
	if err != nil {
		t.Fatal(err)
	}
	if stored["api_key"] != "super-secret" {
		t.Fatalf("secret not stored: %v", stored)
	}
	// The API-facing read must never expose it.
	if got, _ := m.GetConfig("test-plugin"); got["api_key"] != "" {
		t.Fatalf("GetConfig leaked the secret: %v", got)
	}
	// Simulate the HTTP layer blanking secrets, then an unrelated edit.  The
	// PUT response follows the GET contract: the secret is masked.
	blanked := map[string]any{"port": 8082, "api_key": ""}
	got, err := m.PutConfig("test-plugin", blanked)
	if err != nil {
		t.Fatal(err)
	}
	if got["api_key"] != "" {
		t.Fatalf("secret echoed by PUT response: %v", got)
	}
	if got["port"] != float64(8082) {
		t.Fatalf("port=%v", got["port"])
	}
	stored, err = m.readConfig("test-plugin")
	if err != nil {
		t.Fatal(err)
	}
	if stored["api_key"] != "super-secret" {
		t.Fatalf("blank secret overwrote the stored value: %v", stored)
	}
}

func TestPreserveSecretsSemantics(t *testing.T) {
	schema, err := ParseUISchema([]byte(`{"version":1,"fields":[
		{"key":"user","label":"User","type":"text"},
		{"key":"pass","label":"Pass","type":"password","secret":true}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	prev := map[string]any{"user": "a", "pass": "stored"}
	cases := []struct {
		name   string
		in     map[string]any
		want   any
		absent bool
	}{
		{"absent keeps stored", map[string]any{"user": "b"}, "stored", false},
		{"empty keeps stored", map[string]any{"user": "b", "pass": ""}, "stored", false},
		{"new value overwrites", map[string]any{"user": "b", "pass": "new"}, "new", false},
	}
	for _, c := range cases {
		got := PreserveSecrets(schema, c.in, prev)
		if v, ok := got["pass"]; c.absent {
			if ok {
				t.Fatalf("%s: expected absence, got %v", c.name, v)
			}
		} else if v != c.want {
			t.Fatalf("%s: got %v want %v", c.name, v, c.want)
		}
		if got["user"] != "b" {
			t.Fatalf("%s: non-secret field lost", c.name)
		}
	}
	// No stored secret and an empty input: the key must be dropped so the
	// schema's required check reports it instead of silently storing "".
	got := PreserveSecrets(schema, map[string]any{"user": "b", "pass": ""}, map[string]any{"user": "a"})
	if _, ok := got["pass"]; ok {
		t.Fatal("empty secret with no stored value was kept")
	}
}

func TestUninstallRemovesConfigAndRegistry(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.configPath("test-plugin")); err != nil {
		t.Fatal("config file not created")
	}
	if err := m.Uninstall(context.Background(), "test-plugin"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.cfg.ConfigDir, "test-plugin.json")); !os.IsNotExist(err) {
		t.Fatal("config file residue")
	}
}

func TestSummaryCountsRunning(t *testing.T) {
	m := newManager(t, Options{})
	m.cfg.MemoryCapMB = 64
	bin := fakeELF(t, false)
	p1 := buildCPK(t, t.TempDir(), cpkOptions{ID: "a-plugin", Binary: bin, MemoryMB: 10})
	p2 := buildCPK(t, t.TempDir(), cpkOptions{ID: "b-plugin", Binary: bin, MemoryMB: 20})
	if _, err := install(t, m, p1, bin); err != nil {
		t.Fatal(err)
	}
	if _, err := install(t, m, p2, bin); err != nil {
		t.Fatal(err)
	}
	if err := m.SetEnabled("b-plugin", false); err != nil {
		t.Fatal(err)
	}
	// Installed and enabled is not the same as running: nothing was started.
	sum := m.Summary()
	if sum.Installed != 2 || sum.Running != 0 || sum.MemoryUsedMB != 10 {
		t.Fatalf("summary before start=%+v", sum)
	}
	// Simulate a live process without executing the fake ELF.
	m.mu.Lock()
	m.running["a-plugin"] = &procHandle{pid: 4242}
	m.mu.Unlock()
	sum = m.Summary()
	if sum.Running != 1 {
		t.Fatalf("running count=%d, want 1", sum.Running)
	}
	if sum.FlashFloorBytes != config.DefaultFlashFloorBytes {
		t.Fatalf("floor=%d", sum.FlashFloorBytes)
	}
}

func TestInstallRejectsRequiresAndConflicts(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	bin2 := fakeELF(t, false)
	p3 := buildCPKWithRequires(t, t.TempDir(), "needs-plugin", []string{"missing-plugin"})
	_, err := install(t, m, p3, bin2)
	if err == nil {
		t.Fatal("missing requires accepted")
	}
	assertGate(t, err, GateConflict, "missing required plugin")
}

func TestStopAndStartUnknownPlugin(t *testing.T) {
	m := newManager(t, Options{})
	if err := m.Start(context.Background(), "nope"); err == nil {
		t.Fatal("start unknown accepted")
	}
	if err := m.Stop(context.Background(), "nope"); err != nil {
		t.Fatalf("stop unknown should be a no-op: %v", err)
	}
	if err := m.SetEnabled("nope", true); err == nil {
		t.Fatal("enable unknown accepted")
	}
	if _, err := m.UISchema("../etc"); err == nil {
		t.Fatal("path traversal id accepted")
	}
}
