package app

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// Exercise the production RPKG boot branch with no legacy decompressor,
// uploaded software, real firmware identity or network listeners.
func signedCore(t *testing.T, dir string) *App {
	t.Helper()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"), RuntimeDir: filepath.Join(dir, "run"),
		PluginDir: filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		BinDir: filepath.Join(dir, "bin"), Plane: &fakePlane{guard: true}, NoClockWrite: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, "br0")
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	simulateCoreReady(t, a)
	a.ActivatePlugins(t.Context(), func(context.Context) error { return nil })
	return a
}

func TestSignedRescueDamagedHostAndColdReopen(t *testing.T) {
	for _, brokenRoot := range []bool{false, true} {
		name := "unknown-record"
		if brokenRoot {
			name = "invalid-root"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			damaged := filepath.Join(dir, "plugins", "rpkg-v1")
			if !brokenRoot {
				damaged = filepath.Join(damaged, "registry.json")
			}
			raw := []byte(`{"schema_version":222}`)
			if err := os.MkdirAll(filepath.Dir(damaged), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(damaged, raw, 0600); err != nil {
				t.Fatal(err)
			}
			a := signedCore(t, dir)
			pluginCtl(t, a, http.MethodGet, "/status", 200)
			inv := a.RPKGList()
			if len(inv.Items) != 0 || !brokenRoot && inv.Quarantined != 1 {
				t.Fatal("unknown signed data was not isolated", inv.Quarantined)
			}
			ctl := pluginCtl(t, a, http.MethodGet, "/plugins", 200)
			if brokenRoot && (ctl["available"] != false || ctl["ready"] != false) {
				t.Error("an unavailable signed host was advertised to maintenance clients")
			}
			if !brokenRoot && ctl["quarantined"] != float64(1) {
				t.Error("maintenance channel did not show quarantine")
			}
			off := pluginCtl(t, a, http.MethodPost, "/plugins/disable-all", 200)
			if off["disabled"] != true || off["ready"] != false {
				t.Fatal("disable marker unavailable")
			}
			pluginCtl(t, a, http.MethodPost, "/plugins/recover", 400)
			if b, err := os.ReadFile(damaged); err != nil || string(b) != string(raw) {
				t.Fatal("damaged original was replaced")
			}
			if err := a.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			// Simulate an operator preserving the original outside the managed root.
			if err := os.Rename(filepath.Join(dir, "plugins", "rpkg-v1"), filepath.Join(dir, "saved")); err != nil {
				t.Fatal(err)
			}
			b := signedCore(t, dir)
			st := pluginCtl(t, b, http.MethodGet, "/plugins", 200)
			if st["disabled"] != true || st["ready"] != false || b.pluginHost.signed.Load() == nil {
				t.Fatal("cold boot lost rescue latch")
			}
			out := pluginCtl(t, b, http.MethodPost, "/plugins/recover", 200)
			if out["disabled"] != false || len(b.RPKGList().Items) != 0 {
				t.Fatal("recovery restored prior software")
			}
			if _, err := os.Lstat(b.pluginDisablePath()); !os.IsNotExist(err) {
				t.Fatal("marker not cleared after verified recovery")
			}
		})
	}
}

type fakeRedirectHook struct{}

func (fakeRedirectHook) AttachPluginDNS(string, int, string, []string) error { return nil }
func (fakeRedirectHook) DetachPluginDNS(string)                              {}
func (fakeRedirectHook) PluginDNSStats(string) (bool, uint64, uint64)        { return false, 0, 0 }
func (fakeRedirectHook) AttachPluginRedirect(context.Context, string, int, int, string, []string, []string) (string, bool, error) {
	return "ZTEPLUS_PLUG_TEST", false, nil
}
func (fakeRedirectHook) DetachPluginRedirect(context.Context, string) error { return nil }
func (fakeRedirectHook) PluginRedirectState(string) (bool, string, bool) {
	return true, "ZTEPLUS_PLUG_TEST", false
}

func TestUpdateDeviceRefreshesPolicyForPluginRedirectOnly(t *testing.T) {
	dir := t.TempDir()
	fp := &fakePlane{guard: true}
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"), RuntimeDir: filepath.Join(dir, "run"),
		PluginDir: filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		BinDir: filepath.Join(dir, "bin"), Plane: fp, NoClockWrite: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, "br0")
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	simulateCoreReady(t, a)

	// Confirm local DNS is NOT active.
	if a.localDNSNeeded(a.store.Get()) || (a.dns != nil && a.dns.Running()) {
		t.Fatal("expected local DNS inactive for plugin-redirect-only test")
	}

	m, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(dir, "plugins", "rpkg-v1"),
		Runtime:       filepath.Join(dir, "run", "rpkg-v1"),
		Floor:         1024,
		MemoryCapMB:   64,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		Network:       fakeRedirectHook{},
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.StopAll(context.Background()) })
	if _, err := m.InstallScript(t.Context(), rpkghost.ScriptSpec{
		ID:        "redir-only",
		Name:      "Redir Only",
		RunScript: "#!/bin/sh\nsleep 30\n",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "redir-only"); err != nil {
		t.Fatal(err)
	}
	a.pluginHost.signed.Store(m)

	fp.mu.Lock()
	before := fp.applied
	fp.mu.Unlock()

	role := model.RoleGlobal
	if _, err := a.UpdateDevice("02:00:00:00:00:aa", server.DevicePatch{Role: &role}); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	fp.mu.Lock()
	after := fp.applied
	fp.mu.Unlock()
	if after != before+1 {
		t.Fatalf("expected dp.Apply called once when only plugin redirect active: before=%d after=%d", before, after)
	}
}

func TestSignedHostNetworkConfig(t *testing.T) {
	a := newTestApp(t)
	if got := a.signedHostOptions(); got.LANBridge != "br0" || got.DNSPort != 1054 {
		t.Fatalf("default network: %s %d", got.LANBridge, got.DNSPort)
	}
	if err := a.Store().Update(func(cfg *config.Config) error {
		cfg.Dataplane.BrIface = "br-lan"
		cfg.DNS.RealDNSPort = 5353
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := a.signedHostOptions(); got.LANBridge != "br-lan" || got.DNSPort != 5353 {
		t.Fatalf("configured network: %s %d", got.LANBridge, got.DNSPort)
	}
}
