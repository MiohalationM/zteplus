package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

func openPluginHost(t *testing.T, dir string) *App {
	t.Helper()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"), RuntimeDir: filepath.Join(dir, "run"),
		PluginDir: filepath.Join(dir, "plugins"), PluginConfigDir: filepath.Join(dir, "plugin-config"),
		BinDir: filepath.Join(dir, "bin"), Plane: &fakePlane{guard: true}, NoClockWrite: true,
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, "br0")
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

func pluginCtl(t *testing.T, a *App, method, path string, status int) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	a.control(w, httptest.NewRequest(method, path, nil))
	var out map[string]any
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return out
}

// Model a running core with no DNS listener requested. Never open a socket.
func simulateCoreReady(t *testing.T, a *App) {
	t.Helper()
	if err := a.store.Update(func(c *config.Config) error {
		c.Adblock.Enabled = false
		c.DNS.Upstreams = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.live.Store(true)
}

func TestPluginHostBootRequiresSuccessfulConfirmation(t *testing.T) {
	for _, action := range []string{"manual", "auto", "rollback", "mismatch"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			before := openPluginHost(t, dir)
			state := server.UpdateState{Pending: true, TargetVersion: model.Version}
			if action == "mismatch" {
				state.TargetVersion = "1.2.3-incorrect"
			}
			if err := before.writeUpdateState(state); err != nil {
				t.Fatal(err)
			}
			_ = before.Close(t.Context())
			a := openPluginHost(t, dir)
			simulateCoreReady(t, a)
			if !a.pluginHost.waitForConfirm || a.pluginMutationError() == nil {
				t.Fatal("trial gate missing")
			}
			switch action {
			case "manual":
				if _, err := a.ConfirmUpdate(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "auto":
				a.SetUpdateHealthCheck(func(context.Context) error { return nil })
				a.autoConfirmUpdate(t.Context(), 0)
			case "rollback":
				state.Pending = false
				if err := a.writeUpdateState(state); err != nil {
					t.Fatal(err)
				}
				if _, err := a.ConfirmUpdate(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "mismatch":
				if _, err := a.ConfirmUpdate(t.Context()); err == nil {
					t.Fatal("mismatched binary accepted")
				}
			}
			want := action == "manual" || action == "auto"
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if !want {
				select {
				case <-a.pluginHost.confirmed:
					t.Fatal("plugin start incorrectly unblocked")
				default:
				}
				cancel()
			}
			a.ActivatePlugins(ctx, func(context.Context) error { return nil })
			if a.pluginHost.ready.Load() != want || (a.pluginMutationError() == nil) != want {
				t.Fatalf("ready=%v err=%v", a.pluginHost.ready.Load(), a.pluginMutationError())
			}
		})
	}
}

func TestBrokenPluginRegistryDoesNotVetoCoreTrial(t *testing.T) {
	dir := t.TempDir()
	before := openPluginHost(t, dir)
	if err := before.writeUpdateState(server.UpdateState{Pending: true, TargetVersion: model.Version}); err != nil {
		t.Fatal(err)
	}
	_ = before.Close(t.Context())
	if err := os.MkdirAll(filepath.Join(dir, "plugins", "rpkg-v1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugins", "rpkg-v1", "registry.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	a := openPluginHost(t, dir)
	if !a.UpdatePending() {
		t.Fatal("expected a pending core trial")
	}
	a.SetUpdateHealthCheck(func(context.Context) error { return nil })
	a.autoConfirmUpdate(t.Context(), 0)
	state, exists, err := a.readUpdateState()
	if err != nil || !exists || state.Pending || state.ConfirmedAt == "" || a.UpdatePending() {
		t.Fatalf("core did not confirm independently: %+v %v", state, err)
	}
	pluginCtl(t, a, http.MethodPost, "/plugins/disable-all", 200)
}

func TestPluginHostBlocksUnsafeBootAndConfig(t *testing.T) {
	for _, gate := range []string{"pending-restore", "safe-mode", "dataplane", "dns", "maintenance", "console", "shutdown"} {
		t.Run(gate, func(t *testing.T) {
			a := newTestApp(t)
			if gate != "dns" {
				simulateCoreReady(t, a)
			} else {
				a.live.Store(true)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			probe := func(context.Context) error { return nil }
			switch gate {
			case "pending-restore":
				a.restorePendingFlag.Store(true)
			case "safe-mode":
				a.safeMode.Store(true)
			case "dataplane":
				a.setDPEngineFailed(errors.New("engine unavailable"))
			case "maintenance":
				probe = nil
			case "console":
				probe = func(context.Context) error { cancel(); return errors.New("HTTP down") }
			case "shutdown":
				_ = a.Close(ctx)
			}
			a.ActivatePlugins(ctx, probe)
			if a.pluginHost.ready.Load() || a.pluginMutationError() == nil {
				t.Fatal("plugin gate opened prematurely")
			}
		})
	}
}

func TestPluginHostLowSpaceStillInhibitsStarts(t *testing.T) {
	a := newTestApp(t)
	a.freeFunc = func(string) (int64, error) { return config.DefaultFlashFloorBytes, nil }
	err := a.disablePlugins(t.Context())
	if err == nil || !strings.Contains(err.Error(), "未持久化") || !a.pluginHost.disabled.Load() {
		t.Fatalf("rescue without persistence: %v", err)
	}
	if _, err := os.Stat(a.pluginDisablePath()); !os.IsNotExist(err) {
		t.Fatalf("unexpected marker: %v", err)
	}
}

func TestPluginHostDoesNotConfirmReplacedTrial(t *testing.T) {
	dir := t.TempDir()
	before := openPluginHost(t, dir)
	initial := server.UpdateState{Pending: true, TargetVersion: model.Version}
	if err := before.writeUpdateState(initial); err != nil {
		t.Fatal(err)
	}
	_ = before.Close(t.Context())
	a := openPluginHost(t, dir)
	next := initial
	next.TargetVersion = "another-build"
	a.SetUpdateHealthCheck(func(context.Context) error {
		return a.writeUpdateState(next)
	})
	a.autoConfirmUpdate(t.Context(), 0)
	got, exists, err := a.readUpdateState()
	if err != nil || !exists || got != next || !a.UpdatePending() {
		t.Fatalf("unexpected trial confirmation: %+v %v", got, err)
	}
	select {
	case <-a.pluginHost.confirmed:
		t.Fatal("stale health result released plugins")
	default:
	}
}

func TestPluginHostRollbackCannotReopenBeforeRestart(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	simulateCoreReady(t, a)
	a.ActivatePlugins(t.Context(), func(context.Context) error { return nil })
	if err := a.pluginMutationError(); err != nil {
		t.Fatal(err)
	}
	old, _ := testBinaryPackage("-old")
	seedUpdatePackage(t, a, old)
	next, _ := testBinaryPackage("-next")
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: next})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RollbackUpdate(t.Context(), "test"); err != nil {
		t.Fatal(err)
	}
	if a.UpdatePending() || a.pluginMutationError() == nil {
		t.Fatal("rollback reopened plugins in the outgoing process")
	}
	pluginCtl(t, a, http.MethodPost, "/plugins/disable-all", 200)
}

// A cold start may wait on the readiness probe. Rescue must signal it
// without waiting for the writer lock that protects this transaction.
func TestRescueCancelsColdStartBeforeWriterLock(t *testing.T) {
	a := newTestApp(t)
	a.freeFunc = func(string) (int64, error) { return 20 << 20, nil }
	started, done := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		defer close(done)
		a.pluginHost.mu.Lock()
		defer a.pluginHost.mu.Unlock()
		a.autostartUntilRescue(ctx, func(boot context.Context) {
			close(started)
			<-boot.Done()
		})
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("cold start not entered")
	}
	if err := a.disablePlugins(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if ctx.Err() != nil || !a.pluginsDisabled() || a.pluginHost.bootCancel.Load() != nil {
		t.Fatal("rescue waited on launch timeout")
	}
	a.autostartUntilRescue(ctx, func(context.Context) { t.Fatal("started after rescue") })
}

func TestUpdatePendingPeeksInstalledPluginsReadOnly(t *testing.T) {
	dir := t.TempDir()
	// Install one script plugin before simulating an OTA pending trial boot.
	before := openPluginHost(t, dir)
	simulateCoreReady(t, before)
	before.ActivatePlugins(t.Context(), func(context.Context) error { return nil })
	if _, err := before.RPKGInstallScript(t.Context(), rpkghost.ScriptSpec{
		ID:        "peek-demo",
		Name:      "Peek Demo",
		RunScript: "#!/bin/sh\nsleep 5\n",
	}); err != nil {
		t.Fatal(err)
	}
	if err := before.writeUpdateState(server.UpdateState{Pending: true, TargetVersion: model.Version}); err != nil {
		t.Fatal(err)
	}
	_ = before.Close(t.Context())

	a := openPluginHost(t, dir)
	simulateCoreReady(t, a)
	if !a.UpdatePending() || a.pluginHost.signed.Load() != nil || a.pluginHost.ready.Load() {
		t.Fatal("expected unconfirmed trial host with signed=nil")
	}
	sum := a.Status().Plugins
	if sum.Installed != 1 || sum.Running != 0 {
		t.Fatalf("expected installed=1 running=0 during update_pending, got %+v", sum)
	}
	inv := a.RPKGList()
	if inv.Available || len(inv.Items) != 1 || inv.Items[0].ID != "peek-demo" || inv.Items[0].Running {
		t.Fatalf("unexpected read-only peek inventory: %+v", inv)
	}
	if !strings.Contains(inv.Reason, "试运行") {
		t.Fatalf("expected clear trial reason, got %q", inv.Reason)
	}
}
