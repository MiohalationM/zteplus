package server_test

import (
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/app"
	"zteplus/internal/auth"
	"zteplus/internal/dataplane"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func enterPendingUpdate(t *testing.T, c *client) {
	t.Helper()
	resp, out, raw := c.doMultipart("/api/v1/system/update/preview", map[string]string{"version": "0.6.0"}, "package", "zteplus.xz", []byte("fake-xz-package"))
	if resp.StatusCode != http.StatusOK || out["confirm"] == "" {
		t.Fatalf("preview=%d %s", resp.StatusCode, raw)
	}
	confirm, _ := out["confirm"].(string)
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/apply", map[string]any{"confirm": confirm}, true)
	if resp.StatusCode != http.StatusOK || out["pending"] != true {
		t.Fatalf("apply=%d %s", resp.StatusCode, raw)
	}
}

func TestUpdatePendingReadOnlyMiddleware(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	// Before applying an update, status omits update_pending and mutations succeed.
	resp, out, raw := c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != http.StatusOK || out["update_pending"] == true {
		t.Fatalf("initial status=%d %s", resp.StatusCode, raw)
	}

	enterPendingUpdate(t, c)
	if !be.UpdatePending() {
		t.Fatal("expected backend UpdatePending() == true")
	}

	// 1. Read-only GET / HEAD / OPTIONS requests MUST succeed while update is pending.
	for _, path := range []string{
		"/api/v1/status",
		"/api/v1/system/update",
		"/api/v1/dns",
		"/api/v1/devices",
		"/api/v1/proxy",
		"/api/v1/adblock",
		"/api/v1/feeds/adblock",
		"/api/v1/rules/china-ip",
		"/api/v1/auth/state",
		"/api/v1/auth/session",
		"/api/core/version",
	} {
		resp, out, raw := c.do(http.MethodGet, path, nil, false)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s while pending=%d %s", path, resp.StatusCode, raw)
		}
		if path == "/api/v1/status" && out["update_pending"] != true {
			t.Fatalf("GET /api/v1/status missing update_pending=true: %s", raw)
		}
	}
	for _, method := range []string{http.MethodHead, http.MethodOptions} {
		resp, _, _ := c.do(method, "/api/v1/status", nil, false)
		if resp.StatusCode == http.StatusLocked {
			t.Fatalf("%s /api/v1/status was locked (423)", method)
		}
	}

	// 2. Logout and login MUST still succeed while pending so the user can authenticate and confirm/rollback.
	resp, _, raw = c.do(http.MethodPost, "/api/v1/auth/logout", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout while pending=%d %s", resp.StatusCode, raw)
	}
	c.login()

	// 3. Every other mutating /api/v1/* and /api/core/* endpoint MUST return 423 Locked with code=update_pending_readonly.
	blocked := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPatch, "/api/v1/dns", map[string]any{"cache_size": 2048}},
		{http.MethodPost, "/api/v1/dns/probe", map[string]any{}},
		{http.MethodPost, "/api/v1/dns/cache/clear", nil},
		{http.MethodPost, "/api/v1/feeds/adblock", map[string]any{"action": "refresh"}},
		{http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": "bypass"}},
		{http.MethodPut, "/api/v1/proxy/core/config", map[string]any{"yaml": "mode: rule\n"}},
		{http.MethodPost, "/api/v1/proxy/outlet", map[string]any{"action": "auto"}},
		{http.MethodPatch, "/api/v1/adblock", map[string]any{"enabled": false}},
		{http.MethodPost, "/api/v1/adblock/pause", map[string]any{"minutes": 5}},
		{http.MethodPatch, "/api/v1/devices/02:11:22:33:44:01", map[string]any{"alias": "blocked"}},
		{http.MethodPost, "/api/v1/rules/china-ip", map[string]any{"action": "settings", "auto_update": false}},
		{http.MethodPost, "/api/v1/rules/custom", map[string]any{"action": "refresh_all"}},
		{http.MethodPost, "/api/v1/system/update/apply", map[string]any{"confirm": "anything"}},
		{http.MethodPost, "/api/v1/system/update/preview", map[string]any{"action": "fetch"}},
		{http.MethodPost, "/api/v1/system/update/check", map[string]any{}},
		{http.MethodPatch, "/api/v1/system/update", map[string]any{"online_enabled": false}},
		{http.MethodDelete, "/api/v1/system/update/backup", nil},
		{http.MethodPost, "/api/v1/auth/password", map[string]any{"current_password": "test-password-123", "new_password": "new-password-456"}},
		{http.MethodPost, "/api/v1/auth/setup", map[string]any{"password": "new-password-456"}},
		{http.MethodPost, "/api/v1/auth/logout-all", nil},
		{http.MethodPut, "/api/core/proxies/PROXY", map[string]any{"name": "DIRECT"}},
		{http.MethodPost, "//api/v1/proxy/mode", map[string]any{"mode": "bypass"}},
	}
	for _, tc := range blocked {
		resp, out, raw := c.do(tc.method, tc.path, tc.body, true)
		if resp.StatusCode != http.StatusLocked {
			t.Fatalf("%s %s while pending: got status=%d want 423, body=%s", tc.method, tc.path, resp.StatusCode, raw)
		}
		if out["code"] != "update_pending_readonly" || out["error"] != "update_pending_readonly" {
			t.Fatalf("%s %s 423 body missing update_pending_readonly: %s", tc.method, tc.path, raw)
		}
		if msg, _ := out["message"].(string); !strings.Contains(msg, "只读浏览模式") {
			t.Fatalf("%s %s 423 body missing Chinese guidance: %s", tc.method, tc.path, raw)
		}
	}

	// HA bearer mutation must also be locked with 423 while pending.
	haReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ha/action", strings.NewReader(`{"action":"adblock_pause","minutes":5}`))
	haReq.Header.Set("Authorization", "Bearer "+be.HAToken())
	haReq.Header.Set("Content-Type", "application/json")
	haResp, err := c.hc.Do(haReq)
	if err != nil {
		t.Fatal(err)
	}
	haResp.Body.Close()
	if haResp.StatusCode != http.StatusLocked {
		t.Fatalf("POST /api/v1/ha/action while pending=%d want 423", haResp.StatusCode)
	}

	// Allowlisted exit endpoints must still enforce session/CSRF auth while pending.
	anon := newClient(t, ts)
	if resp, _, _ := anon.do(http.MethodPost, "/api/v1/system/update/confirm", nil, false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon confirm while pending=%d want 401", resp.StatusCode)
	}
	if resp, _, _ := anon.do(http.MethodPost, "/api/v1/system/update/rollback", nil, false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon rollback while pending=%d want 401", resp.StatusCode)
	}
	// Removed legacy field restore_config is rejected cleanly by strict JSON decoding.
	if resp, _, raw := c.do(http.MethodPost, "/api/v1/system/update/rollback", map[string]any{"reason": "bad", "restore_config": true}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("legacy restore_config rollback=%d want 400: %s", resp.StatusCode, raw)
	}

	// 4. POST /api/v1/system/update/confirm MUST succeed and immediately lift read-only mode!
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/confirm", nil, true)
	if resp.StatusCode != http.StatusOK || out["pending"] != false {
		t.Fatalf("confirm while pending=%d %s", resp.StatusCode, raw)
	}
	if be.UpdatePending() {
		t.Fatal("expected UpdatePending() == false after confirm")
	}
	resp, out, raw = c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != http.StatusOK || out["update_pending"] == true {
		t.Fatalf("status after confirm still reports update_pending: %s", raw)
	}
	// Mutating endpoints immediately work again after confirmation.
	resp, _, raw = c.do(http.MethodPost, "/api/v1/dns/cache/clear", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/dns/cache/clear after confirm=%d %s", resp.StatusCode, raw)
	}
	resp, _, raw = c.do(http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": "hybrid"}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/proxy/mode after confirm=%d %s", resp.StatusCode, raw)
	}

	// 5. Re-enter pending and verify POST /api/v1/system/update/rollback succeeds while pending and lifts lock.
	enterPendingUpdate(t, c)
	resp, _, _ = c.do(http.MethodPost, "/api/v1/dns/cache/clear", nil, true)
	if resp.StatusCode != http.StatusLocked {
		t.Fatalf("expected 423 after re-entering pending, got %d", resp.StatusCode)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/rollback", map[string]any{"reason": "用户回退"}, true)
	if resp.StatusCode != http.StatusOK || out["ok"] != true || out["pending"] != false {
		t.Fatalf("rollback while pending=%d %s", resp.StatusCode, raw)
	}
	if be.UpdatePending() {
		t.Fatal("expected UpdatePending() == false after rollback")
	}
	resp, _, raw = c.do(http.MethodPost, "/api/v1/dns/cache/clear", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/dns/cache/clear after rollback=%d %s", resp.StatusCode, raw)
	}
}

type noopPlane struct{}

func (noopPlane) EnsureSecGuard(context.Context) error                      { return nil }
func (noopPlane) Check(context.Context) dataplane.CheckResult               { return dataplane.CheckResult{} }
func (noopPlane) VerifyEngine(context.Context) error                        { return nil }
func (noopPlane) Apply(context.Context, model.Mode, dataplane.Policy) error { return nil }
func (noopPlane) Bypass(context.Context) error                              { return nil }
func (noopPlane) Reconcile(context.Context) error                           { return nil }
func (noopPlane) Snapshot() dataplane.Snapshot                              { return dataplane.Snapshot{} }
func (noopPlane) Mode() model.Mode                                          { return model.ModeBypass }

type fakeAutoConfirmXZ struct{}

func (fakeAutoConfirmXZ) Decompress(_ context.Context, src string, dst io.Writer) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	_, err = dst.Write(b[18:])
	return err
}

func makeTestUpdatePkg() []byte {
	elf := make([]byte, 64+56+16)
	copy(elf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	elf[4], elf[5], elf[6] = 2, 1, 1
	binary.LittleEndian.PutUint16(elf[16:18], 2)
	binary.LittleEndian.PutUint16(elf[18:20], 183)
	binary.LittleEndian.PutUint64(elf[32:40], 64)
	binary.LittleEndian.PutUint16(elf[54:56], 56)
	binary.LittleEndian.PutUint16(elf[56:58], 1)
	binary.LittleEndian.PutUint32(elf[64:68], 1)
	hdr := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x01, 0, 0, 0, 0}
	out := append(hdr, []byte("XZFAKE")...)
	return append(out, elf...)
}

func TestUpdatePendingAutoConfirmLiftsReadOnlyOnRealApp(t *testing.T) {
	dir := t.TempDir()
	a, err := app.New(app.Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		BinDir:             filepath.Join(dir, "bin"),
		Plane:              noopPlane{},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		UpdateDecompressor: fakeAutoConfirmXZ{},
		FreeSpace:          func(string) (int64, error) { return 1 << 30, nil },
		RuntimeFreeSpace:   func(string) (int64, error) { return 1 << 30, nil },
		UpdateConfirmDelay: 60 * time.Millisecond,
		NoClockWrite:       true,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	// Apply an update so update-state.json has pending=true.
	preview, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{Data: makeTestUpdatePkg(), Version: model.Version})
	if err != nil {
		t.Fatalf("PreviewUpdate: %v", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), preview.Confirm); err != nil {
		t.Fatalf("ApplyUpdate: %v", err)
	}

	// Simulate fresh restart of App + Server running the newly promoted target binary.
	stagedELF := filepath.Join(dir, "run", "bin", "zteplus.next")
	a2, err := app.New(app.Options{
		ConfigPath:           filepath.Join(dir, "config", "config.json"),
		RuntimeDir:           filepath.Join(dir, "run"),
		BinDir:               filepath.Join(dir, "bin"),
		Plane:                noopPlane{},
		PluginDir:            filepath.Join(dir, "plugins"),
		PluginConfigDir:      filepath.Join(dir, "plugin-config"),
		UpdateDecompressor:   fakeAutoConfirmXZ{},
		FreeSpace:            func(string) (int64, error) { return 1 << 30, nil },
		RuntimeFreeSpace:     func(string) (int64, error) { return 1 << 30, nil },
		UpdateSelfExecutable: func() (string, error) { return stagedELF, nil },
		UpdateConfirmDelay:   120 * time.Millisecond,
		NoClockWrite:         true,
	})
	if err != nil {
		t.Fatalf("restarted app.New: %v", err)
	}
	t.Cleanup(func() { _ = a2.Close(context.Background()) })

	srv := server.New(a2, server.Config{Listen: "127.0.0.1:0"})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	c := newClient(t, ts)
	c.login()

	// Immediately after boot, read-only guard is already active (before Start even runs!).
	resp, out, raw := c.do(http.MethodPost, "/api/v1/dns/cache/clear", nil, true)
	if resp.StatusCode != http.StatusLocked || out["code"] != "update_pending_readonly" {
		t.Fatalf("expected 423 on booted pending app, got %d %s", resp.StatusCode, raw)
	}

	// Start daemon (which kicks off autoConfirmUpdate after 120ms).
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := a2.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !a2.UpdatePending() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if a2.UpdatePending() {
		t.Fatal("auto-confirm did not clear UpdatePending")
	}

	// Once auto-confirm completes, mutating endpoint immediately succeeds!
	resp, _, raw = c.do(http.MethodPost, "/api/v1/dns/cache/clear", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/dns/cache/clear after auto-confirm=%d %s", resp.StatusCode, raw)
	}
}
