package rpkghost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

func TestPluginNotifyBridgeEndToEndAndRevocation(t *testing.T) {
	var mu sync.Mutex
	var got []PluginNotifyMessage
	var deliverErr error

	m, err := New(Options{
		Root:          filepath.Join(t.TempDir(), "root"),
		Runtime:       filepath.Join(t.TempDir(), "run"),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
		Notify: func(_ context.Context, msg PluginNotifyMessage) error {
			mu.Lock()
			defer mu.Unlock()
			if deliverErr != nil {
				return deliverErr
			}
			got = append(got, msg)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	})

	// Capture RPKG_NOTIFY_URL and RPKG_NOTIFY_TOKEN written by the running child.
	pkg := buildShellPluginPkg(t, "notify-demo", "1.0.0",
		"#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_NOTIFY_URL\" \"$RPKG_NOTIFY_TOKEN\" > \"$RPKG_DATA_DIR/notify.env\"\n")
	if _, err := m.Install(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), "notify-demo"); err != nil {
		t.Fatal(err)
	}

	envBytes, err := os.ReadFile(filepath.Join(m.dataDir("notify-demo"), "notify.env"))
	if err != nil {
		t.Fatalf("read notify.env: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(envBytes)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "http://127.0.0.1:") || len(lines[1]) < 16 {
		t.Fatalf("unexpected notify env: %q", string(envBytes))
	}
	notifyURL, notifyToken := lines[0], lines[1]

	post := func(url, tok, body string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Missing/invalid token rejected with 401.
	resp := post(notifyURL, "", `{"title":"hi","message":"world"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d want 401", resp.StatusCode)
	}
	resp = post(notifyURL, "wrong-token", `{"title":"hi","message":"world"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d want 401", resp.StatusCode)
	}

	// 2. Valid notification delivers with plugin identity & normalized fields.
	resp = post(notifyURL, notifyToken, `{"title":"IPv6 更新","message":"home.example.com -> 240e::1","level":"WARNING","key":"ddns/v6!"}`)
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || out["ok"] != true || out["delivered"] != true {
		t.Fatalf("unexpected ok response: status=%d body=%v", resp.StatusCode, out)
	}

	// 3. Back-to-back notification via X-RPKG-Notify-Token also succeeds immediately.
	req2, _ := http.NewRequest(http.MethodPost, notifyURL, bytes.NewBufferString(`{"message":"second msg"}`))
	req2.Header.Set("X-RPKG-Notify-Token", notifyToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second notify status=%d want 200", resp2.StatusCode)
	}

	mu.Lock()
	if len(got) != 2 {
		mu.Unlock()
		t.Fatalf("got %d notifications want 2", len(got))
	}
	first, second := got[0], got[1]
	mu.Unlock()
	if first.PluginID != "notify-demo" || first.Title != "IPv6 更新" || first.Level != "warn" || first.EventKey != "ddnsv6" {
		t.Fatalf("unexpected first notification: %+v", first)
	}
	if second.Title != "插件通知" || second.Level != "info" || second.Message != "second msg" {
		t.Fatalf("unexpected second notification: %+v", second)
	}

	// 4. Disabled channels return 200 delivered:false.
	mu.Lock()
	deliverErr = ErrNotifyDisabled
	mu.Unlock()
	resp = post(notifyURL, notifyToken, `{"title":"t","message":"m"}`)
	out = nil
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || out["ok"] != true || out["delivered"] != false {
		t.Fatalf("expected delivered:false when disabled, got status=%d body=%v", resp.StatusCode, out)
	}

	// 5. Upstream delivery error returns 502.
	mu.Lock()
	deliverErr = errors.New("webhook: timeout")
	mu.Unlock()
	resp = post(notifyURL, notifyToken, `{"title":"t","message":"m"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream error status=%d want 502", resp.StatusCode)
	}

	// 6. Empty message -> 400; oversize body -> 413; GET -> 405.
	mu.Lock()
	deliverErr = nil
	mu.Unlock()
	resp = post(notifyURL, notifyToken, `{"title":"only-title","message":"   "}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty message status=%d want 400", resp.StatusCode)
	}
	resp = post(notifyURL, notifyToken, `{"message":"`+strings.Repeat("a", maxPluginNotifyBodyBytes+32)+`"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body status=%d want 413", resp.StatusCode)
	}
	getResp, err := http.Get(notifyURL)
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status=%d want 405", getResp.StatusCode)
	}

	// 7. Stopping the plugin immediately revokes its notify token.
	if _, err := m.Stop(context.Background(), "notify-demo", false); err != nil {
		t.Fatal(err)
	}
	resp = post(notifyURL, notifyToken, `{"title":"after-stop","message":"nope"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("post-stop status=%d want 401", resp.StatusCode)
	}

	// 8. Close shuts down the loopback server cleanly.
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Closing twice is idempotent.
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reqClosed, _ := http.NewRequestWithContext(ctx, http.MethodPost, notifyURL, strings.NewReader(`{"message":"x"}`))
	if r, err := http.DefaultClient.Do(reqClosed); err == nil {
		r.Body.Close()
		t.Fatal("expected connection error after Close")
	}
}

func TestReclaimStoppedRuntimeCacheSkipsRunningPlugins(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	m, err := New(Options{
		Root:          filepath.Join(t.TempDir(), "root"),
		Runtime:       runDir,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.StopAll(context.Background()) })

	pkgRun := buildShellPluginPkg(t, "plug-running", "1.0.0", "#!/bin/sh\n")
	pkgStop := buildShellPluginPkg(t, "plug-stopped", "1.0.0", "#!/bin/sh\n")
	if _, err := m.Install(context.Background(), bytes.NewReader(pkgRun), int64(len(pkgRun)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Install(context.Background(), bytes.NewReader(pkgStop), int64(len(pkgStop)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), "plug-running"); err != nil {
		t.Fatal(err)
	}

	// Plant cache files for running, stopped, and orphaned plugin dirs.
	for _, tc := range []struct {
		id   string
		size int
	}{
		{"plug-running", 8192},
		{"plug-stopped", 16384},
		{"plug-orphan", 4096},
	} {
		cdir := filepath.Join(runDir, tc.id, "cache")
		if err := os.MkdirAll(cdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cdir, "bin"), bytes.Repeat([]byte("x"), tc.size), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	reclaimed := m.ReclaimStoppedRuntimeCache()
	if reclaimed < 16384+4096 {
		t.Fatalf("reclaimed=%d want >= %d", reclaimed, 16384+4096)
	}
	if _, err := os.Stat(filepath.Join(runDir, "plug-running", "cache", "bin")); err != nil {
		t.Fatalf("running plugin cache must not be deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "plug-stopped", "cache")); !os.IsNotExist(err) {
		t.Fatalf("stopped plugin cache should be removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "plug-orphan", "cache")); !os.IsNotExist(err) {
		t.Fatalf("orphan plugin cache should be removed, err=%v", err)
	}
}

func TestV12PluginsReadHostAPISanitizedAndNoDeadlock(t *testing.T) {
	m, err := New(Options{
		Root:             filepath.Join(t.TempDir(), "root"),
		Runtime:          filepath.Join(t.TempDir(), "run"),
		LANIP:            netip.MustParseAddr("192.168.5.1"),
		EnableHostBridge: true,
		DisableCgroup:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.StopAll(context.Background())
		_ = m.Close()
	})

	// Service with secret config, web_ui, and lan_ports.
	targetPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "secret-svc",
		Name:    "Secret Service",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		WebUI:   &rpkg.WebUISpec{Port: 18081, Path: "/ui/"},
		Network: &rpkg.NetworkSpec{LANPorts: []string{"18081/tcp"}},
	}, map[string]string{
		"bin/run.sh":     "#!/bin/sh\nwhile true; do sleep 1; done\n",
		"ui-schema.json": `{"fields":[{"key":"api_key","label":"Key","type":"secret","secret":true}]}`,
	}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(targetPkg), int64(len(targetPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(context.Background(), "secret-svc", ConfigPatch{
		Values: map[string]any{"api_key": "SUPER_SECRET_TOKEN_XYZ"},
	}); err != nil {
		t.Fatal(err)
	}

	// Reader plugin WITH plugins:read scope captures RPKG_HOST_API and RPKG_NOTIFY_TOKEN.
	readerPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "nav-reader",
		Name:    "Nav Reader",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		HostAPI: []string{rpkg.ScopePluginsRead},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_HOST_API\" \"$RPKG_NOTIFY_TOKEN\" > \"$RPKG_DATA_DIR/api.env\"\nwhile true; do sleep 1; done\n",
	}, false)
	// No-scope plugin lacks plugins:read (keep alive as a service so token stays active).
	noScopePkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "no-scope",
		Name:    "No Scope",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		HostAPI: []string{rpkg.ScopeNotify},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_HOST_API\" \"$RPKG_NOTIFY_TOKEN\" > \"$RPKG_DATA_DIR/api.env\"\nwhile true; do sleep 1; done\n",
	}, false)
	for _, raw := range [][]byte{readerPkg, noScopePkg} {
		if _, err := m.Install(context.Background(), bytes.NewReader(raw), int64(len(raw)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start(context.Background(), "nav-reader"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), "no-scope"); err != nil {
		t.Fatal(err)
	}

	readEnv := func(id string) (string, string) {
		t.Helper()
		p := filepath.Join(m.dataDir(id), "api.env")
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(p); err == nil {
				lines := strings.Split(strings.TrimSpace(string(b)), "\n")
				if len(lines) == 2 {
					return lines[0], lines[1]
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", p)
		return "", ""
	}
	baseURL, readerTok := readEnv("nav-reader")
	_, noScopeTok := readEnv("no-scope")

	get := func(method, tok string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, baseURL+"/v1/plugins", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	// 1. Unauthorized / wrong method / missing scope.
	if resp, _ := get(http.MethodGet, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d want 401", resp.StatusCode)
	}
	if resp, _ := get(http.MethodPost, readerTok); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status=%d want 405", resp.StatusCode)
	}
	if resp, _ := get(http.MethodGet, noScopeTok); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing scope status=%d want 403", resp.StatusCode)
	}

	// 2. Authorized read while m.mu is HELD must not deadlock (uses atomic snapshot).
	m.mu.Lock()
	done := make(chan struct{})
	var resp *http.Response
	var body []byte
	go func() {
		defer close(done)
		resp, body = get(http.MethodGet, readerTok)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		m.mu.Unlock()
		t.Fatal("GET /v1/plugins deadlocked while Manager.mu was held")
	}
	m.mu.Unlock()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/plugins status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "SUPER_SECRET_TOKEN_XYZ") || strings.Contains(string(body), "api_key") || strings.Contains(string(body), readerTok) {
		t.Fatalf("GET /v1/plugins leaked sensitive data: %s", body)
	}

	// 3. Verify strictly sanitized fields on unlocked live read too.
	resp, body = get(http.MethodGet, readerTok)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unlocked GET /v1/plugins status=%d body=%s", resp.StatusCode, body)
	}
	var out struct {
		OK      bool             `json:"ok"`
		Plugins []map[string]any `json:"plugins"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !out.OK || len(out.Plugins) != 3 {
		t.Fatalf("unexpected /v1/plugins payload: %s (err=%v)", body, err)
	}
	allowed := map[string]bool{
		"id": true, "name": true, "kind": true, "running": true, "state": true,
		"web_ui_path": true, "direct_ui_url": true, "active_admin_port": true, "lan_ports": true,
	}
	foundSecretSvc := false
	for _, p := range out.Plugins {
		for k := range p {
			if !allowed[k] {
				t.Fatalf("GET /v1/plugins returned disallowed field %q: %+v", k, p)
			}
		}
		if p["id"] == "secret-svc" {
			foundSecretSvc = true
			if p["web_ui_path"] != "/api/v1/rpkg-ui/secret-svc/" || p["direct_ui_url"] != "http://192.168.5.1:18081/ui/" {
				t.Fatalf("unexpected secret-svc projection: %+v", p)
			}
		}
	}
	if !foundSecretSvc {
		t.Fatalf("secret-svc missing from /v1/plugins: %+v", out.Plugins)
	}

	// 4. Stopping reader revokes its token immediately.
	if _, err := m.Stop(context.Background(), "nav-reader", false); err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(http.MethodGet, readerTok); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("post-stop status=%d want 401", resp.StatusCode)
	}
}
