package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/devmock"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/plugins"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// testServer wires the dev-mock backend behind the real HTTP stack.
func testServer(t *testing.T, devMock bool) (*server.Server, *devmock.Backend, *httptest.Server) {
	t.Helper()
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := be.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	s := server.New(be, server.Config{
		Listen: "127.0.0.1:0", CoreAPIBase: be.CoreAPIBase(),
		CoreAPISecret: "devmock-core-secret", DevMock: devMock,
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, be, ts
}

type client struct {
	t    *testing.T
	ts   *httptest.Server
	hc   *http.Client
	jar  []*http.Cookie
	csrf string
}

func newClient(t *testing.T, ts *httptest.Server) *client {
	c := &client{t: t, ts: ts, hc: &http.Client{Timeout: 10 * time.Second}}
	c.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func (c *client) do(method, path string, body any, mutate bool) (*http.Response, map[string]any, []byte) {
	c.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.ts.URL+path, rdr)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	if mutate && c.csrf != "" {
		req.Header.Set(auth.CSRFHeader, c.csrf)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, ck := range resp.Cookies() {
		replaced := false
		for i, existing := range c.jar {
			if existing.Name == ck.Name {
				c.jar[i] = ck
				replaced = true
				break
			}
		}
		if !replaced {
			c.jar = append(c.jar, ck)
		}
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out, raw
}

func (c *client) login() {
	c.t.Helper()
	resp, out, raw := c.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "test-password-123"}, false)
	if resp.StatusCode != 200 {
		c.t.Fatalf("login failed: %d %s", resp.StatusCode, raw)
	}
	c.csrf, _ = out["csrf_token"].(string)
	if c.csrf == "" {
		c.t.Fatal("login returned no csrf token")
	}
	found := false
	for _, ck := range c.jar {
		if ck.Name == auth.CookieName && ck.HttpOnly {
			found = true
		}
	}
	if !found {
		c.t.Fatal("session cookie not HttpOnly")
	}
}

func TestAuthStateAndLoginFlow(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	resp, out, _ := c.do(http.MethodGet, "/api/v1/auth/state", nil, false)
	if resp.StatusCode != 200 || out["setup_required"] != false || out["authenticated"] != false {
		t.Fatalf("state=%d %v", resp.StatusCode, out)
	}
	if out["version"] != model.Version {
		t.Fatalf("version=%v", out["version"])
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "wrong"}, false)
	if resp.StatusCode != 401 || out["error"] != "invalid_credentials" {
		t.Fatalf("wrong password: %d %v", resp.StatusCode, out)
	}
	c.login()
	resp, out, _ = c.do(http.MethodGet, "/api/v1/auth/state", nil, false)
	if out["authenticated"] != true || out["csrf_token"] == "" {
		t.Fatalf("authenticated state: %v", out)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/auth/logout", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("logout=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 401 {
		t.Fatalf("status after logout=%d", resp.StatusCode)
	}
}

func TestSetupFlowWhenNoPassword(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	s := server.New(be, server.Config{Listen: "127.0.0.1:0", CoreAPIBase: be.CoreAPIBase()})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	c := newClient(t, ts)
	_, out, _ := c.do(http.MethodGet, "/api/v1/auth/state", nil, false)
	if out["setup_required"] != true {
		t.Fatalf("setup_required=%v", out["setup_required"])
	}
	resp, out, _ := c.do(http.MethodPost, "/api/v1/auth/setup", map[string]any{"password": "short"}, false)
	if resp.StatusCode != 400 || out["error"] != "weak_password" {
		t.Fatalf("weak password: %d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/auth/setup", map[string]any{"password": "a-good-password"}, false)
	if resp.StatusCode != 201 || out["csrf_token"] == nil {
		t.Fatalf("setup: %d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/auth/setup", map[string]any{"password": "a-good-password"}, false)
	if resp.StatusCode != 409 {
		t.Fatalf("second setup=%d", resp.StatusCode)
	}
}

func TestCSRFRequiredOnMutatingCalls(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/proxy/mode", strings.NewReader(`{"mode":"bypass"}`))
	req.Header.Set("Content-Type", "application/json")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("missing CSRF accepted: %d", resp.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/proxy/mode", strings.NewReader(`{"mode":"bypass"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(auth.CSRFHeader, "wrong-token")
	for _, ck := range c.jar {
		req2.AddCookie(ck)
	}
	resp2, err := c.hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 403 {
		t.Fatalf("bad CSRF accepted: %d", resp2.StatusCode)
	}
}

func TestCrossOriginMutationRejected(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/adblock/pause", strings.NewReader(`{"minutes":5}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(auth.CSRFHeader, c.csrf)
	req.Header.Set("Origin", "https://evil.example")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin mutation accepted: %d", resp.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	s, _, ts := testServer(t, false)
	c := newClient(t, ts)
	for i := 0; i < 3; i++ {
		resp, _, _ := c.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "wrong"}, false)
		if resp.StatusCode != 401 {
			t.Fatalf("attempt %d=%d", i, resp.StatusCode)
		}
	}
	resp, out, _ := c.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "test-password-123"}, false)
	if resp.StatusCode != 429 || out["error"] != "rate_limited" {
		t.Fatalf("lockout not enforced: %d %v", resp.StatusCode, out)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("Retry-After missing")
	}
	if ok, _ := s.Limiter().Allow("127.0.0.1"); ok {
		t.Fatal("limiter reports allow during lockout")
	}
}

func TestStatusAndTelemetryEndpoints(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	for _, key := range []string{"time", "version", "uptime_seconds", "mode", "core", "recovery", "wan", "adblock", "devices", "plugins", "storage", "stewards"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("status missing %q: %s", key, raw)
		}
	}
	wan := out["wan"].(map[string]any)
	for _, key := range []string{"rx_bps", "tx_bps", "daily_rx_bytes", "daily_tx_bytes", "upload_download_ratio", "pcdn_alert"} {
		if _, ok := wan[key]; !ok {
			t.Fatalf("wan missing %q", key)
		}
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/telemetry/history?range=6h", nil, false)
	if resp.StatusCode != 200 || out["bucket_seconds"] != float64(60) {
		t.Fatalf("history=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/telemetry/live?limit=5", nil, false)
	if resp.StatusCode != 200 || len(out["samples"].([]any)) != 5 {
		t.Fatalf("live=%d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodGet, "/api/v1/telemetry/history?range=99h", nil, false)
	if resp.StatusCode != 400 {
		t.Fatalf("invalid range=%d", resp.StatusCode)
	}
}

func TestSSEStreamDeliversSample(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/telemetry/stream", nil)
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("sse=%d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	go func() {
		time.Sleep(120 * time.Millisecond)
		be.Tick()
	}()
	buf := make([]byte, 512)
	deadline := time.Now().Add(3 * time.Second)
	var acc string
	for time.Now().Before(deadline) {
		n, err := resp.Body.Read(buf)
		acc += string(buf[:n])
		if strings.Contains(acc, "event: sample") {
			break
		}
		if err != nil {
			break
		}
	}
	if !strings.Contains(acc, "event: sample") || !strings.Contains(acc, `"rx_bps"`) {
		t.Fatalf("no sample frame: %q", acc)
	}
}

func TestDeviceEndpoints(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodGet, "/api/v1/devices", nil, false)
	devs := out["devices"].([]any)
	if resp.StatusCode != 200 || len(devs) != 6 {
		t.Fatalf("devices=%d %d", resp.StatusCode, len(devs))
	}
	mac := "02:11:22:33:44:04"
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/devices/"+mac, map[string]any{"role": "global", "alias": "PS5"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("patch=%d %s", resp.StatusCode, raw)
	}
	if out["role"] != "global" || out["alias"] != "PS5" {
		t.Fatalf("patched=%v", out)
	}
	resp, _, _ = c.do(http.MethodPatch, "/api/v1/devices/"+mac, map[string]any{"role": "bogus"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bad role=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodPatch, "/api/v1/devices/not-a-mac", map[string]any{"role": "smart"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bad mac=%d", resp.StatusCode)
	}
}

func TestProxyModeAndCoreEndpoints(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	t.Run("outlet rule count and subscription notices", func(t *testing.T) {
		resp, out, raw := c.do(http.MethodGet, "/api/v1/proxy/outlet", nil, false)
		markers, ok := out["notice_markers"].([]any)
		if resp.StatusCode != 200 || out["china_ip_rules_loaded"] != float64(5431) || !ok || len(markers) == 0 {
			t.Fatalf("outlet=%d %s", resp.StatusCode, raw)
		}
		// scene_rules keeps the console preview in sync with the backend lists.
		scenes, ok := out["scene_rules"].([]any)
		if !ok || len(scenes) == 0 {
			t.Fatalf("scene_rules missing: %s", raw)
		}
		ids := map[string]bool{}
		for _, item := range scenes {
			scene, _ := item.(map[string]any)
			id, _ := scene["id"].(string)
			ids[id] = true
			if scene["target"] != "DIRECT" && scene["target"] != "PROXY" {
				t.Fatalf("bad scene target: %+v", scene)
			}
			if domains, _ := scene["domains"].([]any); len(domains) == 0 {
				t.Fatalf("scene without domains: %+v", scene)
			}
		}
		if !ids["apple"] || !ids["microsoft"] || !ids["steam-store"] || !ids["steam-download"] {
			t.Fatalf("default scenes incomplete: %v", ids)
		}
	})
	for _, mode := range []string{"explicit", "tun_only", "hybrid", "bypass"} {
		resp, out, raw := c.do(http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": mode}, true)
		if resp.StatusCode != 200 {
			t.Fatalf("mode %s=%d %s", mode, resp.StatusCode, raw)
		}
		if out["mode"] != mode {
			t.Fatalf("mode echo=%v", out["mode"])
		}
	}
	resp, _, _ := c.do(http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": "nope"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bad mode=%d", resp.StatusCode)
	}
	resp, out, _ := c.do(http.MethodGet, "/api/v1/proxy/core", nil, false)
	if resp.StatusCode != 200 || out["driver"] != "meow-rs" {
		t.Fatalf("core=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/proxy/core/config", nil, false)
	if resp.StatusCode != 200 || !strings.Contains(out["yaml"].(string), "mixed-port") {
		t.Fatalf("core config=%d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodPut, "/api/v1/proxy/core/config", map[string]any{"yaml": ""}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("empty yaml=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodPut, "/api/v1/proxy/core/config", map[string]any{"yaml": "mixed-port: 7890\n"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("put yaml=%d", resp.StatusCode)
	}
	if be.CoreStatus().Running != (be.Status().Mode != model.ModeBypass) {
		t.Fatal("core running state inconsistent with mode")
	}
}

func TestAdblockPauseLogsAndLists(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodPost, "/api/v1/adblock/pause", map[string]any{"minutes": 5}, true)
	if resp.StatusCode != 200 || out["paused"] != true {
		t.Fatalf("pause=%d %v", resp.StatusCode, out)
	}
	ab := out["adblock"].(map[string]any)
	if ab["paused"] != true || ab["pause_remaining_seconds"].(float64) <= 0 {
		t.Fatalf("adblock after pause=%v", ab)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/adblock", nil, false)
	if resp.StatusCode != 200 || out["blocklist_domains"].(float64) < 90000 {
		t.Fatalf("adblock=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/adblock/resume", nil, true)
	if resp.StatusCode != 200 || out["paused"] != false {
		t.Fatalf("resume=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/adblock/logs?limit=10&action=blocked", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("logs=%d", resp.StatusCode)
	}
	entries := out["entries"].([]any)
	if len(entries) == 0 || len(entries) > 10 {
		t.Fatalf("entries=%d", len(entries))
	}
	for _, e := range entries {
		if e.(map[string]any)["action"] != "blocked" {
			t.Fatal("action filter ignored")
		}
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/adblock/whitelist", map[string]any{"domain": "shop.example.com"}, true)
	if resp.StatusCode != 200 || out["whitelist_domains"] != float64(1) {
		t.Fatalf("whitelist=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/adblock/manual", nil, false)
	if resp.StatusCode != 200 || len(out["whitelist"].([]any)) != 1 || out["whitelist"].([]any)[0] != "shop.example.com" {
		t.Fatalf("manual rules=%d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/adblock/whitelist", map[string]any{"domain": "bad domain"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bad domain=%d", resp.StatusCode)
	}
	resp, out, _ = c.do(http.MethodDelete, "/api/v1/adblock/whitelist/shop.example.com", nil, true)
	if resp.StatusCode != 200 || out["whitelist_domains"] != float64(0) {
		t.Fatalf("whitelist delete=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/adblock/blacklist", map[string]any{"domain": "ads.example.com"}, true)
	if resp.StatusCode != 200 || out["blacklist_domains"] != float64(1) {
		t.Fatalf("blacklist=%d %v", resp.StatusCode, out)
	}
}

func TestPluginEndpointsAndSchema(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodGet, "/api/v1/plugins", nil, false)
	if resp.StatusCode != 200 || len(out["plugins"].([]any)) != 3 {
		t.Fatalf("plugins=%d %v", resp.StatusCode, out)
	}
	resp, raw, _ := c.doRaw(http.MethodGet, "/api/v1/plugins/vpn-wireguard/ui-schema", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("schema=%d", resp.StatusCode)
	}
	schema, err := plugins.ParseUISchema(raw)
	if err != nil {
		t.Fatalf("shipped schema invalid: %v", err)
	}
	if len(schema.AllFields()) != 8 {
		t.Fatalf("fields=%d", len(schema.AllFields()))
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/plugins/vpn-wireguard/config", nil, false)
	if resp.StatusCode != 200 || out["config"] == nil {
		t.Fatalf("config=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodPut, "/api/v1/plugins/vpn-wireguard/config",
		map[string]any{"config": map[string]any{"listen_port": 51821, "private_key": "k", "address": "fd00::2/64", "mtu": 1380, "peer_name": "phone", "peer_public_key": "pub", "peer_allowed_ips": "fd00::/64", "keepalive": "25"}}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("put config=%d %v", resp.StatusCode, out)
	}
	got := out["config"].(map[string]any)
	if got["listen_port"] != float64(51821) {
		t.Fatalf("config=%v", got)
	}
	resp, _, _ = c.do(http.MethodPut, "/api/v1/plugins/vpn-wireguard/config",
		map[string]any{"config": map[string]any{"listen_port": 70000}}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("out of range accepted: %d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/plugins/http-gateway/stop", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("stop=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/plugins/net-socat-relay/disable", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("disable=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodDelete, "/api/v1/plugins/http-gateway", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("uninstall=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodDelete, "/api/v1/plugins/http-gateway", nil, true)
	if resp.StatusCode != 404 {
		t.Fatalf("double uninstall=%d", resp.StatusCode)
	}
}

func (c *client) doRaw(method, path string, body any, mutate bool) (*http.Response, []byte, map[string]any) {
	c.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.ts.URL+path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	if mutate && c.csrf != "" {
		req.Header.Set(auth.CSRFHeader, c.csrf)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, raw, out
}

func TestPluginInstallMultipart(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	cpk := buildTestCPK(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("package", "demo.cpk")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(cpk); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/plugins/install", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(auth.CSRFHeader, c.csrf)
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("install=%d %s", resp.StatusCode, raw)
	}
	var rec map[string]any
	_ = json.Unmarshal(raw, &rec)
	if rec["id"] != "demo-plugin" {
		t.Fatalf("installed=%v", rec)
	}
	// Duplicate install must be rejected by the conflict gate.
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	fw, _ = mw.CreateFormFile("package", "demo.cpk")
	_, _ = fw.Write(cpk)
	_ = mw.Close()
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/plugins/install", &buf)
	req2.Header.Set("Content-Type", mw.FormDataContentType())
	req2.Header.Set(auth.CSRFHeader, c.csrf)
	for _, ck := range c.jar {
		req2.AddCookie(ck)
	}
	resp2, err := c.hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 409 || !strings.Contains(string(raw2), "install_rejected") {
		t.Fatalf("duplicate install=%d %s", resp2.StatusCode, raw2)
	}
}

func TestNotificationEndpoints(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodGet, "/api/v1/notifications", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("notifications=%d", resp.StatusCode)
	}
	chans := out["channels"].([]any)
	if len(chans) != 6 {
		t.Fatalf("channels=%d", len(chans))
	}
	for _, ch := range chans {
		target, _ := ch.(map[string]any)["target"].(string)
		if strings.Contains(target, "SECRET") {
			t.Fatal("secret leaked in channel view")
		}
	}
	resp, out, _ = c.do(http.MethodPatch, "/api/v1/notifications",
		map[string]any{"cooldown_minutes": 15, "preferences": map[string]bool{"pcdn_ratio": false}}, true)
	if resp.StatusCode != 200 || out["cooldown_minutes"] != float64(15) {
		t.Fatalf("patch=%d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/notifications/test", map[string]any{"channel": "pushplus"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("test send=%d", resp.StatusCode)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/notifications/test", map[string]any{"channel": "telegram"}, true)
	if resp.StatusCode != 502 || out["error"] != "delivery_failed" {
		t.Fatalf("disabled channel=%d %v", resp.StatusCode, out)
	}
}

func TestHABearerEndpoints(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ha/state", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("no bearer=%d", resp.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ha/state", nil)
	req2.Header.Set("Authorization", "Bearer "+be.HAToken())
	resp2, err := c.hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("ha state=%d %s", resp2.StatusCode, raw)
	}
	var state map[string]any
	_ = json.Unmarshal(raw, &state)
	if state["presence"].(map[string]any)["online"] != true {
		t.Fatalf("presence=%v", state["presence"])
	}
	// Action.
	body, _ := json.Marshal(map[string]any{"action": "proxy_mode", "mode": "bypass"})
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ha/action", bytes.NewReader(body))
	req3.Header.Set("Authorization", "Bearer "+be.HAToken())
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := c.hc.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	raw3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != 200 || !strings.Contains(string(raw3), "bypass") {
		t.Fatalf("ha action=%d %s", resp3.StatusCode, raw3)
	}
	// Session auth must NOT be enough for the HA surface.
	req4, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ha/state", nil)
	req4.Header.Set("Authorization", "Bearer wrong")
	resp4, _ := c.hc.Do(req4)
	resp4.Body.Close()
	if resp4.StatusCode != 401 {
		t.Fatalf("wrong bearer=%d", resp4.StatusCode)
	}
}

func TestSecurityVendorsStorageSystem(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodGet, "/api/v1/security", nil, false)
	if resp.StatusCode != 200 || out["sec_guard"] != true {
		t.Fatalf("security=%d %v", resp.StatusCode, out)
	}
	su := out["silent_upgrade"].(map[string]any)
	if su["all_locked"] != true || su["read_only"] != true {
		t.Fatalf("silent upgrade=%v", su)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/vendors", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("vendors=%d", resp.StatusCode)
	}
	uu := out["uu"].(map[string]any)
	if uu["running"] != true {
		t.Fatalf("uu=%v", uu)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/storage", nil, false)
	if resp.StatusCode != 200 || out["plugin_floor_bytes"] != float64(config.DefaultFlashFloorBytes) {
		t.Fatalf("storage=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/system/info", nil, false)
	if resp.StatusCode != 200 || out["api_version"] != "v1" {
		t.Fatalf("system info=%d %v", resp.StatusCode, out)
	}
	hw, _ := out["hardware"].(map[string]any)
	limits, _ := out["limits"].(map[string]any)
	if hw["tier"] != "standard" || limits["resource_tier"] != "standard" || limits["core_memory_limit_mb"] != float64(128) || limits["plugin_memory_cap_mb"] != float64(32) || limits["max_snapshots"] != float64(5) {
		t.Fatalf("system info hardware/limits mismatch: hw=%v limits=%v", hw, limits)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/system/health", nil, false)
	if resp.StatusCode != 200 || out["status"] == nil {
		t.Fatalf("health=%d %v", resp.StatusCode, out)
	}
}

func TestWOLAndIPv6Endpoints(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodGet, "/api/v1/wol", nil, false)
	if resp.StatusCode != 200 || len(out["devices"].([]any)) != 2 {
		t.Fatalf("wol=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/wol", map[string]any{"id": "tv", "name": "电视", "mac": "02:aa:bb:cc:dd:03", "broadcast": "192.168.5.255"}, true)
	if resp.StatusCode != 201 || out["port"] != float64(9) {
		t.Fatalf("add wol=%d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/wol", map[string]any{"mac": "bad"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bad wol=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/wol/tv/wake", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("wake=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodDelete, "/api/v1/wol/tv", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("delete wol=%d", resp.StatusCode)
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/ipv6", nil, false)
	if resp.StatusCode != 200 || len(out["rules"].([]any)) != 1 {
		t.Fatalf("ipv6=%d %v", resp.StatusCode, out)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/ipv6",
		map[string]any{"name": "cam", "suffix": "::beef:1", "ports": []int{8555, 8554}, "proto": "both", "enabled": true}, true)
	if resp.StatusCode != 201 {
		t.Fatalf("ipv6 add=%d %v", resp.StatusCode, out)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/ipv6",
		map[string]any{"name": "bad", "suffix": "2001:db8::1", "ports": []int{80}, "proto": "tcp"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("full address accepted=%d", resp.StatusCode)
	}
	resp, _, _ = c.do(http.MethodDelete, "/api/v1/ipv6/"+out["id"].(string), nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("ipv6 delete=%d", resp.StatusCode)
	}
}

func TestRecoveryAndSafeMode(t *testing.T) {
	_, be, ts := testServer(t, true)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodGet, "/api/v1/recovery", nil, false)
	if resp.StatusCode != 200 || out["safe_mode"] != false {
		t.Fatalf("recovery=%d %v", resp.StatusCode, out)
	}
	for i := 0; i < 3; i++ {
		resp, _, _ = c.do(http.MethodPost, "/api/v1/recovery/simulate-crash", nil, true)
		if resp.StatusCode != 200 {
			t.Fatalf("crash %d=%d", i, resp.StatusCode)
		}
	}
	resp, out, _ = c.do(http.MethodGet, "/api/v1/recovery", nil, false)
	if out["safe_mode"] != true || out["state"] != "safe_mode" {
		t.Fatalf("safe mode not entered: %v", out)
	}
	if be.Status().Mode != model.ModeBypass {
		t.Fatal("safe mode did not fall back to bypass")
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": "hybrid"}, true)
	if resp.StatusCode != 409 {
		t.Fatalf("mode change in safe mode=%d", resp.StatusCode)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/recovery/exit-safe-mode", nil, true)
	if resp.StatusCode != 200 || out["safe_mode"] != false {
		t.Fatalf("exit safe mode=%d %v", resp.StatusCode, out)
	}
}

func TestSimulateCrashHiddenInProduction(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, _, _ := c.do(http.MethodPost, "/api/v1/recovery/simulate-crash", nil, true)
	if resp.StatusCode != 404 {
		t.Fatalf("production crash simulation exposed: %d", resp.StatusCode)
	}
}

func TestSPAAndPanelServing(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	resp, raw, _ := c.doRaw(http.MethodGet, "/", nil, false)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "ZTEPlus") {
		t.Fatalf("index=%d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type=%q", ct)
	}
	// History fallback for a client-side route.
	resp, _, _ = c.doRaw(http.MethodGet, "/devices/02:11:22:33:44:01", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("history fallback=%d", resp.StatusCode)
	}
	// API paths never fall back to the SPA.
	resp, apiRaw, _ := c.doRaw(http.MethodGet, "/api/v1/unknown", nil, false)
	if resp.StatusCode == 200 && strings.Contains(string(apiRaw), "<!doctype html>") {
		t.Fatal("api path served SPA")
	}
	// Panel disabled without --panel-dir.
	resp, out, _ := c.do(http.MethodGet, "/panel/", nil, false)
	if resp.StatusCode != 404 || out["error"] != "panel_disabled" {
		t.Fatalf("panel=%d %v", resp.StatusCode, out)
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("CSP header missing")
	}
}

func TestPanelServesPreGzipped(t *testing.T) {
	dir := t.TempDir()
	gz := gzipBytes(t, []byte("console.log('zashboard');"))
	if err := writeFile(dir, "index.html.gz", gz); err != nil {
		t.Fatal(err)
	}
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)
	s := server.New(be, server.Config{Listen: "127.0.0.1:0", PanelDir: dir, CoreAPIBase: be.CoreAPIBase()})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/panel/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("panel=%d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("encoding=%q", resp.Header.Get("Content-Encoding"))
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != string(gz) {
		t.Fatal("pre-gzipped bytes not served verbatim")
	}
}

func TestCoreProxyStripsPrefixAndInjectsSecret(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/core/version", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("core proxy=%d %s", resp.StatusCode, raw)
	}
	if out["version"] == nil {
		t.Fatalf("core proxy body=%v", out)
	}
	// Zashboard providers endpoints return structured maps (never fallback mock).
	for _, ep := range []string{"/api/core/providers/proxies", "/api/core/providers/rules"} {
		resp, out, raw = c.do(http.MethodGet, ep, nil, false)
		if resp.StatusCode != 200 || out["providers"] == nil {
			t.Fatalf("%s=%d %s", ep, resp.StatusCode, raw)
		}
	}
	// Empty ?token= query param (sent by zashboard WebSockets) is overwritten
	// with the real core secret before reaching the upstream core API.
	resp, out, raw = c.do(http.MethodGet, "/api/core/version?token=", nil, false)
	if resp.StatusCode != 200 || out["version"] == nil {
		t.Fatalf("token query rewrite=%d %s", resp.StatusCode, raw)
	}
	// Unauthenticated core proxy is rejected.
	anon := newClient(t, ts)
	resp, _, _ = anon.do(http.MethodGet, "/api/core/version", nil, false)
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous core proxy=%d", resp.StatusCode)
	}
	// WebSocket upgrade from a foreign Origin must be rejected.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/core/connections", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp2, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 403 {
		t.Fatalf("foreign WS origin=%d", resp2.StatusCode)
	}
}

func TestUnknownJSONFieldRejected(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, _ := c.do(http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": "bypass", "extra": 1}, true)
	if resp.StatusCode != 400 || out["error"] != "invalid_json" {
		t.Fatalf("unknown field=%d %v", resp.StatusCode, out)
	}
}

func TestPasswordChangeInvalidatesOtherSessions(t *testing.T) {
	s, _, ts := testServer(t, false)
	a := newClient(t, ts)
	a.login()
	b := newClient(t, ts)
	b.login()
	resp, _, _ := a.do(http.MethodPost, "/api/v1/auth/password", map[string]any{
		"current_password": "test-password-123", "new_password": "a-new-password-456",
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("password change=%d", resp.StatusCode)
	}
	resp, _, _ = b.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 401 {
		t.Fatalf("other session survived password change: %d", resp.StatusCode)
	}
	if s.Sessions().Count() != 1 {
		t.Fatalf("session count=%d", s.Sessions().Count())
	}
	resp, _, _ = a.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"password": "a-new-password-456"}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("login with new password=%d", resp.StatusCode)
	}
}

func TestRememberLoginModesAndLogoutAll(t *testing.T) {
	_, be, ts := testServer(t, false)

	// 1) Session mode produces a browser-session cookie (no Expires / MaxAge).
	sessClient := newClient(t, ts)
	resp, out, raw := sessClient.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "test-password-123",
		"remember": "session",
	}, false)
	if resp.StatusCode != 200 || out["remember"] != "session" || out["persistent"] != false {
		t.Fatalf("session login = %d %s", resp.StatusCode, raw)
	}
	if len(sessClient.jar) == 0 || !sessClient.jar[0].Expires.IsZero() || sessClient.jar[0].MaxAge != 0 {
		t.Fatalf("session mode cookie unexpectedly persistent: %+v", sessClient.jar[0])
	}

	// 2) Persistent 30d mode sets Expires/MaxAge and survives a fresh Server instance.
	longClient := newClient(t, ts)
	resp, out, raw = longClient.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "test-password-123",
		"remember": "30d",
	}, false)
	if resp.StatusCode != 200 || out["remember"] != "30d" || out["persistent"] != true {
		t.Fatalf("30d login = %d %s", resp.StatusCode, raw)
	}
	longClient.csrf, _ = out["csrf_token"].(string)
	if len(longClient.jar) == 0 || longClient.jar[0].MaxAge < 29*86400 {
		t.Fatalf("30d cookie missing long MaxAge: %+v", longClient.jar[0])
	}

	// Spin up a brand new Server backed by the same Backend (simulating reboot).
	s2 := server.New(be, server.Config{
		Listen: "127.0.0.1:0", CoreAPIBase: be.CoreAPIBase(),
		CoreAPISecret: "devmock-core-secret",
	})
	ts2 := httptest.NewServer(s2.Handler())
	defer ts2.Close()
	longClient.ts = ts2

	resp, out, raw = longClient.do(http.MethodGet, "/api/v1/auth/session", nil, false)
	if resp.StatusCode != 200 || out["remember"] != "30d" || out["persistent"] != true {
		t.Fatalf("persistent session failed across restart: %d %s", resp.StatusCode, raw)
	}

	// 3) Logout-all bumps epoch and immediately invalidates another persistent client.
	other := newClient(t, ts2)
	resp, out, _ = other.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "test-password-123",
		"remember": "persistent",
	}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("other login = %d", resp.StatusCode)
	}
	other.csrf, _ = out["csrf_token"].(string)

	resp, _, raw = longClient.do(http.MethodPost, "/api/v1/auth/logout-all", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("logout-all = %d %s", resp.StatusCode, raw)
	}
	resp, _, _ = other.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 401 {
		t.Fatalf("other persistent client survived logout-all: %d", resp.StatusCode)
	}

	// 4) Invalid remember mode returns 400.
	resp, out, _ = other.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "test-password-123",
		"remember": "forever-invalid",
	}, false)
	if resp.StatusCode != 400 || out["error"] != "invalid_remember" {
		t.Fatalf("invalid remember = %d %v", resp.StatusCode, out)
	}
}

// TestListenAddrReportsBoundPort verifies that a :0 listener reports the real
// port once Start has bound the socket.
func TestListenAddrReportsBoundPort(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	s := server.New(be, server.Config{Listen: "127.0.0.1:0", CoreAPIBase: be.CoreAPIBase()})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("start: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("server did not stop")
		}
	})

	// ListenAddr must eventually expose the concrete bound address.
	var addr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		addr = s.ListenAddr()
		if addr != "127.0.0.1:0" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("ListenAddr()=%q not host:port: %v", addr, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("host=%q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		t.Fatalf("ListenAddr()=%q did not report a real port", addr)
	}
	// The reported address must actually accept connections.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.Close()
}

// ---- helpers ----

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := newGzipWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeFile(dir, name string, data []byte) error {
	return writeFileMode(dir, name, data)
}

func buildTestCPK(t *testing.T) []byte {
	t.Helper()
	return buildCPKWithID(t, "demo-plugin")
}

var _ = fmt.Sprintf
var _ = dnsguard.LogEntry{}
var _ = stewards.Delivery{}
var _ = context.Background
