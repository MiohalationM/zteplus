package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"zteplus/internal/auth"
)

func (c *client) doMultipart(path string, fields map[string]string, fileField, filename string, fileData []byte) (*http.Response, map[string]any, []byte) {
	c.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			c.t.Fatal(err)
		}
	}
	if fileField != "" {
		fw, err := mw.CreateFormFile(fileField, filename)
		if err != nil {
			c.t.Fatal(err)
		}
		if _, err := fw.Write(fileData); err != nil {
			c.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		c.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, c.ts.URL+path, &buf)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(auth.CSRFHeader, c.csrf)
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out, raw
}

func TestOnboardingAPIAndOldUserDefault(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d %s", resp.StatusCode, raw)
	}
	on, ok := out["onboarding"].(map[string]any)
	if !ok || on["needed"] != false || on["has_subscription"] != true {
		t.Fatalf("devmock onboarding should default false with subscription: %v", out["onboarding"])
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/onboarding", map[string]any{"action": "reopen"}, true)
	if resp.StatusCode != 200 || out["needed"] != true || out["completed"] != false {
		t.Fatalf("reopen=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/onboarding", map[string]any{"action": "complete"}, true)
	if resp.StatusCode != 200 || out["needed"] != false || out["completed"] != true {
		t.Fatalf("complete=%d %s", resp.StatusCode, raw)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/system/onboarding", map[string]any{"action": "bogus"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bogus action=%d", resp.StatusCode)
	}
	// Unauthenticated reads are rejected.
	anon := newClient(t, ts)
	if resp, _, _ := anon.do(http.MethodGet, "/api/v1/system/update", nil, false); resp.StatusCode != 401 {
		t.Fatalf("anon update status=%d", resp.StatusCode)
	}
	if resp, _, _ := anon.do(http.MethodGet, "/api/v1/rules/china-ip", nil, false); resp.StatusCode != 401 {
		t.Fatalf("anon rules status=%d", resp.StatusCode)
	}
}

func TestSelfUpdateAPIThroughServer(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/system/update", nil, false)
	if resp.StatusCode != 200 || out["package_path"] == nil || out["state"] == nil {
		t.Fatalf("status=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/check", map[string]any{
		"manifest_url": "https://example.invalid/zteplus/release.json",
	}, true)
	if resp.StatusCode != 200 || out["has_update"] != true || out["latest_version"] != "1.0.0-dev-mock" {
		t.Fatalf("check=%d %s", resp.StatusCode, raw)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/system/update/check", map[string]any{
		"manifest_url": "http://example.invalid/release.json",
	}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("insecure manifest check=%d", resp.StatusCode)
	}

	// Offline upload preview -> apply -> confirm -> rollback.
	resp, out, raw = c.doMultipart("/api/v1/system/update/preview", map[string]string{"version": "0.5.0"}, "package", "zteplus.xz", []byte("fake-xz-package"))
	if resp.StatusCode != 200 || out["confirm"] == "" || out["signature_state"] != "unsigned" {
		t.Fatalf("upload preview=%d %s", resp.StatusCode, raw)
	}
	confirm, _ := out["confirm"].(string)
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/apply", map[string]any{"confirm": confirm}, true)
	if resp.StatusCode != 200 || out["pending"] != true {
		t.Fatalf("apply=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodGet, "/api/v1/system/update", nil, false)
	if resp.StatusCode != 200 || out["pending"] != true || out["config_backup_exists"] != nil {
		t.Fatalf("update status after apply=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 200 || out["update_pending"] != true {
		t.Fatalf("status update_pending after apply=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodDelete, "/api/v1/system/update/backup", nil, true)
	if resp.StatusCode != http.StatusLocked || out["code"] != "update_pending_readonly" {
		t.Fatalf("delete while pending=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/confirm", nil, true)
	if resp.StatusCode != 200 || out["pending"] != false {
		t.Fatalf("confirm=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodGet, "/api/v1/status", nil, false)
	if resp.StatusCode != 200 || out["update_pending"] == true {
		t.Fatalf("status update_pending after confirm=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/rollback", map[string]any{"reason": "test"}, true)
	if resp.StatusCode != 200 || out["ok"] != true || out["config_restored"] != nil {
		t.Fatalf("rollback=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodDelete, "/api/v1/system/update/backup", nil, true)
	if resp.StatusCode != 200 || out["freed_bytes"].(float64) <= 0 {
		t.Fatalf("delete backup=%d %s", resp.StatusCode, raw)
	}

	// JSON fetch preview from a manifest URL.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/update/preview", map[string]any{
		"action": "fetch", "manifest_url": "https://example.invalid/zteplus/release.json",
	}, true)
	if resp.StatusCode != 200 || out["confirm"] == "" {
		t.Fatalf("fetch preview=%d %s", resp.StatusCode, raw)
	}
}

func TestChinaIPRulesAPIThroughServer(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/rules/china-ip", nil, false)
	if resp.StatusCode != 200 || out["exists"] != true || out["path"] == nil {
		t.Fatalf("status=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.doMultipart("/api/v1/rules/china-ip", map[string]string{"action": "preview"}, "file", "china-ip.mrs", []byte("new-mrs-rules"))
	if resp.StatusCode != 200 || out["confirm"] == "" || out["sha256"] == nil {
		t.Fatalf("preview=%d %s", resp.StatusCode, raw)
	}
	confirm, _ := out["confirm"].(string)
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{"action": "apply", "confirm": confirm}, true)
	if resp.StatusCode != 200 || out["ok"] != true || out["status"] == nil {
		t.Fatalf("apply=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{"action": "rollback"}, true)
	if resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("rollback=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{
		"action": "preview", "url": "http://example.invalid/china-ip.mrs",
	}, true)
	if resp.StatusCode != 409 || !strings.Contains(string(raw), "HTTPS") {
		t.Fatalf("http url preview=%d %s", resp.StatusCode, raw)
	}
	// Curated presets let the console offer one-click sources without hard-coding URLs.
	resp, out, raw = c.do(http.MethodGet, "/api/v1/rules/china-ip", nil, false)
	presets, ok := out["presets"].([]any)
	if resp.StatusCode != 200 || !ok || len(presets) < 2 {
		t.Fatalf("presets missing=%d %s", resp.StatusCode, raw)
	}
	first, _ := presets[0].(map[string]any)
	if first["id"] != "metacubex-jsdelivr" || !strings.HasPrefix(first["url"].(string), "https://") {
		t.Fatalf("unexpected preset: %+v", first)
	}
	// One-click update works without preview/confirm and detects unchanged repeat.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{
		"action": "update", "url": first["url"],
	}, true)
	if resp.StatusCode != 200 || out["ok"] != true || out["unchanged"] == true {
		t.Fatalf("one-click update=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{
		"action": "update", "url": first["url"],
	}, true)
	if resp.StatusCode != 200 || out["ok"] != true || out["unchanged"] != true {
		t.Fatalf("repeat one-click update=%d %s", resp.StatusCode, raw)
	}
	// Auto-update settings toggle cleanly.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{
		"action": "settings", "auto_update": false,
	}, true)
	if resp.StatusCode != 200 || out["auto_update"] != false {
		t.Fatalf("settings off=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-ip", map[string]any{
		"action": "settings", "auto_update": true, "preset_id": "metacubex-github",
	}, true)
	if resp.StatusCode != 200 || out["auto_update"] != true || out["preset_id"] != "metacubex-github" {
		t.Fatalf("settings on=%d %s", resp.StatusCode, raw)
	}
}

func TestCoreConfigResetAPI(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	// Edit core YAML -> outlet reports custom=true.
	customYAML := "mixed-port: 7890\nredir-port: 7892\nmode: rule\n# custom edit\n"
	resp, _, raw := c.do(http.MethodPut, "/api/v1/proxy/core/config", map[string]any{"yaml": customYAML}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("put custom yaml=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw := c.do(http.MethodGet, "/api/v1/proxy/outlet", nil, false)
	if resp.StatusCode != 200 || out["custom"] != true {
		t.Fatalf("expected custom=true after edit: %d %s", resp.StatusCode, raw)
	}

	// Reset without CSRF must be rejected.
	resp, _, _ = c.do(http.MethodPost, "/api/v1/proxy/config/reset", nil, false)
	if resp.StatusCode != 403 {
		t.Fatalf("reset without CSRF=%d want 403", resp.StatusCode)
	}

	// Reset restores managed config and clears custom=false.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/proxy/config/reset", nil, true)
	if resp.StatusCode != 200 || out["running"] != true {
		t.Fatalf("reset=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodGet, "/api/v1/proxy/outlet", nil, false)
	if resp.StatusCode != 200 || out["custom"] == true {
		t.Fatalf("expected custom=false after reset: %d %s", resp.StatusCode, raw)
	}
	// Alias path also works.
	resp, _, raw = c.do(http.MethodPost, "/api/v1/proxy/core/config/reset", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("alias reset=%d %s", resp.StatusCode, raw)
	}

	// Bypass mode returns 409.
	resp, _, raw = c.do(http.MethodPost, "/api/v1/proxy/mode", map[string]any{"mode": "bypass"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("bypass=%d %s", resp.StatusCode, raw)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/proxy/config/reset", nil, true)
	if resp.StatusCode != 409 {
		t.Fatalf("reset in bypass=%d want 409", resp.StatusCode)
	}
}

func TestIPv6RulePatchAPI(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	resp, added, raw := c.do(http.MethodPost, "/api/v1/ipv6", map[string]any{
		"name": "cam", "suffix": "::beef:1", "ports": []int{8554}, "proto": "tcp", "enabled": true,
	}, true)
	if resp.StatusCode != 201 {
		t.Fatalf("add=%d %s", resp.StatusCode, raw)
	}
	id := added["id"].(string)

	// Toggle enabled via canonical path.
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ipv6/"+id, map[string]any{"enabled": false}, true)
	if resp.StatusCode != 200 || out["enabled"] != false || out["name"] != "cam" || out["proto"] != "tcp" {
		t.Fatalf("patch toggle=%d %s", resp.StatusCode, raw)
	}

	// Edit note alias, suffix, ports, proto via /network/ipv6/{id} alias.
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/network/ipv6/"+id, map[string]any{
		"note": "NAS HTTPS", "suffix": "::cafe:2", "ports": []int{8443, 443}, "proto": "both", "enabled": true,
	}, true)
	if resp.StatusCode != 200 || out["name"] != "NAS HTTPS" || out["suffix"] != "::cafe:2" || out["proto"] != "both" || out["enabled"] != true {
		t.Fatalf("patch edit=%d %s", resp.StatusCode, raw)
	}

	// Invalid suffix rejected with 400 and leaves rule intact.
	resp, _, _ = c.do(http.MethodPatch, "/api/v1/ipv6/"+id, map[string]any{"suffix": "2001:db8::1"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("invalid suffix=%d want 400", resp.StatusCode)
	}

	// Unknown ID returns 404.
	resp, _, _ = c.do(http.MethodPatch, "/api/v1/ipv6/does-not-exist", map[string]any{"enabled": false}, true)
	if resp.StatusCode != 404 {
		t.Fatalf("unknown id=%d want 404", resp.StatusCode)
	}
}

func TestHATokenManagementAPI(t *testing.T) {
	_, be, ts := testServer(t, false)
	anon := newClient(t, ts)
	if resp, _, _ := anon.do(http.MethodGet, "/api/v1/system/ha-token", nil, false); resp.StatusCode != 401 {
		t.Fatalf("anon GET=%d want 401", resp.StatusCode)
	}
	// HA bearer token must NOT grant access to admin token management endpoints.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ha/token", nil)
	req.Header.Set("Authorization", "Bearer "+be.HAToken())
	respBearer, err := anon.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBearer.Body.Close()
	if respBearer.StatusCode != 401 {
		t.Fatalf("bearer GET /ha/token=%d want 401", respBearer.StatusCode)
	}

	c := newClient(t, ts)
	c.login()

	// GET returns configured+masked without leaking plaintext token.
	initialToken := be.HAToken()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/system/ha-token", nil, false)
	if resp.StatusCode != 200 || out["configured"] != true || out["masked"] == "" || out["token"] != nil {
		t.Fatalf("GET=%d %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), initialToken) {
		t.Fatalf("GET leaked plaintext HA token: %s", raw)
	}

	// POST without CSRF is rejected.
	if resp, _, _ = c.do(http.MethodPost, "/api/v1/system/ha-token", nil, false); resp.StatusCode != 403 {
		t.Fatalf("POST without CSRF=%d want 403", resp.StatusCode)
	}

	// POST generates a fresh token and returns it once.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/system/ha-token", nil, true)
	newTok, _ := out["token"].(string)
	if resp.StatusCode != 200 || out["configured"] != true || len(newTok) < 40 || newTok == initialToken || out["masked"] == "" {
		t.Fatalf("POST=%d %s", resp.StatusCode, raw)
	}
	// Subsequent GET on alias still hides plaintext.
	resp, out, raw = c.do(http.MethodGet, "/api/v1/ha/token", nil, false)
	if resp.StatusCode != 200 || out["configured"] != true || out["token"] != nil || strings.Contains(string(raw), newTok) {
		t.Fatalf("GET after rotate=%d %s", resp.StatusCode, raw)
	}
	// New token authenticates /api/v1/ha/state; old token is rejected.
	checkHA := func(tok string, want int) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ha/state", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		res, err := anon.hc.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("ha/state with token len=%d got %d want %d", len(tok), res.StatusCode, want)
		}
	}
	checkHA(initialToken, 401)
	checkHA(newTok, 200)

	// DELETE clears token and disables HA bearer auth immediately.
	resp, out, raw = c.do(http.MethodDelete, "/api/v1/system/ha-token", nil, true)
	if resp.StatusCode != 200 || out["configured"] != false || out["token"] != nil {
		t.Fatalf("DELETE=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodGet, "/api/v1/system/ha-token", nil, false)
	if resp.StatusCode != 200 || out["configured"] != false || out["masked"] != nil {
		t.Fatalf("GET after DELETE=%d %s", resp.StatusCode, raw)
	}
	checkHA(newTok, 401)
}

func TestAdblockPauseDurationsAndEnableToggleAPI(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	for _, mins := range []int{5, 15, 60} {
		resp, out, raw := c.do(http.MethodPost, "/api/v1/adblock/pause", map[string]any{"minutes": mins}, true)
		if resp.StatusCode != 200 || out["paused"] != true || out["remaining_seconds"] != float64(mins*60) {
			t.Fatalf("pause %d=%d %s", mins, resp.StatusCode, raw)
		}
	}

	resp, out, raw := c.do(http.MethodPatch, "/api/v1/adblock", map[string]any{"enabled": false}, true)
	if resp.StatusCode != 200 || out["enabled"] != false || out["smart_running"] != false || out["real_running"] != false {
		t.Fatalf("disable=%d %s", resp.StatusCode, raw)
	}

	resp, out, raw = c.do(http.MethodPost, "/api/v1/adblock/enable", nil, true)
	if resp.StatusCode != 200 || out["enabled"] != true || out["smart_running"] != true || out["real_running"] != true || out["paused"] != false {
		t.Fatalf("enable=%d %s", resp.StatusCode, raw)
	}

	resp, _, _ = c.do(http.MethodPatch, "/api/v1/adblock", map[string]any{}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("empty patch=%d want 400", resp.StatusCode)
	}
}
