package server_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestDNSHostsRoundTrip(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	body := map[string]any{
		"hosts": []map[string]any{
			{"domain": "nas.lan", "ip": "192.168.5.10", "enabled": true, "note": "书房 NAS"},
			{"domain": "ha.lan", "ip": "192.168.5.20", "enabled": false},
		},
	}
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/dns", body, true)
	if resp.StatusCode != 200 {
		t.Fatalf("PATCH /dns=%d %s", resp.StatusCode, raw)
	}
	cfg := out["config"].(map[string]any)
	hosts, ok := cfg["hosts"].([]any)
	if !ok || len(hosts) != 2 {
		t.Fatalf("hosts=%v", cfg["hosts"])
	}
	first := hosts[0].(map[string]any)
	if first["domain"] != "nas.lan" || first["ip"] != "192.168.5.10" || first["enabled"] != true || first["note"] != "书房 NAS" {
		t.Fatalf("host[0]=%v", first)
	}
	if hosts[1].(map[string]any)["enabled"] != false {
		t.Fatalf("host[1]=%v", hosts[1])
	}

	// The mock backend persists the change for a later GET.
	resp, out, _ = c.do(http.MethodGet, "/api/v1/dns", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /dns=%d", resp.StatusCode)
	}
	if got := out["config"].(map[string]any)["hosts"].([]any); len(got) != 2 {
		t.Fatalf("hosts not persisted: %v", got)
	}
}

func TestDNSHostsRejectsInvalid(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	for _, host := range []map[string]any{
		{"domain": "nas lan", "ip": "192.168.5.10", "enabled": true},
		{"domain": "nas.lan", "ip": "0.0.0.0", "enabled": true},
		{"domain": "192.168.5.10", "ip": "192.168.5.10", "enabled": true},
		{"domain": "*.lan", "ip": "192.168.5.10", "enabled": true},
	} {
		body := map[string]any{"hosts": []map[string]any{host}}
		resp, out, raw := c.do(http.MethodPatch, "/api/v1/dns", body, true)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid host accepted: %d %s", resp.StatusCode, raw)
		}
		if out["error"] != "invalid_dns" {
			t.Fatalf("error=%v", out["error"])
		}
	}
}

func TestSystemDoctorEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodPost, "/api/v1/system/doctor", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("POST /system/doctor=%d %s", resp.StatusCode, raw)
	}
	if out["checked_at"] == "" || out["checked_at"] == nil {
		t.Fatalf("checked_at missing: %s", raw)
	}
	switch out["overall"] {
	case "ok", "warn", "fail":
	default:
		t.Fatalf("overall=%v", out["overall"])
	}
	if _, ok := out["duration_ms"]; !ok {
		t.Fatalf("duration_ms missing: %s", raw)
	}
	checks, ok := out["checks"].([]any)
	if !ok || len(checks) != 4 {
		t.Fatalf("checks=%v", out["checks"])
	}
	for _, want := range []string{"clock", "wan", "dns", "adblock_storage"} {
		found := false
		for _, raw := range checks {
			if raw.(map[string]any)["id"] == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("check %q missing: %s", want, raw)
		}
	}
}

func TestSystemClockSyncEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodPost, "/api/v1/system/clock/sync", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("POST /system/clock/sync=%d %s", resp.StatusCode, raw)
	}
	for _, key := range []string{"time", "build_epoch", "clamped", "sntp_ok", "suspect"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("clock.%s missing: %s", key, raw)
		}
	}
}

func TestSystemDiagnosticsExportEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodPost, "/api/v1/system/diagnostics/export", map[string]any{"include_doctor": false}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("POST /system/diagnostics/export=%d %s", resp.StatusCode, raw)
	}
	if name, _ := out["filename"].(string); !strings.HasPrefix(name, "zteplus-diag-") || !strings.HasSuffix(name, ".json") {
		t.Fatalf("filename=%v", out["filename"])
	}
	if out["generated_at"] == nil || out["size_bytes"] == nil {
		t.Fatalf("metadata missing: %s", raw)
	}
	content, _ := out["content"].(string)
	if !strings.Contains(content, `"meta"`) {
		t.Fatalf("content missing meta: %s", raw)
	}
	if strings.Contains(content, "devmock-core-secret") || strings.Contains(content, "devmock-ha-token") {
		t.Fatal("diagnostics leaked a devmock secret")
	}
	redacted, ok := out["redacted_fields"].([]any)
	if !ok || len(redacted) == 0 {
		t.Fatalf("redacted_fields=%v", out["redacted_fields"])
	}
}

func TestSystemDoctorRequiresCSRF(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	for _, path := range []string{"/api/v1/system/doctor", "/api/v1/system/clock/sync", "/api/v1/system/diagnostics/export"} {
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, ck := range c.jar {
			req.AddCookie(ck)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s without CSRF=%d", path, resp.StatusCode)
		}
	}
}

func TestSystemEndpointsRequireSession(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	for _, path := range []string{"/api/v1/system/doctor", "/api/v1/system/clock/sync", "/api/v1/system/diagnostics/export"} {
		resp, out, _ := c.do(http.MethodPost, path, map[string]any{}, true)
		if resp.StatusCode != http.StatusUnauthorized || out["error"] != "unauthorized" {
			t.Fatalf("%s unauthenticated=%d %v", path, resp.StatusCode, out)
		}
	}
}

func TestLocalNetworkSummaryAndReadOnlyTools(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	const path = "/api/v1/system/network-summary"
	resp, _, _ := c.do(http.MethodGet, path, nil, false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status %d", resp.StatusCode)
	}
	c.login()
	resp, out, raw := c.do(http.MethodGet, path, nil, false)
	if resp.StatusCode != http.StatusOK || out["collected_at"] == nil || out["band_quality"] == nil || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing local observations")
	}
	check := func(body []byte) {
		t.Helper()
		for _, s := range []string{"device_name", "MacBook", "mac\"", "ssid", "iface", "MOCKPMK", "ip_addr", "hostname", "device_id"} {
			if strings.Contains(string(body), s) {
				t.Fatal("raw station data in summary")
			}
		}
	}
	check(raw)
	tok := enableAI(t, c)
	code, p, failed, raw := mcpCallTool(t, ts, tok, "stock_wifi_status", map[string]any{"summary_only": true})
	if code != 200 || failed || p["band_quality"] == nil || len(p) != 2 {
		t.Fatal("unexpected summary projection")
	}
	check(raw)
	for _, want := range []bool{false, true} {
		code, p, failed, _ = mcpCallTool(t, ts, tok, "stock_hardware_perf", map[string]any{"include_network": want})
		if code != 200 || failed || (p["network"] != nil) != want {
			t.Fatal("network opt-in ignored")
		}
	}
	_, _, failed, _ = mcpCallTool(t, ts, tok, "stock_wifi_status", map[string]any{"summary_only": "yes"})
	if !failed {
		t.Fatal("invalid flag should not fall back to full details")
	}
}

func TestAutomationAccess(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	const path = "/api/v1/system/automation"
	if r, _, _ := c.do("GET", path, nil, false); r.StatusCode != 401 {
		t.Fatal("session required")
	}
	c.login()
	resp, v, _ := c.do("GET", path, nil, false)
	if resp.StatusCode != 200 || v["current"] == nil || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("health unavailable")
	}
	req := map[string]any{"revision": v["revision"], "rules": []any{map[string]string{"trigger": "startup", "action": "sample"}}}
	if r, _, _ := c.do("PUT", path, req, false); r.StatusCode != 403 {
		t.Fatalf("csrf: %d", r.StatusCode)
	}
	if r, _, _ := c.do("PUT", path, req, true); r.StatusCode != 200 {
		t.Fatalf("valid save: %d", r.StatusCode)
	}
	if r, _, _ := c.do("PUT", path, req, true); r.StatusCode != 409 {
		t.Fatal("stale edit accepted")
	}
	req["rules"] = []any{map[string]string{"trigger": "daily", "action": "shell"}}
	if r, _, _ := c.do("PUT", path, req, true); r.StatusCode != 400 {
		t.Fatal("unknown action accepted")
	}
	token := enableAI(t, c)
	code, p, fail, _ := mcpCallTool(t, ts, token, "router_doctor", nil)
	if code != 200 || fail || p["health"] == nil || p["targets"] != nil || p["rules"] != nil {
		t.Fatal("doctor projection")
	}
}
