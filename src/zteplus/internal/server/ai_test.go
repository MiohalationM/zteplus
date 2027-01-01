package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/devmock"
	"zteplus/internal/dnsguard"
	"zteplus/internal/mcp"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
)

func enableAI(t *testing.T, c *client) string {
	t.Helper()
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true, "allow_write": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /api/v1/ai enable=%d %s", resp.StatusCode, raw)
	}
	tok, _ := out["token"].(string)
	if len(tok) != 43 {
		t.Fatalf("expected 43-char minted token, got %q (%s)", tok, raw)
	}
	return tok
}

func mcpHTTPDo(t *testing.T, ts *httptest.Server, method, path, token, origin string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, raw
}

func mcpCallTool(t *testing.T, ts *httptest.Server, token, name string, args map[string]any) (int, map[string]any, bool, []byte) {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	resp, raw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", token, "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, true, raw
	}
	var env struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal tools/call %s: %v (%s)", name, err, raw)
	}
	if env.Error != nil {
		t.Fatalf("unexpected JSON-RPC error on %s: %+v", name, env.Error)
	}
	var payload map[string]any
	if len(env.Result.Content) > 0 {
		_ = json.Unmarshal([]byte(env.Result.Content[0].Text), &payload)
	}
	return resp.StatusCode, payload, env.Result.IsError, raw
}

func TestSystemInfoExposesAIMCPFeature(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/system/info", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("system/info=%d %s", resp.StatusCode, raw)
	}
	features, _ := out["features"].(map[string]any)
	if features["ai_mcp"] != true {
		t.Fatalf("features.ai_mcp != true: %s", raw)
	}
}

func TestAIAdminEndpointsAndAuthBoundaries(t *testing.T) {
	_, _, ts := testServer(t, false)
	anon := newClient(t, ts)

	// Unauthenticated admin calls must return 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/ai"},
		{http.MethodPatch, "/api/v1/ai"},
		{http.MethodPost, "/api/v1/ai/token"},
		{http.MethodDelete, "/api/v1/ai/token"},
	} {
		if resp, _, _ := anon.do(tc.method, tc.path, nil, false); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anon %s %s = %d want 401", tc.method, tc.path, resp.StatusCode)
		}
	}

	c := newClient(t, ts)
	c.login()

	// Initial GET /api/v1/ai state.
	resp, out, raw := c.do(http.MethodGet, "/api/v1/ai", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ai=%d %s", resp.StatusCode, raw)
	}
	if out["enabled"] != false || out["configured"] != false || out["allow_write"] != false ||
		out["allow_stock_tuning"] != false || out["allow_stock_web"] != false ||
		out["endpoint_path"] != "/api/v1/mcp" || out["tool_count"] != float64(33) ||
		out["read_tools"] != float64(20) || out["write_tools"] != float64(13) {
		t.Fatalf("unexpected initial AIStatus: %s", raw)
	}

	// CSRF required on PATCH /api/v1/ai.
	if resp, _, _ := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true}, false); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PATCH /api/v1/ai without CSRF = %d want 403", resp.StatusCode)
	}

	// Enable lazily mints token.
	tok := enableAI(t, c)

	// AI Bearer token MUST NOT grant access to admin /api/v1/ai!
	adminResp, _ := mcpHTTPDo(t, ts, http.MethodGet, "/api/v1/ai", tok, "", nil)
	if adminResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("AI Bearer on GET /api/v1/ai = %d want 401", adminResp.StatusCode)
	}

	// Disable keeps token, immediately blocks /api/v1/mcp with 403 ai_disabled.
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": false}, true)
	if resp.StatusCode != http.StatusOK || out["enabled"] != false || out["token"] != tok {
		t.Fatalf("disable should keep token: %d %s", resp.StatusCode, raw)
	}
	mcpResp, mcpRaw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if mcpResp.StatusCode != http.StatusForbidden || !strings.Contains(string(mcpRaw), "ai_disabled") {
		t.Fatalf("disabled MCP = %d %s want 403 ai_disabled", mcpResp.StatusCode, mcpRaw)
	}

	// Re-enable keeps the exact same token.
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true}, true)
	if resp.StatusCode != http.StatusOK || out["token"] != tok {
		t.Fatalf("re-enable changed token: %d %s", resp.StatusCode, raw)
	}

	// Rotate invalidates old token immediately.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/ai/token", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate=%d %s", resp.StatusCode, raw)
	}
	newTok, _ := out["token"].(string)
	if newTok == "" || newTok == tok {
		t.Fatalf("rotate did not mint new token: %s", raw)
	}
	oldResp, _ := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if oldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old token after rotate = %d want 401", oldResp.StatusCode)
	}
	newResp, _ := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", newTok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if newResp.StatusCode != http.StatusOK {
		t.Fatalf("new token after rotate = %d want 200", newResp.StatusCode)
	}

	// Revoke clears token and disables AI.
	resp, out, raw = c.do(http.MethodDelete, "/api/v1/ai/token", nil, true)
	if resp.StatusCode != http.StatusOK || out["enabled"] != false || out["configured"] != false {
		t.Fatalf("delete token=%d %s", resp.StatusCode, raw)
	}
	revResp, _ := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", newTok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if revResp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked token = %d want 403", revResp.StatusCode)
	}
}

func TestMCPAuthOriginAndHTTPMethods(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	ping := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}

	// Missing Bearer -> 401 with WWW-Authenticate.
	resp, _ := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", "", "", ping)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("missing auth = %d header=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	// Wrong token -> 401.
	resp, _ = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", "wrong-token-1234567890", "", ping)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong auth = %d want 401", resp.StatusCode)
	}

	// Query-string ?token= MUST be rejected even with valid Authorization header.
	resp, _ = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp?token="+tok, tok, "", ping)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query token = %d want 401", resp.StatusCode)
	}

	// Cross-site Origin rejected with 403 origin_invalid.
	resp, raw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "https://evil.example", ping)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "origin_invalid") {
		t.Fatalf("cross-origin = %d %s want 403 origin_invalid", resp.StatusCode, raw)
	}

	// Same-origin passes.
	resp, _ = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, ts.URL, ping)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin = %d want 200", resp.StatusCode)
	}

	// Case-insensitive "bearer " prefix passes.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lowercase bearer = %d want 200", resp.StatusCode)
	}

	// Streamable HTTP verbs: GET -> 405, DELETE -> 204, OPTIONS -> 204.
	resp, _ = mcpHTTPDo(t, ts, http.MethodGet, "/api/v1/mcp", tok, "", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(resp.Header.Get("Allow"), "POST") {
		t.Fatalf("GET /api/v1/mcp = %d Allow=%q want 405", resp.StatusCode, resp.Header.Get("Allow"))
	}
	resp, _ = mcpHTTPDo(t, ts, http.MethodDelete, "/api/v1/mcp", tok, "", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/mcp = %d want 204", resp.StatusCode)
	}
	resp, _ = mcpHTTPDo(t, ts, http.MethodOptions, "/api/v1/mcp", tok, "", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS /api/v1/mcp = %d want 204", resp.StatusCode)
	}
}

func TestMCPCatalogReadOnlyModeResourcesAndPrompts(t *testing.T) {
	srv, be, ts := testServer(t, false)
	total, readOnly, write := srv.MCPServer().ToolCounts()
	if total != 33 || readOnly != 20 || write != 13 {
		t.Fatalf("ToolCounts()=(%d,%d,%d) want (33,20,13)", total, readOnly, write)
	}

	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// Full mode: initialize + tools/list returns all 25 tools.
	resp, raw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "test"}},
	})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize=%d sid=%q %s", resp.StatusCode, resp.Header.Get("Mcp-Session-Id"), raw)
	}

	resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	var listRes struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &listRes); err != nil || len(listRes.Result.Tools) != 25 {
		t.Fatalf("default tools/list count=%d want 25 (19 read + 6 std write; 6 stock tuning locked) (err=%v raw=%s)", len(listRes.Result.Tools), err, raw)
	}

	// Resources: list (3) and read all 3; verify zteplus://config contains zero secrets.
	resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
	var resList struct {
		Result struct {
			Resources []struct {
				URI string `json:"uri"`
			} `json:"resources"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resList); err != nil || len(resList.Result.Resources) != 3 {
		t.Fatalf("resources/list count=%d want 3 (%s)", len(resList.Result.Resources), raw)
	}
	for _, uri := range []string{"zteplus://status", "zteplus://config", "zteplus://guide"} {
		resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
			"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": map[string]any{"uri": uri},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("resources/read %s = %d %s", uri, resp.StatusCode, raw)
		}
		if uri == "zteplus://guide" {
			for _, term := range []string{"WanDetectStatus.Enable=0", "WANCIP", "WANCPPP", "ProInterLEDStatus", "IsV4DNSOKByWANCID", "V1.0.0.4B8.8000"} {
				if !strings.Contains(string(raw), term) {
					t.Fatalf("WAN guide missing %s", term)
				}
			}
			if !strings.Contains(string(raw), "config_backups_list") || !strings.Contains(string(raw), "baseline") {
				t.Fatalf("zteplus://guide missing snapshot baseline guidance: %s", raw)
			}
			for _, term := range []string{"requires_pkg", "waiting_usb", "usb_detached", "pending_plugin_recipes", "GenericAdapter", "stock_tuning", "iptables", "1.8-legacy", "nftables-only", "not supported"} {
				if !strings.Contains(string(raw), term) {
					t.Fatalf("zteplus://guide missing v2.1 guidance term %q", term)
				}
			}
		}
		if uri == "zteplus://config" {
			for _, secret := range []string{tok, be.HAToken(), be.PasswordHash(), "devmock-core-secret"} {
				if secret != "" && strings.Contains(string(raw), secret) {
					t.Fatalf("zteplus://config leaked secret %q", secret)
				}
			}
		}
	}

	// Prompts: list (3) and get all 3.
	resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 5, "method": "prompts/list"})
	var pList struct {
		Result struct {
			Prompts []struct {
				Name string `json:"name"`
			} `json:"prompts"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &pList); err != nil || len(pList.Result.Prompts) != 3 {
		t.Fatalf("prompts/list count=%d want 3 (%s)", len(pList.Result.Prompts), raw)
	}
	for _, tc := range []struct {
		name string
		args map[string]string
	}{
		{"diagnose-site", map[string]string{"domain": "api.openai.com", "client_ip": "192.168.5.12"}},
		{"optimize-network", map[string]string{"goal": "gaming"}},
		{"diagnose-plugin", map[string]string{"plugin_id": "lan-speed"}},
	} {
		resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
			"jsonrpc": "2.0", "id": 6, "method": "prompts/get",
			"params": map[string]any{"name": tc.name, "arguments": tc.args},
		})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"messages"`) {
			t.Fatalf("prompts/get %s = %d %s", tc.name, resp.StatusCode, raw)
		}
		if tc.name == "optimize-network" && (!strings.Contains(string(raw), "config_backups_list") || !strings.Contains(string(raw), "baseline")) {
			t.Fatalf("optimize-network prompt missing baseline snapshot guidance: %s", raw)
		}
		if tc.name == "diagnose-plugin" {
			for _, term := range []string{"plugin_status_lan_speed", "include_logs=true", "non_cpu0", "health_state", "runtime_summary", "storage_location", "missing_dependency", "usb_storage"} {
				if !strings.Contains(string(raw), term) {
					t.Fatalf("diagnose-plugin prompt missing expected guidance %q: %s", term, raw)
				}
			}
		}
	}

	// Switch to Read-Only mode: tools/list drops to 18, write tool call rejected.
	c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": false}, true)
	resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
	listRes.Result.Tools = nil
	if err := json.Unmarshal(raw, &listRes); err != nil || len(listRes.Result.Tools) != 19 {
		t.Fatalf("read-only tools/list count=%d want 19 (%s)", len(listRes.Result.Tools), raw)
	}
	code, _, isErr, raw := mcpCallTool(t, ts, tok, "adblock_control", map[string]any{"action": "whitelist_add", "domain": "blocked-in-ro.example"})
	if code != http.StatusOK || !isErr {
		t.Fatalf("expected write tool rejection in read-only mode: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	white, _ := be.ManualRules()
	for _, d := range white {
		if d == "blocked-in-ro.example" {
			t.Fatal("read-only write rejection still mutated whitelist!")
		}
	}
}

func TestMCPReadWriteToolsAndConfigPush(t *testing.T) {
	srv, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// Exercise all 15 read tools.
	readCalls := []struct {
		name string
		args map[string]any
	}{
		{"router_status", map[string]any{"include_security": true, "include_vendors": true}},
		{"router_doctor", nil},
		{"router_logs", map[string]any{"source": "all", "lines": 20}},
		{"router_iptables_stats", map[string]any{"include_conntrack": true, "client_ip": "192.168.5.12"}},
		{"dns_logs", map[string]any{"limit": 10, "listener": "real"}},
		{"adblock_lookup", map[string]any{"domain": "nas.lan"}},
		{"net_capture", map[string]any{"iface": "wan", "duration_sec": 1, "max_packets": 10}},
		{"net_probe", map[string]any{"target": "api.openai.com", "http_head": true}},
		{"dns_status", map[string]any{"include_presets": false}},
		{"dns_probe", map[string]any{"domain": "www.baidu.com"}},
		{"devices_list", map[string]any{"online_only": true, "include_utilities": true}},
		{"config_export", nil},
		{"traffic_stats", map[string]any{"live_samples": 10, "include_history": true, "history_limit": 20}},
		{"adblock_status", map[string]any{"include_presets": true, "include_manual": true}},
		{"config_backups_list", nil},
		{"stock_wifi_status", nil},
		{"stock_hardware_perf", nil},
		{"stock_csp_inspect", map[string]any{"table": "WLANAD"}},
	}
	for _, tc := range readCalls {
		code, payload, isErr, raw := mcpCallTool(t, ts, tok, tc.name, tc.args)
		if code != http.StatusOK || isErr || payload == nil {
			t.Fatalf("read tool %s failed: code=%d isErr=%v raw=%s", tc.name, code, isErr, raw)
		}
		if tc.name == "config_export" {
			for _, secret := range []string{tok, be.HAToken(), be.PasswordHash(), "devmock-core-secret"} {
				if secret != "" && strings.Contains(string(raw), secret) {
					t.Fatalf("config_export leaked secret %q", secret)
				}
			}
		}
	}

	// Self-lockout guard on device_update via direct Dispatch with ClientIP == device IP.
	dispatchReq := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"device_update","arguments":{"ip":"192.168.5.11","internet_paused":true}}}`
	_, dispBody, err := srv.MCPServer().Dispatch(context.Background(), []byte(dispatchReq), mcp.CallContext{
		AllowWrite: true,
		ClientIP:   "192.168.5.11",
	})
	if err != nil || !strings.Contains(string(dispBody), `"isError":true`) {
		t.Fatalf("device_update allowed self-pause: err=%v body=%s", err, dispBody)
	}

	// Write tools smoke check.
	writeCalls := []struct {
		name string
		args map[string]any
	}{
		{"dns_update", map[string]any{"add_hosts": []map[string]any{{"domain": "ai-box.lan", "ip": "192.168.5.88"}}, "clear_cache": true}},
		{"adblock_control", map[string]any{"action": "whitelist_add", "domain": "good-site.example"}},
		{"device_update", map[string]any{"ip": "192.168.5.14", "role": "direct_clean", "alias": "PS5 Pro"}},
		{"utilities_manage", map[string]any{"action": "sidestore_set", "enabled": true}},
	}
	for _, tc := range writeCalls {
		code, _, isErr, raw := mcpCallTool(t, ts, tok, tc.name, tc.args)
		if code != http.StatusOK || isErr {
			t.Fatalf("write tool %s failed: code=%d isErr=%v raw=%s", tc.name, code, isErr, raw)
		}
	}

	// config_push defaults to dry_run=true -> zero writes, zero write_calls increment!
	beforeAI := be.AIStatus()
	code, payload, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"sidestore": map[string]any{"enabled": false},
		"adblock":   map[string]any{"whitelist": []string{"push-preview.example"}},
	})
	if code != http.StatusOK || isErr || payload["dry_run"] != true || payload["valid"] != true {
		t.Fatalf("config_push dry_run failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if !be.SideStore().Enabled {
		t.Fatal("config_push dry_run mutated SideStore!")
	}
	afterPreviewAI := be.AIStatus()
	if afterPreviewAI.WriteCalls != beforeAI.WriteCalls {
		t.Fatalf("config_push dry_run incremented write_calls: %d -> %d", beforeAI.WriteCalls, afterPreviewAI.WriteCalls)
	}

	// config_push dry_run catches invalid device icons upfront before apply.
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run": true,
		"devices": []map[string]any{{"mac": "aa:bb:cc:dd:ee:01", "icon": "car"}},
	})
	if code != http.StatusOK || isErr || payload["valid"] != false || !strings.Contains(string(raw), "invalid icon") {
		t.Fatalf("invalid device icon in config_push dry_run should report valid=false: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// config_push with dry_run=false and invalid section refuses without applying anything.
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run":   false,
		"sidestore": map[string]any{"enabled": false},
		"dns":       map[string]any{"strategy": "nonexistent"},
	})
	if code != http.StatusOK || !isErr || payload["valid"] != false {
		t.Fatalf("invalid config_push should fail validation: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if !be.SideStore().Enabled {
		t.Fatal("failed config_push partially mutated SideStore!")
	}

	// Valid config_push with dry_run=false applies cleanly, creates rolling auto-before-push snapshot, and records 1 write mutation.
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run":   false,
		"sidestore": map[string]any{"enabled": false},
		"adblock":   map[string]any{"whitelist": []string{"push-applied.example"}},
	})
	if code != http.StatusOK || isErr || payload["applied"] != true {
		t.Fatalf("config_push apply failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if sid, _ := payload["backup_snapshot_id"].(string); sid == "" {
		t.Fatalf("config_push apply missing backup_snapshot_id: %s", raw)
	}
	if be.SideStore().Enabled {
		t.Fatal("config_push apply did not update SideStore")
	}
	afterApplyAI := be.AIStatus()
	if afterApplyAI.WriteCalls != afterPreviewAI.WriteCalls+1 {
		t.Fatalf("expected WriteCalls+1 after config_push apply: %d -> %d", afterPreviewAI.WriteCalls, afterApplyAI.WriteCalls)
	}

	// Verify [AI] ai_mutation alert recorded in status.
	hasAIAlert := false
	for _, al := range be.Status().Alerts {
		if al.Code == "ai_mutation" && strings.HasPrefix(al.Message, "[AI] ") {
			hasAIAlert = true
			break
		}
	}
	if !hasAIAlert {
		t.Fatalf("expected ai_mutation alert after write tools, got %+v", be.Status().Alerts)
	}
}

func TestMCPUpdatePendingReadOnlyLock(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	enterPendingUpdate(t, c)
	if !be.UpdatePending() {
		t.Fatal("expected UpdatePending() == true")
	}

	// 1. Admin AI endpoints remain accessible (not 423) while update is pending.
	if resp, _, _ := c.do(http.MethodGet, "/api/v1/ai", nil, false); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ai while pending=%d want 200", resp.StatusCode)
	}
	resp, _, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /api/v1/ai while pending=%d %s want 200", resp.StatusCode, raw)
	}
	resp, rotOut, raw := c.do(http.MethodPost, "/api/v1/ai/token", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/ai/token while pending=%d %s want 200", resp.StatusCode, raw)
	}
	if newTok, _ := rotOut["token"].(string); newTok != "" {
		tok = newTok
	}

	// 2. Read-only MCP tools MUST succeed during update_pending.
	code, _, isErr, raw := mcpCallTool(t, ts, tok, "router_status", nil)
	if code != http.StatusOK || isErr {
		t.Fatalf("read tool router_status while pending: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "router_doctor", nil)
	if code != http.StatusOK || isErr {
		t.Fatalf("read tool router_doctor while pending: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 3. Write MCP tools MUST NOT be blocked with HTTP 423 while update_pending is true.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"adblock_control", map[string]any{"action": "whitelist_add", "domain": "during-pending.example"}},
		{"dns_update", map[string]any{"clear_cache": true}},
		{"config_push", map[string]any{"dry_run": true}},
	} {
		code, _, isErr, raw = mcpCallTool(t, ts, tok, tc.name, tc.args)
		if code != http.StatusOK || isErr {
			t.Fatalf("write tool %s while pending: code=%d isErr=%v want 200/ok (%s)", tc.name, code, isErr, raw)
		}
	}

	// DELETE /api/v1/mcp cleanup still returns 204 during update_pending.
	delResp, _ := mcpHTTPDo(t, ts, http.MethodDelete, "/api/v1/mcp", tok, "", nil)
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/mcp while pending=%d want 204", delResp.StatusCode)
	}

	// 4. Confirm update clears UpdatePending cleanly; write tools continue working.
	resp, _, raw = c.do(http.MethodPost, "/api/v1/system/update/confirm", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm=%d %s", resp.StatusCode, raw)
	}
	if be.UpdatePending() {
		t.Fatal("expected UpdatePending() == false after confirm")
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "adblock_control", map[string]any{"action": "whitelist_add", "domain": "after-confirm.example"})
	if code != http.StatusOK || isErr {
		t.Fatalf("write tool after confirm: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
}

func TestMCPToolListSchemas(t *testing.T) {
	srv, _, _ := testServer(t, false)
	request := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for mask := 0; mask < 8; mask++ {
		opts := mcp.CallContext{AllowWrite: mask&1 != 0, AllowStockTuning: mask&2 != 0, AllowStockWeb: mask&4 != 0}
		status, body, err := srv.MCPServer().Dispatch(context.Background(), request, opts)
		var reply struct{ Result mcp.ListToolsResult }
		if err != nil || status != http.StatusOK || json.Unmarshal(body, &reply) != nil || len(reply.Result.Tools) == 0 {
			t.Fatalf("permissions %03b: tools/list status=%d err=%v body=%s", mask, status, err, body)
		}
		want := make(map[string]bool)
		for _, item := range server.AIToolCatalog() {
			if item.Write && !opts.AllowWrite || item.StockTuning && !opts.AllowStockTuning || item.StockWeb && !opts.AllowStockWeb {
				continue
			}
			want[item.Name] = true
		}
		for _, tool := range reply.Result.Tools {
			if !want[tool.Name] {
				t.Errorf("permissions %03b: unexpected or duplicate tool %q", mask, tool.Name)
			}
			delete(want, tool.Name)
			var schema struct {
				Type       string
				Properties map[string]json.RawMessage
			}
			// Even parameterless tools marshal properties first. The MCP fallback puts type first.
			if err := json.Unmarshal(tool.InputSchema, &schema); err != nil || schema.Type != "object" || schema.Properties == nil ||
				string(tool.InputSchema) == `{"type":"object","properties":{}}` {
				t.Fatalf("permissions %03b: %s invalid or fallback schema: %s", mask, tool.Name, tool.InputSchema)
			}
			if tool.Name == "dns_update" {
				var bounds struct{ Minimum, Maximum int }
				if err := json.Unmarshal(schema.Properties["cache_size"], &bounds); err != nil ||
					bounds.Minimum != config.DNSCacheFloor || bounds.Maximum != config.DNSCacheCeiling {
					t.Fatalf("dns_update.cache_size=%s, want range [%d, %d]", schema.Properties["cache_size"], config.DNSCacheFloor, config.DNSCacheCeiling)
				}
			}
		}
		if len(want) != 0 {
			t.Errorf("permissions %03b: missing tools %v", mask, want)
		}
	}
}

func TestMCPPerToolSelectionAndCatalogParity(t *testing.T) {
	srv, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// 1. Assert 1:1 parity between AIToolCatalog() and tools registered on MCPServer().
	_, body, err := srv.MCPServer().Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), mcp.CallContext{AllowWrite: true, AllowStockTuning: true, AllowStockWeb: true})
	if err != nil {
		t.Fatal(err)
	}
	var regList struct {
		Result mcp.ListToolsResult `json:"result"`
	}
	if err := json.Unmarshal(body, &regList); err != nil {
		t.Fatal(err)
	}
	cat := server.AIToolCatalog()
	if len(cat) != len(regList.Result.Tools) || len(cat) != server.AIToolCount {
		t.Fatalf("catalog=%d registered=%d const=%d mismatch", len(cat), len(regList.Result.Tools), server.AIToolCount)
	}
	regMap := make(map[string]mcp.Tool, len(regList.Result.Tools))
	for _, rt := range regList.Result.Tools {
		regMap[rt.Name] = rt
	}
	for _, item := range cat {
		rt, ok := regMap[item.Name]
		if !ok {
			t.Fatalf("catalog tool %q missing from registered MCP server", item.Name)
		}
		ro := rt.Annotations != nil && rt.Annotations.ReadOnlyHint != nil && *rt.Annotations.ReadOnlyHint
		if ro == item.Write {
			t.Fatalf("tool %q write mismatch: catalog.Write=%v registered.ReadOnly=%v", item.Name, item.Write, ro)
		}
	}

	// 2. Reject unknown tool names in PATCH /api/v1/ai.
	resp, _, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{
		"disabled_tools": []string{"nonexistent_tool"},
	}, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown disabled tool = %d %s want 400", resp.StatusCode, raw)
	}

	// 3. Disable one read tool (net_capture) and one write tool (config_push).
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{
		"disabled_tools": []string{"config_push", "net_capture", "net_capture"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH disabled_tools = %d %s", resp.StatusCode, raw)
	}
	if out["enabled_tool_count"] != float64(23) || out["enabled_read_tools"] != float64(18) || out["enabled_write_tools"] != float64(5) {
		t.Fatalf("unexpected enabled tool counts: %s", raw)
	}

	// 4. Live tools/list exposes exactly 23 tools and omits net_capture & config_push (6 stock tools still locked).
	listResp, listRaw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/list",
	})
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list=%d %s", listResp.StatusCode, listRaw)
	}
	var liveList struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRaw, &liveList); err != nil {
		t.Fatal(err)
	}
	if len(liveList.Result.Tools) != 23 {
		t.Fatalf("live tools/list len=%d want 23", len(liveList.Result.Tools))
	}
	for _, tl := range liveList.Result.Tools {
		if tl.Name == "net_capture" || tl.Name == "config_push" {
			t.Fatalf("disabled tool %q still listed in tools/list", tl.Name)
		}
	}

	// 5. Direct tools/call on disabled tools is rejected cleanly; enabled tools still work.
	code, _, isErr, callRaw := mcpCallTool(t, ts, tok, "net_capture", nil)
	if code != http.StatusOK || !isErr || !strings.Contains(string(callRaw), "net_capture") {
		t.Fatalf("disabled net_capture should fail cleanly: code=%d isErr=%v raw=%s", code, isErr, callRaw)
	}
	code, _, isErr, callRaw = mcpCallTool(t, ts, tok, "config_push", map[string]any{"dry_run": true})
	if code != http.StatusOK || !isErr {
		t.Fatalf("disabled config_push should fail cleanly: code=%d isErr=%v raw=%s", code, isErr, callRaw)
	}
	code, _, isErr, callRaw = mcpCallTool(t, ts, tok, "router_status", nil)
	if code != http.StatusOK || isErr {
		t.Fatalf("enabled router_status should succeed: code=%d isErr=%v raw=%s", code, isErr, callRaw)
	}

	// 6. Re-enable all tools by clearing disabled_tools to [].
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{
		"disabled_tools": []string{},
	}, true)
	if resp.StatusCode != http.StatusOK || out["enabled_tool_count"] != float64(25) {
		t.Fatalf("re-enable all failed: %d %s", resp.StatusCode, raw)
	}

	// 7. Exercise per-slot adblock_control (install_preset, disable_slot, enable_slot, remove_slot).
	code, _, isErr, callRaw = mcpCallTool(t, ts, tok, "adblock_control", map[string]any{
		"action": "install_preset",
		"preset": "oisd_small",
		"slot":   "adblock2",
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("adblock_control install_preset failed: code=%d isErr=%v raw=%s", code, isErr, callRaw)
	}
	for _, act := range []string{"disable_slot", "enable_slot", "remove_slot"} {
		code, _, isErr, callRaw = mcpCallTool(t, ts, tok, "adblock_control", map[string]any{
			"action": act,
			"slot":   "adblock2",
		})
		if code != http.StatusOK || isErr {
			t.Fatalf("adblock_control %s failed: code=%d isErr=%v raw=%s", act, code, isErr, callRaw)
		}
	}
}

// Keep unused server import satisfied if needed.
var _ = server.AIEndpointPath

func TestMCPConfigBackupsAndConfigPushAutoBackup(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// 1. Initially 0 snapshots, has_baseline=false.
	code, listRes, isErr, raw := mcpCallTool(t, ts, tok, "config_backups_list", nil)
	if code != http.StatusOK || isErr || listRes["count"] != float64(0) || listRes["has_baseline"] != false ||
		listRes["max_count"] != float64(server.MaxSnapshots) || listRes["max_bytes"] != float64(server.MaxSnapshotsBytes) {
		t.Fatalf("initial config_backups_list: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 2. Create pinned baseline via config_backup.
	code, created, isErr, raw := mcpCallTool(t, ts, tok, "config_backup", map[string]any{
		"action": "create", "name": "baseline", "note": "before AI tuning", "pin": true,
	})
	if code != http.StatusOK || isErr || created["pinned"] != true || created["name"] != "baseline" {
		t.Fatalf("create baseline: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	baseID, _ := created["id"].(string)
	if baseID == "" {
		t.Fatalf("missing baseline id: %s", raw)
	}

	// 3. List now shows count=1, has_baseline=true.
	code, listRes, isErr, raw = mcpCallTool(t, ts, tok, "config_backups_list", nil)
	if code != http.StatusOK || isErr || listRes["count"] != float64(1) || listRes["has_baseline"] != true {
		t.Fatalf("after baseline list: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 4. config_push(dry_run=false) auto-creates rolling auto-before-push snapshot (default auto_backup=true).
	code, push1, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run":   false,
		"sidestore": map[string]any{"enabled": true},
		"adblock":   map[string]any{"whitelist": []string{"mcp-auto-1.example"}},
	})
	if code != http.StatusOK || isErr || push1["applied"] != true {
		t.Fatalf("push1 failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	autoID1, _ := push1["backup_snapshot_id"].(string)
	if autoID1 == "" || !be.SideStore().Enabled {
		t.Fatalf("push1 auto_backup missing or not applied: %s", raw)
	}

	// 5. Second config_push replaces auto-before-push cleanly (count stays 2, baseline preserved).
	code, push2, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run": false,
		"adblock": map[string]any{"whitelist": []string{"mcp-auto-2.example"}},
	})
	if code != http.StatusOK || isErr || push2["applied"] != true {
		t.Fatalf("push2 failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	autoID2, _ := push2["backup_snapshot_id"].(string)
	if autoID2 == "" || autoID2 == autoID1 {
		t.Fatalf("expected rolling auto-before-push replacement: id1=%q id2=%q", autoID1, autoID2)
	}
	code, listRes, isErr, raw = mcpCallTool(t, ts, tok, "config_backups_list", nil)
	if code != http.StatusOK || isErr || listRes["count"] != float64(2) {
		t.Fatalf("expected 2 snapshots (baseline + rolling auto), got: %s", raw)
	}

	// 6. config_push with auto_backup=false skips creating a snapshot.
	code, push3, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run":     false,
		"auto_backup": false,
		"adblock":     map[string]any{"whitelist": []string{"mcp-no-backup.example"}},
	})
	if code != http.StatusOK || isErr || push3["applied"] != true || push3["backup_snapshot_id"] != nil {
		t.Fatalf("push3 with auto_backup=false unexpected: %s", raw)
	}

	// 7. Preview baseline via config_backup (DryRun -> does NOT increment WriteCalls).
	beforePreviewWrites := be.AIStatus().WriteCalls
	code, prev, isErr, raw := mcpCallTool(t, ts, tok, "config_backup", map[string]any{
		"action": "preview", "id": baseID,
	})
	if code != http.StatusOK || isErr || prev["valid"] != true {
		t.Fatalf("preview baseline failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if be.AIStatus().WriteCalls != beforePreviewWrites {
		t.Fatalf("config_backup preview incremented WriteCalls: %d -> %d", beforePreviewWrites, be.AIStatus().WriteCalls)
	}

	// 8. Hot-restore baseline via config_backup -> reverts SideStore to false, restarted=false.
	code, rest, isErr, raw := mcpCallTool(t, ts, tok, "config_backup", map[string]any{
		"action": "restore", "id": baseID,
	})
	if code != http.StatusOK || isErr || rest["restored"] != true || rest["restarted"] != false {
		t.Fatalf("restore baseline failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if be.SideStore().Enabled {
		t.Fatal("SideStore was not restored to baseline (false)")
	}

	// 9. Deleting pinned baseline without force fails; pin=false then delete succeeds.
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "config_backup", map[string]any{
		"action": "delete", "id": baseID,
	})
	if code != http.StatusOK || !isErr {
		t.Fatalf("expected pinned delete without force to fail: %s", raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "config_backup", map[string]any{
		"action": "pin", "id": baseID, "pinned": false,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("unpin failed: %s", raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "config_backup", map[string]any{
		"action": "delete", "id": baseID,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("delete after unpin failed: %s", raw)
	}

	// 10. Fill all 5 slots with pinned snapshots -> config_push MUST fail closed
	// when auto_backup is enabled (default true) without mutating any live config!
	// First delete remaining auto snapshot so we start clean.
	_, _, _, _ = mcpCallTool(t, ts, tok, "config_backup", map[string]any{"action": "delete", "id": autoID2})
	for i := 0; i < server.MaxSnapshots; i++ {
		code, _, isErr, raw = mcpCallTool(t, ts, tok, "config_backup", map[string]any{
			"action": "create", "name": "locked", "pinned": true,
		})
		if code != http.StatusOK || isErr {
			t.Fatalf("fill pinned slot %d failed: %s", i, raw)
		}
	}
	code, pushBlocked, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run":   false,
		"sidestore": map[string]any{"enabled": true},
	})
	if code != http.StatusOK || !isErr || pushBlocked["applied"] != false || pushBlocked["failed_step"] != "auto_backup" {
		t.Fatalf("config_push with all pinned slots must fail closed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if errText, _ := pushBlocked["error"].(string); !strings.Contains(errText, "自动创建保护快照失败，已中止下发（未修改任何配置）") {
		t.Fatalf("expected fail-closed auto_backup error message, got: %s", raw)
	}
	if be.SideStore().Enabled {
		t.Fatal("fail-closed config_push mutated SideStore despite auto_backup failure!")
	}
	// Explicitly opting out with auto_backup=false still applies cleanly.
	code, pushOptOut, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
		"dry_run":     false,
		"auto_backup": false,
		"sidestore":   map[string]any{"enabled": true},
	})
	if code != http.StatusOK || isErr || pushOptOut["applied"] != true || !be.SideStore().Enabled {
		t.Fatalf("config_push with explicit auto_backup=false should apply: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
}

// faultPushBackend embeds *devmock.Backend so tests can deterministically inject
// auto-backup, apply-step, and rollback errors in config_push.
type faultPushBackend struct {
	*devmock.Backend
	failCreate      error
	failSideStore   error
	failRestore     error
	restoreWarnings []string
	restoreCalls    int
}

func (f *faultPushBackend) CreateSnapshot(ctx context.Context, req server.SnapshotCreateRequest) (server.ConfigSnapshot, error) {
	if f.failCreate != nil {
		return server.ConfigSnapshot{}, f.failCreate
	}
	return f.Backend.CreateSnapshot(ctx, req)
}

func (f *faultPushBackend) RestoreSnapshot(ctx context.Context, id, clientIP string) (server.SnapshotRestoreResult, error) {
	f.restoreCalls++
	if f.failRestore != nil {
		return server.SnapshotRestoreResult{}, f.failRestore
	}
	res, err := f.Backend.RestoreSnapshot(ctx, id, clientIP)
	if err == nil && len(f.restoreWarnings) > 0 {
		res.Warnings = append(res.Warnings, f.restoreWarnings...)
	}
	return res, err
}

func (f *faultPushBackend) SetSideStore(ctx context.Context, enabled bool) (stewards.SideStoreStatus, error) {
	if f.failSideStore != nil {
		return stewards.SideStoreStatus{}, f.failSideStore
	}
	return f.Backend.SetSideStore(ctx, enabled)
}

func newFaultTestServer(t *testing.T) (*faultPushBackend, *httptest.Server, string) {
	t.Helper()
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	fb := &faultPushBackend{Backend: base}
	s := server.New(fb, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	return fb, ts, tok
}

func TestMCPConfigPushFailClosedAndAutoRollback(t *testing.T) {
	t.Run("auto_backup_failure_aborts_without_mutation", func(t *testing.T) {
		fb, ts, tok := newFaultTestServer(t)
		fb.failCreate = errors.New("flash floor reached")

		code, payload, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
			"dry_run": false,
			"adblock": map[string]any{
				"enabled":   false,
				"whitelist": []string{"never-applied.example"},
			},
			"sidestore": map[string]any{"enabled": true},
		})
		if code != http.StatusOK || !isErr || payload["applied"] != false || payload["failed_step"] != "auto_backup" {
			t.Fatalf("expected fail-closed auto_backup abort: code=%d isErr=%v raw=%s", code, isErr, raw)
		}
		if msg, _ := payload["error"].(string); !strings.Contains(msg, "自动创建保护快照失败，已中止下发（未修改任何配置）") || !strings.Contains(msg, "flash floor reached") {
			t.Fatalf("unexpected error text: %s", raw)
		}
		if !fb.Adblock().Enabled {
			t.Fatal("adblock was mutated despite auto_backup failure")
		}
		white, _ := fb.ManualRules()
		if slices.Contains(white, "never-applied.example") {
			t.Fatal("whitelist was mutated despite auto_backup failure")
		}
		if fb.SideStore().Enabled {
			t.Fatal("sidestore was mutated despite auto_backup failure")
		}
		if fb.restoreCalls != 0 {
			t.Fatalf("unexpected RestoreSnapshot calls=%d", fb.restoreCalls)
		}
	})

	t.Run("partial_failure_automatically_rolls_back", func(t *testing.T) {
		fb, ts, tok := newFaultTestServer(t)
		fb.failSideStore = errors.New("simulated sidestore apply failure")

		code, payload, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
			"dry_run": false,
			"adblock": map[string]any{
				"enabled":   false,
				"whitelist": []string{"should-rollback.example"},
			},
			"sidestore": map[string]any{"enabled": true},
		})
		if code != http.StatusOK || !isErr || payload["applied"] != false || payload["failed_step"] != "sidestore" {
			t.Fatalf("expected partial failure on sidestore: code=%d isErr=%v raw=%s", code, isErr, raw)
		}
		if payload["rolled_back"] != true || payload["rolled_back_cleanly"] != true {
			t.Fatalf("expected rolled_back=true and rolled_back_cleanly=true: %s", raw)
		}
		if payload["rollback_warnings"] != nil {
			t.Fatalf("unexpected rollback_warnings on clean rollback: %s", raw)
		}
		if payload["rollback_error"] != nil {
			t.Fatalf("unexpected rollback_error: %s", raw)
		}
		if snapID, _ := payload["backup_snapshot_id"].(string); snapID == "" {
			t.Fatalf("missing backup_snapshot_id: %s", raw)
		}
		stepsRaw, _ := payload["applied_steps"].([]any)
		if len(stepsRaw) == 0 {
			t.Fatalf("expected non-empty applied_steps: %s", raw)
		}
		if fb.restoreCalls != 1 {
			t.Fatalf("expected 1 RestoreSnapshot call, got %d", fb.restoreCalls)
		}
		// Verify earlier adblock mutations were actually rolled back!
		if !fb.Adblock().Enabled {
			t.Fatal("adblock.enabled was not rolled back to true")
		}
		white, _ := fb.ManualRules()
		if slices.Contains(white, "should-rollback.example") {
			t.Fatalf("adblock whitelist mutation survived rollback: %v", white)
		}
	})

	t.Run("partial_failure_reports_rollback_error", func(t *testing.T) {
		fb, ts, tok := newFaultTestServer(t)
		fb.failSideStore = errors.New("simulated sidestore apply failure")
		fb.failRestore = errors.New("simulated restore io error")

		code, payload, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
			"dry_run": false,
			"adblock": map[string]any{
				"enabled":   false,
				"whitelist": []string{"rollback-failed.example"},
			},
			"sidestore": map[string]any{"enabled": true},
		})
		if code != http.StatusOK || !isErr || payload["applied"] != false || payload["failed_step"] != "sidestore" {
			t.Fatalf("expected partial failure on sidestore: code=%d isErr=%v raw=%s", code, isErr, raw)
		}
		if payload["rolled_back"] != false || payload["rolled_back_cleanly"] != false {
			t.Fatalf("expected rolled_back=false and rolled_back_cleanly=false when RestoreSnapshot fails: %s", raw)
		}
		if rbErr, _ := payload["rollback_error"].(string); !strings.Contains(rbErr, "simulated restore io error") {
			t.Fatalf("expected rollback_error detail, got: %s", raw)
		}
		if fb.restoreCalls != 1 {
			t.Fatalf("expected 1 RestoreSnapshot attempt, got %d", fb.restoreCalls)
		}
	})

	t.Run("partial_failure_reports_rollback_warnings", func(t *testing.T) {
		fb, ts, tok := newFaultTestServer(t)
		fb.failSideStore = errors.New("simulated sidestore apply failure")
		fb.restoreWarnings = []string{"DNS 解析配置热重载失败: timeout", "SideStore 状态热切换已跳过: iptables blocked"}

		code, payload, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
			"dry_run": false,
			"adblock": map[string]any{
				"enabled":   false,
				"whitelist": []string{"rollback-warn.example"},
			},
			"sidestore": map[string]any{"enabled": true},
		})
		if code != http.StatusOK || !isErr || payload["applied"] != false || payload["failed_step"] != "sidestore" {
			t.Fatalf("expected partial failure on sidestore: code=%d isErr=%v raw=%s", code, isErr, raw)
		}
		if payload["rolled_back"] != true {
			t.Fatalf("expected rolled_back=true when snapshot restored with warnings: %s", raw)
		}
		if payload["rolled_back_cleanly"] != false {
			t.Fatalf("expected rolled_back_cleanly=false when rollback emitted warnings: %s", raw)
		}
		warns, ok := payload["rollback_warnings"].([]any)
		if !ok || len(warns) != 2 {
			t.Fatalf("expected 2 rollback_warnings, got: %s", raw)
		}
		if !strings.Contains(warns[0].(string), "DNS 解析配置热重载失败") {
			t.Fatalf("unexpected rollback_warnings[0]: %v", warns)
		}
	})

	t.Run("rejects_ephemeral_pause_minutes_without_mutating_state", func(t *testing.T) {
		fb, ts, tok := newFaultTestServer(t)
		devs := fb.Devices()
		if len(devs) == 0 {
			t.Fatal("expected devmock to expose at least one device")
		}
		targetMAC := devs[0].MAC

		for _, dryRun := range []bool{true, false} {
			code, payload, isErr, raw := mcpCallTool(t, ts, tok, "config_push", map[string]any{
				"dry_run": dryRun,
				"devices": []map[string]any{
					{"mac": targetMAC, "internet_paused": true, "pause_minutes": 15},
				},
				"sidestore": map[string]any{"enabled": true},
			})
			if code != http.StatusOK || payload["valid"] != false {
				t.Fatalf("dry_run=%v expected pause_minutes validation failure: code=%d isErr=%v raw=%s", dryRun, code, isErr, raw)
			}
			if !dryRun && (!isErr || payload["applied"] != false) {
				t.Fatalf("dry_run=false expected isErr=true and applied=false when pause_minutes rejected: %s", raw)
			}
			vErrs, _ := payload["validation_errors"].([]any)
			found := false
			for _, item := range vErrs {
				if s, ok := item.(string); ok && strings.Contains(s, "pause_minutes") && strings.Contains(s, "device_update") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("dry_run=%v expected clear pause_minutes/device_update validation error, got: %s", dryRun, raw)
			}
			if fb.SideStore().Enabled {
				t.Fatalf("dry_run=%v mutated sidestore despite pause_minutes rejection", dryRun)
			}
			for _, d := range fb.Devices() {
				if d.MAC == targetMAC && d.Paused {
					t.Fatalf("dry_run=%v mutated device pause state despite pause_minutes rejection", dryRun)
				}
			}
		}
	})
}

func TestMCPWANProjection(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	start, state, _ := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true}, true)
	tok, _ := state["token"].(string)
	if start.StatusCode != http.StatusOK || tok == "" || state["allow_write"] != false || state["allow_stock_tuning"] != false {
		t.Fatal("diagnostics must work on a fresh read-only connection")
	}
	tools, _, _, writes := server.BuildAIToolStates(false, false, nil)
	var diagnostics, locked int
	for _, item := range tools {
		switch item.Category {
		case "stock_diagnostics":
			if item.Write || item.StockTuning || !item.Enabled {
				t.Fatalf("invalid read-only diagnostic %s", item.Name)
			}
			diagnostics++
		case "stock_tuning":
			if !item.Write || !item.StockTuning || item.Enabled {
				t.Fatalf("unexpected stock write permission for %s", item.Name)
			}
			locked++
		}
	}
	if writes != 0 || diagnostics != 3 || locked != 6 {
		t.Fatalf("read-only stock diagnostic split %d/%d (%d writes)", diagnostics, locked, writes)
	}
	resp, raw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	var list struct{ Result mcp.ListToolsResult }
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &list) != nil {
		t.Fatal("tools/list failed")
	}
	i := slices.IndexFunc(list.Result.Tools, func(tool mcp.Tool) bool { return tool.Name == "stock_csp_inspect" })
	if i < 0 {
		t.Fatal("missing stock_csp_inspect")
	}
	tool := list.Result.Tools[i]
	if tool.Annotations == nil || tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
		t.Fatal("CSP inspection must remain read-only")
	}
	var schema struct {
		Properties struct{ Table struct{ Enum []string } }
	}
	if json.Unmarshal(tool.InputSchema, &schema) != nil || !slices.Equal(schema.Properties.Table.Enum, stocktune.AllowedCSPTables) {
		t.Fatal("CSP enum drift")
	}
	for table, key := range map[string]string{"WanDetectStatus": "InternetStatus", "WANCIP": "AddressingType", "WANCPPP": "ConnStatus"} {
		if !slices.Contains(schema.Properties.Table.Enum, table) || !strings.Contains(tool.Description, table) {
			t.Fatalf("catalog lacks %s", table)
		}
		code, payload, isErr, raw := mcpCallTool(t, ts, tok, tool.Name, map[string]any{"table": table})
		if code != http.StatusOK || isErr || payload["table"] != table || !strings.Contains(string(raw), key) {
			t.Fatalf("%s projected status missing", table)
		}
		for _, marker := range []string{"FutureField", "omit-synthetic", "redacted_fields", "REDACTED"} {
			if strings.Contains(string(raw), marker) {
				t.Fatalf("%s disclosed discarded field metadata", table)
			}
		}
	}
}

func TestMCPStockTuningThreeTierGateAndLifecycle(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// 1. Level-1 read-only stock telemetry works without attestation and redacts LastPMKId.
	code, payload, isErr, raw := mcpCallTool(t, ts, tok, "stock_csp_inspect", map[string]any{"table": "WLANAD"})
	if code != http.StatusOK || isErr || payload == nil || strings.Contains(string(raw), "MOCKPMKSECRET0000") {
		t.Fatalf("stock_csp_inspect(WLANAD) failed or leaked PMK: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "stock_csp_inspect", map[string]any{"table": "WLANPSK"})
	if code != http.StatusOK || !isErr {
		t.Fatalf("forbidden CSP table WLANPSK must fail: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 2. Direct MCP call to Level-3 tool before owner opt-in MUST be rejected cleanly.
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "stock_runtime_tune", map[string]any{"dry_run": true, "rps_cpus": map[string]any{"br0": "3"}})
	if code != http.StatusOK || !isErr {
		t.Fatalf("unopted Level-3 tool call must fail: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 3. Owner opt-in enables Level-3 directly WITHOUT requiring attestation.
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_tuning": true}, true)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != true || out["enabled_tool_count"] != float64(31) {
		t.Fatalf("enabling stock tuning directly without attestation failed: %d %s", resp.StatusCode, raw)
	}

	// tools/list now exposes all 31 tools.
	_, listRaw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	var listRes struct {
		Result mcp.ListToolsResult `json:"result"`
	}
	if err := json.Unmarshal(listRaw, &listRes); err != nil || len(listRes.Result.Tools) != 31 {
		t.Fatalf("unlocked tools/list count=%d want 31 (%s)", len(listRes.Result.Tools), listRaw)
	}

	// 4. stock_runtime_tune defaults to dry_run=true; applying enters pending tx; admin confirm persists!
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "stock_runtime_tune", map[string]any{"rps_cpus": map[string]any{"br0": "3"}})
	if code != http.StatusOK || isErr || payload["dry_run"] != true {
		t.Fatalf("stock_runtime_tune default dry_run failed: %s", raw)
	}
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "stock_runtime_tune", map[string]any{"dry_run": false, "rps_cpus": map[string]any{"br0": "3"}})
	if code != http.StatusOK || isErr || payload["applied"] != true {
		t.Fatalf("stock_runtime_tune apply failed: %s", raw)
	}
	txID, _ := payload["transaction_id"].(string)
	if txID == "" {
		t.Fatalf("missing transaction_id: %s", raw)
	}
	// Admin GET /api/v1/ai/stock-tuning sees pending tx, POST /confirm commits it.
	resp, stOut, raw := c.do(http.MethodGet, "/api/v1/ai/stock-tuning", nil, false)
	if resp.StatusCode != http.StatusOK || stOut["pending"] == nil {
		t.Fatalf("GET /api/v1/ai/stock-tuning missing pending tx: %d %s", resp.StatusCode, raw)
	}
	resp, confOut, raw := c.do(http.MethodPost, "/api/v1/ai/stock-tuning/confirm", map[string]any{"transaction_id": txID}, true)
	if resp.StatusCode != http.StatusOK || confOut["committed"] != true {
		t.Fatalf("POST /confirm failed: %d %s", resp.StatusCode, raw)
	}

	// 5. stock_wifi_tune apply + admin cancel (with explicit tx_id) reverts cleanly; redline management port forward rejected.
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "stock_wifi_tune", map[string]any{"dry_run": false, "band": "5g", "channel": 149})
	if code != http.StatusOK || isErr || payload["applied"] != true {
		t.Fatalf("stock_wifi_tune apply failed: %s", raw)
	}
	wifiTxID, _ := payload["tx_id"].(string)
	if wifiTxID == "" {
		wifiTxID, _ = payload["transaction_id"].(string)
	}
	// Missing tx_id MUST be rejected (P0·02).
	if missResp, _, _ := c.do(http.MethodPost, "/api/v1/ai/stock-tuning/cancel", nil, true); missResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /cancel without tx_id=%d want 400", missResp.StatusCode)
	}
	resp, canOut, raw := c.do(http.MethodPost, "/api/v1/ai/stock-tuning/cancel", map[string]any{"tx_id": wifiTxID}, true)
	if resp.StatusCode != http.StatusOK || canOut["rolled_back"] != true {
		t.Fatalf("POST /cancel failed: %d %s", resp.StatusCode, raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "stock_port_forward", map[string]any{
		"dry_run": true, "action": "upsert", "name": "ssh", "protocol": "TCP", "external_port": 22, "internal_ip": "192.168.5.10",
	})
	if code != http.StatusOK || !isErr {
		t.Fatalf("management port 22 forward must be rejected: %s", raw)
	}

	// 6. Rollback all restores committed baseline.
	resp, rbOut, raw := c.do(http.MethodPost, "/api/v1/ai/stock-tuning/rollback-all", nil, true)
	if resp.StatusCode != http.StatusOK || rbOut["rolled_back"] != true {
		t.Fatalf("POST /rollback-all failed: %d %s", resp.StatusCode, raw)
	}

	// 7. Optional attestation telemetry still reports firmware mismatch, without auto-locking Level-3; emergency disable ALWAYS succeeds!
	be.SetStockAttestation(&stocktune.Attestation{
		SchemaVersion:    1,
		AttestedBy:       "ZTEPlus-Tool v1.1.0",
		AttestedAt:       "2026-12-18T12:00:00Z",
		Host:             "192.168.5.1",
		ProfileID:        "be5100",
		Firmware:         "V1.0.0.4B8.8000",
		BackupSHA256:     strings.Repeat("a", 64),
		CleanStock:       true,
		ExternalExported: true,
		SSHVerified:      true,
	})
	be.SetStockFirmware("V1.0.0.8B4.8000")
	resp, out, raw = c.do(http.MethodGet, "/api/v1/ai", nil, false)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != true {
		t.Fatalf("firmware mismatch should not auto-lock allow_stock_tuning: %d %s", resp.StatusCode, raw)
	}
	stockMap, _ := out["stock_tuning"].(map[string]any)
	attMap, _ := stockMap["attestation"].(map[string]any)
	if attMap["valid"] != false || attMap["firmware_match"] != false {
		t.Fatalf("expected optional attestation telemetry to report firmware mismatch: %s", raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "stock_tuning_control", map[string]any{"action": "status"})
	if code != http.StatusOK || isErr {
		t.Fatalf("Level-3 status tool should remain accessible after firmware mismatch when owner opted in: %s", raw)
	}
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_tuning": false}, true)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != false {
		t.Fatalf("emergency disable should always succeed: %d %s", resp.StatusCode, raw)
	}

	// 8. Chunked POST (ContentLength == -1) to confirm/cancel MUST decode JSON transaction_id.
	be.SetStockFirmware("V1.0.0.4B8.8000")
	resp, _, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_tuning": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-enable stock tuning failed: %d %s", resp.StatusCode, raw)
	}
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "stock_runtime_tune", map[string]any{"dry_run": false, "rps_cpus": map[string]any{"br0": "3"}})
	if code != http.StatusOK || isErr || payload["applied"] != true {
		t.Fatalf("stock_runtime_tune apply for chunked test failed: %s", raw)
	}
	txIDChunked, _ := payload["transaction_id"].(string)
	chunkedReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ai/stock-tuning/confirm", io.NopCloser(strings.NewReader(`{"transaction_id":"wrong-tx-id"}`)))
	if err != nil {
		t.Fatal(err)
	}
	chunkedReq.ContentLength = -1
	chunkedReq.Header.Set("Content-Type", "application/json")
	chunkedReq.Header.Set("X-CSRF-Token", c.csrf)
	for _, ck := range c.jar {
		chunkedReq.AddCookie(ck)
	}
	chunkedResp, err := c.hc.Do(chunkedReq)
	if err != nil {
		t.Fatal(err)
	}
	chunkedBody, _ := io.ReadAll(chunkedResp.Body)
	_ = chunkedResp.Body.Close()
	if chunkedResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(chunkedBody), "事务 ID 不匹配") {
		t.Fatalf("chunked POST /confirm ignored transaction_id: status=%d body=%s", chunkedResp.StatusCode, chunkedBody)
	}
	// Chunked empty POST /cancel is rejected while a transaction is pending (P0·02 requires matching tx_id).
	cancelEmptyReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ai/stock-tuning/cancel", io.NopCloser(strings.NewReader("")))
	cancelEmptyReq.ContentLength = -1
	cancelEmptyReq.Header.Set("X-CSRF-Token", c.csrf)
	for _, ck := range c.jar {
		cancelEmptyReq.AddCookie(ck)
	}
	cancelEmptyResp, err := c.hc.Do(cancelEmptyReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cancelEmptyResp.Body.Close()
	if cancelEmptyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("chunked empty POST /cancel should require tx_id: status=%d", cancelEmptyResp.StatusCode)
	}
	// Cancel cleanly via chunked JSON body carrying tx_id.
	cancelReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ai/stock-tuning/cancel", io.NopCloser(strings.NewReader(`{"tx_id":"`+txIDChunked+`"}`)))
	cancelReq.ContentLength = -1
	cancelReq.Header.Set("Content-Type", "application/json")
	cancelReq.Header.Set("X-CSRF-Token", c.csrf)
	for _, ck := range c.jar {
		cancelReq.AddCookie(ck)
	}
	cancelResp, err := c.hc.Do(cancelReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("chunked POST /cancel with tx_id failed: status=%d", cancelResp.StatusCode)
	}

	// 9. Disabling allow_write clears persisted allow_stock_tuning in devmock as well.
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": false}, true)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != false {
		t.Fatalf("allow_write=false failed: %d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": true}, true)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != false {
		t.Fatalf("re-enabling allow_write silently reactivated allow_stock_tuning: %d %s", resp.StatusCode, raw)
	}
}

func TestAISkillEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	// Unauthenticated request rejected.
	unauthResp, err := http.Get(ts.URL + "/api/v1/ai/skill")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/ai/skill = %d want 401", unauthResp.StatusCode)
	}

	// AI Bearer token MUST NOT grant access to admin /api/v1/ai/skill.
	tok := enableAI(t, c)
	bearerResp, _ := mcpHTTPDo(t, ts, http.MethodGet, "/api/v1/ai/skill", tok, "", nil)
	if bearerResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("AI Bearer on GET /api/v1/ai/skill = %d want 401", bearerResp.StatusCode)
	}

	// Authenticated admin session receives Markdown skill.
	resp, _, raw := c.do(http.MethodGet, "/api/v1/ai/skill", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ai/skill = %d %s", resp.StatusCode, raw)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("Content-Type = %q want text/markdown", ct)
	}
	if !strings.HasPrefix(string(raw), "---\nname: zteplus-router\n") {
		t.Fatalf("unexpected SKILL.md header: %q", string(raw[:min(len(raw), 64)]))
	}

	for _, table := range stocktune.AllowedCSPTables {
		if !strings.Contains(string(raw), "`"+table+"`") {
			t.Fatalf("router skill missing table %s", table)
		}
	}
	// ?download=1 sets Content-Disposition attachment filename="SKILL.md".
	dlResp, _, dlRaw := c.do(http.MethodGet, "/api/v1/ai/skill?download=1", nil, false)
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ai/skill?download=1 = %d", dlResp.StatusCode)
	}
	if cd := dlResp.Header.Get("Content-Disposition"); cd != `attachment; filename="SKILL.md"` {
		t.Fatalf("Content-Disposition = %q want attachment filename SKILL.md", cd)
	}
	if !bytes.Equal(raw, dlRaw) {
		t.Fatalf("download payload differs from inline payload")
	}

	// Enforce exact parity with repo skills/zteplus-router/SKILL.md when present.
	repoSkillPath := filepath.Join("..", "..", "..", "..", "skills", "zteplus-router", "SKILL.md")
	if repoBytes, err := os.ReadFile(repoSkillPath); err == nil {
		if !bytes.Equal(raw, repoBytes) {
			t.Fatalf("embedded assets/zteplus-router-SKILL.md drifted from %s — please re-copy", repoSkillPath)
		}
	}
}

type dnsLogStubBackend struct {
	*devmock.Backend
	entries []dnsguard.LogEntry
}

func (b *dnsLogStubBackend) FilterDNSLogs(f dnsguard.LogFilter) []dnsguard.LogEntry {
	out := make([]dnsguard.LogEntry, 0, len(b.entries))
	for _, e := range b.entries {
		if f.Action != "" && !strings.EqualFold(strings.TrimSpace(e.Action), strings.TrimSpace(f.Action)) {
			continue
		}
		out = append(out, e)
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out
}

func TestMCPDNSLogsErrorsOnlyExcludesAdblock(t *testing.T) {
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	stub := &dnsLogStubBackend{
		Backend: base,
		entries: []dnsguard.LogEntry{
			{Domain: "ads1.example", Action: "blocked", RCode: 3},
			{Domain: "ads2.example", Action: "BLACKLISTED ", RCode: 3},
			{Domain: "ok.example", Action: "allowed", RCode: 0},
			{Domain: "servfail.example", Action: "allowed", RCode: 2},
			{Domain: "refused.example", Action: "allowed", RCode: 5},
			{Domain: "err.example", Action: "error", RCode: 0},
			{Domain: "nx.example", Action: "allowed", RCode: 3},
		},
	}
	srv := server.New(stub, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})

	callLogs := func(args string) []string {
		t.Helper()
		payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dns_logs","arguments":` + args + `}}`
		status, body, err := srv.MCPServer().Dispatch(context.Background(), []byte(payload), mcp.CallContext{AllowWrite: false})
		if err != nil || status != http.StatusOK {
			t.Fatalf("dns_logs dispatch failed: status=%d err=%v body=%s", status, err, body)
		}
		var env struct {
			Result mcp.CallToolResult `json:"result"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatal(err)
		}
		if env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("dns_logs returned error: %+v", env.Result)
		}
		var out struct {
			Entries []dnsguard.LogEntry `json:"entries"`
		}
		if err := json.Unmarshal([]byte(env.Result.Content[0].Text), &out); err != nil {
			t.Fatal(err)
		}
		domains := make([]string, 0, len(out.Entries))
		for _, e := range out.Entries {
			domains = append(domains, e.Domain)
		}
		return domains
	}

	gotErrors := callLogs(`{"errors_only":true}`)
	wantErrors := []string{"servfail.example", "refused.example", "err.example", "nx.example"}
	if !slices.Equal(gotErrors, wantErrors) {
		t.Fatalf("errors_only=true domains=%v, want %v", gotErrors, wantErrors)
	}

	gotBlocked := callLogs(`{"action":"blocked"}`)
	wantBlocked := []string{"ads1.example"}
	if !slices.Equal(gotBlocked, wantBlocked) {
		t.Fatalf("action=blocked domains=%v, want %v", gotBlocked, wantBlocked)
	}
}

type pluginMCPStubBackend struct {
	*devmock.Backend
	status    []rpkghost.MCPStatus
	logTail   string
	lastID    string
	lastLines int
	lastBytes int
}

func (b *pluginMCPStubBackend) RPKGMCP() []rpkghost.MCPStatus {
	return append([]rpkghost.MCPStatus(nil), b.status...)
}

func (b *pluginMCPStubBackend) RPKGRedactedLogTail(id string, maxLines, maxBytes int) (string, error) {
	b.lastID, b.lastLines, b.lastBytes = id, maxLines, maxBytes
	return b.logTail, nil
}

func TestMCPPluginStatusFailedWithRedactedLogs(t *testing.T) {
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	stub := &pluginMCPStubBackend{
		Backend: base,
		status: []rpkghost.MCPStatus{{
			ID:           "demo-fail",
			Name:         "Demo Fail",
			Revision:     3,
			Publisher:    "test-pub",
			Tool:         "plugin_status_demo_fail",
			Enabled:      true,
			Available:    false,
			State:        "failed",
			RSSBytes:     2048,
			CgroupActive: true,
			CPUAffinity:  "non_cpu0",
			CrashCount:   4,
			LastError:    "bind: address already in use",
			Network: rpkghost.NetworkStatus{
				DNSActive:      true,
				DNSAnswered:    12,
				DNSFallback:    5,
				RedirectActive: false,
				RedirectChain:  "",
				IPv6NAT:        false,
			},
		}},
		logTail: "starting\ntoken=[REDACTED]\nbind: address already in use",
	}
	srv := server.New(stub, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// AIStatus.PluginTools must accurately report name, state, enabled=true and available=false.
	resp, _, statusRaw := c.do(http.MethodGet, "/api/v1/ai", nil, false)
	if resp.StatusCode != http.StatusOK ||
		!strings.Contains(string(statusRaw), `"name":"Demo Fail"`) ||
		!strings.Contains(string(statusRaw), `"state":"failed"`) ||
		!strings.Contains(string(statusRaw), `"available":false`) ||
		!strings.Contains(string(statusRaw), `"enabled":true`) {
		t.Fatalf("GET /api/v1/ai plugin_tools mismatch: %d %s", resp.StatusCode, statusRaw)
	}

	// Tool must be listed even when Available is false (failed/backoff/stopped).
	resp, body := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"plugin_status_demo_fail"`) {
		t.Fatalf("tools/list missing failed plugin tool: status=%d body=%s", resp.StatusCode, body)
	}

	callTool := func(args any) mcp.CallToolResult {
		t.Helper()
		st, raw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": "plugin_status_demo_fail", "arguments": args},
		})
		if st.StatusCode != http.StatusOK {
			t.Fatalf("dispatch failed: status=%d raw=%s", st.StatusCode, raw)
		}
		var env struct {
			Result mcp.CallToolResult `json:"result"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		return env.Result
	}

	// Default call omits log_tail.
	resNoLogs := callTool(map[string]any{})
	if resNoLogs.IsError || len(resNoLogs.Content) == 0 {
		t.Fatalf("unexpected error without logs: %+v", resNoLogs)
	}
	if strings.Contains(resNoLogs.Content[0].Text, "log_tail") || (!strings.Contains(resNoLogs.Content[0].Text, `"available": false`) && !strings.Contains(resNoLogs.Content[0].Text, `"available":false`)) {
		t.Fatalf("unexpected output without logs: %s", resNoLogs.Content[0].Text)
	}
	if stub.lastID != "" {
		t.Fatalf("RPKGRedactedLogTail called when include_logs=false")
	}

	// include_logs=true fetches 30 lines / 4096 bytes and includes log_tail.
	resLogs := callTool(map[string]any{"include_logs": true})
	if resLogs.IsError || len(resLogs.Content) == 0 {
		t.Fatalf("unexpected error with logs: %+v", resLogs)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(resLogs.Content[0].Text), &decoded); err != nil {
		t.Fatal(err)
	}
	if stub.lastID != "demo-fail" || stub.lastLines != 30 || stub.lastBytes != 4096 {
		t.Fatalf("unexpected log tail request: id=%q lines=%d bytes=%d", stub.lastID, stub.lastLines, stub.lastBytes)
	}
	if decoded["state"] != "failed" || decoded["available"] != false || decoded["cpu_affinity"] != "non_cpu0" || decoded["cgroup_active"] != true || decoded["crash_count"] != float64(4) || decoded["last_error"] != "bind: address already in use" || decoded["log_tail"] != stub.logTail {
		t.Fatalf("unexpected tool output: %+v", decoded)
	}

	// Unknown or wrong-typed arguments are rejected.
	if r := callTool(map[string]any{"unknown": true}); !r.IsError {
		t.Fatalf("expected error on unknown arg: %+v", r)
	}
	if r := callTool(map[string]any{"include_logs": "yes"}); !r.IsError {
		t.Fatalf("expected error on non-bool include_logs: %+v", r)
	}

	// Disabling authorization after tools/list immediately blocks invocation
	// (either via JSON-RPC unknown-tool error or tool isError result).
	stub.status[0].Enabled = false
	st, disabledRaw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "plugin_status_demo_fail", "arguments": map[string]any{"include_logs": true}},
	})
	var disabledEnv struct {
		Error  *json.RawMessage   `json:"error"`
		Result mcp.CallToolResult `json:"result"`
	}
	if err := json.Unmarshal(disabledRaw, &disabledEnv); err != nil {
		t.Fatalf("decode disabled response: %v (%s)", err, disabledRaw)
	}
	if st.StatusCode != http.StatusOK || (disabledEnv.Error == nil && !disabledEnv.Result.IsError) {
		t.Fatalf("expected rejection after disabling plugin tool: status=%d raw=%s", st.StatusCode, disabledRaw)
	}
}

func TestMCPPluginStatusSanitizesLastError(t *testing.T) {
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	stub := &pluginMCPStubBackend{
		Backend: base,
		status: []rpkghost.MCPStatus{{
			ID:        "demo-leak",
			Name:      "Demo Leak",
			Revision:  1,
			Publisher: "test-pub",
			Tool:      "plugin_status_demo_leak",
			Enabled:   true,
			Available: false,
			State:     "failed",
			LastError: "start failed\nX-API-Key: api-secret-123\nhttps://alice:pw-secret-456@example.invalid/hook token=tok-secret-789 " + strings.Repeat("错", 80),
		}},
		logTail: "starting\nX-API-Key: [REDACTED]\nfailed",
	}
	srv := server.New(stub, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	call := func(args map[string]any) map[string]any {
		t.Helper()
		status, out, isErr, raw := mcpCallTool(t, ts, tok, "plugin_status_demo_leak", args)
		if status != http.StatusOK || isErr || out == nil {
			t.Fatalf("plugin_status_demo_leak failed: status=%d isErr=%v raw=%s", status, isErr, raw)
		}
		return out
	}

	assertSanitized := func(out map[string]any) {
		t.Helper()
		got, _ := out["last_error"].(string)
		for _, secret := range []string{"api-secret-123", "pw-secret-456", "tok-secret-789"} {
			if strings.Contains(got, secret) {
				t.Fatalf("last_error leaked %q: %q", secret, got)
			}
		}
		if strings.ContainsAny(got, "\r\n") || len(got) > 200 || !strings.HasSuffix(got, "…") {
			t.Fatalf("last_error not sanitized/capped (%d bytes): %q", len(got), got)
		}
	}

	noLogs := call(map[string]any{})
	assertSanitized(noLogs)
	if _, hasLogTail := noLogs["log_tail"]; hasLogTail {
		t.Fatalf("expected log_tail omitted when include_logs is false: %+v", noLogs)
	}
	if stub.lastID != "" {
		t.Fatalf("RPKGRedactedLogTail called unexpectedly for id=%q", stub.lastID)
	}

	withLogs := call(map[string]any{"include_logs": true})
	assertSanitized(withLogs)
	if withLogs["log_tail"] != stub.logTail {
		t.Fatalf("expected redacted log_tail %q, got %+v", stub.logTail, withLogs["log_tail"])
	}
	if stub.lastID != "demo-leak" || stub.lastLines != 30 || stub.lastBytes != 4096 {
		t.Fatalf("unexpected log tail args: id=%q lines=%d bytes=%d", stub.lastID, stub.lastLines, stub.lastBytes)
	}
}

func TestMCPNetProbeModes(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)
	for _, mode := range []string{"direct", "dns", "both", "proxy"} {
		code, _, isErr, raw := mcpCallTool(t, ts, tok, "net_probe", map[string]any{"target": "demo.invalid", "mode": mode})
		wantErr := mode != "direct" && mode != "dns"
		if code != http.StatusOK || isErr != wantErr {
			t.Fatalf("mode=%q status=%d isErr=%t body=%s", mode, code, isErr, raw)
		}
	}
}

type pluginV21StatusStubBackend struct {
	*devmock.Backend
	inv     rpkghost.Inventory
	usb     map[string]any
	recipes []map[string]any
}

func (b *pluginV21StatusStubBackend) RPKGList() rpkghost.Inventory {
	return b.inv
}

func (b *pluginV21StatusStubBackend) USBStorageStatusAny() any {
	return b.usb
}

func (b *pluginV21StatusStubBackend) PendingPluginRecipesJSON() any {
	return b.recipes
}

func TestMCPRouterStatusPluginsV21AndRedaction(t *testing.T) {
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	lastRunOK := true
	stub := &pluginV21StatusStubBackend{
		Backend: base,
		inv: rpkghost.Inventory{
			Available: true,
			Items: []rpkghost.Item{
				{
					ID:                "usb-demo",
					StorageLocation:   rpkghost.StorageUSB,
					State:             "running",
					Running:           true,
					HealthState:       "unhealthy",
					MissingDependency: "zteplus-box (>= 2.1.0)",
					ActiveAdminPort:   18123,
					ActiveDNSPort:     18153,
					ActiveRedirectTCP: 18200,
					ActiveRedirectUDP: 18201,
					MCPEnabled:        true,
					Manifest: rpkg.Manifest{
						ID:      "usb-demo",
						Name:    "USB Demo",
						Version: "2.1.0",
						Arch:    "arm64",
						Kind:    "service",
					},
					RuntimeSummary: &rpkghost.RuntimeSummary{
						Text:      "session_id=TEST_MARKER ok token=sum-secret-11 Bearer bearer-secret-33",
						UpdatedAt: "2026-12-25T00:00:00Z",
						Metrics: map[string]string{
							"api_key":    "metric-secret-22",
							"passphrase": "SECRET",
							"peers":      "4",
						},
					},
				},
				{
					ID:          "zteplus-box",
					State:       "stopped",
					HealthState: "healthy",
					MCPEnabled:  false,
					DependedBy:  []string{"demo-thin"},
					LastRunAt:   "2026-12-25T00:00:00Z",
					LastRunOK:   &lastRunOK,
					NextRunAt:   "2026-12-25T04:00:00Z",
					Manifest: rpkg.Manifest{
						ID:       "zteplus-box",
						Name:     "ZTEPlus Box",
						Version:  "2.1.0",
						Arch:     "arm64",
						Kind:     "task",
						Schedule: "0 4 * * *",
					},
					RuntimeSummary: &rpkghost.RuntimeSummary{
						Text:      "unapproved-summary-secret",
						UpdatedAt: "2026-12-25T00:00:00Z",
						Metrics: map[string]string{
							"status": "ok",
						},
					},
				},
			},
		},
		usb: map[string]any{
			"bound_volume_id": "vol-test-01",
			"beta":            true,
			"volumes":         []map[string]any{{"mount_point": "/mnt/usb0", "free_bytes": 1073741824, "bound": true, "no_exec": true}},
		},
		recipes: []map[string]any{
			{"id": "one", "values": map[string]any{"note": "recipe-secret-should-not-appear"}},
			{"id": "two", "values": map[string]any{"mode": "auto"}},
		},
	}
	srv := server.New(stub, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// Default router_status omits plugins, usb_storage, and pending_plugin_recipes_count.
	code, defOut, isErr, raw := mcpCallTool(t, ts, tok, "router_status", nil)
	if code != http.StatusOK || isErr {
		t.Fatalf("default router_status failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	for _, k := range []string{"plugins", "usb_storage", "pending_plugin_recipes_count"} {
		if _, exists := defOut[k]; exists {
			t.Fatalf("unexpected %q in default router_status: %s", k, raw)
		}
	}

	// include_plugins=true returns enriched v2.1 fields, usb_storage, and integer recipe count only.
	code, plugOut, isErr, raw := mcpCallTool(t, ts, tok, "router_status", map[string]any{"include_plugins": true})
	if code != http.StatusOK || isErr {
		t.Fatalf("router_status(include_plugins=true) failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	rawStr := string(raw)
	for _, leaked := range []string{"TEST_MARKER", "SECRET", "sum-secret-11", "bearer-secret-33", "metric-secret-22", "unapproved-summary-secret", "recipe-secret-should-not-appear"} {
		if strings.Contains(rawStr, leaked) {
			t.Fatalf("router_status leaked sensitive value %q: %s", leaked, rawStr)
		}
	}
	if _, hasRawRecipes := plugOut["pending_plugin_recipes"]; hasRawRecipes {
		t.Fatalf("router_status exposed raw pending_plugin_recipes: %s", rawStr)
	}
	if plugOut["pending_plugin_recipes_count"] != float64(2) {
		t.Fatalf("pending_plugin_recipes_count=%v want 2 (raw=%s)", plugOut["pending_plugin_recipes_count"], rawStr)
	}
	usbOut, _ := plugOut["usb_storage"].(map[string]any)
	if usbOut["bound_volume_id"] != "vol-test-01" || usbOut["beta"] != true {
		t.Fatalf("unexpected usb_storage: %+v", usbOut)
	}
	plugins, _ := plugOut["plugins"].(map[string]any)
	items, _ := plugins["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 plugin items, got %d (%s)", len(items), rawStr)
	}
	first := items[0].(map[string]any)
	for k, want := range map[string]any{
		"storage_location":    "usb",
		"health_state":        "unhealthy",
		"missing_dependency":  "zteplus-box (>= 2.1.0)",
		"active_admin_port":   float64(18123),
		"active_dns_port":     float64(18153),
		"active_redirect_tcp": float64(18200),
		"active_redirect_udp": float64(18201),
	} {
		if first[k] != want {
			t.Fatalf("first[%s]=%v want %v", k, first[k], want)
		}
	}
	sum := first["runtime_summary"].(map[string]any)
	if text, _ := sum["text"].(string); !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("expected redacted runtime_summary text, got %q", text)
	}
	metrics := sum["metrics"].(map[string]any)
	if metrics["api_key"] != "[REDACTED]" || metrics["passphrase"] != "[REDACTED]" || metrics["peers"] != "4" {
		t.Fatalf("unexpected sanitized runtime_summary metrics: %+v", metrics)
	}

	second := items[1].(map[string]any)
	if _, hasSummary := second["runtime_summary"]; hasSummary {
		t.Fatalf("expected runtime_summary omitted when MCPEnabled=false: %+v", second)
	}
	if second["storage_location"] != "internal" || second["health_state"] != "healthy" || second["schedule"] != "0 4 * * *" ||
		second["last_run_at"] != "2026-12-25T00:00:00Z" || second["last_run_ok"] != true ||
		second["next_run_at"] != "2026-12-25T04:00:00Z" {
		t.Fatalf("unexpected second plugin v2.1 fields: %+v", second)
	}
	depBy, _ := second["depended_by"].([]any)
	if len(depBy) != 1 || depBy[0] != "demo-thin" {
		t.Fatalf("unexpected depended_by: %+v", second["depended_by"])
	}
	for _, zeroPort := range []string{"active_admin_port", "active_dns_port", "active_redirect_tcp", "active_redirect_udp"} {
		if _, exists := second[zeroPort]; exists {
			t.Fatalf("expected zero %s omitted on second plugin: %+v", zeroPort, second)
		}
	}

	// include_usb=true works without include_plugins.
	code, usbOnly, isErr, raw := mcpCallTool(t, ts, tok, "router_status", map[string]any{"include_usb": true})
	if code != http.StatusOK || isErr {
		t.Fatalf("router_status(include_usb=true) failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	if _, hasPlugins := usbOnly["plugins"]; hasPlugins {
		t.Fatalf("include_usb=true should not return plugins: %s", raw)
	}
	if usbOnly["pending_plugin_recipes_count"] != float64(2) || usbOnly["usb_storage"] == nil {
		t.Fatalf("include_usb=true missing usb_storage or recipe count: %s", raw)
	}
}
