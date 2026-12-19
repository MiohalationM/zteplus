package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/mcp"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
)

func enableAI(t *testing.T, c *client) string {
	t.Helper()
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true}, true)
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
	if out["enabled"] != false || out["configured"] != false || out["allow_write"] != true ||
		out["allow_stock_tuning"] != false ||
		out["endpoint_path"] != "/api/v1/mcp" || out["tool_count"] != float64(38) ||
		out["read_tools"] != float64(21) || out["write_tools"] != float64(17) {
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
	if total != 38 || readOnly != 21 || write != 17 {
		t.Fatalf("ToolCounts()=(%d,%d,%d) want (38,21,17)", total, readOnly, write)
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
	if err := json.Unmarshal(raw, &listRes); err != nil || len(listRes.Result.Tools) != 32 {
		t.Fatalf("default tools/list count=%d want 32 (21 read + 11 std write; 6 stock tuning locked) (err=%v raw=%s)", len(listRes.Result.Tools), err, raw)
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
			if !strings.Contains(string(raw), "config_backups_list") || !strings.Contains(string(raw), "baseline") {
				t.Fatalf("zteplus://guide missing snapshot baseline guidance: %s", raw)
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
		{"migrate-rules", map[string]string{"source_client": "loon"}},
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
	}

	// Switch to Read-Only mode: tools/list drops to 21, write tool call rejected.
	c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": false}, true)
	resp, raw = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
	listRes.Result.Tools = nil
	if err := json.Unmarshal(raw, &listRes); err != nil || len(listRes.Result.Tools) != 21 {
		t.Fatalf("read-only tools/list count=%d want 21 (%s)", len(listRes.Result.Tools), raw)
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
		{"dns_logs", map[string]any{"limit": 10, "listener": "smart"}},
		{"adblock_lookup", map[string]any{"domain": "nas.lan"}},
		{"proxy_connections", map[string]any{"include_rules": true}},
		{"net_capture", map[string]any{"iface": "wan", "duration_sec": 1, "max_packets": 10}},
		{"net_probe", map[string]any{"target": "api.openai.com", "http_head": true}},
		{"dns_status", map[string]any{"include_presets": false}},
		{"dns_probe", map[string]any{"domain": "www.baidu.com"}},
		{"proxy_status", map[string]any{"include_nodes": true, "include_rulesets": true, "include_feeds": true, "include_rule_providers": true}},
		{"proxy_core_config", nil},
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
		if tc.name == "proxy_core_config" {
			if strings.Contains(string(raw), "devmock-core-secret") {
				t.Fatalf("proxy_core_config leaked API secret: %s", raw)
			}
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
		{"proxy_outlet_set", map[string]any{"action": "policy", "regions": "HK JP", "strict": false}},
		{"proxy_sites_update", map[string]any{"add_proxy": []string{"claude.ai"}, "scenes": map[string]any{"steam": "proxy"}}},
		{"proxy_rulesets_manage", map[string]any{"target": "custom", "action": "add", "preset_id": "netflix", "exit": "region:HK"}},
		{"proxy_feeds_manage", map[string]any{"slot": "proxy2", "action": "save_url", "url": "https://sub.example.invalid/clash", "hours": 12}},
		{"device_update", map[string]any{"ip": "192.168.5.14", "role": "direct_clean", "alias": "PS5 Pro"}},
		{"utilities_manage", map[string]any{"action": "sidestore_set", "enabled": true}},
		{"proxy_mode_set", map[string]any{"action": "close_connections", "connection_id": "conn-ai-01"}},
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

	// 1. Admin AI mutations MUST return 423 Locked, while GET /api/v1/ai still returns 200.
	if resp, _, _ := c.do(http.MethodGet, "/api/v1/ai", nil, false); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ai while pending=%d want 200", resp.StatusCode)
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": false}},
		{http.MethodPost, "/api/v1/ai/token", nil},
		{http.MethodDelete, "/api/v1/ai/token", nil},
	} {
		resp, out, raw := c.do(tc.method, tc.path, tc.body, true)
		if resp.StatusCode != http.StatusLocked || out["code"] != "update_pending_readonly" {
			t.Fatalf("%s %s while pending=%d %s want 423 update_pending_readonly", tc.method, tc.path, resp.StatusCode, raw)
		}
	}

	// 2. Read-only MCP tools MUST still succeed during update_pending!
	code, _, isErr, raw := mcpCallTool(t, ts, tok, "router_status", nil)
	if code != http.StatusOK || isErr {
		t.Fatalf("read tool router_status while pending: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "router_doctor", nil)
	if code != http.StatusOK || isErr {
		t.Fatalf("read tool router_doctor while pending: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 3. Write MCP tools MUST abort BEFORE execution with HTTP 423 Locked!
	for _, toolName := range []string{"adblock_control", "dns_update", "config_push"} {
		code, _, _, raw = mcpCallTool(t, ts, tok, toolName, map[string]any{"action": "disable"})
		if code != http.StatusLocked {
			t.Fatalf("write tool %s while pending: code=%d want 423 (%s)", toolName, code, raw)
		}
		if !strings.Contains(string(raw), "update_pending_readonly") {
			t.Fatalf("write tool %s 423 body missing update_pending_readonly: %s", toolName, raw)
		}
	}
	// Adblock must remain untouched!
	if !be.Adblock().Enabled {
		t.Fatal("write tool mutated adblock despite update_pending 423 lock")
	}

	// DELETE /api/v1/mcp cleanup still returns 204 during update_pending.
	delResp, _ := mcpHTTPDo(t, ts, http.MethodDelete, "/api/v1/mcp", tok, "", nil)
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/mcp while pending=%d want 204", delResp.StatusCode)
	}

	// 4. Confirm update lifts lock; write tool immediately succeeds!
	resp, _, raw := c.do(http.MethodPost, "/api/v1/system/update/confirm", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm=%d %s", resp.StatusCode, raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "adblock_control", map[string]any{"action": "whitelist_add", "domain": "after-confirm.example"})
	if code != http.StatusOK || isErr {
		t.Fatalf("write tool after confirm: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
}

func TestMCPPerToolSelectionAndCatalogParity(t *testing.T) {
	srv, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// 1. Assert 1:1 parity between AIToolCatalog() and tools registered on MCPServer().
	_, body, err := srv.MCPServer().Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), mcp.CallContext{AllowWrite: true, AllowStockTuning: true})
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
	if out["enabled_tool_count"] != float64(30) || out["enabled_read_tools"] != float64(20) || out["enabled_write_tools"] != float64(10) {
		t.Fatalf("unexpected enabled tool counts: %s", raw)
	}

	// 4. Live tools/list exposes exactly 30 tools and omits net_capture & config_push (6 stock tools still locked).
	listResp, listRaw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/list",
	})
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list=%d %s", listResp.StatusCode, listRaw)
	}
	var liveList struct {
		Result mcp.ListToolsResult `json:"result"`
	}
	if err := json.Unmarshal(listRaw, &liveList); err != nil {
		t.Fatal(err)
	}
	if len(liveList.Result.Tools) != 30 {
		t.Fatalf("live tools/list len=%d want 30", len(liveList.Result.Tools))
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
	if resp.StatusCode != http.StatusOK || out["enabled_tool_count"] != float64(32) {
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

func TestMCPProxyCoreConfigComprehensiveYAMLRedaction(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	richYAML := strings.Join([]string{
		"# synced from https://commentuser:commentpass@notes.example.com/sub?token=cmtTok1&sig=cmtSig1",
		"mixed-port: 7890",
		"mode: rule",
		"external-controller: 127.0.0.1:9090",
		"secret: top-rest-secret-value",
		"Secret: mixed-case-secret-value",
		"authentication:",
		`  - "authuser1:authpass1"`,
		`  - 'authuser2:authpass2'`,
		"  - authuser3:authpass3",
		"proxies:",
		`  - {name: HK-VLESS, type: vless, server: hk.example.com, port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: true, reality-opts: {public-key: reality-pubkey-secret, short-id: deadbeef9876}}`,
		`  - {name: JP-Trojan, type: trojan, server: jp.example.com, port: 443, password: "trojan,pass:with#chars", sni: jp.example.com, sni-password: trojan-sni-secret}`,
		`  - {name: US-Hy2, type: hysteria2, server: us.example.com, port: 8443, password: hy2-password-secret, obfs: salamander, obfs-password: hy2-obfs-secret}`,
		`  - {name: US-Hy1, type: hysteria, server: us1.example.com, port: 8443, auth-str: hy1-authstr-secret, auth_str: hy1-authstr-under}`,
		`  - {name: WG-Inline, type: wireguard, server: wg.example.com, port: 51820, private-key: wg-priv-inline==, public-key: wg-pub-inline==, psk: wg-psk-inline==}`,
		`  - {name: SS-Inline, type: ss, server: ss.example.com, port: 8388, cipher: aes-256-gcm, password: ss-pass-inline}`,
		`  - {name: Socks-Inline, type: socks5, server: 1.2.3.4, port: 1080, username: socks-user-inline, password: socks-pass-inline}`,
		"  - uuid: list-first-uuid-secret",
		"    name: Block-Node",
		"    type: hysteria2",
		"    server: block.example.com",
		"    passwd: block-passwd-secret",
		"    pwd: block-pwd-secret",
		"    auth: block-auth-secret",
		"    token: block-token-secret",
		"    obfs_password: block-obfs-under-secret",
		"    short_id: block-shortid-under-secret",
		"    public_key: block-pubkey-under-secret",
		"    private_key: block-privkey-under-secret",
		"    username: block-user-secret",
		"    private-key: |",
		"      -----BEGIN PRIVATE KEY-----",
		"      SUPER-SECRET-PEM-LINE-1",
		"      SUPER-SECRET-PEM-LINE-2",
		"      -----END PRIVATE KEY-----",
		"    ws-opts:",
		"      path: /ws",
		"      headers:",
		"        Host: cdn.example.com",
		`        Authorization: "Bearer header-jwt-secret"`,
		`        Cookie: "sid=header-cookie-secret"`,
		"        access-token: header-access-token-secret",
		"        api-key: header-apikey-dash-secret",
		"        api_key: header-apikey-under-secret",
		"  - {",
		"      name: MultiLine-Node,",
		"      uuid: multiline-uuid-secret,",
		"      password: multiline-pass-secret",
		"    }",
		"listeners:",
		`  - {name: mixed-in, type: mixed, port: 7891, authentication: ["inline-u1:inline-p1", "inline-u2:inline-p2"]}`,
		"proxy-providers:",
		"  main:",
		"    type: http",
		`    url: "https://subuser:subpass@sub.example.com/clash?token=urlTok&key=urlKey&password=urlPass&passwd=urlPasswd&secret=urlSec&auth=urlAuth&uuid=urlUUID&sig=urlSig&flag=clash#v1"`,
		"  backup:",
		"    type: http",
		`    url: socks5://s5user:s5p@ss@10.20.30.40:1080/feed?token=s5Tok`,
		"  ipv6:",
		"    type: http",
		`    url: http://v6user:v6pass@[2001:db8::1]:8080/sub?key=v6Key&keep=yes`,
	}, "\n")

	if err := be.UpdateCoreConfig(context.Background(), richYAML); err != nil {
		t.Fatalf("UpdateCoreConfig: %v", err)
	}

	code, payload, isErr, raw := mcpCallTool(t, ts, tok, "proxy_core_config", nil)
	if code != http.StatusOK || isErr || payload == nil {
		t.Fatalf("proxy_core_config failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	redacted, _ := payload["yaml"].(string)
	if redacted == "" {
		t.Fatalf("empty redacted yaml: %s", raw)
	}

	// Zero secret values may survive redaction.
	forbidden := []string{
		"commentuser", "commentpass", "cmtTok1", "cmtSig1",
		"top-rest-secret-value", "mixed-case-secret-value",
		"authuser1", "authpass1", "authuser2", "authpass2", "authuser3", "authpass3",
		"11111111-2222-3333-4444-555555555555", "reality-pubkey-secret", "deadbeef9876",
		"trojan,pass:with#chars", "trojan-sni-secret",
		"hy2-password-secret", "hy2-obfs-secret",
		"hy1-authstr-secret", "hy1-authstr-under",
		"wg-priv-inline==", "wg-pub-inline==", "wg-psk-inline==",
		"ss-pass-inline", "socks-user-inline", "socks-pass-inline",
		"list-first-uuid-secret", "block-passwd-secret", "block-pwd-secret",
		"block-auth-secret", "block-token-secret", "block-obfs-under-secret",
		"block-shortid-under-secret", "block-pubkey-under-secret", "block-privkey-under-secret",
		"block-user-secret", "SUPER-SECRET-PEM-LINE-1", "SUPER-SECRET-PEM-LINE-2",
		"header-jwt-secret", "header-cookie-secret", "header-access-token-secret",
		"header-apikey-dash-secret", "header-apikey-under-secret",
		"multiline-uuid-secret", "multiline-pass-secret",
		"inline-u1", "inline-p1", "inline-u2", "inline-p2",
		"subuser", "subpass", "urlTok", "urlKey", "urlPass", "urlPasswd", "urlSec", "urlAuth", "urlUUID", "urlSig",
		"s5user", "s5p@ss", "s5Tok", "v6user", "v6pass", "v6Key",
		"/clash", "/feed", "#v1", "keep=yes",
	}
	for _, secret := range forbidden {
		if strings.Contains(redacted, secret) {
			t.Fatalf("proxy_core_config leaked secret %q in redacted YAML:\n%s", secret, redacted)
		}
	}

	// Non-sensitive fields and masked provider URLs must remain intact for diagnostics.
	mustKeep := []string{
		"mixed-port: 7890",
		"HK-VLESS",
		"hk.example.com",
		"aes-256-gcm",
		"Host: cdn.example.com",
		"https://[REDACTED]@notes.example.com/sub?token=[REDACTED]&sig=[REDACTED]",
		`"https://sub.example.com/…"`,
		`"socks5://10.20.30.40:1080/…"`,
		`"http://[2001:db8::1]:8080/…"`,
	}
	for _, want := range mustKeep {
		if !strings.Contains(redacted, want) {
			t.Fatalf("proxy_core_config lost expected safe content %q in redacted YAML:\n%s", want, redacted)
		}
	}
}

func TestMCPProxyCoreConfigMultilineSecretsAndSubscriptionURLRedaction(t *testing.T) {
	_, be, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	yamlDoc := strings.Join([]string{
		"proxies:",
		"  - name: Indented-Secret-Node",
		"    type: trojan",
		"    password:",
		"      multiline-indented-password-line1",
		"      multiline-indented-password-line2",
		"    private-key:",
		"      -----BEGIN PRIVATE KEY-----",
		"      INDENTED-PRIVATE-KEY-SECRET",
		"",
		"      INDENTED-PRIVATE-KEY-SECRET-2",
		"      -----END PRIVATE KEY-----",
		"    auth:",
		"      user: nested-map-user-secret",
		"      pass: nested-map-pass-secret",
		"    token:",
		"      - indented-list-token-1",
		"      - indented-list-token-2",
		"    server: safe.example.com",
		"    port: 443",
		"proxy-providers:",
		"  airport:",
		"    type: http",
		"    url: https://sub.airport.example/sub/secret-token-123#vip-secret-frag",
		"    interval: 3600",
		"  inline-airport: {type: http, url: 'https://inline.airport.example/api/v1/client/subscribe/flow-path-secret#frag2', interval: 1800}",
		"rule-providers:",
		"  custom-rules:",
		"    type: http",
		"    url:",
		"      https://rules.example.org/private/rule-path-token-999#rev",
		"    behavior: domain",
	}, "\n")

	if err := be.UpdateCoreConfig(context.Background(), yamlDoc); err != nil {
		t.Fatalf("UpdateCoreConfig: %v", err)
	}
	code, payload, isErr, raw := mcpCallTool(t, ts, tok, "proxy_core_config", nil)
	if code != http.StatusOK || isErr || payload == nil {
		t.Fatalf("proxy_core_config failed: code=%d isErr=%v raw=%s", code, isErr, raw)
	}
	redacted, _ := payload["yaml"].(string)

	for _, leaked := range []string{
		"multiline-indented-password-line1",
		"multiline-indented-password-line2",
		"INDENTED-PRIVATE-KEY-SECRET",
		"INDENTED-PRIVATE-KEY-SECRET-2",
		"nested-map-user-secret",
		"nested-map-pass-secret",
		"indented-list-token-1",
		"indented-list-token-2",
		"secret-token-123",
		"vip-secret-frag",
		"flow-path-secret",
		"frag2",
		"rule-path-token-999",
		"#rev",
	} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("redactCoreYAML leaked %q:\n%s", leaked, redacted)
		}
	}
	for _, want := range []string{
		"name: Indented-Secret-Node",
		`password: "[REDACTED]"`,
		`private-key: "[REDACTED]"`,
		"server: safe.example.com",
		"port: 443",
		`url: "https://sub.airport.example/…"`,
		`url: "https://inline.airport.example/…"`,
		`url: "[redacted-url]"`,
		"interval: 3600",
		"behavior: domain",
	} {
		if !strings.Contains(redacted, want) {
			t.Fatalf("redactCoreYAML missing expected safe output %q:\n%s", want, redacted)
		}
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
		Listen: "127.0.0.1:0", CoreAPIBase: base.CoreAPIBase(),
		CoreAPISecret: "devmock-core-secret",
		MaxFailures:   3, Window: time.Minute, Lockout: 2 * time.Minute,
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
		fb.restoreWarnings = []string{"代理核心配置热重载失败: timeout", "SideStore 状态热切换已跳过: iptables blocked"}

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
		if !strings.Contains(warns[0].(string), "代理核心配置热重载失败") {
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

	// 2. Enabling allow_stock_tuning without valid ZTEPlus-Tool attestation MUST fail.
	resp, _, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_tuning": true}, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("enabling stock tuning without attestation = %d %s want 400", resp.StatusCode, raw)
	}
	// Direct MCP call to Level-3 tool while locked MUST be rejected cleanly.
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "stock_runtime_tune", map[string]any{"dry_run": true, "rps_cpus": map[string]any{"br0": "3"}})
	if code != http.StatusOK || !isErr {
		t.Fatalf("locked Level-3 tool call must fail: code=%d isErr=%v raw=%s", code, isErr, raw)
	}

	// 3. Install matching firmware-bound attestation and enable Level-3 via Web UI PATCH.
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
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_tuning": true}, true)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != true || out["enabled_tool_count"] != float64(38) {
		t.Fatalf("enabling stock tuning with valid attestation failed: %d %s", resp.StatusCode, raw)
	}

	// tools/list now exposes all 38 tools.
	_, listRaw := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	var listRes struct {
		Result mcp.ListToolsResult `json:"result"`
	}
	if err := json.Unmarshal(listRaw, &listRes); err != nil || len(listRes.Result.Tools) != 38 {
		t.Fatalf("unlocked tools/list count=%d want 38 (%s)", len(listRes.Result.Tools), listRaw)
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

	// 5. stock_wifi_tune apply + admin cancel reverts cleanly; redline management port forward rejected.
	code, payload, isErr, raw = mcpCallTool(t, ts, tok, "stock_wifi_tune", map[string]any{"dry_run": false, "band": "5g", "channel": 149})
	if code != http.StatusOK || isErr || payload["applied"] != true {
		t.Fatalf("stock_wifi_tune apply failed: %s", raw)
	}
	resp, canOut, raw := c.do(http.MethodPost, "/api/v1/ai/stock-tuning/cancel", nil, true)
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

	// 7. Firmware upgrade immediately auto-locks Level-3, and emergency disable ALWAYS succeeds!
	be.SetStockFirmware("V1.0.0.8B4.8000")
	resp, out, raw = c.do(http.MethodGet, "/api/v1/ai", nil, false)
	if resp.StatusCode != http.StatusOK || out["allow_stock_tuning"] != false {
		t.Fatalf("firmware upgrade did not auto-lock allow_stock_tuning: %d %s", resp.StatusCode, raw)
	}
	code, _, isErr, raw = mcpCallTool(t, ts, tok, "stock_tuning_control", map[string]any{"action": "status"})
	if code != http.StatusOK || !isErr {
		t.Fatalf("Level-3 tool should be blocked after firmware change: %s", raw)
	}
	// Blocked MCP error must include --cli hint AND surface the live firmware mismatch reason.
	if !strings.Contains(string(raw), "zteplus-tool --cli unlock-stock-tuning") || !strings.Contains(string(raw), "固件版本已变更") {
		t.Fatalf("blocked Level-3 error missing --cli hint or attestation reason: %s", raw)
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
	// Cancel cleanly via chunked empty body (io.EOF tolerated).
	cancelReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ai/stock-tuning/cancel", io.NopCloser(strings.NewReader("")))
	cancelReq.ContentLength = -1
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
		t.Fatalf("chunked empty POST /cancel failed: status=%d", cancelResp.StatusCode)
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
