package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/server"
	"zteplus/internal/stockweb"
)

func TestStockWebMCPAuthGatingAndEndpoints(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	// 1. Enable AI in read-only mode; stock_web tools start locked & hidden.
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /api/v1/ai=%d %s", resp.StatusCode, raw)
	}
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("missing AI token: %s", raw)
	}
	if int(out["tool_count"].(float64)) != server.AIToolCount || server.AIToolCount != 32 {
		t.Fatalf("tool_count=%v const=%d", out["tool_count"], server.AIToolCount)
	}
	if out["allow_stock_web"] != false {
		t.Fatalf("allow_stock_web should default false: %s", raw)
	}

	// 2. Enabling allow_stock_web via PATCH without verified credential is rejected.
	if resp, _, _ := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_stock_web": true}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH allow_stock_web without cred=%d want 400", resp.StatusCode)
	}

	// 3. Admin endpoints reject AI Bearer auth and missing CSRF.
	if r, _ := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/ai/stock-web/verify", tok, "", map[string]any{"password": "ok"}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("AI Bearer on stock-web/verify=%d want 401", r.StatusCode)
	}
	if r, _ := mcpHTTPDo(t, ts, http.MethodDelete, "/api/v1/ai/stock-web/credential", tok, "", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("AI Bearer on stock-web/credential=%d want 401", r.StatusCode)
	}
	if resp, _, _ := c.do(http.MethodPost, "/api/v1/ai/stock-web/verify", map[string]any{"password": "ok"}, false); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF on stock-web/verify=%d want 403", resp.StatusCode)
	}

	// 4. Wrong stock password is rejected cleanly and leaves allow_stock_web=false.
	if resp, _, _ := c.do(http.MethodPost, "/api/v1/ai/stock-web/verify", map[string]any{"password": "wrong"}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong password verify=%d want 400", resp.StatusCode)
	}

	// 5. Direct MCP call to locked stock_web_status returns error result.
	callLocked := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "stock_web_status", "arguments": map[string]any{}},
	}
	_, bodyBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", callLocked)
	body := string(bodyBytes)
	if !strings.Contains(body, `"isError":true`) || !strings.Contains(body, "原厂网页接口") {
		t.Fatalf("expected locked error for stock_web_status, got: %s", body)
	}

	// 6. Valid password verifies, enables allow_stock_web, NEVER echoes password.
	secret := "my-stock-router-pw-999"
	resp, out, raw = c.do(http.MethodPost, "/api/v1/ai/stock-web/verify", map[string]any{"password": secret, "enable": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify valid password=%d %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("stock password echoed in verify response: %s", raw)
	}
	if out["allow_stock_web"] != true {
		t.Fatalf("expected allow_stock_web=true: %s", raw)
	}

	// 7. In read-only mode (allow_write=false), stock_web_status IS listed and callable,
	//    while stock_web_manage remains hidden & blocked.
	listReq := map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}}
	_, listBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", listReq)
	listBody := string(listBytes)
	if !strings.Contains(listBody, `"name":"stock_web_status"`) {
		t.Fatalf("stock_web_status missing after verify: %s", listBody)
	}
	if strings.Contains(listBody, `"name":"stock_web_manage"`) {
		t.Fatalf("stock_web_manage must remain hidden in read-only mode: %s", listBody)
	}
	_, statusBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", callLocked)
	statusBody := string(statusBytes)
	if strings.Contains(statusBody, `"isError":true`) || !strings.Contains(statusBody, "port_restricted") {
		t.Fatalf("stock_web_status failed in read-only mode: %s", statusBody)
	}

	// 8. Enable allow_write: stock_web_manage unlocks; dry_run defaults to true; dry_run=false mutates.
	resp, _, raw = c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"allow_write": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable allow_write=%d %s", resp.StatusCode, raw)
	}
	_, listBytes = mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", listReq)
	if !strings.Contains(string(listBytes), `"name":"stock_web_manage"`) {
		t.Fatalf("stock_web_manage missing with allow_write+allow_stock_web: %s", string(listBytes))
	}

	dryReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "stock_web_manage",
			"arguments": map[string]any{"target": "nat_mode", "nat_mode": "fullcone"},
		},
	}
	_, dryBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", dryReq)
	dryBody := string(dryBytes)
	if strings.Contains(dryBody, `"isError":true`) || !strings.Contains(dryBody, `\"dry_run\":true`) {
		t.Fatalf("stock_web_manage default dry_run failed: %s", dryBody)
	}

	applyReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "stock_web_manage",
			"arguments": map[string]any{"target": "nat_mode", "nat_mode": "fullcone", "dry_run": false},
		},
	}
	_, applyBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", applyReq)
	applyBody := string(applyBytes)
	if strings.Contains(applyBody, `"isError":true`) || !strings.Contains(applyBody, `\"applied\":true`) {
		t.Fatalf("stock_web_manage apply failed: %s", applyBody)
	}

	// Verify state persisted in mock.
	_, statusBytes2 := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", callLocked)
	if !strings.Contains(string(statusBytes2), "fullcone") {
		t.Fatalf("expected fullcone after apply: %s", string(statusBytes2))
	}

	// 9. DELETE /api/v1/ai/stock-web/credential clears saved state and immediately relocks both tools.
	resp, out, raw = c.do(http.MethodDelete, "/api/v1/ai/stock-web/credential", nil, true)
	if resp.StatusCode != http.StatusOK || out["allow_stock_web"] != false {
		t.Fatalf("delete credential=%d %s", resp.StatusCode, raw)
	}
	sw, _ := out["stock_web"].(map[string]any)
	if sw == nil || sw["credential_saved"] != false {
		b, _ := json.Marshal(out["stock_web"])
		t.Fatalf("expected credential_saved=false, got %s", b)
	}
	_, lockedAfterBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", callLocked)
	if !strings.Contains(string(lockedAfterBytes), `"isError":true`) {
		t.Fatalf("stock_web_status should be locked after credential delete: %s", string(lockedAfterBytes))
	}
}

type revokingStockWebBackend struct {
	*devmock.Backend
	onRead func()
}

func (r *revokingStockWebBackend) ReadStockWeb(ctx context.Context, sections []string) (stockweb.Snapshot, error) {
	snap, err := r.Backend.ReadStockWeb(ctx, sections)
	if r.onRead != nil {
		r.onRead()
	}
	return snap, err
}

func TestMCPBatchRevokesStockWebMidBatch(t *testing.T) {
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
	be := &revokingStockWebBackend{Backend: base}
	s := server.New(be, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	c := newClient(t, ts)
	c.login()

	resp, out, raw := c.do(http.MethodPatch, "/api/v1/ai", map[string]any{"enabled": true, "allow_write": true}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable AI=%d %s", resp.StatusCode, raw)
	}
	tok, _ := out["token"].(string)
	if resp, _, raw = c.do(http.MethodPost, "/api/v1/ai/stock-web/verify", map[string]any{"password": "ok", "enable": true}, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("verify=%d %s", resp.StatusCode, raw)
	}

	allowFalse := false
	be.onRead = func() {
		_, _ = base.UpdateAI(server.AIPatch{AllowStockWeb: &allowFalse})
	}

	batch := []map[string]any{
		{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": "stock_web_status", "arguments": map[string]any{"sections": []string{"nat_mode"}}},
		},
		{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "tools/call",
			"params":  map[string]any{"name": "stock_web_manage", "arguments": map[string]any{"target": "nat_mode", "nat_mode": "fullcone", "dry_run": false}},
		},
	}

	_, bodyBytes := mcpHTTPDo(t, ts, http.MethodPost, "/api/v1/mcp", tok, "", batch)
	var results []struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bodyBytes, &results); err != nil || len(results) != 2 {
		t.Fatalf("unexpected batch response: err=%v body=%s", err, string(bodyBytes))
	}
	if results[0].Result.IsError {
		t.Fatalf("item 1 should succeed before revocation: %s", string(bodyBytes))
	}
	if !results[1].Result.IsError || len(results[1].Result.Content) == 0 || !strings.Contains(results[1].Result.Content[0].Text, "原厂网页接口") {
		t.Fatalf("item 2 should be blocked after mid-batch revocation: %s", string(bodyBytes))
	}
	// Verify NAT mode stayed port_restricted (never mutated by revoked item 2).
	allowTrue := true
	_, _ = base.UpdateAI(server.AIPatch{AllowStockWeb: &allowTrue})
	snap, err := base.ReadStockWeb(context.Background(), []string{"nat_mode"})
	if err != nil || snap.NATMode == nil || snap.NATMode.Mode != "port_restricted" {
		t.Fatalf("revoked batch item mutated state: snap=%+v err=%v", snap, err)
	}
}
