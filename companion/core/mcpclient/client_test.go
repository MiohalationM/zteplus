package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNormalizeEndpointURL(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: DefaultEndpointURL},
		{in: "  ", want: DefaultEndpointURL},
		{in: "192.168.5.1:9099", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "http://192.168.5.1:9099", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "http://192.168.5.1:9099/", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "http://192.168.5.1:9099/api/v1", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "http://192.168.5.1:9099/api/v1/mcp", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "http://192.168.5.1:9099/api/v1/mcp/", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "https://router.lan/prefix", want: "https://router.lan/prefix/api/v1/mcp"},
		{in: "http://192.168.5.1:9099/api/v1/mcp?token=leak#frag", want: "http://192.168.5.1:9099/api/v1/mcp"},
		{in: "http://[::1]:9099", want: "http://[::1]:9099/api/v1/mcp"},
		{in: "ftp://192.168.5.1:9099", wantErr: true},
		{in: "http://", wantErr: true},
	}

	for _, tc := range cases {
		got, err := NormalizeEndpointURL(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeEndpointURL(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeEndpointURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeEndpointURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClientInitializeListAndCallTool(t *testing.T) {
	const wantToken = "test-bearer-token-0123456789abcdef"
	var gotNotif atomic.Int32
	var gotPath atomic.Value
	var gotSessionOnList atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"bad token"}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Mcp-Session-Id", "sess-test-1")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"zteplus","version":"0.4.0"},"capabilities":{"tools":{}},"instructions":"BE5100 guide"}}`))
		case "notifications/initialized":
			gotNotif.Add(1)
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			gotSessionOnList.Store(r.Header.Get("Mcp-Session-Id"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"router_status","description":"Router health","annotations":{"readOnlyHint":true}},{"name":"config_push","description":"Apply config","annotations":{"readOnlyHint":false}}]}}`))
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			w.Header().Set("Content-Type", "application/json")
			if p.Name == "router_status" {
				payload, _ := json.Marshal(map[string]any{
					"mode":             "hybrid",
					"include_security": p.Arguments["include_security"],
				})
				resp := map[string]any{
					"jsonrpc": "2.0",
					"id":      3,
					"result": map[string]any{
						"content": []map[string]any{
							{"type": "text", "text": string(payload)},
						},
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
				return
			}
			if p.Name == "plain_text" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"hello world"}]}}`))
				return
			}
			if p.Name == "write_denied" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":5,"result":{"isError":true,"content":[{"type":"text","text":"{\"error\":\"read_only\",\"message\":\"当前为只读诊断模式\"}"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":6,"error":{"code":-32601,"message":"unknown tool"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Intentionally pass base URL without /api/v1/mcp to verify normalization.
	c := &Client{
		EndpointURL: srv.URL,
		Token:       wantToken,
		HTTPClient:  srv.Client(),
	}

	initRes, err := c.Initialize(context.Background())
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if initRes.ServerInfo.Name != "zteplus" || initRes.ProtocolVersion != "2025-03-26" {
		t.Fatalf("unexpected InitializeResult: %+v", initRes)
	}
	if gotPath.Load() != "/api/v1/mcp" {
		t.Fatalf("normalized path = %v, want /api/v1/mcp", gotPath.Load())
	}
	if gotNotif.Load() != 1 {
		t.Fatalf("notifications/initialized count = %d, want 1", gotNotif.Load())
	}

	tools, err := c.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if gotSessionOnList.Load() != "sess-test-1" {
		t.Fatalf("Mcp-Session-Id on tools/list = %v, want sess-test-1", gotSessionOnList.Load())
	}
	if len(tools) != 2 || !tools[0].IsReadOnly() || tools[1].IsReadOnly() {
		t.Fatalf("unexpected tools: %+v", tools)
	}

	raw, err := c.CallTool(context.Background(), "router_status", map[string]any{"include_security": true})
	if err != nil {
		t.Fatalf("CallTool router_status: %v", err)
	}
	var statusObj map[string]any
	if err := json.Unmarshal(raw, &statusObj); err != nil {
		t.Fatalf("unmarshal CallTool output %q: %v", string(raw), err)
	}
	if statusObj["mode"] != "hybrid" || statusObj["include_security"] != true {
		t.Fatalf("unexpected router_status result: %+v", statusObj)
	}

	plainRaw, err := c.CallTool(context.Background(), "plain_text", nil)
	if err != nil {
		t.Fatalf("CallTool plain_text: %v", err)
	}
	if string(plainRaw) != `"hello world"` {
		t.Fatalf("plain_text raw = %s, want \"hello world\"", string(plainRaw))
	}

	_, err = c.CallTool(context.Background(), "write_denied", nil)
	var toolErr *ToolError
	if !errors.As(err, &toolErr) {
		t.Fatalf("write_denied err = %T (%v), want *ToolError", err, err)
	}
	if !strings.Contains(toolErr.Message, "只读") {
		t.Fatalf("toolErr.Message = %q, want 只读", toolErr.Message)
	}

	_, err = c.CallTool(context.Background(), "missing_tool", nil)
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != -32601 {
		t.Fatalf("missing_tool err = %T (%v), want *RPCError(-32601)", err, err)
	}
}

func TestClientHTTPErrors401_403_423(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		wantCode   string
		wantSubstr string
	}{
		{
			name:       "401 unauthorized",
			status:     http.StatusUnauthorized,
			body:       `{"error":"unauthorized","message":"invalid bearer token"}`,
			wantCode:   "unauthorized",
			wantSubstr: "401",
		},
		{
			name:       "403 ai_disabled",
			status:     http.StatusForbidden,
			body:       `{"error":"ai_disabled","message":"AI / MCP 接口未启用"}`,
			wantCode:   "ai_disabled",
			wantSubstr: "AI / MCP",
		},
		{
			name:       "423 update_pending",
			status:     http.StatusLocked,
			body:       `{"error":"update_pending_readonly","message":"升级验证期间暂不允许修改"}`,
			wantCode:   "update_pending_readonly",
			wantSubstr: "423",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c := &Client{EndpointURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
			_, err := c.CallTool(context.Background(), "router_status", nil)
			var httpErr *HTTPError
			if !errors.As(err, &httpErr) {
				t.Fatalf("err = %T (%v), want *HTTPError", err, err)
			}
			if httpErr.StatusCode != tc.status || httpErr.Code != tc.wantCode {
				t.Fatalf("httpErr = %+v, want status=%d code=%q", httpErr, tc.status, tc.wantCode)
			}
			if !strings.Contains(httpErr.Error(), tc.wantSubstr) {
				t.Fatalf("httpErr.Error() = %q, want substring %q", httpErr.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestProfileSaveLoadDeleteAndPrecedence(t *testing.T) {
	dir := t.TempDir()

	// Missing profile returns found=false, nil error.
	if _, found, err := LoadProfile(dir); err != nil || found {
		t.Fatalf("LoadProfile empty dir = (%v, %v), want (false, nil)", found, err)
	}

	// Default resolution with nothing set.
	res, err := ResolveConfig(ResolveOptions{
		ProfileDir: dir,
		Getenv:     func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("ResolveConfig default: %v", err)
	}
	if res.EndpointURL != DefaultEndpointURL || res.URLSource != "default" || res.Token != "" || res.TokenSource != "none" {
		t.Fatalf("unexpected default ResolveConfig: %+v", res)
	}

	// Save profile and verify 0600 permissions + URL normalization.
	if err := SaveProfile(dir, Profile{
		URL:   "192.168.5.2:9099",
		Token: "saved-token-1234567890",
	}); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(ProfilePath(dir))
		if statErr != nil {
			t.Fatalf("Stat profile: %v", statErr)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("profile mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	loaded, found, err := LoadProfile(dir)
	if err != nil || !found {
		t.Fatalf("LoadProfile = (%v, %v), want (true, nil)", found, err)
	}
	if loaded.URL != "http://192.168.5.2:9099/api/v1/mcp" || loaded.Token != "saved-token-1234567890" {
		t.Fatalf("unexpected loaded profile: %+v", loaded)
	}

	// Profile beats default.
	res, err = ResolveConfig(ResolveOptions{
		ProfileDir: dir,
		Getenv:     func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("ResolveConfig profile: %v", err)
	}
	if res.EndpointURL != "http://192.168.5.2:9099/api/v1/mcp" || res.URLSource != "profile" || res.Token != "saved-token-1234567890" || res.TokenSource != "profile" {
		t.Fatalf("profile precedence mismatch: %+v", res)
	}

	// Env beats profile.
	envMap := map[string]string{
		EnvURL:   "http://192.168.5.3:9099",
		EnvToken: "env-token-abcdef",
	}
	res, err = ResolveConfig(ResolveOptions{
		ProfileDir: dir,
		Getenv:     func(k string) string { return envMap[k] },
	})
	if err != nil {
		t.Fatalf("ResolveConfig env: %v", err)
	}
	if res.EndpointURL != "http://192.168.5.3:9099/api/v1/mcp" || res.URLSource != "env" || res.Token != "env-token-abcdef" || res.TokenSource != "env" {
		t.Fatalf("env precedence mismatch: %+v", res)
	}

	// Flags beat env and profile.
	res, err = ResolveConfig(ResolveOptions{
		FlagURL:    "https://router.example:8443",
		FlagToken:  "flag-token-xyz",
		ProfileDir: dir,
		Getenv:     func(k string) string { return envMap[k] },
	})
	if err != nil {
		t.Fatalf("ResolveConfig flag: %v", err)
	}
	if res.EndpointURL != "https://router.example:8443/api/v1/mcp" || res.URLSource != "flag" || res.Token != "flag-token-xyz" || res.TokenSource != "flag" {
		t.Fatalf("flag precedence mismatch: %+v", res)
	}

	// DeleteProfile removes file cleanly and is idempotent.
	removed, err := DeleteProfile(dir)
	if err != nil || !removed {
		t.Fatalf("DeleteProfile 1 = (%v, %v), want (true, nil)", removed, err)
	}
	removed, err = DeleteProfile(dir)
	if err != nil || removed {
		t.Fatalf("DeleteProfile 2 = (%v, %v), want (false, nil)", removed, err)
	}
}

func TestServeStdioRequestNotificationBatchErrorAndEOF(t *testing.T) {
	var deleteCalls atomic.Int32
	var forceFail atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if forceFail.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusLocked)
			_, _ = w.Write([]byte(`{"error":"update_pending_readonly","message":"locked"}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			// Pretty-printed batch response to verify single-line compaction.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[\n  {\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"ok\":true}},\n  {\"jsonrpc\":\"2.0\",\"id\":\"b\",\"result\":{\"ok\":true}}\n]\n"))
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(trimmed, &req)
		if len(req.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if req.Method == "fail_403" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"ai_disabled","message":"disabled"}`))
			return
		}
		// Pretty-printed single response.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\n  \"jsonrpc\": \"2.0\",\n  \"id\": " + string(req.ID) + ",\n  \"result\": {\"pong\": true}\n}\n"))
	}))
	defer srv.Close()

	c := &Client{EndpointURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}

	input := strings.Join([]string{
		// 1. Standard request (integer id 0 should be preserved!)
		`{"jsonrpc":"2.0","id":0,"method":"ping"}`,
		// 2. Notification -> HTTP 202 -> MUST NOT print anything to stdout
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		// 3. Blank line -> ignored
		`   `,
		// 4. Batch request -> compacted to single line
		`[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","id":"b","method":"ping"}]`,
		// 5. Request hitting HTTP 403 -> synthesized JSON-RPC error envelope with id preserved
		`{"jsonrpc":"2.0","id":"err-1","method":"fail_403"}`,
		// 6. Malformed JSON -> synthesized -32700 parse error
		`{not-json`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if err := ServeStdio(context.Background(), c, strings.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	if deleteCalls.Load() != 1 {
		t.Fatalf("DELETE /api/v1/mcp calls = %d, want 1", deleteCalls.Load())
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d stdout lines, want 4:\nstdout:\n%s\nstderr:\n%s", len(lines), stdout.String(), stderr.String())
	}

	// Line 0: compacted ping response with id 0
	var r0 struct {
		ID     int             `json:"id"`
		Result map[string]bool `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &r0); err != nil || r0.ID != 0 || !r0.Result["pong"] {
		t.Fatalf("line 0 = %q (err=%v)", lines[0], err)
	}

	// Line 1: compacted batch response
	var r1 []map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &r1); err != nil || len(r1) != 2 {
		t.Fatalf("line 1 = %q (err=%v)", lines[1], err)
	}

	// Line 2: synthesized 403 error envelope preserving string id
	var r2 struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Error   struct {
			Code    int            `json:"code"`
			Message string         `json:"message"`
			Data    map[string]any `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &r2); err != nil {
		t.Fatalf("line 2 unmarshal %q: %v", lines[2], err)
	}
	if r2.JSONRPC != "2.0" || r2.ID != "err-1" || r2.Error.Code != -32003 {
		t.Fatalf("line 2 unexpected envelope: %+v", r2)
	}

	// Line 3: parse error -32700
	var r3 struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &r3); err != nil || r3.Error.Code != -32700 {
		t.Fatalf("line 3 = %q, want -32700", lines[3])
	}

	// Error logs went strictly to stderr.
	if !strings.Contains(stderr.String(), "403") {
		t.Fatalf("expected 403 error log on stderr, got %q", stderr.String())
	}

	// Batch failure on HTTP 423 should only emit error envelopes for items with an id.
	forceFail.Store(true)
	stdout.Reset()
	stderr.Reset()
	batchIn := `[{"jsonrpc":"2.0","id":7,"method":"tools/call"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]` + "\n"
	if err := ServeStdio(context.Background(), c, strings.NewReader(batchIn), &stdout, &stderr); err != nil {
		t.Fatalf("ServeStdio batch 423: %v", err)
	}
	var batchErr []struct {
		ID    int `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &batchErr); err != nil {
		t.Fatalf("batch 423 stdout %q: %v", stdout.String(), err)
	}
	if len(batchErr) != 1 || batchErr[0].ID != 7 || batchErr[0].Error.Code != -32023 {
		t.Fatalf("unexpected batch 423 envelope: %+v", batchErr)
	}
}

func TestServeStdioNetworkFailureAndMaskToken(t *testing.T) {
	// Point at a closed test server to trigger a transport failure.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	c := &Client{EndpointURL: closedURL, Token: "tok"}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, // notification failure -> NO stdout
		`{"jsonrpc":"2.0","id":99,"method":"ping"}`,              // request failure -> -32000 envelope
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if err := ServeStdio(context.Background(), c, strings.NewReader(in), &stdout, &stderr); err != nil {
		t.Fatalf("ServeStdio closed server: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 stdout line (notification suppressed), got %d:\n%s", len(lines), stdout.String())
	}
	var env struct {
		ID    int `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &env); err != nil || env.ID != 99 || env.Error.Code != -32000 {
		t.Fatalf("unexpected transport error envelope: %s (err=%v)", lines[0], err)
	}
	if stderr.Len() == 0 {
		t.Fatal("expected transport error logged to stderr")
	}

	if got := MaskToken(""); got != "" {
		t.Fatalf("MaskToken empty = %q", got)
	}
	if got := MaskToken("short"); got != "****" {
		t.Fatalf("MaskToken short = %q", got)
	}
	if got := MaskToken("abcd12345678wxyz"); got != "abcd…wxyz" {
		t.Fatalf("MaskToken long = %q, want abcd…wxyz", got)
	}
}
