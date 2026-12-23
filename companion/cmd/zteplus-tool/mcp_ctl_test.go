package main

import (
	"bytes"

	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"zteplus-companion/core/mcpclient"
)

type recordedToolCall struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type mockMCPServer struct {
	srv         *httptest.Server
	token       string
	mu          sync.Mutex
	calls       []recordedToolCall
	deleteCount int
	forceStatus int
	forceBody   string
}

func newMockMCPServer(t *testing.T, token string) *mockMCPServer {
	t.Helper()
	m := &mockMCPServer{token: token}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mcp" {
			http.NotFound(w, r)
			return
		}
		if m.token != "" && r.Header.Get("Authorization") != "Bearer "+m.token {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"invalid token"}`))
			return
		}
		if r.Method == http.MethodDelete {
			m.mu.Lock()
			m.deleteCount++
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		m.mu.Lock()
		fs := m.forceStatus
		fb := m.forceBody
		m.mu.Unlock()
		if fs != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(fs)
			_, _ = w.Write([]byte(fb))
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
		if len(req.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"zteplus-mock","version":"0.4.0"}}}`))
		case "ping":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[` +
				`{"name":"router_status","description":"Router status","annotations":{"readOnlyHint":true}},` +
				`{"name":"router_doctor","description":"Router doctor","annotations":{"readOnlyHint":true}},` +
				`{"name":"config_push","description":"Push config","annotations":{"readOnlyHint":false}}` +
				`]}}`))
		case "tools/call":
			var p recordedToolCall
			_ = json.Unmarshal(req.Params, &p)
			m.mu.Lock()
			m.calls = append(m.calls, p)
			m.mu.Unlock()

			echo, _ := json.Marshal(map[string]any{
				"tool": p.Name,
				"args": p.Arguments,
			})
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      json.RawMessage(req.ID),
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": string(echo)},
					},
				},
			})
			_, _ = w.Write(resp)
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"error":{"code":-32601,"message":"method not found"}}`))
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockMCPServer) lastCall(t *testing.T) recordedToolCall {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.calls) == 0 {
		t.Fatal("expected at least one recorded tool call")
	}
	return m.calls[len(m.calls)-1]
}

func TestCtlLoginToolsStatusAndLogout(t *testing.T) {
	const tok = "secret-ai-token-1234567890abcdef"
	mock := newMockMCPServer(t, tok)
	profileDir := t.TempDir()

	// Ensure env vars do not interfere with test isolation.
	t.Setenv(mcpclient.EnvURL, "")
	t.Setenv(mcpclient.EnvToken, "")

	// 1. login verifies endpoint, saves ai-profile.json, and masks token on stdout.
	var out, errOut bytes.Buffer
	if err := run([]string{"ctl", "login", "--url", mock.srv.URL, "--token", tok, "--profile-dir", profileDir}, &out, &errOut); err != nil {
		t.Fatalf("ctl login: %v (stderr=%s)", err, errOut.String())
	}
	if strings.Contains(out.String(), tok) {
		t.Fatalf("ctl login leaked plaintext token to stdout: %s", out.String())
	}
	var loginResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &loginResp); err != nil {
		t.Fatalf("unmarshal login output: %v", err)
	}
	if loginResp["ok"] != true || loginResp["verified"] != true || loginResp["tool_count"].(float64) != 3 {
		t.Fatalf("unexpected login response: %+v", loginResp)
	}

	// 2. tools uses saved profile without needing --url or --token!
	out.Reset()
	errOut.Reset()
	if err := run([]string{"ctl", "--profile-dir", profileDir, "tools"}, &out, &errOut); err != nil {
		t.Fatalf("ctl tools: %v", err)
	}
	var toolsResp struct {
		Count      int              `json:"count"`
		ReadTools  int              `json:"read_tools"`
		WriteTools int              `json:"write_tools"`
		Tools      []mcpclient.Tool `json:"tools"`
	}
	if err := json.Unmarshal(out.Bytes(), &toolsResp); err != nil {
		t.Fatalf("unmarshal tools output: %v", err)
	}
	if toolsResp.Count != 3 || toolsResp.ReadTools != 2 || toolsResp.WriteTools != 1 {
		t.Fatalf("unexpected tools summary: %+v", toolsResp)
	}

	// 3. status with flags both before and after subcommand.
	out.Reset()
	if err := run([]string{"ctl", "--profile-dir", profileDir, "--compact", "status", "--security", "--vendors"}, &out, &errOut); err != nil {
		t.Fatalf("ctl status: %v", err)
	}
	if strings.Count(strings.TrimSpace(out.String()), "\n") != 0 {
		t.Fatalf("expected single-line --compact JSON, got:\n%s", out.String())
	}
	call := mock.lastCall(t)
	if call.Name != "router_status" || call.Arguments["include_security"] != true || call.Arguments["include_vendors"] != true {
		t.Fatalf("unexpected status call: %+v", call)
	}

	// 4. logout removes ai-profile.json cleanly.
	out.Reset()
	if err := run([]string{"ctl", "logout", "--profile-dir", profileDir}, &out, &errOut); err != nil {
		t.Fatalf("ctl logout: %v", err)
	}
	var logoutResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &logoutResp); err != nil || logoutResp["removed"] != true {
		t.Fatalf("unexpected logout output: %s", out.String())
	}
	if _, err := os.Stat(mcpclient.ProfilePath(profileDir)); !os.IsNotExist(err) {
		t.Fatalf("profile file still exists after logout: %v", err)
	}
}

func TestCtlAllDiagnosticSubcommandsAndCall(t *testing.T) {
	const tok = "diag-token-0123456789"
	mock := newMockMCPServer(t, tok)
	profileDir := t.TempDir()
	t.Setenv(mcpclient.EnvURL, mock.srv.URL)
	t.Setenv(mcpclient.EnvToken, tok)

	cases := []struct {
		name     string
		args     []string
		stdin    string
		wantTool string
		check    func(t *testing.T, got map[string]any)
	}{
		{
			name:     "doctor",
			args:     []string{"ctl", "doctor", "--profile-dir", profileDir},
			wantTool: "router_doctor",
			check:    func(t *testing.T, got map[string]any) {},
		},
		{
			name:     "dns-logs",
			args:     []string{"ctl", "dns-logs", "--limit", "50", "--domain", "github.com", "--client", "192.168.5.10", "--listener", "smart", "--errors-only"},
			wantTool: "dns_logs",
			check: func(t *testing.T, got map[string]any) {
				if got["limit"].(float64) != 50 || got["domain"] != "github.com" || got["listener"] != "smart" || got["errors_only"] != true {
					t.Fatalf("dns-logs args = %+v", got)
				}
			},
		},
		{
			name:     "adblock-lookup positional before flags",
			args:     []string{"ctl", "adblock-lookup", "ads.example.com", "--compact"},
			wantTool: "adblock_lookup",
			check: func(t *testing.T, got map[string]any) {
				if got["domain"] != "ads.example.com" {
					t.Fatalf("adblock-lookup args = %+v", got)
				}
			},
		},
		{
			name:     "capture",
			args:     []string{"ctl", "capture", "--iface", "br0", "--duration", "5", "--max-packets", "100", "--port", "443", "--proto", "tcp", "--domain", "api.github.com", "--packets"},
			wantTool: "net_capture",
			check: func(t *testing.T, got map[string]any) {
				if got["iface"] != "br0" || got["duration_sec"].(float64) != 5 || got["max_packets"].(float64) != 100 || got["include_packets"] != true {
					t.Fatalf("capture args = %+v", got)
				}
			},
		},
		{
			name:     "probe positional before flags",
			args:     []string{"ctl", "probe", "api.github.com", "--mode", "direct", "--port", "443", "--http-head", "--timeout-ms", "3000"},
			wantTool: "net_probe",
			check: func(t *testing.T, got map[string]any) {
				if got["target"] != "api.github.com" || got["mode"] != "direct" || got["http_head"] != true || got["timeout_ms"].(float64) != 3000 {
					t.Fatalf("probe args = %+v", got)
				}
			},
		},
		{
			name:     "logs",
			args:     []string{"ctl", "logs", "--source", "daemon", "--lines", "80", "--contains", "error"},
			wantTool: "router_logs",
			check: func(t *testing.T, got map[string]any) {
				if got["source"] != "daemon" || got["lines"].(float64) != 80 || got["contains"] != "error" {
					t.Fatalf("logs args = %+v", got)
				}
			},
		},
		{
			name:     "iptables",
			args:     []string{"ctl", "iptables", "--ipv6", "--tables", "nat,mangle", "--conntrack", "--client", "192.168.5.30", "--conntrack-limit", "40"},
			wantTool: "router_iptables_stats",
			check: func(t *testing.T, got map[string]any) {
				tables, _ := got["tables"].([]any)
				if got["include_ipv6"] != true || got["include_conntrack"] != true || len(tables) != 2 {
					t.Fatalf("iptables args = %+v", got)
				}
			},
		},
		{
			name:     "call inline json",
			args:     []string{"ctl", "call", "config_push", `{"dry_run":true,"merge":true}`, "--compact"},
			wantTool: "config_push",
			check: func(t *testing.T, got map[string]any) {
				if got["dry_run"] != true || got["merge"] != true {
					t.Fatalf("call inline args = %+v", got)
				}
			},
		},
		{
			name:     "call stdin args-file",
			args:     []string{"ctl", "call", "dns_update", "--args-file", "-"},
			stdin:    `{"hosts":{"router.lan":"192.168.5.1"}}`,
			wantTool: "dns_update",
			check: func(t *testing.T, got map[string]any) {
				h, _ := got["hosts"].(map[string]any)
				if h["router.lan"] != "192.168.5.1" {
					t.Fatalf("call stdin args = %+v", got)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if err := runWithIO(tc.args, strings.NewReader(tc.stdin), &out, &errOut); err != nil {
				t.Fatalf("%s failed: %v (stderr=%s)", tc.name, err, errOut.String())
			}
			call := mock.lastCall(t)
			if call.Name != tc.wantTool {
				t.Fatalf("tool = %q, want %q", call.Name, tc.wantTool)
			}
			tc.check(t, call.Arguments)
		})
	}

	// export --out writes file cleanly.
	exportPath := filepath.Join(t.TempDir(), "export.json")
	var out, errOut bytes.Buffer
	if err := run([]string{"ctl", "export", "--out", exportPath}, &out, &errOut); err != nil {
		t.Fatalf("ctl export --out: %v", err)
	}
	raw, err := os.ReadFile(exportPath)
	if err != nil || !strings.Contains(string(raw), "config_export") {
		t.Fatalf("exported file = (%q, %v)", string(raw), err)
	}
}

func TestCtlErrorsAndUsage(t *testing.T) {
	mock := newMockMCPServer(t, "good-token")
	t.Setenv(mcpclient.EnvURL, mock.srv.URL)
	t.Setenv(mcpclient.EnvToken, "good-token")

	var out, errOut bytes.Buffer

	// Missing subcommand returns usage error.
	if err := run([]string{"ctl"}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "用法") {
		t.Fatalf("ctl with no subcmd = %v, want usage error", err)
	}

	// Help succeeds cleanly.
	out.Reset()
	if err := run([]string{"ctl", "help"}, &out, &errOut); err != nil || !strings.Contains(out.String(), "adblock-lookup") {
		t.Fatalf("ctl help = (%v, %q)", err, out.String())
	}

	// Unknown subcommand returns error.
	if err := run([]string{"ctl", "does-not-exist"}, &out, &errOut); err == nil {
		t.Fatal("unknown ctl subcommand should fail")
	}

	// Invalid JSON in call fails before hitting server.
	if err := run([]string{"ctl", "call", "router_status", "{bad-json"}, &out, &errOut); err == nil {
		t.Fatal("invalid JSON in ctl call should fail")
	}

	// HTTP 423 locked surfaces cleanly.
	mock.mu.Lock()
	mock.forceStatus = http.StatusLocked
	mock.forceBody = `{"error":"update_pending_readonly","message":"升级验证期间禁止写入"}`
	mock.mu.Unlock()
	if err := run([]string{"ctl", "call", "config_push", `{"dry_run":false}`}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "423") {
		t.Fatalf("expected HTTP 423 error, got %v", err)
	}
}

func TestMCPStdioSubcommand(t *testing.T) {
	const tok = "stdio-token-abcdef123456"
	mock := newMockMCPServer(t, tok)
	profileDir := t.TempDir()
	t.Setenv(mcpclient.EnvURL, "")
	t.Setenv(mcpclient.EnvToken, "")

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
	}, "\n") + "\n"

	var out, errOut bytes.Buffer
	err := runWithIO(
		[]string{"mcp", "--url", mock.srv.URL, "--token", tok, "--profile-dir", profileDir},
		strings.NewReader(in),
		&out,
		&errOut,
	)
	if err != nil {
		t.Fatalf("zteplus-tool mcp: %v (stderr=%s)", err, errOut.String())
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d stdout lines, want 2:\nstdout:\n%s\nstderr:\n%s", len(lines), out.String(), errOut.String())
	}
	if !strings.Contains(lines[0], "zteplus-mock") || !strings.Contains(lines[1], "router_status") {
		t.Fatalf("unexpected stdio output:\n%s", out.String())
	}
	for _, want := range mcpclient.CompanionToolNames {
		if strings.Contains(lines[1], want) {
			t.Fatalf("online tools/list unexpected companion tool %q:\n%s", want, lines[1])
		}
	}

	mock.mu.Lock()
	delCount := mock.deleteCount
	mock.mu.Unlock()
	if delCount != 1 {
		t.Fatalf("DELETE /api/v1/mcp count = %d, want 1", delCount)
	}
}
