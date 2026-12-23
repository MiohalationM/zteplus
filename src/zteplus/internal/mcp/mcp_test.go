package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func newTestServer() *Server {
	s := NewServer(ServerInfo{
		Name:    "zteplus",
		Title:   "ZTEPlus Router MCP",
		Version: "1.0.0-test",
	}, "BE5100 diagnostic instructions")
	return s
}

func TestProtocolVersionNegotiation(t *testing.T) {
	s := newTestServer()

	cases := []struct {
		name      string
		requested string
		want      string
	}{
		{"2025-06-18", "2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26", "2025-03-26"},
		{"2024-11-05", "2024-11-05", "2024-11-05"},
		{"unknown future", "2099-01-01", DefaultProtocolVersion},
		{"empty", "", DefaultProtocolVersion},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqBody, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "initialize",
				"params": map[string]any{
					"protocolVersion": tc.requested,
					"clientInfo":      map[string]any{"name": "test-client", "version": "0.1"},
				},
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", bytes.NewReader(reqBody))
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req, CallContext{AllowWrite: true})

			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d, want 200, body=%s", rec.Code, rec.Body.String())
			}
			sid := rec.Header().Get(HeaderSessionID)
			if sid == "" || !isValidSessionID(sid) {
				t.Fatalf("expected valid %s header, got %q", HeaderSessionID, sid)
			}
			if gotVer := rec.Header().Get(HeaderProtocolVersion); gotVer != tc.want {
				t.Fatalf("%s=%q, want %q", HeaderProtocolVersion, gotVer, tc.want)
			}

			var env struct {
				JSONRPC string           `json:"jsonrpc"`
				ID      int              `json:"id"`
				Result  InitializeResult `json:"result"`
				Error   *RPCError        `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatalf("unmarshal initialize response: %v", err)
			}
			if env.Error != nil {
				t.Fatalf("unexpected RPC error: %+v", env.Error)
			}
			if env.Result.ProtocolVersion != tc.want {
				t.Fatalf("protocolVersion=%q, want %q", env.Result.ProtocolVersion, tc.want)
			}
			if env.Result.ServerInfo.Name != "zteplus" || env.Result.ServerInfo.Version != "1.0.0-test" {
				t.Fatalf("unexpected serverInfo: %+v", env.Result.ServerInfo)
			}
			if env.Result.Instructions != "BE5100 diagnostic instructions" {
				t.Fatalf("unexpected instructions: %q", env.Result.Instructions)
			}
			if env.Result.Capabilities.Tools == nil || env.Result.Capabilities.Resources == nil || env.Result.Capabilities.Prompts == nil {
				t.Fatalf("expected tools/resources/prompts capabilities, got %+v", env.Result.Capabilities)
			}
		})
	}

	// Echo valid client Mcp-Session-Id; replace invalid one containing spaces.
	t.Run("session_id_echo_and_stateless_followup", func(t *testing.T) {
		initReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
		initReq.Header.Set(HeaderSessionID, "client-sid-123")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, initReq, CallContext{})
		if got := rec.Header().Get(HeaderSessionID); got != "client-sid-123" {
			t.Fatalf("session id=%q, want client-sid-123", got)
		}

		badSIDReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"init-2","method":"initialize"}`))
		badSIDReq.Header.Set(HeaderSessionID, "invalid sid with spaces")
		rec2 := httptest.NewRecorder()
		s.ServeHTTP(rec2, badSIDReq, CallContext{})
		if got := rec2.Header().Get(HeaderSessionID); !strings.HasPrefix(got, "zteplus-") {
			t.Fatalf("expected generated session id replacing invalid one, got %q", got)
		}

		// Follow-up ping without session ID succeeds (stateless).
		pingReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
		rec3 := httptest.NewRecorder()
		s.ServeHTTP(rec3, pingReq, CallContext{})
		if rec3.Code != http.StatusOK {
			t.Fatalf("stateless ping status=%d, want 200", rec3.Code)
		}
	})
}

func TestHTTPMethodsAndLimits(t *testing.T) {
	s := newTestServer()

	t.Run("GET_405", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/mcp", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET status=%d, want 405", rec.Code)
		}
		allow := rec.Header().Get("Allow")
		if !strings.Contains(allow, "POST") || !strings.Contains(allow, "DELETE") {
			t.Fatalf("Allow=%q, expected POST and DELETE", allow)
		}
	})

	t.Run("DELETE_204", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/mcp", nil)
		req.Header.Set(HeaderSessionID, "zteplus-abc")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusNoContent {
			t.Fatalf("DELETE status=%d, want 204", rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("expected empty body for 204, got %q", rec.Body.String())
		}
	})

	t.Run("OPTIONS_204", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "/api/v1/mcp", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusNoContent {
			t.Fatalf("OPTIONS status=%d, want 204", rec.Code)
		}
		allow := rec.Header().Get("Allow")
		if !strings.Contains(allow, "POST") || !strings.Contains(allow, "DELETE") {
			t.Fatalf("OPTIONS Allow=%q", allow)
		}
	})

	t.Run("PUT_405", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/mcp", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("PUT status=%d, want 405", rec.Code)
		}
	})

	t.Run("POST_Accept_SSE_Returns_JSON", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Content-Type=%q, want application/json", ct)
		}
	})

	t.Run("POST_Body_Too_Large_413", func(t *testing.T) {
		oversized := bytes.Repeat([]byte("a"), MaxBodyBytes+128)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", bytes.NewReader(oversized))
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d, want 413, body=%s", rec.Code, rec.Body.String())
		}
	})
}

func TestNotificationsAndPing(t *testing.T) {
	s := newTestServer()

	notifPayloads := []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}`,
	}
	for _, payload := range notifPayloads {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(payload))
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("payload=%s: status=%d, want 202, body=%s", payload, rec.Code, rec.Body.String())
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("payload=%s: expected empty 202 body, got %q", payload, rec.Body.String())
		}
	}

	// Notification with non-null id returns 200 empty result so client never stalls.
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":9,"method":"notifications/initialized"}`), CallContext{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v body=%s", status, err, body)
	}
	var resp RPCResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Error != nil || string(resp.ID) != "9" {
		t.Fatalf("unexpected resp: %+v", resp)
	}
}

func TestBatchRequests(t *testing.T) {
	s := newTestServer()
	s.RegisterTool(ToolDef{
		Name:     "echo",
		ReadOnly: true,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return TextResult("ok", "echo"), nil
		},
	})

	t.Run("mixed_batch_omits_notifications", func(t *testing.T) {
		batch := `[
			{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}},
			{"jsonrpc":"2.0","method":"notifications/initialized"},
			{"jsonrpc":"2.0","id":2,"method":"ping"},
			{"jsonrpc":"2.0","id":3,"method":"tools/list"}
		]`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(batch))
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req, CallContext{AllowWrite: false})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d, want 200, body=%s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get(HeaderSessionID) == "" {
			t.Fatalf("expected %s header on batch containing initialize", HeaderSessionID)
		}
		var out []RPCResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal batch response: %v", err)
		}
		if len(out) != 3 {
			t.Fatalf("len(responses)=%d, want 3 (notification excluded): %s", len(out), rec.Body.String())
		}
		if string(out[0].ID) != "1" || string(out[1].ID) != "2" || string(out[2].ID) != "3" {
			t.Fatalf("unexpected response IDs: %+v", out)
		}
	})

	t.Run("pure_notification_batch_returns_202", func(t *testing.T) {
		batch := `[
			{"jsonrpc":"2.0","method":"notifications/initialized"},
			{"jsonrpc":"2.0","method":"notifications/cancelled"}
		]`
		status, body, err := s.Dispatch(context.Background(), []byte(batch), CallContext{})
		if err != nil {
			t.Fatalf("err=%v", err)
		}
		if status != http.StatusAccepted || len(body) != 0 {
			t.Fatalf("status=%d body=%q, want 202 empty", status, body)
		}
	})

	t.Run("empty_batch_returns_400", func(t *testing.T) {
		status, body, err := s.Dispatch(context.Background(), []byte(`[]`), CallContext{})
		if err != nil || status != http.StatusBadRequest {
			t.Fatalf("status=%d err=%v body=%s", status, err, body)
		}
		var resp RPCResponse
		_ = json.Unmarshal(body, &resp)
		if resp.Error == nil || resp.Error.Code != ErrCodeInvalidRequest {
			t.Fatalf("want -32600, got %+v", resp.Error)
		}
	})

	t.Run("oversized_batch_rejected", func(t *testing.T) {
		items := make([]map[string]any, MaxBatchItems+1)
		for i := range items {
			items[i] = map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "ping"}
		}
		raw, _ := json.Marshal(items)
		status, body, err := s.Dispatch(context.Background(), raw, CallContext{})
		if err != nil || status != http.StatusBadRequest {
			t.Fatalf("status=%d err=%v body=%s", status, err, body)
		}
		var resp RPCResponse
		_ = json.Unmarshal(body, &resp)
		if resp.Error == nil || resp.Error.Code != ErrCodeInvalidRequest {
			t.Fatalf("want -32600, got %+v", resp.Error)
		}
	})

	t.Run("batch_with_invalid_item_still_processes_valid_items", func(t *testing.T) {
		batch := `[{"jsonrpc":"2.0","id":1,"method":"ping"}, 42, {"jsonrpc":"1.0","id":2,"method":"ping"}]`
		status, body, err := s.Dispatch(context.Background(), []byte(batch), CallContext{})
		if err != nil || status != http.StatusOK {
			t.Fatalf("status=%d err=%v body=%s", status, err, body)
		}
		var out []RPCResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(out) != 3 {
			t.Fatalf("len=%d, want 3", len(out))
		}
		if out[0].Error != nil || out[1].Error == nil || out[1].Error.Code != ErrCodeInvalidRequest || out[2].Error == nil || out[2].Error.Code != ErrCodeInvalidRequest {
			t.Fatalf("unexpected batch items: %+v", out)
		}
	})
}

func TestReadOnlyFilteringAndWriteDenial(t *testing.T) {
	s := newTestServer()

	var writeExecCount atomic.Int32
	s.RegisterTool(ToolDef{
		Name:        "router_status",
		Title:       "Router Status",
		Description: "Read router status",
		ReadOnly:    true,
		Idempotent:  true,
		InputSchema: `{"type":"object","properties":{"verbose":{"type":"boolean"}}}`,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return JSONResult(map[string]any{
				"client_ip":   ClientIPFromContext(ctx),
				"allow_write": AllowWriteFromContext(ctx),
			}, "fetched status"), nil
		},
	})
	s.RegisterTool(ToolDef{
		Name:        "dns_update",
		Title:       "DNS Update",
		Description: "Modify DNS config",
		ReadOnly:    false,
		Destructive: true,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"dry_run": map[string]any{"type": "boolean"},
			},
		},
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			writeExecCount.Add(1)
			in, err := DecodeArgs[struct {
				DryRun bool `json:"dry_run"`
			}](args)
			if err != nil {
				return ToolResult{}, err
			}
			res := JSONResult(map[string]any{"applied": !in.DryRun}, "dns updated")
			res.DryRun = in.DryRun
			return res, nil
		},
	})

	total, readOnly, write := s.ToolCounts()
	if total != 2 || readOnly != 1 || write != 1 {
		t.Fatalf("ToolCounts()=(%d,%d,%d), want (2,1,1)", total, readOnly, write)
	}

	// Read-only tools/list hides write tools.
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), CallContext{AllowWrite: false})
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	var listRO struct {
		Result ListToolsResult `json:"result"`
	}
	if err := json.Unmarshal(body, &listRO); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(listRO.Result.Tools) != 1 || listRO.Result.Tools[0].Name != "router_status" {
		t.Fatalf("expected only router_status in read-only mode, got %+v", listRO.Result.Tools)
	}
	ann := listRO.Result.Tools[0].Annotations
	if ann == nil || ann.ReadOnlyHint == nil || !*ann.ReadOnlyHint || ann.IdempotentHint == nil || !*ann.IdempotentHint {
		t.Fatalf("unexpected read-only annotations: %+v", ann)
	}

	// Full tools/list exposes both in registration order.
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), CallContext{AllowWrite: true})
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	var listFull struct {
		Result ListToolsResult `json:"result"`
	}
	_ = json.Unmarshal(body, &listFull)
	if len(listFull.Result.Tools) != 2 || listFull.Result.Tools[0].Name != "router_status" || listFull.Result.Tools[1].Name != "dns_update" {
		t.Fatalf("unexpected full tools list: %+v", listFull.Result.Tools)
	}
	wAnn := listFull.Result.Tools[1].Annotations
	if wAnn == nil || wAnn.ReadOnlyHint == nil || *wAnn.ReadOnlyHint || wAnn.DestructiveHint == nil || !*wAnn.DestructiveHint {
		t.Fatalf("unexpected write annotations: %+v", wAnn)
	}

	// Read tool succeeds in read-only mode and sees ClientIP & AllowWrite.
	var audits []ToolAudit
	roOpts := CallContext{
		AllowWrite: false,
		ClientIP:   "192.168.5.42",
		OnToolCall: func(a ToolAudit) { audits = append(audits, a) },
	}
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"router_status"}}`), roOpts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	var callRO struct {
		Result CallToolResult `json:"result"`
	}
	_ = json.Unmarshal(body, &callRO)
	if callRO.Result.IsError || len(callRO.Result.Content) != 1 || !strings.Contains(callRO.Result.Content[0].Text, `"192.168.5.42"`) {
		t.Fatalf("unexpected read call result: %+v", callRO.Result)
	}

	// Write tool is denied in read-only mode without invoking handler.
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dns_update","arguments":{}}}`), roOpts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	var callDenied struct {
		Result CallToolResult `json:"result"`
	}
	_ = json.Unmarshal(body, &callDenied)
	if !callDenied.Result.IsError {
		t.Fatalf("expected isError=true for write tool in read-only mode")
	}
	if !strings.Contains(callDenied.Result.Content[0].Text, "只读") {
		t.Fatalf("expected Chinese read-only guidance, got %q", callDenied.Result.Content[0].Text)
	}
	if writeExecCount.Load() != 0 {
		t.Fatalf("write handler must not run when AllowWrite=false")
	}

	// Write tool succeeds when AllowWrite=true and propagates DryRun + Summary to audit.
	rwOpts := CallContext{
		AllowWrite: true,
		ClientIP:   "192.168.5.42",
		OnToolCall: func(a ToolAudit) { audits = append(audits, a) },
	}
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dns_update","arguments":{"dry_run":true}}}`), rwOpts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	if writeExecCount.Load() != 1 {
		t.Fatalf("expected write handler to run once, got %d", writeExecCount.Load())
	}

	if len(audits) != 3 {
		t.Fatalf("expected 3 audit events, got %d: %+v", len(audits), audits)
	}
	if audits[0].Tool != "router_status" || audits[0].Write || !audits[0].OK || audits[0].Summary != "fetched status" {
		t.Fatalf("audit[0]=%+v", audits[0])
	}
	if audits[1].Tool != "dns_update" || !audits[1].Write || audits[1].OK || audits[1].Error == "" {
		t.Fatalf("audit[1]=%+v", audits[1])
	}
	if audits[2].Tool != "dns_update" || !audits[2].Write || !audits[2].OK || !audits[2].DryRun || audits[2].Summary != "dns updated" {
		t.Fatalf("audit[2]=%+v", audits[2])
	}
}

func TestPreWriteCheckHTTP423(t *testing.T) {
	s := newTestServer()
	var writeCalled atomic.Int32
	s.RegisterTool(ToolDef{
		Name:     "read_info",
		ReadOnly: true,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return JSONResult(map[string]string{"ok": "yes"}, "read"), nil
		},
	})
	s.RegisterTool(ToolDef{
		Name:     "write_cfg",
		ReadOnly: false,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			writeCalled.Add(1)
			return TextResult("mutated", "write"), nil
		},
	})

	var audited []ToolAudit
	opts := CallContext{
		AllowWrite: true,
		ClientIP:   "192.168.5.99",
		PreWriteCheck: func() error {
			return &HTTPStatusError{
				Status:  http.StatusLocked,
				Code:    "update_pending_readonly",
				Message: "新版本待确认中，当前为只读浏览模式",
			}
		},
		OnToolCall: func(a ToolAudit) { audited = append(audited, a) },
	}

	// Read tool succeeds even while PreWriteCheck returns 423.
	reqRead := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_info"}}`))
	recRead := httptest.NewRecorder()
	s.ServeHTTP(recRead, reqRead, opts)
	if recRead.Code != http.StatusOK {
		t.Fatalf("read tool during update_pending: status=%d, want 200, body=%s", recRead.Code, recRead.Body.String())
	}

	// Write tool returns HTTP 423 Locked and never executes handler.
	reqWrite := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_cfg"}}`))
	recWrite := httptest.NewRecorder()
	s.ServeHTTP(recWrite, reqWrite, opts)
	if recWrite.Code != http.StatusLocked {
		t.Fatalf("write tool during update_pending: status=%d, want 423, body=%s", recWrite.Code, recWrite.Body.String())
	}
	if writeCalled.Load() != 0 {
		t.Fatalf("write handler must not execute when PreWriteCheck fails")
	}
	var errPayload struct {
		Error   string `json:"error"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(recWrite.Body.Bytes(), &errPayload); err != nil {
		t.Fatalf("unmarshal 423 payload: %v", err)
	}
	if errPayload.Error != "update_pending_readonly" || errPayload.Code != "update_pending_readonly" || !strings.Contains(errPayload.Message, "只读") {
		t.Fatalf("unexpected 423 payload: %+v", errPayload)
	}

	// Batch containing write tool also aborts with 423.
	status, _, err := s.Dispatch(context.Background(), []byte(`[
		{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_info"}},
		{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_cfg"}}
	]`), opts)
	if err != nil || status != http.StatusLocked {
		t.Fatalf("batch with write tool: status=%d err=%v, want 423", status, err)
	}
	if writeCalled.Load() != 0 {
		t.Fatalf("write handler executed in locked batch")
	}

	// Plain error from PreWriteCheck also defaults to HTTP 423.
	plainOpts := CallContext{
		AllowWrite:    true,
		PreWriteCheck: func() error { return errors.New("locked by trial") },
	}
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_cfg"}}`), plainOpts)
	if err != nil || status != http.StatusLocked {
		t.Fatalf("plain PreWriteCheck error: status=%d err=%v body=%s", status, err, body)
	}

	// Panicking PreWriteCheck is recovered and returns 423.
	panicOpts := CallContext{
		AllowWrite:    true,
		PreWriteCheck: func() error { panic("boom-prewrite") },
	}
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_cfg"}}`), panicOpts)
	if err != nil || status != http.StatusLocked {
		t.Fatalf("panicking PreWriteCheck: status=%d err=%v body=%s", status, err, body)
	}

	// Audit recorded blocked attempt with OK=false.
	if len(audited) < 2 || audited[1].OK || !audited[1].Write {
		t.Fatalf("unexpected audit entries: %+v", audited)
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	s := newTestServer()

	s.RegisterResource(ResourceDef{
		URI:         "zteplus://status",
		Name:        "Router Status",
		Description: "Live status JSON",
		MimeType:    "application/json",
		Handler: func(ctx context.Context) (string, error) {
			return `{"online":true}`, nil
		},
	})
	s.RegisterResource(ResourceDef{
		URI:      "zteplus://failing",
		Name:     "Failing Resource",
		MimeType: "text/plain",
		Handler: func(ctx context.Context) (string, error) {
			return "", errors.New("disk unavailable")
		},
	})

	s.RegisterPrompt(PromptDef{
		Name:        "diagnose-site",
		Description: "Diagnose why a site fails",
		Arguments: []PromptArgument{
			{Name: "domain", Description: "Target domain", Required: true},
			{Name: "client_ip", Description: "Optional LAN client IP", Required: false},
		},
		Handler: func(ctx context.Context, args map[string]string) (GetPromptResult, error) {
			return GetPromptResult{
				Messages: []PromptMessage{{
					Role: "user",
					Content: ContentItem{
						Type: "text",
						Text: "Diagnose " + args["domain"] + " for " + args["client_ip"],
					},
				}},
			}, nil
		},
	})

	// resources/list
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`), CallContext{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("resources/list status=%d err=%v", status, err)
	}
	var resList struct {
		Result ListResourcesResult `json:"result"`
	}
	_ = json.Unmarshal(body, &resList)
	if len(resList.Result.Resources) != 2 || resList.Result.Resources[0].URI != "zteplus://status" {
		t.Fatalf("unexpected resources/list: %+v", resList.Result)
	}

	// resources/templates/list
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/templates/list"}`), CallContext{})
	if err != nil || status != http.StatusOK || !strings.Contains(string(body), `"resourceTemplates":[]`) {
		t.Fatalf("resources/templates/list status=%d body=%s", status, body)
	}

	// resources/read ok
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"zteplus://status"}}`), CallContext{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("resources/read status=%d err=%v", status, err)
	}
	var readRes struct {
		Result ReadResourceResult `json:"result"`
	}
	_ = json.Unmarshal(body, &readRes)
	if len(readRes.Result.Contents) != 1 || readRes.Result.Contents[0].Text != `{"online":true}` || readRes.Result.Contents[0].MimeType != "application/json" {
		t.Fatalf("unexpected resources/read: %+v", readRes.Result)
	}

	// resources/read unknown -> -32002
	status, body, _ = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"zteplus://nope"}}`), CallContext{})
	var rpcErr RPCResponse
	_ = json.Unmarshal(body, &rpcErr)
	if status != http.StatusOK || rpcErr.Error == nil || rpcErr.Error.Code != ErrCodeResourceNotFound {
		t.Fatalf("expected -32002, got status=%d err=%+v", status, rpcErr.Error)
	}

	// resources/read handler error -> -32603
	status, body, _ = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"zteplus://failing"}}`), CallContext{})
	rpcErr = RPCResponse{}
	_ = json.Unmarshal(body, &rpcErr)
	if status != http.StatusOK || rpcErr.Error == nil || rpcErr.Error.Code != ErrCodeInternal {
		t.Fatalf("expected -32603, got status=%d err=%+v", status, rpcErr.Error)
	}

	// prompts/list
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":6,"method":"prompts/list"}`), CallContext{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("prompts/list status=%d err=%v", status, err)
	}
	var pList struct {
		Result ListPromptsResult `json:"result"`
	}
	_ = json.Unmarshal(body, &pList)
	if len(pList.Result.Prompts) != 1 || pList.Result.Prompts[0].Name != "diagnose-site" || len(pList.Result.Prompts[0].Arguments) != 2 {
		t.Fatalf("unexpected prompts/list: %+v", pList.Result)
	}

	// prompts/get success (fills default description)
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"diagnose-site","arguments":{"domain":"example.com","client_ip":"192.168.5.10"}}}`), CallContext{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("prompts/get status=%d err=%v", status, err)
	}
	var pGet struct {
		Result GetPromptResult `json:"result"`
	}
	_ = json.Unmarshal(body, &pGet)
	if pGet.Result.Description != "Diagnose why a site fails" || len(pGet.Result.Messages) != 1 || !strings.Contains(pGet.Result.Messages[0].Content.Text, "example.com") {
		t.Fatalf("unexpected prompts/get: %+v", pGet.Result)
	}

	// prompts/get missing required argument -> -32602
	status, body, _ = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"diagnose-site","arguments":{}}}`), CallContext{})
	rpcErr = RPCResponse{}
	_ = json.Unmarshal(body, &rpcErr)
	if status != http.StatusOK || rpcErr.Error == nil || rpcErr.Error.Code != ErrCodeInvalidParams {
		t.Fatalf("expected -32602 for missing required arg, got status=%d err=%+v", status, rpcErr.Error)
	}

	// prompts/get unknown prompt -> -32602
	status, body, _ = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"unknown-prompt"}}`), CallContext{})
	rpcErr = RPCResponse{}
	_ = json.Unmarshal(body, &rpcErr)
	if status != http.StatusOK || rpcErr.Error == nil || rpcErr.Error.Code != ErrCodeInvalidParams {
		t.Fatalf("expected -32602 for unknown prompt, got status=%d err=%+v", status, rpcErr.Error)
	}
}

func TestUnknownMethodToolAndMalformedJSON(t *testing.T) {
	s := newTestServer()
	s.RegisterTool(ToolDef{
		Name:     "fail_tool",
		ReadOnly: true,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return ToolResult{}, errors.New("upstream timeout")
		},
	})

	cases := []struct {
		name       string
		payload    string
		wantStatus int
		wantCode   int
	}{
		{"unknown method", `{"jsonrpc":"2.0","id":1,"method":"does/not/exist"}`, http.StatusOK, ErrCodeMethodNotFound},
		{"unknown tool", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"no_such_tool"}}`, http.StatusOK, ErrCodeInvalidParams},
		{"missing tool name", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}`, http.StatusOK, ErrCodeInvalidParams},
		{"non-object tool args", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fail_tool","arguments":[1,2]}}`, http.StatusOK, ErrCodeInvalidParams},
		{"empty body", ``, http.StatusBadRequest, ErrCodeParse},
		{"malformed JSON", `{bad json`, http.StatusBadRequest, ErrCodeParse},
		{"non-object JSON", `"just a string"`, http.StatusBadRequest, ErrCodeInvalidRequest},
		{"wrong jsonrpc version", `{"jsonrpc":"1.0","id":5,"method":"ping"}`, http.StatusBadRequest, ErrCodeInvalidRequest},
		{"invalid id type", `{"jsonrpc":"2.0","id":{"bad":true},"method":"ping"}`, http.StatusBadRequest, ErrCodeInvalidRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body, err := s.Dispatch(context.Background(), []byte(tc.payload), CallContext{AllowWrite: true})
			if err != nil {
				t.Fatalf("unexpected dispatch err: %v", err)
			}
			if status != tc.wantStatus {
				t.Fatalf("status=%d, want %d, body=%s", status, tc.wantStatus, body)
			}
			var resp RPCResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatalf("unmarshal error response: %v (body=%s)", err, body)
			}
			if resp.Error == nil || resp.Error.Code != tc.wantCode {
				t.Fatalf("error=%+v, want code %d", resp.Error, tc.wantCode)
			}
		})
	}

	// Tool returning Go error maps to isError=true inside CallToolResult (HTTP 200).
	var gotAudit ToolAudit
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fail_tool"}}`), CallContext{
		OnToolCall: func(a ToolAudit) { gotAudit = a },
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("status=%d err=%v", status, err)
	}
	var toolResp struct {
		Result CallToolResult `json:"result"`
		Error  *RPCError      `json:"error"`
	}
	_ = json.Unmarshal(body, &toolResp)
	if toolResp.Error != nil || !toolResp.Result.IsError || toolResp.Result.Content[0].Text != "upstream timeout" {
		t.Fatalf("unexpected tool error result: %+v", toolResp)
	}
	if gotAudit.OK || gotAudit.Error != "upstream timeout" {
		t.Fatalf("unexpected audit on tool error: %+v", gotAudit)
	}
}

func TestPanicRecovery(t *testing.T) {
	s := newTestServer()
	s.RegisterTool(ToolDef{
		Name:     "boom_tool",
		ReadOnly: true,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			panic("unexpected nil pointer")
		},
	})
	s.RegisterTool(ToolDef{
		Name:     "healthy_tool",
		ReadOnly: true,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return TextResult("still alive", "healthy"), nil
		},
	})
	s.RegisterResource(ResourceDef{
		URI: "zteplus://panic",
		Handler: func(ctx context.Context) (string, error) {
			panic("resource exploded")
		},
	})
	s.RegisterPrompt(PromptDef{
		Name: "panic-prompt",
		Handler: func(ctx context.Context, args map[string]string) (GetPromptResult, error) {
			panic("prompt exploded")
		},
	})

	// Tool panic -> recovered into CallToolResult{IsError: true} + audit OK=false.
	var audit ToolAudit
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boom_tool"}}`), CallContext{
		OnToolCall: func(a ToolAudit) {
			audit = a
			panic("audit callback panicked too")
		},
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("tool panic: status=%d err=%v body=%s", status, err, body)
	}
	var callResp struct {
		Result CallToolResult `json:"result"`
	}
	_ = json.Unmarshal(body, &callResp)
	if !callResp.Result.IsError || !strings.Contains(callResp.Result.Content[0].Text, "unexpected nil pointer") {
		t.Fatalf("expected panic text in isError tool result, got %+v", callResp.Result)
	}
	if audit.OK || !strings.Contains(audit.Error, "unexpected nil pointer") {
		t.Fatalf("unexpected audit after panic: %+v", audit)
	}

	// Resource panic -> JSON-RPC -32603.
	status, body, _ = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"zteplus://panic"}}`), CallContext{})
	var rpcErr RPCResponse
	_ = json.Unmarshal(body, &rpcErr)
	if status != http.StatusOK || rpcErr.Error == nil || rpcErr.Error.Code != ErrCodeInternal {
		t.Fatalf("resource panic: status=%d err=%+v", status, rpcErr.Error)
	}

	// Prompt panic -> JSON-RPC -32603.
	status, body, _ = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"panic-prompt"}}`), CallContext{})
	rpcErr = RPCResponse{}
	_ = json.Unmarshal(body, &rpcErr)
	if status != http.StatusOK || rpcErr.Error == nil || rpcErr.Error.Code != ErrCodeInternal {
		t.Fatalf("prompt panic: status=%d err=%+v", status, rpcErr.Error)
	}

	// Server continues serving subsequent requests normally.
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"healthy_tool"}}`), CallContext{})
	if err != nil || status != http.StatusOK || !strings.Contains(string(body), "still alive") {
		t.Fatalf("server unhealthy after panics: status=%d err=%v body=%s", status, err, body)
	}
}

func TestSchemaNormalizationReplaceAndConcurrency(t *testing.T) {
	s := newTestServer()

	// Replace existing tool preserves single entry without duplicates.
	s.RegisterTool(ToolDef{
		Name:        "t_nil_schema",
		ReadOnly:    true,
		Description: "v1",
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return TextResult("v1", "v1"), nil
		},
	})
	s.RegisterTool(ToolDef{
		Name:        "t_nil_schema",
		ReadOnly:    true,
		Description: "v2",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"x":{"type":"integer"}}}`),
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			in, err := DecodeArgs[struct {
				X int `json:"x"`
			}](args)
			if err != nil {
				return ToolResult{}, err
			}
			return JSONResult(map[string]int{"x": in.X}, "ok"), nil
		},
	})
	s.RegisterTool(ToolDef{
		Name:        "t_bad_schema",
		ReadOnly:    true,
		InputSchema: "{not valid json",
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			return ErrorResult("soft error"), nil
		},
	})

	total, ro, wr := s.ToolCounts()
	if total != 2 || ro != 2 || wr != 0 {
		t.Fatalf("ToolCounts()=(%d,%d,%d), want (2,2,0)", total, ro, wr)
	}

	// Verify schemas are valid JSON objects.
	_, body, _ := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), CallContext{})
	var listRes struct {
		Result ListToolsResult `json:"result"`
	}
	_ = json.Unmarshal(body, &listRes)
	if len(listRes.Result.Tools) != 2 || listRes.Result.Tools[0].Description != "v2" {
		t.Fatalf("unexpected tools after replace: %+v", listRes.Result.Tools)
	}
	if string(listRes.Result.Tools[1].InputSchema) != defaultInputSchema {
		t.Fatalf("expected fallback default schema, got %s", listRes.Result.Tools[1].InputSchema)
	}

	// Verify ErrorResult returns isError=true and populates audit error.
	var softAudit ToolAudit
	status, softBody, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t_bad_schema"}}`), CallContext{
		OnToolCall: func(a ToolAudit) { softAudit = a },
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("t_bad_schema status=%d err=%v", status, err)
	}
	var softResp struct {
		Result CallToolResult `json:"result"`
	}
	_ = json.Unmarshal(softBody, &softResp)
	if !softResp.Result.IsError || softResp.Result.Content[0].Text != "soft error" || softAudit.OK || softAudit.Error != "soft error" {
		t.Fatalf("unexpected ErrorResult: resp=%+v audit=%+v", softResp.Result, softAudit)
	}

	// Concurrent HTTP calls under -race.
	var wg sync.WaitGroup
	var callCount atomic.Int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t_nil_schema","arguments":{"x":7}}}`
			req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(payload))
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req, CallContext{
				AllowWrite: false,
				ClientIP:   "192.168.5.5",
				OnToolCall: func(a ToolAudit) { callCount.Add(1) },
			})
			var env struct {
				Result CallToolResult `json:"result"`
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &env) != nil || len(env.Result.Content) != 1 || env.Result.Content[0].Text != `{"x":7}` {
				t.Errorf("goroutine %d failed: status=%d body=%s", n, rec.Code, rec.Body.String())
			}
		}(i)
	}
	wg.Wait()
	if callCount.Load() != 20 {
		t.Fatalf("callCount=%d, want 20", callCount.Load())
	}
}

func TestPerToolDisabledFilteringAndEnforcement(t *testing.T) {
	s := NewServer(ServerInfo{Name: "zteplus", Version: "0.5.0"}, "")
	var readCalls, writeCalls int
	s.RegisterTool(ToolDef{
		Name:     "router_status",
		Title:    "Status",
		ReadOnly: true,
		Handler: func(ctx context.Context, _ json.RawMessage) (ToolResult, error) {
			readCalls++
			return JSONResult(map[string]any{"ok": true}, "ok"), nil
		},
	})
	s.RegisterTool(ToolDef{
		Name:     "net_capture",
		Title:    "Capture",
		ReadOnly: true,
		Handler: func(ctx context.Context, _ json.RawMessage) (ToolResult, error) {
			readCalls++
			return JSONResult(map[string]any{"pkts": 0}, "ok"), nil
		},
	})
	s.RegisterTool(ToolDef{
		Name:     "dns_update",
		Title:    "DNS Update",
		ReadOnly: false,
		Handler: func(ctx context.Context, _ json.RawMessage) (ToolResult, error) {
			writeCalls++
			return JSONResult(map[string]any{"updated": true}, "ok"), nil
		},
	})

	var audited []ToolAudit
	opts := CallContext{
		AllowWrite: true,
		DisabledTools: map[string]bool{
			"net_capture": true,
			"dns_update":  true,
		},
		ClientIP:   "192.168.5.20",
		OnToolCall: func(a ToolAudit) { audited = append(audited, a) },
	}

	// tools/list hides individually disabled tools (both read and write).
	status, body, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), opts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("tools/list status=%d err=%v", status, err)
	}
	var listRes struct {
		Result ListToolsResult `json:"result"`
	}
	if err := json.Unmarshal(body, &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Result.Tools) != 1 || listRes.Result.Tools[0].Name != "router_status" {
		t.Fatalf("want only router_status, got %+v", listRes.Result.Tools)
	}

	// Enabled read tool executes normally.
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"router_status"}}`), opts)
	if err != nil || status != http.StatusOK || readCalls != 1 {
		t.Fatalf("router_status failed: status=%d err=%v readCalls=%d body=%s", status, err, readCalls, body)
	}

	// Disabled read tool is blocked cleanly without running handler.
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"net_capture"}}`), opts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("net_capture blocked status=%d err=%v", status, err)
	}
	var blocked struct {
		Result CallToolResult `json:"result"`
	}
	_ = json.Unmarshal(body, &blocked)
	if !blocked.Result.IsError || readCalls != 1 {
		t.Fatalf("expected net_capture blocked with isError=true and readCalls=1, got %+v readCalls=%d", blocked.Result, readCalls)
	}

	// Disabled write tool is blocked cleanly without running handler.
	status, body, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dns_update"}}`), opts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("dns_update blocked status=%d err=%v", status, err)
	}
	_ = json.Unmarshal(body, &blocked)
	if !blocked.Result.IsError || writeCalls != 0 {
		t.Fatalf("expected dns_update blocked with isError=true and writeCalls=0, got %+v writeCalls=%d", blocked.Result, writeCalls)
	}
	if len(audited) != 3 || audited[1].OK || audited[2].OK {
		t.Fatalf("unexpected audit trail for disabled tools: %+v", audited)
	}
}

func TestNoMutationPropagationToAudit(t *testing.T) {
	s := newTestServer()
	s.RegisterTool(ToolDef{
		Name:     "outlet_tool",
		ReadOnly: false,
		Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
			in, err := DecodeArgs[struct {
				Action string `json:"action"`
			}](args)
			if err != nil {
				return ToolResult{}, err
			}
			switch in.Action {
			case "probe":
				return ToolResult{
					Data:       map[string]int{"delay": 42},
					Summary:    "probe ok",
					NoMutation: true,
				}, nil
			case "probe_err":
				return ToolResult{
					Summary:    "probe failed",
					NoMutation: true,
				}, errors.New("timeout")
			case "probe_http_err":
				return ToolResult{
					Summary:    "probe locked",
					NoMutation: true,
				}, &HTTPStatusError{Status: http.StatusLocked, Code: "locked", Message: "locked"}
			case "select":
				return JSONResult(map[string]string{"selected": "HK"}, "select HK"), nil
			default:
				return ErrorResult("bad action"), nil
			}
		},
	})

	var audits []ToolAudit
	opts := CallContext{
		AllowWrite: true,
		ClientIP:   "192.168.5.10",
		OnToolCall: func(a ToolAudit) { audits = append(audits, a) },
	}

	// Success path with NoMutation=true keeps Write=true (registered as write tool) and sets NoMutation=true.
	status, _, err := s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"outlet_tool","arguments":{"action":"probe"}}}`), opts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("probe status=%d err=%v", status, err)
	}
	// Error path with NoMutation=true propagates NoMutation=true.
	status, _, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"outlet_tool","arguments":{"action":"probe_err"}}}`), opts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("probe_err status=%d err=%v", status, err)
	}
	// HTTPStatusError path with NoMutation=true propagates NoMutation=true.
	status, _, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"outlet_tool","arguments":{"action":"probe_http_err"}}}`), opts)
	if err != nil || status != http.StatusLocked {
		t.Fatalf("probe_http_err status=%d err=%v", status, err)
	}
	// Mutating action keeps NoMutation=false.
	status, _, err = s.Dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"outlet_tool","arguments":{"action":"select"}}}`), opts)
	if err != nil || status != http.StatusOK {
		t.Fatalf("select status=%d err=%v", status, err)
	}

	if len(audits) != 4 {
		t.Fatalf("expected 4 audits, got %d: %+v", len(audits), audits)
	}
	if !audits[0].Write || !audits[0].NoMutation || audits[0].DryRun || !audits[0].OK {
		t.Fatalf("probe audit mismatch: %+v", audits[0])
	}
	if !audits[1].Write || !audits[1].NoMutation || audits[1].OK {
		t.Fatalf("probe_err audit mismatch: %+v", audits[1])
	}
	if !audits[2].Write || !audits[2].NoMutation || audits[2].OK {
		t.Fatalf("probe_http_err audit mismatch: %+v", audits[2])
	}
	if !audits[3].Write || audits[3].NoMutation || !audits[3].OK {
		t.Fatalf("select audit mismatch: %+v", audits[3])
	}
}
