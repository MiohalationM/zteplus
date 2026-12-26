package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"zteplus/internal/server"
)

func TestMCPManualRuleBatch(t *testing.T) {
	a := newTestApp(t)
	on := true
	state, err := a.UpdateAI(server.AIPatch{Enabled: &on, AllowWrite: &on})
	if err != nil {
		t.Fatal(err)
	}
	handler := server.New(a, server.Config{Listen: "127.0.0.1:0"}).Handler()
	call := func(t *testing.T, action string, domains ...string) bool {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "adblock_control", "arguments": map[string]any{"action": action, "domains": domains}}})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+state.Token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var result struct {
			Result *struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Result == nil {
			t.Fatalf("invalid MCP response, HTTP %d", w.Code)
		}
		return !result.Result.IsError
	}
	for _, action := range []string{"whitelist_add", "blacklist_add", "whitelist_remove", "blacklist_remove"} {
		t.Run(action, func(t *testing.T) {
			const target = "test-batch.example"
			if action == "whitelist_remove" || action == "blacklist_add" {
				if err := a.AddWhitelist(target); err != nil {
					t.Fatal(err)
				}
			} else if err := a.AddBlacklist(target); err != nil {
				t.Fatal(err)
			}
			w, b := a.ManualRules()
			prior := a.Store().Get().Adblock
			before := a.AIStatus().WriteCalls
			if call(t, action, target, "not a valid domain") {
				t.Fatal("invalid batch accepted")
			}
			w2, b2 := a.ManualRules()
			after := a.Store().Get().Adblock
			if !slices.Equal(w, w2) || !slices.Equal(b, b2) || !slices.Equal(prior.Whitelist, after.Whitelist) || !slices.Equal(prior.Blacklist, after.Blacklist) {
				t.Fatal("rejected batch changed a manual rule before reporting failure")
			}
			if a.AIStatus().WriteCalls != before {
				t.Fatal("a failed request counted as a successful write")
			}
		})
	}
	t.Run("normalized-move", func(t *testing.T) {
		const target = "move.example"
		if err := a.AddBlacklist(target); err != nil {
			t.Fatal(err)
		}
		before := a.AIStatus().WriteCalls
		if !call(t, "whitelist_add", "MOVE.example.", target, "other.example") {
			t.Fatal("valid batch rejected")
		}
		w, b := a.ManualRules()
		if !slices.Contains(w, target) || !slices.Contains(w, "other.example") || slices.Contains(b, target) {
			t.Fatal("manual list mismatch")
		}
		if a.AIStatus().WriteCalls != before+1 {
			t.Fatal("expected one successful write")
		}
	})
}
