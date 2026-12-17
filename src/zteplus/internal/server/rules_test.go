package server_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/server"
)

func TestChinaDomainRulesAPIThroughServer(t *testing.T) {
	_, _, ts := testServer(t, false)
	anon := newClient(t, ts)
	if resp, _, _ := anon.do(http.MethodGet, "/api/v1/rules/china-domain", nil, false); resp.StatusCode != 401 {
		t.Fatalf("anon china-domain status=%d want 401", resp.StatusCode)
	}

	c := newClient(t, ts)
	c.login()
	resp, out, raw := c.do(http.MethodGet, "/api/v1/rules/china-domain", nil, false)
	if resp.StatusCode != 200 || out["exists"] != true || out["preset_id"] != "metacubex-domain-jsdelivr" {
		t.Fatalf("status=%d %s", resp.StatusCode, raw)
	}
	presets, ok := out["presets"].([]any)
	if !ok || len(presets) < 2 {
		t.Fatalf("presets missing=%s", raw)
	}
	first, _ := presets[0].(map[string]any)
	if first["id"] != "metacubex-domain-jsdelivr" || !strings.HasPrefix(first["url"].(string), "https://") {
		t.Fatalf("unexpected first preset: %+v", first)
	}

	// Upload preview -> apply -> rollback.
	resp, out, raw = c.doMultipart("/api/v1/rules/china-domain", map[string]string{"action": "preview"}, "file", "china-domain.mrs", []byte("new-domain-mrs"))
	if resp.StatusCode != 200 || out["confirm"] == "" || out["sha256"] == nil {
		t.Fatalf("preview=%d %s", resp.StatusCode, raw)
	}
	confirm, _ := out["confirm"].(string)
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-domain", map[string]any{"action": "apply", "confirm": confirm}, true)
	if resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("apply=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-domain", map[string]any{"action": "rollback"}, true)
	if resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("rollback=%d %s", resp.StatusCode, raw)
	}

	// One-click update + unchanged repeat.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-domain", map[string]any{"action": "update", "preset_id": "metacubex-domain-jsdelivr"}, true)
	if resp.StatusCode != 200 || out["ok"] != true || out["unchanged"] == true {
		t.Fatalf("update=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-domain", map[string]any{"action": "update", "preset_id": "metacubex-domain-jsdelivr"}, true)
	if resp.StatusCode != 200 || out["ok"] != true || out["unchanged"] != true {
		t.Fatalf("repeat update=%d %s", resp.StatusCode, raw)
	}

	// Settings toggle + interval bounds check.
	resp, out, raw = c.do(http.MethodPost, "/api/v1/rules/china-domain", map[string]any{
		"action": "settings", "auto_update": true, "preset_id": "metacubex-domain-github", "interval_hours": 72,
	}, true)
	if resp.StatusCode != 200 || out["preset_id"] != "metacubex-domain-github" || out["interval_hours"] != float64(72) {
		t.Fatalf("settings=%d %s", resp.StatusCode, raw)
	}
	resp, _, _ = c.do(http.MethodPost, "/api/v1/rules/china-domain", map[string]any{
		"action": "settings", "interval_hours": 1,
	}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("bad interval=%d want 400", resp.StatusCode)
	}
}

type rulesUploadBackend struct {
	server.Backend
	gotPreviewBytes int
	gotCustomBytes  int
}

func (b *rulesUploadBackend) PreviewChinaDomainRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	b.gotPreviewBytes = len(req.Data)
	return server.ChinaIPPreview{Confirm: "ok", Size: int64(len(req.Data))}, nil
}

func (b *rulesUploadBackend) AddCustomRuleSet(_ context.Context, req server.CustomRuleSetAddRequest) (server.CustomRuleSetsView, error) {
	b.gotCustomBytes = len(req.Data)
	return server.CustomRuleSetsView{MaxItems: 16}, nil
}

func TestRulesUploadFourMiBLimit(t *testing.T) {
	if server.MaxChinaIPRuleBytes != 4<<20 {
		t.Fatalf("MaxChinaIPRuleBytes=%d want %d", server.MaxChinaIPRuleBytes, int64(4<<20))
	}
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
	stub := &rulesUploadBackend{Backend: base}
	srv := server.New(stub, server.Config{
		Listen: "127.0.0.1:0", CoreAPIBase: base.CoreAPIBase(),
		CoreAPISecret: "devmock-core-secret",
		MaxFailures:   3, Window: time.Minute, Lockout: 2 * time.Minute,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	c := newClient(t, ts)
	c.login()

	// 3.5 MiB upload exceeds legacy 2 MiB cap / 3 MiB multipart limit and fits inside the new 4 MiB / 5 MiB limits.
	mid := bytes.Repeat([]byte("a"), (3<<20)+(512<<10))
	resp, out, raw := c.doMultipart("/api/v1/rules/china-domain", map[string]string{"action": "preview"}, "file", "china-domain.mrs", mid)
	if resp.StatusCode != 200 || out["confirm"] != "ok" || stub.gotPreviewBytes != len(mid) {
		t.Fatalf("3.5 MiB china-domain upload failed: status=%d got=%d %s", resp.StatusCode, stub.gotPreviewBytes, raw)
	}
	resp, _, raw = c.doMultipart("/api/v1/rules/custom", map[string]string{"name": "Big", "behavior": "domain", "exit": "proxy"}, "file", "big.mrs", mid)
	if resp.StatusCode != 200 || stub.gotCustomBytes != len(mid) {
		t.Fatalf("3.5 MiB custom upload failed: status=%d got=%d %s", resp.StatusCode, stub.gotCustomBytes, raw)
	}

	// 4 MiB + 1 B upload must be rejected with 400 on both endpoints.
	over := bytes.Repeat([]byte("b"), int(server.MaxChinaIPRuleBytes)+1)
	resp, _, raw = c.doMultipart("/api/v1/rules/china-domain", map[string]string{"action": "preview"}, "file", "china-domain.mrs", over)
	if resp.StatusCode != 400 {
		t.Fatalf("oversize china-domain upload status=%d want 400: %s", resp.StatusCode, raw)
	}
	resp, _, raw = c.doMultipart("/api/v1/rules/custom", map[string]string{"name": "TooBig", "behavior": "domain", "exit": "proxy"}, "file", "toobig.mrs", over)
	if resp.StatusCode != 400 {
		t.Fatalf("oversize custom upload status=%d want 400: %s", resp.StatusCode, raw)
	}
}

func TestAdblockDisableEndpoint(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	resp, out, raw := c.do(http.MethodPost, "/api/v1/adblock/disable", nil, true)
	if resp.StatusCode != 200 || out["enabled"] != false {
		t.Fatalf("disable=%d %s", resp.StatusCode, raw)
	}
	resp, out, raw = c.do(http.MethodPost, "/api/v1/adblock/enable", nil, true)
	if resp.StatusCode != 200 || out["enabled"] != true {
		t.Fatalf("enable=%d %s", resp.StatusCode, raw)
	}
}

func TestNotificationPatchClearsTopicAndGroupHTTP(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	findChannel := func(out map[string]any, id string) map[string]any {
		t.Helper()
		for _, item := range out["channels"].([]any) {
			m := item.(map[string]any)
			if m["id"] == id {
				return m
			}
		}
		t.Fatalf("channel %q not found", id)
		return nil
	}

	// Set PushPlus topic and Bark group along with credentials.
	resp, out, raw := c.do(http.MethodPatch, "/api/v1/notifications", map[string]any{
		"channels": map[string]any{
			"pushplus": map[string]any{"enabled": true, "token": "pp-tok-123", "topic": "family"},
			"bark":     map[string]any{"enabled": true, "token": "bark-key-123", "group": "routers"},
		},
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("set channels=%d %s", resp.StatusCode, raw)
	}
	if ch := findChannel(out, "pushplus"); ch["topic"] != "family" || ch["target"] == "" {
		t.Fatalf("pushplus after set=%+v", ch)
	}
	if ch := findChannel(out, "bark"); ch["group"] != "routers" || ch["target"] == "" {
		t.Fatalf("bark after set=%+v", ch)
	}

	// Omitting topic/group preserves stored values.
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/notifications", map[string]any{
		"channels": map[string]any{
			"pushplus": map[string]any{"enabled": false},
			"bark":     map[string]any{"enabled": false},
		},
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("toggle channels=%d %s", resp.StatusCode, raw)
	}
	if ch := findChannel(out, "pushplus"); ch["topic"] != "family" {
		t.Fatalf("pushplus topic lost on omit=%+v", ch)
	}
	if ch := findChannel(out, "bark"); ch["group"] != "routers" {
		t.Fatalf("bark group lost on omit=%+v", ch)
	}

	// Sending explicit "" clears topic/group while keeping stored credentials.
	resp, out, raw = c.do(http.MethodPatch, "/api/v1/notifications", map[string]any{
		"channels": map[string]any{
			"pushplus": map[string]any{"enabled": true, "token": "", "topic": ""},
			"bark":     map[string]any{"enabled": true, "token": "", "url": "", "group": ""},
		},
	}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("clear metadata=%d %s", resp.StatusCode, raw)
	}
	if ch := findChannel(out, "pushplus"); ch["topic"] != nil || ch["target"] == "" {
		t.Fatalf("pushplus after clear=%+v", ch)
	}
	if ch := findChannel(out, "bark"); ch["group"] != nil || ch["target"] == "" {
		t.Fatalf("bark after clear=%+v", ch)
	}

	// Unknown JSON fields inside channels are still rejected.
	resp, _, _ = c.do(http.MethodPatch, "/api/v1/notifications", map[string]any{
		"channels": map[string]any{
			"pushplus": map[string]any{"enabled": true, "bogus": 1},
		},
	}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("unknown channel field=%d want 400", resp.StatusCode)
	}
}
