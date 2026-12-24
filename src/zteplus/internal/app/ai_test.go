package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/stocktune"
)

func TestAppAIConfigAndTokenLifecycle(t *testing.T) {
	a := newTestApp(t)

	// Default state: disabled, unconfigured, allow_write=false (P1·11 read-only default).
	st := a.AIStatus()
	if st.Enabled || st.Configured || st.Token != "" || st.AllowWrite {
		t.Fatalf("initial AIStatus unexpected: %+v", st)
	}
	if st.EndpointPath != "/api/v1/mcp" || st.ToolCount != 30 || st.ReadTools != 18 || st.WriteTools != 12 || st.StockTools != 6 {
		t.Fatalf("unexpected AIStatus metadata: %+v", st)
	}
	if st.RecentCalls == nil || len(st.RecentCalls) != 0 {
		t.Fatalf("RecentCalls should be empty non-nil slice: %#v", st.RecentCalls)
	}

	// Enable lazily mints a 32-byte RawURLEncoding token (43 chars).
	on := true
	st, err := a.UpdateAI(server.AIPatch{Enabled: &on})
	if err != nil {
		t.Fatalf("UpdateAI(enable): %v", err)
	}
	if !st.Enabled || !st.Configured || len(st.Token) != 43 || st.MaskedToken == "" {
		t.Fatalf("after enable: %+v", st)
	}
	firstTok := st.Token

	// Switch to read-only mode.
	ro := false
	st, err = a.UpdateAI(server.AIPatch{AllowWrite: &ro})
	if err != nil {
		t.Fatalf("UpdateAI(allow_write=false): %v", err)
	}
	if !st.Enabled || st.AllowWrite || st.Token != firstTok {
		t.Fatalf("after allow_write=false: %+v", st)
	}
	authCfg := a.AIAuthConfig()
	if !authCfg.Enabled || authCfg.AllowWrite || authCfg.Token != firstTok {
		t.Fatalf("AIAuthConfig mismatch: %+v", authCfg)
	}

	// Disabling preserves the existing token so toggling OFF->ON keeps client configs.
	off := false
	st, err = a.UpdateAI(server.AIPatch{Enabled: &off})
	if err != nil {
		t.Fatalf("UpdateAI(disable): %v", err)
	}
	if st.Enabled || !st.Configured || st.Token != firstTok {
		t.Fatalf("disable should keep token: %+v", st)
	}

	// Re-enabling keeps the same token.
	st, err = a.UpdateAI(server.AIPatch{Enabled: &on})
	if err != nil {
		t.Fatalf("UpdateAI(re-enable): %v", err)
	}
	if !st.Enabled || st.Token != firstTok {
		t.Fatalf("re-enable changed token: got %q want %q", st.Token, firstTok)
	}

	// Rotate mints a fresh token immediately.
	st, err = a.RotateAIToken()
	if err != nil {
		t.Fatalf("RotateAIToken: %v", err)
	}
	if !st.Enabled || st.Token == firstTok || len(st.Token) != 43 {
		t.Fatalf("rotate failed: %+v", st)
	}

	// Delete clears token AND disables AI.
	st, err = a.DeleteAIToken()
	if err != nil {
		t.Fatalf("DeleteAIToken: %v", err)
	}
	if st.Enabled || st.Configured || st.Token != "" || st.MaskedToken != "" {
		t.Fatalf("delete failed: %+v", st)
	}
}

func TestAppAIStockTuningDirectOptInWithoutAttestation(t *testing.T) {
	a := newTestApp(t)
	enTrue, enFalse := true, false

	// Without allow_write, enabling allow_stock_tuning is rejected.
	if _, err := a.UpdateAI(server.AIPatch{Enabled: &enTrue, AllowStockTuning: &enTrue}); err == nil {
		t.Fatal("expected AllowStockTuning=true to fail when allow_write=false")
	}

	// With allow_write=true but nil stock engine, enabling fails and reports locked reason.
	a.stock = nil
	if _, err := a.UpdateAI(server.AIPatch{AllowWrite: &enTrue}); err != nil {
		t.Fatalf("UpdateAI(allow_write=true): %v", err)
	}
	if cfg := a.AIAuthConfig(); cfg.AllowStockTuning || cfg.StockTuningLockedReason != "原厂底层调优引擎未初始化" {
		t.Fatalf("unexpected AIAuthConfig with nil stock engine: %+v", cfg)
	}
	if _, err := a.UpdateAI(server.AIPatch{AllowStockTuning: &enTrue}); err == nil {
		t.Fatal("expected AllowStockTuning=true to fail when a.stock == nil")
	}

	// Initialize stock engine with NO attestation file: owner opt-in succeeds directly.
	a.stock = stocktune.NewEngine(stocktune.Options{
		ConfigDir: filepath.Dir(a.Store().Path()),
		RouterIP:  "192.168.5.1",
		LanCIDR:   "192.168.5.0/24",
		SkipProbe: true,
		FreeSpace: func(string) (int64, error) { return 30 << 20, nil },
	})
	t.Cleanup(a.stock.Close)

	if cfg := a.AIAuthConfig(); cfg.AllowStockTuning || cfg.StockTuningLockedReason != "" {
		t.Fatalf("expected empty locked reason before opt-in, got %+v", cfg)
	}
	st, err := a.UpdateAI(server.AIPatch{AllowStockTuning: &enTrue})
	if err != nil {
		t.Fatalf("direct AllowStockTuning=true without attestation failed: %v", err)
	}
	if !st.AllowStockTuning || st.StockTuning.Attestation.Valid {
		t.Fatalf("expected AllowStockTuning=true while optional attestation telemetry stays invalid: %+v", st)
	}
	if cfg := a.AIAuthConfig(); !cfg.AllowStockTuning || cfg.StockTuningLockedReason != "" {
		t.Fatalf("unexpected AIAuthConfig after direct opt-in: %+v", cfg)
	}

	// Disabling AllowStockTuning always succeeds immediately.
	st, err = a.UpdateAI(server.AIPatch{AllowStockTuning: &enFalse})
	if err != nil || st.AllowStockTuning {
		t.Fatalf("disable AllowStockTuning failed: err=%v st=%+v", err, st)
	}
}

func TestAppAIRecordAuditAndAlerts(t *testing.T) {
	a := newTestApp(t)

	// 1. Read-only call: recorded in ring, no ai_mutation alert.
	a.RecordAICall(server.AIAuditEvent{
		Tool: "router_status", Write: false, ClientIP: "192.168.5.12", OK: true, Summary: "mode=hybrid", DurationMS: 4,
	})
	// 2. Dry-run write call: recorded in ring, NOT counted as mutation, NO alert.
	a.RecordAICall(server.AIAuditEvent{
		Tool: "config_push", Write: true, ClientIP: "192.168.5.12", OK: true, Summary: "dry_run: 2 changes, valid=true", DurationMS: 8,
	})
	// 3. Failed write call: recorded in ring, NO alert.
	a.RecordAICall(server.AIAuditEvent{
		Tool: "dns_update", Write: true, ClientIP: "192.168.5.12", OK: false, Error: "invalid strategy", DurationMS: 2,
	})

	for _, al := range a.Status().Alerts {
		if al.Code == "ai_mutation" {
			t.Fatalf("unexpected ai_mutation alert before real write: %+v", al)
		}
	}

	// 4. Successful write mutation: increments WriteCalls and emits [AI] alert.
	a.RecordAICall(server.AIAuditEvent{
		Tool: "adblock_control", Write: true, ClientIP: "192.168.5.20", OK: true, Summary: "whitelist +1 (example.com)", DurationMS: 11,
	})

	st := a.AIStatus()
	if st.TotalCalls != 4 || st.WriteCalls != 1 {
		t.Fatalf("counts: total=%d write=%d want 4/1", st.TotalCalls, st.WriteCalls)
	}
	if st.LastClientIP != "192.168.5.20" || st.LastUsedAt == "" {
		t.Fatalf("last used metadata: ip=%q at=%q", st.LastClientIP, st.LastUsedAt)
	}
	if len(st.RecentCalls) != 4 || st.RecentCalls[0].Tool != "adblock_control" {
		t.Fatalf("RecentCalls should be newest-first: %+v", st.RecentCalls)
	}

	foundAlert := false
	for _, al := range a.Status().Alerts {
		if al.Code == "ai_mutation" && strings.Contains(al.Message, "[AI] adblock_control: whitelist +1") {
			foundAlert = true
			break
		}
	}
	if !foundAlert {
		t.Fatalf("expected [AI] alert for write mutation, got alerts: %+v", a.Status().Alerts)
	}

	// Ring caps at 50 and AIStatus returns newest 20.
	for i := 0; i < 60; i++ {
		a.RecordAICall(server.AIAuditEvent{
			Tool: fmt.Sprintf("tool-%02d", i), Write: false, ClientIP: "192.168.5.99", OK: true,
		})
	}
	st = a.AIStatus()
	if len(st.RecentCalls) != 20 {
		t.Fatalf("RecentCalls len=%d want 20", len(st.RecentCalls))
	}
	if st.RecentCalls[0].Tool != "tool-59" || st.RecentCalls[19].Tool != "tool-40" {
		t.Fatalf("RecentCalls ordering mismatch: first=%q last=%q", st.RecentCalls[0].Tool, st.RecentCalls[19].Tool)
	}
}

func TestAppAIRedactedFromDiagnosticsAndBackup(t *testing.T) {
	a := newTestApp(t)
	canaryAIToken := "canary-ai-secret-token-abcdef0123456789"
	if err := a.Store().Update(func(c *config.Config) error {
		c.AI.Enabled = true
		c.AI.Token = canaryAIToken
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. ExportDiagnostics must list "ai.token" in RedactedFields and never leak the token.
	bundle, err := a.ExportDiagnostics(context.Background(), false)
	if err != nil {
		t.Fatalf("ExportDiagnostics: %v", err)
	}
	if !containsString(bundle.RedactedFields, "ai.token") {
		t.Fatalf("diagnosticRedactions missing ai.token: %v", bundle.RedactedFields)
	}
	if strings.Contains(bundle.Content, canaryAIToken) {
		t.Fatal("ExportDiagnostics leaked AI token!")
	}

	// 2. portableSettings (backup export) must never carry AIConfig or AI token.
	portable, err := a.captureSettings(a.Store().Get())
	if err != nil {
		t.Fatalf("captureSettings: %v", err)
	}
	rawPortable, err := json.Marshal(portable)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawPortable), canaryAIToken) {
		t.Fatal("backup portableSettings leaked AI token!")
	}
}

func TestAppObservabilityHelpers(t *testing.T) {
	a := newTestApp(t)

	// ReadLogs pins to RuntimeDir/logs and scrubs Bearer secrets.
	logPath := filepath.Join(a.Store().Get().RuntimeDir, "logs", "daemon.log")
	content := "2026-12-17 info starting up\n2026-12-17 Authorization: Bearer supersecretvalue1234567890\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := a.ReadLogs(context.Background(), netcap.LogTailOpts{
		Source:       "daemon",
		Lines:        20,
		ScrubSecrets: true,
	})
	if err != nil {
		t.Fatalf("ReadLogs: %v", err)
	}
	if !rep.Exists || len(rep.Lines) != 2 {
		t.Fatalf("unexpected log tail: %+v", rep)
	}
	joined := strings.Join(rep.Lines, "\n")
	if strings.Contains(joined, "supersecretvalue1234567890") {
		t.Fatalf("ReadLogs did not scrub secret: %s", joined)
	}

	// ConntrackStats reads synthetic nf_conntrack fixture cleanly.
	ctPath := filepath.Join(t.TempDir(), "nf_conntrack")
	ctFixture := "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.5.11 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=1840 src=1.1.1.1 dst=203.0.113.5 sport=443 dport=51234 packets=10 bytes=4200 [ASSURED] mark=0 use=2\n"
	if err := os.WriteFile(ctPath, []byte(ctFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	ctRep, err := a.ConntrackStats(netcap.ConntrackOpts{
		ProcPath: ctPath,
		ClientIP: "192.168.5.11",
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("ConntrackStats: %v", err)
	}
	if ctRep.Matched != 1 || len(ctRep.Entries) != 1 || ctRep.Entries[0].OrigDport != 443 {
		t.Fatalf("unexpected ConntrackReport: %+v", ctRep)
	}

	// FilterDNSLogs returns matching entries cleanly.
	a.dns.Process(buildAQueryForTest("ai-test.example"), "192.168.5.11", "udp")
	// Allow Process to record log synchronously.
	_ = time.Now()
	entries := a.FilterDNSLogs(dnsguard.LogFilter{DomainContains: "ai-test.example", Limit: 10})
	if len(entries) == 0 || !strings.Contains(entries[0].Domain, "ai-test.example") {
		t.Fatalf("FilterDNSLogs did not find recorded query: %+v", entries)
	}
}

func TestResolveCaptureIfaceMapsAliasesToConfiguredBridge(t *testing.T) {
	cases := []struct {
		req, br, want string
	}{
		{"", "br-lan", "br-lan"},
		{"lan", "br-lan", "br-lan"},
		{"br0", "br-lan", "br-lan"},
		{"BR0", "br-lan", "br-lan"},
		{"eth0.4", "br-lan", "eth0.4"},
		{"any", "br-lan", "any"},
		{"", "", "br0"},
		{"br0", "br0", "br0"},
	}
	for _, tc := range cases {
		if got := resolveCaptureIface(tc.req, tc.br); got != tc.want {
			t.Errorf("resolveCaptureIface(%q, %q) = %q, want %q", tc.req, tc.br, got, tc.want)
		}
	}
}
