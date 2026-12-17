package devmock

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

// SyncClock simulates the forward-only clock sync.  The mock never moves the
// host clock; it only reports a plausible clamped/SNTP outcome.
func (b *Backend) SyncClock(ctx context.Context) (model.ClockStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	epoch := clock.BuildEpoch()
	st := model.ClockStatus{
		Time:       now.UTC().Format(time.RFC3339),
		BuildEpoch: epoch.Format(time.RFC3339),
		Clamped:    false,
		SNTPOK:     true,
		Suspect:    now.Before(epoch),
	}
	b.lastAction = "clock sync (dev-mock)"
	return st, nil
}

// Doctor simulates the one-click network doctor without touching the network.
func (b *Backend) Doctor(ctx context.Context) (server.DoctorReport, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	clockSt := model.ClockStatus{
		Time:       now.UTC().Format(time.RFC3339),
		BuildEpoch: clock.BuildEpoch().Format(time.RFC3339),
		SNTPOK:     true,
		Suspect:    now.Before(clock.BuildEpoch()),
	}
	checks := []server.Check{
		{ID: "clock", Label: "系统时钟", Status: "ok", Summary: "时钟正常", Detail: "当前 " + clockSt.Time, LatencyMS: 1},
		{ID: "wan", Label: "外网链路", Status: "ok", Summary: "外网链路正常",
			Detail: fmt.Sprintf("接口 %s · 下行 %d bps", b.wan.Iface, b.wan.RxBps), LatencyMS: 23},
		{ID: "dns", Label: "DNS 解析与去广告", Status: "ok", Summary: "DNS 解析正常",
			Detail: ":1054 运行中 · :1055 运行中 · 110.242.68.66", LatencyMS: 11},
		{ID: "proxy", Label: "代理核心与出口", Status: "ok", Summary: "代理核心与出口正常",
			Detail: fmt.Sprintf("自动出口 %s · 连续失败 0", onOff(b.cfg.Proxy.Automatic)), LatencyMS: 34},
		{ID: "rules", Label: "分流规则与存储", Status: "ok", Summary: "分流规则与存储正常",
			Detail: fmt.Sprintf("大陆 IP 就绪 · 广告规则 %d 条 · 可用存储空间 21.5 MiB", b.blocklists)},
	}
	if b.safeMode {
		checks[3] = server.Check{ID: "proxy", Label: "代理核心与出口", Status: "fail",
			Summary: "代理处于安全模式", Suggestion: "在「系统状态」确认核心错误后退出安全模式"}
	}
	overall := "ok"
	for _, c := range checks {
		if c.Status == "fail" {
			overall = "fail"
		} else if c.Status == "warn" && overall != "fail" {
			overall = "warn"
		}
	}
	return server.DoctorReport{
		CheckedAt: now.UTC().Format(time.RFC3339), Overall: overall, DurationMS: 96, Checks: checks,
	}, nil
}

// ExportDiagnostics builds a simulated, already-redacted bundle.  The mock
// still runs the same allowlist shape so the frontend and tests see the real
// contract; no secret is ever placed in the document.
func (b *Backend) ExportDiagnostics(ctx context.Context, includeDoctor bool) (server.DiagnosticsBundle, error) {
	b.mu.Lock()
	now := b.now()
	doc := map[string]any{
		"meta": map[string]any{
			"version": model.Version, "api_version": model.APIVersion,
			"build": "dev-mock", "model": b.cfg.ModelName, "kernel": "5.4.196",
			"firmware_baseline": model.FirmwareBaseline,
			"uptime_seconds":    int64(now.Sub(b.started).Seconds()),
			"generated_at":      now.UTC().Format(time.RFC3339),
		},
		"clock": map[string]any{
			"time": now.UTC().Format(time.RFC3339), "build_epoch": clock.BuildEpoch().Format(time.RFC3339),
			"sntp_ok": true, "suspect": now.Before(clock.BuildEpoch()),
		},
		"status": map[string]any{
			"mode": b.mode, "safe_mode": b.safeMode,
			"core": map[string]any{"driver": "meow-rs", "running": b.coreRunning, "rss_bytes": 12_884 * 1024},
		},
		"dns": map[string]any{
			"strategy": b.cfg.DNS.Strategy, "hosts_count": len(b.cfg.DNS.Hosts),
			"stock_fallback": b.cfg.DNS.StockFallback,
		},
		"feeds": map[string]any{"proxy": map[string]any{"count": 2, "hours": 12}},
		"adblock": map[string]any{
			"enabled": b.cfg.Adblock.Enabled, "blocklist_domains": b.blocklists,
			"blocked_today": b.blocked, "allowed_today": b.allowed,
		},
		"devices_summary": map[string]any{"total": len(b.order), "online": b.summaryLocked().Online},
		"self_update":     map[string]any{"version": model.Version, "build": "dev-mock"},
		"china_ip_rules":  map[string]any{"exists": b.chinaIP.Exists, "rules_count": b.chinaIP.RulesCount},
		"recent_alerts":   []map[string]any{},
	}
	b.mu.Unlock()

	if includeDoctor {
		if report, err := b.Doctor(ctx); err == nil {
			doc["doctor"] = report
		}
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return server.DiagnosticsBundle{}, err
	}
	return server.DiagnosticsBundle{
		Filename:    "zteplus-diag-" + now.Format("20060102-150405") + ".json",
		GeneratedAt: now.UTC().Format(time.RFC3339),
		SizeBytes:   len(raw),
		RedactedFields: []string{
			"auth", "core.api_secret", "subscriptions", "notifications",
			"devices.mac", "wol.mac", "proxy.sites", "dns.hosts", "dns.query_logs",
		},
		Content: string(raw),
	}, nil
}

func onOff(on bool) string {
	if on {
		return "已开启"
	}
	return "未开启"
}
