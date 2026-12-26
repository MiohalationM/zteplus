package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

// AIAuthConfig implements server.Backend.
func (a *App) AIAuthConfig() server.AIAuthConfig {
	ai := a.store.Get().AI
	allowWrite := ai.AllowWriteEnabled()
	allowStock := false
	lockedReason := ""
	if allowWrite {
		if !a.StockTuningSupported() {
			lockedReason = "原厂底层调优引擎未初始化"
		} else if ai.AllowStockTuning {
			allowStock = true
		}
	}
	allowStockWeb := false
	stockWebLockedReason := ""
	if !a.StockWebSupported() {
		stockWebLockedReason = "当前平台不支持中兴原厂网页接口"
	} else if !a.stockWeb.CredMeta().Saved {
		stockWebLockedReason = "尚未验证并保存原厂后台密码"
	} else if ai.AllowStockWeb {
		allowStockWeb = true
	}
	return server.AIAuthConfig{
		Enabled:                 ai.Enabled,
		AllowWrite:              allowWrite,
		AllowStockTuning:        allowStock,
		StockTuningLockedReason: lockedReason,
		AllowStockWeb:           allowStockWeb,
		StockWebLockedReason:    stockWebLockedReason,
		Token:                   ai.Token,
		DisabledTools:           slices.Clone(ai.DisabledTools),
	}
}

// AIStatus implements server.Backend.
func (a *App) AIStatus() server.AIStatus {
	ai := a.store.Get().AI
	a.aiMu.Lock()
	totalCalls := a.aiTotalCalls
	writeCalls := a.aiWriteCalls
	lastUsedAt := a.aiLastUsedAt
	lastClientIP := a.aiLastClientIP
	var recent []server.AIAuditEvent
	if a.aiAudit != nil {
		recent = a.aiAudit.Tail(20)
		slices.Reverse(recent)
	}
	a.aiMu.Unlock()
	if recent == nil {
		recent = []server.AIAuditEvent{}
	}
	allowWrite := ai.AllowWriteEnabled()
	stStatus := a.StockTuningStatus()
	allowStock := allowWrite && ai.AllowStockTuning && a.StockTuningSupported()
	swStatus := a.StockWebStatus()
	allowStockWeb := swStatus.Enabled
	tools, cleanDisabled, enabledRead, enabledWrite := server.BuildAIToolStatesWithStockWeb(allowWrite, allowStock, allowStockWeb, ai.DisabledTools)
	return server.AIStatus{
		Enabled:           ai.Enabled,
		AllowWrite:        allowWrite,
		AllowStockTuning:  allowStock,
		AllowStockWeb:     allowStockWeb,
		Configured:        ai.Token != "",
		Token:             ai.Token,
		MaskedToken:       server.MaskToken(ai.Token),
		EndpointPath:      server.AIEndpointPath,
		ToolCount:         server.AIToolCount,
		ReadTools:         server.AIReadToolCount,
		WriteTools:        server.AIWriteToolCount,
		StockTools:        server.AIStockToolCount,
		StockWebTools:     server.AIStockWebToolCount,
		EnabledToolCount:  enabledRead + enabledWrite,
		EnabledReadTools:  enabledRead,
		EnabledWriteTools: enabledWrite,
		DisabledTools:     cleanDisabled,
		Tools:             tools,
		StockTuning:       stStatus,
		StockWeb:          swStatus,
		LastUsedAt:        lastUsedAt,
		LastClientIP:      lastClientIP,
		TotalCalls:        totalCalls,
		WriteCalls:        writeCalls,
		RecentCalls:       recent,
	}
}

// UpdateAI implements server.Backend.  Enabling with an empty token lazily
// mints a fresh 32-byte Bearer token atomically; disabling keeps the existing
// token intact so toggling OFF->ON preserves client configs.
func (a *App) UpdateAI(patch server.AIPatch) (server.AIStatus, error) {
	var normalizedDisabled []string
	if patch.DisabledTools != nil {
		var err error
		normalizedDisabled, err = server.NormalizeDisabledTools(*patch.DisabledTools)
		if err != nil {
			return server.AIStatus{}, err
		}
	}
	if patch.AllowStockWeb != nil {
		a.stockWebMu.Lock()
		defer a.stockWebMu.Unlock()
	}
	if err := a.store.Update(func(c *config.Config) error {
		if patch.AllowWrite != nil {
			v := *patch.AllowWrite
			c.AI.AllowWrite = &v
			if !v {
				// Switching to read-only must clear persisted Level-3 opt-in so
				// re-enabling allow_write later never silently reactivates Level-3.
				c.AI.AllowStockTuning = false
			}
		}
		if patch.AllowStockTuning != nil {
			if *patch.AllowStockTuning {
				if !c.AI.AllowWriteEnabled() {
					return errors.New("请先开启「允许 AI 修改配置」，再启用原厂底层联合调优")
				}
				if !a.StockTuningSupported() {
					return errors.New("原厂底层调优引擎未初始化")
				}
				c.AI.AllowStockTuning = true
			} else {
				// Emergency kill switch: disabling ALWAYS succeeds immediately.
				c.AI.AllowStockTuning = false
			}
		}
		if patch.AllowStockWeb != nil {
			if *patch.AllowStockWeb {
				if !a.StockWebSupported() {
					return errors.New("当前平台不支持中兴原厂网页接口")
				}
				if !a.stockWeb.CredMeta().Saved {
					return errors.New("请先输入并验证路由器原厂管理密码，再开启原厂网页接口")
				}
				c.AI.AllowStockWeb = true
			} else {
				c.AI.AllowStockWeb = false
			}
		}
		if patch.DisabledTools != nil {
			c.AI.DisabledTools = slices.Clone(normalizedDisabled)
		}
		if patch.Enabled != nil {
			c.AI.Enabled = *patch.Enabled
			if c.AI.Enabled && c.AI.Token == "" {
				tok, err := util.RandomToken(32)
				if err != nil {
					return err
				}
				c.AI.Token = tok
			}
		}
		return nil
	}); err != nil {
		return server.AIStatus{}, err
	}
	return a.AIStatus(), nil
}

// RotateAIToken implements server.Backend by generating a fresh 32-byte Bearer
// token, immediately invalidating any previous token.
func (a *App) RotateAIToken() (server.AIStatus, error) {
	tok, err := util.RandomToken(32)
	if err != nil {
		return server.AIStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.AI.Token = tok
		return nil
	}); err != nil {
		return server.AIStatus{}, err
	}
	return a.AIStatus(), nil
}

// DeleteAIToken implements server.Backend by clearing the token and disabling
// the AI / MCP interface (including Level-3 stock tuning and Stock Web).
func (a *App) DeleteAIToken() (server.AIStatus, error) {
	a.stockWebMu.Lock()
	defer a.stockWebMu.Unlock()
	if err := a.store.Update(func(c *config.Config) error {
		c.AI.Token = ""
		c.AI.Enabled = false
		c.AI.AllowStockTuning = false
		c.AI.AllowStockWeb = false
		return nil
	}); err != nil {
		return server.AIStatus{}, err
	}
	return a.AIStatus(), nil
}

// RecordAICall implements server.Backend.  Every tool call is kept in the
// 50-entry in-memory ring (zero flash writes).  Successful write mutations
// (excluding dry_run previews) also emit an [AI] alert and daemon log line.
func (a *App) RecordAICall(ev server.AIAuditEvent) {
	if ev.Time == "" {
		ev.Time = a.now().UTC().Format(time.RFC3339)
	}
	dryRun := strings.HasPrefix(strings.ToLower(strings.TrimSpace(ev.Summary)), "dry_run")
	isMutation := ev.Write && ev.OK && !dryRun

	a.aiMu.Lock()
	a.aiTotalCalls++
	a.aiLastUsedAt = ev.Time
	if ev.ClientIP != "" {
		a.aiLastClientIP = ev.ClientIP
	}
	if isMutation {
		a.aiWriteCalls++
	}
	if a.aiAudit != nil {
		a.aiAudit.Add(ev)
	}
	a.aiMu.Unlock()

	if isMutation {
		msg := "[AI] " + ev.Tool
		if s := strings.TrimSpace(ev.Summary); s != "" {
			msg = fmt.Sprintf("[AI] %s: %s", ev.Tool, s)
		}
		a.raiseAlert(model.Alert{
			ID:      fmt.Sprintf("ai-%d", time.Now().UnixNano()),
			Level:   "info",
			Code:    "ai_mutation",
			Message: msg,
			Time:    a.now(),
		})
		a.log.Printf("[AI] tool=%s client=%s ok=%v duration_ms=%d summary=%s", ev.Tool, ev.ClientIP, ev.OK, ev.DurationMS, ev.Summary)
	}
}

// resolveCaptureIface maps empty, "lan", or legacy "br0" aliases onto the
// configured LAN bridge (e.g. "br-lan" on OpenWrt bridges).
func resolveCaptureIface(requested, brIface string) string {
	req := strings.TrimSpace(requested)
	br := strings.TrimSpace(brIface)
	if req == "" || strings.EqualFold(req, "lan") {
		if br != "" {
			return br
		}
		return "br0"
	}
	if strings.EqualFold(req, "br0") && br != "" && !strings.EqualFold(br, "br0") {
		return br
	}
	return req
}

// NetCapture implements server.Backend.
func (a *App) NetCapture(ctx context.Context, opts netcap.CaptureOpts) (netcap.CaptureReport, error) {
	opts.Iface = resolveCaptureIface(opts.Iface, a.store.Get().Dataplane.BrIface)
	return netcap.Capture(ctx, opts)
}

// NetProbe implements server.Backend, automatically wiring the router's local
// DNS listeners and BE5100 CA bundle (direct-only; built-in proxy removed).
func (a *App) NetProbe(ctx context.Context, opts netcap.ProbeOpts) (netcap.ProbeReport, error) {
	cfg := a.store.Get()
	if opts.CAFile == "" {
		opts.CAFile = a.caFile()
	}
	realPort := cfg.DNS.EffectiveRealDNSPort()
	if opts.DirectDNS == "" && a.dns != nil && a.dns.Running() && realPort > 0 {
		opts.DirectDNS = fmt.Sprintf("127.0.0.1:%d", realPort)
	}
	var routerDNS []netcap.DNSProbeTarget
	if a.dns != nil && a.dns.Running() && realPort > 0 {
		routerDNS = append(routerDNS, netcap.DNSProbeTarget{
			Label:   "real_1054",
			Address: fmt.Sprintf("127.0.0.1:%d", realPort),
		})
	}
	if stock := strings.TrimSpace(a.effectiveStock(cfg)); stock != "" {
		routerDNS = append(routerDNS, netcap.DNSProbeTarget{
			Label:   "stock_53",
			Address: stock,
		})
	}
	if len(routerDNS) > 0 {
		opts.DNSTargets = append(routerDNS, opts.DNSTargets...)
	}
	return netcap.Probe(ctx, opts)
}

// ReadLogs implements server.Backend, always pinning reads to cfg.RuntimeDir/logs.
func (a *App) ReadLogs(_ context.Context, opts netcap.LogTailOpts) (netcap.LogTailReport, error) {
	opts.RuntimeDir = a.store.Get().RuntimeDir
	return netcap.TailLogs(opts)
}

// IptablesStats implements server.Backend using the serialized xtables runner
// (never passing -w on BE5100's iptables v1.4.13).
func (a *App) IptablesStats(ctx context.Context, opts netcap.IPTablesOpts) (netcap.IPTablesReport, error) {
	return netcap.IPTablesSnapshot(ctx, dataplane.ExecRunner{}, opts)
}

// ConntrackStats implements server.Backend.
func (a *App) ConntrackStats(opts netcap.ConntrackOpts) (netcap.ConntrackReport, error) {
	return netcap.ConntrackSnapshot(opts)
}

// FilterDNSLogs implements server.Backend.
func (a *App) FilterDNSLogs(f dnsguard.LogFilter) []dnsguard.LogEntry {
	if a.dns == nil {
		return []dnsguard.LogEntry{}
	}
	entries := a.dns.FilterEntries(f)
	if entries == nil {
		return []dnsguard.LogEntry{}
	}
	return entries
}
