package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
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
		if a.stock == nil {
			lockedReason = "原厂底层调优引擎未初始化"
		} else {
			att := a.stock.Attestation()
			if !att.Valid {
				lockedReason = att.Reason
			} else if ai.AllowStockTuning {
				allowStock = true
			}
		}
	}
	return server.AIAuthConfig{
		Enabled:                 ai.Enabled,
		AllowWrite:              allowWrite,
		AllowStockTuning:        allowStock,
		StockTuningLockedReason: lockedReason,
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
	allowStock := allowWrite && ai.AllowStockTuning && stStatus.Attestation.Valid
	tools, cleanDisabled, enabledRead, enabledWrite := server.BuildAIToolStates(allowWrite, allowStock, ai.DisabledTools)
	return server.AIStatus{
		Enabled:           ai.Enabled,
		AllowWrite:        allowWrite,
		AllowStockTuning:  allowStock,
		Configured:        ai.Token != "",
		Token:             ai.Token,
		MaskedToken:       server.MaskToken(ai.Token),
		EndpointPath:      server.AIEndpointPath,
		ToolCount:         server.AIToolCount,
		ReadTools:         server.AIReadToolCount,
		WriteTools:        server.AIWriteToolCount,
		StockTools:        server.AIStockToolCount,
		EnabledToolCount:  enabledRead + enabledWrite,
		EnabledReadTools:  enabledRead,
		EnabledWriteTools: enabledWrite,
		DisabledTools:     cleanDisabled,
		Tools:             tools,
		StockTuning:       stStatus,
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
				if a.stock == nil {
					return errors.New("原厂底层调优引擎未初始化")
				}
				att := a.stock.Attestation()
				if !att.Valid {
					msg := att.Reason
					if msg == "" {
						msg = "未检测到有效的 ZTEPlus 工具箱解锁凭证"
					}
					return fmt.Errorf("无法开启原厂底层联合调优：%s", msg)
				}
				c.AI.AllowStockTuning = true
			} else {
				// Emergency kill switch: disabling ALWAYS succeeds immediately.
				c.AI.AllowStockTuning = false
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
// the AI / MCP interface (including Level-3 stock tuning).
func (a *App) DeleteAIToken() (server.AIStatus, error) {
	if err := a.store.Update(func(c *config.Config) error {
		c.AI.Token = ""
		c.AI.Enabled = false
		c.AI.AllowStockTuning = false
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

// NetCapture implements server.Backend.
func (a *App) NetCapture(ctx context.Context, opts netcap.CaptureOpts) (netcap.CaptureReport, error) {
	if strings.TrimSpace(opts.Iface) == "" {
		if br := strings.TrimSpace(a.store.Get().Dataplane.BrIface); br != "" {
			opts.Iface = br
		} else {
			opts.Iface = "br0"
		}
	}
	return netcap.Capture(ctx, opts)
}

// NetProbe implements server.Backend, automatically wiring the router's local
// DNS listeners, active proxy URL, and BE5100 CA bundle.
func (a *App) NetProbe(ctx context.Context, opts netcap.ProbeOpts) (netcap.ProbeReport, error) {
	cfg := a.store.Get()
	if opts.CAFile == "" {
		opts.CAFile = a.caFile()
	}
	if opts.ProxyURL == "" && a.dnsProxyReady(ctx, cfg) {
		opts.ProxyURL = dnsProxyURL(ctx, cfg)
	}
	if opts.DirectDNS == "" && a.dns != nil && a.dns.Running() && cfg.Proxy.RealDNSPort > 0 {
		opts.DirectDNS = fmt.Sprintf("127.0.0.1:%d", cfg.Proxy.RealDNSPort)
	}
	var routerDNS []netcap.DNSProbeTarget
	if a.dns != nil && a.dns.Running() && cfg.Proxy.RealDNSPort > 0 {
		routerDNS = append(routerDNS, netcap.DNSProbeTarget{
			Label:   "real_1054",
			Address: fmt.Sprintf("127.0.0.1:%d", cfg.Proxy.RealDNSPort),
		})
	}
	if a.smartDNS != nil && a.smartDNS.Running() {
		routerDNS = append(routerDNS, netcap.DNSProbeTarget{
			Label:   "smart_1055",
			Address: fmt.Sprintf("127.0.0.1:%d", smartFilteredPort),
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

// ProxyConnections implements server.Backend.
func (a *App) ProxyConnections(ctx context.Context, f core.ConnectionFilter) (core.ConnectionsSnapshot, error) {
	if a.proxyOffline(a.store.Get()) {
		return core.ConnectionsSnapshot{}, errors.New("代理核心未运行，无法读取活动连接")
	}
	return a.drv.ConnectionsSnapshot(ctx, f)
}

// CloseProxyConnection implements server.Backend.
func (a *App) CloseProxyConnection(ctx context.Context, id string) error {
	if a.proxyOffline(a.store.Get()) {
		return errors.New("代理核心未运行，无法关闭连接")
	}
	return a.drv.CloseConnection(ctx, id)
}

// ProxyRules implements server.Backend.
func (a *App) ProxyRules(ctx context.Context) ([]core.RuleSummary, error) {
	if a.proxyOffline(a.store.Get()) {
		return nil, errors.New("代理核心未运行，无法读取分流规则")
	}
	return a.drv.Rules(ctx)
}

// ProxyRuleProviders implements server.Backend.
func (a *App) ProxyRuleProviders(ctx context.Context) (map[string]core.RuleProviderInfo, error) {
	if a.proxyOffline(a.store.Get()) {
		return nil, errors.New("代理核心未运行，无法读取规则集状态")
	}
	return a.drv.RuleProviders(ctx)
}
