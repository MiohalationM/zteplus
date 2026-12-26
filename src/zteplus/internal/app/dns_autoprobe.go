package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	defaultDNSAutoProbeInitialDelay = 5 * time.Minute
	defaultDNSAutoProbeTick         = 10 * time.Minute
	dnsAutoProbeRetryDelay          = 30 * time.Minute
	dnsAutoApplyCooldown            = 60 * time.Minute
	dnsAutoDomesticDeltaMS          = int64(15)
	dnsAutoOverseasDeltaMS          = int64(25)
	dnsAutoGainPercentNum           = int64(80) // candBest*100 <= curBest*80 (>=20% faster)
	dnsAutoProbeBudget              = 25 * time.Second
	dnsAutoConfirmBudget            = 6 * time.Second
)

// dnsAutoProbeState is persisted strictly on tmpfs (<RuntimeDir>/dns-autoprobe-state.json)
// so periodic DNS speed tests incur zero JFFS2 flash wear.
type dnsAutoProbeState struct {
	LastAutoProbeAt      time.Time `json:"last_auto_probe_at,omitempty"`
	LastAutoApplyAt      time.Time `json:"last_auto_apply_at,omitempty"`
	LastAutoApplyStatus  string    `json:"last_auto_apply_status,omitempty"`
	LastAutoApplySummary string    `json:"last_auto_apply_summary,omitempty"`
}

func (a *App) dnsAutoStatePath(cfg config.Config) string {
	if cfg.RuntimeDir == "" {
		return ""
	}
	return filepath.Join(cfg.RuntimeDir, "dns-autoprobe-state.json")
}

func (a *App) loadDNSAutoProbeState(cfg config.Config) {
	path := a.dnsAutoStatePath(cfg)
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var st dnsAutoProbeState
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	a.dnsAutoMu.Lock()
	a.dnsAutoState = st
	a.dnsAutoMu.Unlock()
}

func (a *App) saveDNSAutoProbeState(cfg config.Config, st dnsAutoProbeState) {
	path := a.dnsAutoStatePath(cfg)
	if path == "" {
		return
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	_ = util.AtomicWriteFile(path, raw, 0o600)
}

func (a *App) dnsAutoProbeStatusSnapshot() (dnsAutoProbeState, time.Time, bool) {
	a.dnsAutoMu.Lock()
	defer a.dnsAutoMu.Unlock()
	return a.dnsAutoState, a.dnsAutoNext, a.dnsAutoRunning
}

// syncDNSAutoProbeSchedule recalculates the next scheduled probe time when the
// user edits DNS settings. Turning auto-probe off clears nextAutoProbeAt;
// turning it on or changing the interval schedules now+interval (or
// lastProbeAt+interval if still in the future).
func (a *App) syncDNSAutoProbeSchedule(cfg config.Config) {
	a.dnsAutoMu.Lock()
	defer a.dnsAutoMu.Unlock()
	if cfg.DNS.AutoProbeHours <= 0 {
		a.dnsAutoNext = time.Time{}
		return
	}
	interval := time.Duration(cfg.DNS.AutoProbeHours) * time.Hour
	now := a.now()
	next := now.Add(interval)
	if !a.dnsAutoState.LastAutoProbeAt.IsZero() {
		if fromLast := a.dnsAutoState.LastAutoProbeAt.Add(interval); fromLast.After(now) {
			next = fromLast
		}
	}
	a.dnsAutoNext = next
}

func (a *App) maybeStartDNSAutoProbe(ctx context.Context) {
	cfg := a.store.Get()
	a.loadDNSAutoProbeState(cfg)

	delay := a.opts.DNSAutoProbeInitialDelay
	if delay <= 0 {
		delay = defaultDNSAutoProbeInitialDelay
	}
	tick := a.opts.DNSAutoProbeTick
	if tick <= 0 {
		tick = defaultDNSAutoProbeTick
	}

	a.dnsAutoMu.Lock()
	if cfg.DNS.AutoProbeHours > 0 {
		interval := time.Duration(cfg.DNS.AutoProbeHours) * time.Hour
		now := a.now()
		if !a.dnsAutoState.LastAutoProbeAt.IsZero() {
			a.dnsAutoNext = a.dnsAutoState.LastAutoProbeAt.Add(interval)
		} else {
			a.dnsAutoNext = now.Add(delay)
		}
	} else {
		a.dnsAutoNext = time.Time{}
	}
	a.dnsAutoMu.Unlock()

	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a.runDNSAutoProbeIfDue(ctx)

		tk := time.NewTicker(tick)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				a.runDNSAutoProbeIfDue(ctx)
			}
		}
	}()
}

func (a *App) runDNSAutoProbeIfDue(ctx context.Context) {
	cfg := a.store.Get()
	if cfg.DNS.AutoProbeHours <= 0 {
		return
	}
	now := a.now()
	a.dnsAutoMu.Lock()
	next := a.dnsAutoNext
	if next.IsZero() {
		next = now.Add(time.Duration(cfg.DNS.AutoProbeHours) * time.Hour)
		a.dnsAutoNext = next
	}
	a.dnsAutoMu.Unlock()
	if now.Before(next) {
		return
	}
	a.runDNSAutoProbe(ctx, true)
}

func (a *App) runDNSProbe(ctx context.Context, targets []dnsguard.ProbeTarget, opts dnsguard.ProbeOptions) []dnsguard.ProbeResult {
	if a.opts.DNSProbeFunc != nil {
		return a.opts.DNSProbeFunc(ctx, targets, opts)
	}
	return dnsguard.ProbeUpstreams(ctx, targets, opts)
}

type roleAutoDecision struct {
	role          string
	shouldSwitch  bool
	degraded      bool
	curUpstreams  []config.DNSUpstream
	proposed      []config.DNSUpstream
	curBestRTT    int64
	candBestRTT   int64
	deltaThreshMS int64
}

func (a *App) runDNSAutoProbeCycle(ctx context.Context) {
	a.runDNSAutoProbe(ctx, false)
}

func (a *App) runDNSAutoProbe(ctx context.Context, scheduled bool) {
	if !a.dnsAutoOpMu.TryLock() {
		return
	}
	defer a.dnsAutoOpMu.Unlock()

	a.dnsAutoMu.Lock()
	if scheduled && a.compactTier() && (a.dnsAutoNext.IsZero() || a.now().Before(a.dnsAutoNext)) {
		a.dnsAutoMu.Unlock()
		return // another caller already advanced the due time
	}
	a.dnsAutoRunning = true
	a.dnsAutoMu.Unlock()
	defer func() {
		a.dnsAutoMu.Lock()
		a.dnsAutoRunning = false
		a.dnsAutoMu.Unlock()
	}()

	cfg := a.store.Get()
	if cfg.DNS.AutoProbeHours <= 0 {
		a.dnsAutoMu.Lock()
		a.dnsAutoNext = time.Time{}
		a.dnsAutoMu.Unlock()
		return
	}
	interval := time.Duration(cfg.DNS.AutoProbeHours) * time.Hour
	now := a.now()

	record := func(status, summary string, probeAt, applyAt, nextAt time.Time) {
		if a.compactTier() && status != "skipped" {
			a.health.compact.dnsRetry = taskRetry{}
		}
		switch status {
		case "applied":
			a.recordEvent("dns.switch", "success")
		case "failed":
			a.recordEvent("dns.switch", "failed")
		case "skipped", "kept":
			a.recordEvent("dns.switch", "skipped")
		}
		a.dnsAutoMu.Lock()
		if !probeAt.IsZero() {
			a.dnsAutoState.LastAutoProbeAt = probeAt
		}
		if !applyAt.IsZero() {
			a.dnsAutoState.LastAutoApplyAt = applyAt
		}
		a.dnsAutoState.LastAutoApplyStatus = status
		a.dnsAutoState.LastAutoApplySummary = summary
		a.dnsAutoNext = nextAt
		st := a.dnsAutoState
		a.dnsAutoMu.Unlock()
		a.saveDNSAutoProbeState(cfg, st)
	}

	// Pre-flight guardrails (skip with zero mutation).
	if len(cfg.DNS.Upstreams) == 0 {
		record("skipped", "当前使用原厂默认 DNS，已跳过自动优选", now, time.Time{}, now.Add(interval))
		return
	}
	if a.safeMode.Load() || a.restorePendingFlag.Load() {
		record("skipped", "当前处于安全模式或配置恢复中，已跳过检测", time.Time{}, time.Time{}, now.Add(dnsAutoProbeRetryDelay))
		return
	}
	if a.UpdatePending() {
		record("skipped", "新版本待确认只读浏览模式中，已跳过自动优选", time.Time{}, time.Time{}, now.Add(dnsAutoProbeRetryDelay))
		return
	}
	// A full cycle can probe many upstreams, repeat measurements and apply
	// a change. Keep the reservation through the final configuration check.
	delayProbe := func(reason string) {
		if !a.compactTier() {
			record("skipped", reason+"，30 分钟后重试检测", time.Time{}, time.Time{}, now.Add(dnsAutoProbeRetryDelay))
			return
		}
		r := &a.health.compact.dnsRetry
		delay := r.next(reason, dnsAutoProbeRetryDelay, interval)
		record("skipped", r.message, time.Time{}, time.Time{}, a.now().Add(delay))
	}
	done, reason := a.beginHeavyTask(true)
	if reason != "" {
		delayProbe(reason)
		return
	}
	defer done()
	if cs := a.clockStatus(); cs != nil && cs.Suspect {
		record("skipped", "系统时间尚未同步，30 分钟后重试检测", time.Time{}, time.Time{}, now.Add(dnsAutoProbeRetryDelay))
		return
	}

	// Step 1: Full probe + WAN-offline guard.
	targets, err := a.probeTargets(cfg, server.DNSProbeRequest{})
	if err != nil || len(targets) == 0 {
		record("failed", "没有可测速的上游", now, time.Time{}, now.Add(interval))
		return
	}
	proxyReady := a.dnsProxyReady(ctx, cfg)
	proxyURL := ""
	if proxyReady {
		proxyURL = dnsProxyURL(ctx, cfg)
	}
	probeCtx, cancel := context.WithTimeout(ctx, dnsAutoProbeBudget)
	results := a.runDNSProbe(probeCtx, targets, dnsguard.ProbeOptions{
		Timeout:                  3500 * time.Millisecond,
		ProxyURL:                 proxyURL,
		SkipOverseasWithoutProxy: true,
		Stock:                    a.effectiveStock(cfg),
		CAFile:                   a.caFile(),
	})
	cancel()

	resByAddr := make(map[string]dnsguard.ProbeResult, len(results))
	var domHealthy, ovsHealthy []dnsguard.ProbeResult
	for _, r := range results {
		resByAddr[strings.TrimSpace(r.Address)] = r
		if !r.OK || r.Skipped || r.Stock || r.ID == "stock" {
			continue
		}
		if r.Role == "overseas" {
			ovsHealthy = append(ovsHealthy, r)
		} else {
			domHealthy = append(domHealthy, r)
		}
	}
	if len(domHealthy) == 0 {
		record("failed", "全部国内上游测速失败（可能外网中断），已保留当前配置", now, time.Time{}, now.Add(dnsAutoProbeRetryDelay))
		return
	}
	domHealthy = dnsguard.SortByLatency(domHealthy)
	ovsHealthy = dnsguard.SortByLatency(ovsHealthy)

	if !cfg.DNS.AutoApply {
		bestDom := domHealthy[0]
		summary := fmt.Sprintf("检测完成：国内最优 %s (%d ms)", displayProbeName(bestDom), bestDom.RTTMS)
		if proxyReady && cfg.DNS.AntiPollution && len(ovsHealthy) > 0 {
			bestOvs := ovsHealthy[0]
			summary += fmt.Sprintf("，扩展最优 %s (%d ms)", displayProbeName(bestOvs), bestOvs.RTTMS)
		}
		record("probed", summary, now, time.Time{}, now.Add(interval))
		return
	}

	// Step 2: Role-aware anti-flapping hysteresis.
	healthTripped := map[string]bool{}
	for _, h := range a.dns.UpstreamHealth() {
		if h.Tripped || h.ConsecutiveFails >= 3 {
			healthTripped[strings.TrimSpace(h.Address)] = true
			if h.ID != "" {
				healthTripped[h.ID] = true
			}
		}
	}

	domDec := evaluateDNSRole(cfg, "domestic", resByAddr, domHealthy, healthTripped)
	var ovsDec roleAutoDecision
	if cfg.DNS.AntiPollution && proxyReady {
		ovsDec = evaluateDNSRole(cfg, "overseas", resByAddr, ovsHealthy, nil)
	}

	if !domDec.shouldSwitch && !ovsDec.shouldSwitch {
		if domDec.curBestRTT > 0 {
			record("kept", fmt.Sprintf("当前上游稳定（%d ms），未达切换阈值", domDec.curBestRTT), now, time.Time{}, now.Add(interval))
		} else {
			record("kept", "当前上游稳定，未达切换阈值", now, time.Time{}, now.Add(interval))
		}
		return
	}

	// Step 3: Multi-query confirmation probe on cur U proposed using ConfirmProbeDomain(role).
	if _, reason := a.checkCompactHeavy(); reason != "" {
		delayProbe(reason)
		return
	}
	confirmRole := func(dec *roleAutoDecision) {
		if !dec.shouldSwitch {
			return
		}
		var confirmTargets []dnsguard.ProbeTarget
		seen := map[string]bool{}
		addTarget := func(u config.DNSUpstream) {
			addr := strings.TrimSpace(u.Address)
			if addr == "" || addr == "stock" || seen[addr] {
				return
			}
			seen[addr] = true
			proto := dnsProtocolFor(addr)
			confirmTargets = append(confirmTargets, dnsguard.ProbeTarget{
				ID: u.ID, Name: u.Name, Address: addr, Role: u.Role,
				Protocol: proto, Group: dnsGroupFor(u.Role, proto),
			})
		}
		for _, u := range dec.curUpstreams {
			addTarget(u)
		}
		for _, u := range dec.proposed {
			addTarget(u)
		}
		if len(confirmTargets) == 0 {
			dec.shouldSwitch = false
			return
		}
		cCtx, cCancel := context.WithTimeout(ctx, dnsAutoConfirmBudget)
		cRes := a.runDNSProbe(cCtx, confirmTargets, dnsguard.ProbeOptions{
			ProbeDomain:              dnsguard.ConfirmProbeDomain(dec.role),
			Timeout:                  3500 * time.Millisecond,
			ProxyURL:                 proxyURL,
			SkipOverseasWithoutProxy: true,
			Stock:                    a.effectiveStock(cfg),
			CAFile:                   a.caFile(),
		})
		cCancel()

		cByAddr := make(map[string]dnsguard.ProbeResult, len(cRes))
		for _, r := range cRes {
			cByAddr[strings.TrimSpace(r.Address)] = r
		}

		// Require ALL proposed candidates to pass BOTH rounds.
		var confirmCandBest int64 = -1
		for _, u := range dec.proposed {
			r, ok := cByAddr[strings.TrimSpace(u.Address)]
			if !ok || !r.OK || r.Skipped {
				dec.shouldSwitch = false
				return
			}
			if confirmCandBest < 0 || r.RTTMS < confirmCandBest {
				confirmCandBest = r.RTTMS
			}
		}

		if dec.degraded {
			// Recovery switch: proposed candidates confirmed healthy in both rounds.
			return
		}

		// Perf-only switch: win must sustain in confirmation round.
		var confirmCurBest int64 = -1
		for _, u := range dec.curUpstreams {
			r, ok := cByAddr[strings.TrimSpace(u.Address)]
			if ok && r.OK && !r.Skipped {
				if confirmCurBest < 0 || r.RTTMS < confirmCurBest {
					confirmCurBest = r.RTTMS
				}
			}
		}
		if confirmCurBest < 0 {
			// Current upstreams failed during confirmation -> treat as degraded recovery.
			dec.degraded = true
			return
		}
		avgGainTimes2 := (dec.curBestRTT + confirmCurBest) - (dec.candBestRTT + confirmCandBest)
		if !(confirmCandBest < confirmCurBest && avgGainTimes2 >= 2*dec.deltaThreshMS) {
			dec.shouldSwitch = false
		}
	}

	confirmRole(&domDec)
	confirmRole(&ovsDec)

	if !domDec.shouldSwitch && !ovsDec.shouldSwitch {
		record("kept", "二次复测存在波动，已保留当前配置", now, time.Time{}, now.Add(interval))
		return
	}

	// Step 4: Safe transactional apply.
	anyDegraded := (domDec.shouldSwitch && domDec.degraded) || (ovsDec.shouldSwitch && ovsDec.degraded)

	a.dnsAutoMu.Lock()
	lastApplyAt := a.dnsAutoState.LastAutoApplyAt
	a.dnsAutoMu.Unlock()
	if !lastApplyAt.IsZero() && now.Sub(lastApplyAt) < dnsAutoApplyCooldown && !anyDegraded {
		record("kept", "距上次自动切换不足 1 小时，暂不切换", now, time.Time{}, now.Add(interval))
		return
	}

	// Concurrent manual-edit / update-pending race guard.
	if a.UpdatePending() {
		record("skipped", "新版本待确认只读浏览模式中，已取消自动应用", now, time.Time{}, now.Add(dnsAutoProbeRetryDelay))
		return
	}
	liveCfg := a.store.Get()
	if !equalUpstreams(cfg.DNS.Upstreams, liveCfg.DNS.Upstreams) || liveCfg.DNS.AutoProbeHours <= 0 || !liveCfg.DNS.AutoApply {
		record("skipped", "检测到手动修改配置，已取消自动应用", now, time.Time{}, now.Add(interval))
		return
	}

	if _, reason := a.checkCompactHeavy(); reason != "" {
		delayProbe(reason)
		return
	}
	nextViews := buildAutoAppliedUpstreams(cfg.DNS.Upstreams, domDec, ovsDec)
	applyCtx, applyCancel := context.WithTimeout(ctx, 15*time.Second)
	err = a.UpdateDNS(applyCtx, server.DNSPatch{Upstreams: &nextViews})
	applyCancel()
	if err != nil {
		record("failed", "自动应用失败，已回滚原配置："+err.Error(), now, time.Time{}, now.Add(interval))
		return
	}

	summary := formatAutoApplySummary(domDec, ovsDec)
	record("applied", summary, now, now, now.Add(interval))
}

func evaluateDNSRole(
	cfg config.Config,
	role string,
	resByAddr map[string]dnsguard.ProbeResult,
	healthySorted []dnsguard.ProbeResult,
	healthTripped map[string]bool,
) roleAutoDecision {
	deltaThresh := dnsAutoDomesticDeltaMS
	if role == "overseas" {
		deltaThresh = dnsAutoOverseasDeltaMS
	}
	dec := roleAutoDecision{role: role, deltaThreshMS: deltaThresh}

	var cur []config.DNSUpstream
	for _, u := range cfg.DNS.EnabledUpstreams() {
		if u.Role == role && u.Address != "stock" {
			cur = append(cur, u)
		}
	}
	dec.curUpstreams = cur

	// Filter pool by protocol class for domestic (preserve UDP-only preference).
	pool := healthySorted
	if role == "domestic" {
		allUDP := len(cur) > 0
		for _, u := range cur {
			if dnsProtocolFor(u.Address) != "udp" {
				allUDP = false
				break
			}
		}
		var encPool, udpPool []dnsguard.ProbeResult
		for _, r := range healthySorted {
			p := r.Protocol
			if p == "" {
				p = dnsProtocolFor(r.Address)
			}
			if p == "doh" || p == "dot" {
				encPool = append(encPool, r)
			} else {
				udpPool = append(udpPool, r)
			}
		}
		if allUDP {
			pool = udpPool
		} else if len(encPool) > 0 {
			pool = encPool
		} else {
			pool = udpPool
		}
	}
	if len(pool) == 0 {
		return dec
	}

	// Check current health / degradation.
	curDegraded := len(cur) == 0
	var curBest int64 = -1
	var healthyCur []config.DNSUpstream
	curRTT := make(map[string]int64, len(cur))
	for _, u := range cur {
		addr := strings.TrimSpace(u.Address)
		r, ok := resByAddr[addr]
		tripped := healthTripped != nil && (healthTripped[addr] || healthTripped[u.ID])
		if !ok || !r.OK || r.Skipped || tripped {
			curDegraded = true
			continue
		}
		healthyCur = append(healthyCur, u)
		curRTT[addr] = r.RTTMS
		if curBest < 0 || r.RTTMS < curBest {
			curBest = r.RTTMS
		}
	}
	dec.curBestRTT = curBest
	dec.candBestRTT = pool[0].RTTMS
	dec.degraded = curDegraded

	if !curDegraded {
		topCount := min(2, len(pool))
		cand := pool[:topCount]
		if sameProbeAddressSet(cur, cand) {
			// In failover mode, allow reordering ONLY if cand[0] beats cur[0] by threshold.
			if cfg.DNS.Strategy != "failover" || len(cur) == 0 || strings.TrimSpace(cur[0].Address) == strings.TrimSpace(cand[0].Address) {
				return dec
			}
			cur0RTT := curRTT[strings.TrimSpace(cur[0].Address)]
			if !(cur0RTT-cand[0].RTTMS >= deltaThresh && cand[0].RTTMS*100 <= cur0RTT*dnsAutoGainPercentNum) {
				return dec
			}
		}
		if !(curBest-dec.candBestRTT >= deltaThresh && dec.candBestRTT*100 <= curBest*dnsAutoGainPercentNum) {
			return dec
		}
		dec.proposed = probeResultsToUpstreams(cand, role, cfg.DNS.Upstreams)
		dec.shouldSwitch = len(dec.proposed) > 0
		return dec
	}

	// Degraded recovery: preserve any healthy current upstream within hysteresis
	// of pool[min(1, len(pool)-1)] to minimize churn, replacing dead/degraded slots.
	refIdx := min(1, len(pool)-1)
	refRTT := pool[refIdx].RTTMS
	var proposed []config.DNSUpstream
	usedAddr := map[string]bool{}
	var keptHealthy []config.DNSUpstream
	for _, u := range healthyCur {
		addr := strings.TrimSpace(u.Address)
		if curRTT[addr]-refRTT < deltaThresh {
			keptHealthy = append(keptHealthy, u)
		}
	}
	// Put fastest candidate first when pool[0] is not already in keptHealthy, then
	// fill remaining slots up to 2 preserving healthy incumbents.
	if len(keptHealthy) == 1 && len(pool) >= 1 {
		keptAddr := strings.TrimSpace(keptHealthy[0].Address)
		if strings.TrimSpace(pool[0].Address) == keptAddr {
			proposed = append(proposed, keptHealthy[0])
			usedAddr[keptAddr] = true
		} else {
			u0 := probeResultToUpstream(pool[0], role, cfg.DNS.Upstreams)
			proposed = append(proposed, u0, keptHealthy[0])
			usedAddr[strings.TrimSpace(u0.Address)] = true
			usedAddr[keptAddr] = true
		}
	} else {
		for _, u := range keptHealthy {
			if len(proposed) >= 2 {
				break
			}
			addr := strings.TrimSpace(u.Address)
			if !usedAddr[addr] {
				proposed = append(proposed, u)
				usedAddr[addr] = true
			}
		}
	}
	for _, r := range pool {
		if len(proposed) >= 2 {
			break
		}
		addr := strings.TrimSpace(r.Address)
		if usedAddr[addr] {
			continue
		}
		u := probeResultToUpstream(r, role, cfg.DNS.Upstreams)
		proposed = append(proposed, u)
		usedAddr[addr] = true
	}
	if len(proposed) == 0 || sameUpstreamOrder(cur, proposed) {
		return dec
	}
	dec.proposed = proposed
	dec.shouldSwitch = true
	return dec
}

func sameProbeAddressSet(cur []config.DNSUpstream, cand []dnsguard.ProbeResult) bool {
	if len(cur) != len(cand) {
		return false
	}
	set := make(map[string]bool, len(cur))
	for _, u := range cur {
		set[strings.TrimSpace(u.Address)] = true
	}
	for _, r := range cand {
		if !set[strings.TrimSpace(r.Address)] {
			return false
		}
	}
	return true
}

func sameUpstreamOrder(a, b []config.DNSUpstream) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i].Address) != strings.TrimSpace(b[i].Address) {
			return false
		}
	}
	return true
}

func probeResultsToUpstreams(list []dnsguard.ProbeResult, role string, existing []config.DNSUpstream) []config.DNSUpstream {
	out := make([]config.DNSUpstream, 0, len(list))
	for _, r := range list {
		out = append(out, probeResultToUpstream(r, role, existing))
	}
	return out
}

func probeResultToUpstream(r dnsguard.ProbeResult, role string, existing []config.DNSUpstream) config.DNSUpstream {
	addr := strings.TrimSpace(r.Address)
	for _, u := range existing {
		if strings.TrimSpace(u.Address) == addr && u.Role == role {
			u.Enabled = true
			return u
		}
	}
	for _, p := range dnsPresets() {
		if strings.TrimSpace(p.Address) == addr && p.Role == role {
			return config.DNSUpstream{
				ID: p.ID, Name: p.Name, Address: p.Address, Role: p.Role, Enabled: true,
			}
		}
	}
	id := sanitizeAutoDNSID(r.ID, role)
	name := displayProbeName(r)
	return config.DNSUpstream{
		ID: id, Name: name, Address: addr, Role: role, Enabled: true,
	}
}

func sanitizeAutoDNSID(raw, role string) string {
	var b strings.Builder
	for _, ch := range strings.ToLower(strings.TrimSpace(raw)) {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			b.WriteRune(ch)
			if b.Len() >= 28 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "auto-" + role
	}
	return b.String()
}

func displayProbeName(r dnsguard.ProbeResult) string {
	if s := strings.TrimSpace(r.Name); s != "" {
		return s
	}
	if s := strings.TrimSpace(r.ID); s != "" {
		return s
	}
	return strings.TrimSpace(r.Address)
}

func buildAutoAppliedUpstreams(existing []config.DNSUpstream, domDec, ovsDec roleAutoDecision) []server.DNSUpstreamView {
	var out []server.DNSUpstreamView
	seenID := map[string]bool{}
	seenAddr := map[string]bool{}

	appendUpstream := func(u config.DNSUpstream) {
		if len(out) >= config.MaxDNSUpstreams {
			return
		}
		addr := strings.TrimSpace(u.Address)
		if addr == "" || seenAddr[addr] {
			return
		}
		id := sanitizeAutoDNSID(u.ID, u.Role)
		base := id
		for suffix := 2; seenID[id]; suffix++ {
			cand := fmt.Sprintf("%s-%d", base, suffix)
			if len(cand) > 32 {
				cand = fmt.Sprintf("%s-%d", base[:min(len(base), 28)], suffix)
			}
			id = cand
		}
		seenID[id] = true
		seenAddr[addr] = true
		out = append(out, server.DNSUpstreamView{
			ID:      id,
			Name:    u.Name,
			Address: addr,
			Role:    u.Role,
			Enabled: u.Enabled,
		})
	}

	// 1. Enabled domestic upstreams (proposed or preserved).
	if domDec.shouldSwitch {
		for _, u := range domDec.proposed {
			u.Enabled = true
			appendUpstream(u)
		}
	} else {
		for _, u := range existing {
			if u.Enabled && u.Role == "domestic" {
				appendUpstream(u)
			}
		}
	}

	// 2. Enabled overseas upstreams (proposed or preserved intact).
	if ovsDec.shouldSwitch {
		for _, u := range ovsDec.proposed {
			u.Enabled = true
			appendUpstream(u)
		}
	} else {
		for _, u := range existing {
			if u.Enabled && u.Role == "overseas" {
				appendUpstream(u)
			}
		}
	}

	// 3. Preserve non-conflicting disabled entries up to config.MaxDNSUpstreams (12).
	for _, u := range existing {
		if !u.Enabled {
			appendUpstream(u)
		}
	}
	return out
}

func formatAutoApplySummary(domDec, ovsDec roleAutoDecision) string {
	var parts []string
	formatRole := func(dec roleAutoDecision, label string) {
		if !dec.shouldSwitch || len(dec.proposed) == 0 {
			return
		}
		names := make([]string, 0, len(dec.proposed))
		for _, u := range dec.proposed {
			names = append(names, u.Name)
		}
		joined := strings.Join(names, "、")
		if dec.degraded {
			parts = append(parts, fmt.Sprintf("%s故障，已自动切换至 %s", label, joined))
		} else {
			parts = append(parts, fmt.Sprintf("已自动切换%s至 %s（%d ms → %d ms）", label, joined, dec.curBestRTT, dec.candBestRTT))
		}
	}
	formatRole(domDec, "国内主用")
	formatRole(ovsDec, "扩展加密上游")
	if len(parts) == 0 {
		return "已自动更新 DNS 上游"
	}
	return strings.Join(parts, "；")
}
