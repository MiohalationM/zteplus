package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

// Producers never wait for the plugin manager, storage or delivery.
type automationState struct {
	queueMu  sync.Mutex
	pending  map[string]bool
	started  bool
	skipped  int
	lastSkip string
	mu       sync.Mutex
	live     []config.Rule
	sample   *server.HealthSample
	runs     []server.RuleRun
	last     map[config.Rule]time.Time
}

// Do not look up the on-disk maintenance marker from event producers.
func (a *App) automationPause() string {
	switch {
	case a.UpdatePending():
		return "update"
	case a.safeMode.Load():
		return "safe_mode"
	case a.pluginHost.closing.Load(), a.pluginHost.disabled.Load(), a.pluginHost.restarting.Load():
		return "maintenance"
	}
	return ""
}

func (a *App) queueTrigger(key string) {
	b := &a.automation
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	if reason := a.automationPause(); reason != "" {
		b.skipped++
		b.lastSkip = reason
		return
	}
	if b.pending == nil {
		b.pending = map[string]bool{}
	}
	b.pending[key] = true
}
func (b *automationState) drain(reason string) map[string]bool {
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	p := b.pending
	if reason != "" && len(p) > 0 {
		b.skipped += len(p)
		b.lastSkip = reason
	}
	b.pending = nil
	return p
}

func (a *App) healthSample() server.HealthSample {
	c := a.store.Get()
	page, _ := a.TimelinePage(1, "")
	checked, conditions := a.health.snapshot()
	ads := a.adblockStatus(c)
	s := server.HealthSample{Epoch: page.Epoch, Sequence: page.NewestSeq, Time: a.now().Unix(), Uptime: int64(time.Since(a.started).Seconds()), Safe: a.safeMode.Load(), Pending: a.UpdatePending(), Conditions: conditions, Checked: checked, Floor: max(c.Plugins.FlashFloorBytes, 2621440), DNS: a.dns.Running(), Errors: ads.ErrorsToday, Domains: ads.BlocklistDomains, PasswordSet: c.Auth.PasswordHash != "", AIWrite: c.AI.Enabled && c.AI.AllowWriteEnabled()}
	s.PluginBootFailed = a.pluginHost.bootFailed.Load()
	s.AutomationPause = a.automationPause()
	a.automation.queueMu.Lock()
	s.Skipped, s.LastSkip = a.automation.skipped, a.automation.lastSkip
	a.automation.queueMu.Unlock()
	s.Queries, s.QueryFailures, s.QueryRetries = a.dns.RecentOutcomes()
	s.DNSState = dnsState(a.localDNSNeeded(c), s.Safe, s.DNS, s.Queries, s.QueryFailures)
	s.AccessV4, s.AccessV6 = a.accessStatus()
	if a.compactTier() {
		_, s.TaskDelay = a.checkCompactHeavy()
	}
	for _, kind := range feedKinds {
		f := a.feedByKind(kind)
		f.statusMu.RLock()
		t, err := time.Parse(time.RFC3339, f.status.Updated)
		f.statusMu.RUnlock()
		if err == nil && t.Unix() > s.LastFeedUpdate {
			s.LastFeedUpdate = t.Unix()
		}
	}
	if window := a.Live(1); len(window) > 0 {
		s.CPU = &window[0].CPUPercent
		s.Memory = window[0].MemAvailable
	}
	if free, err := a.flashFree(c.Plugins.Dir); err == nil {
		s.Flash = &free
	}
	if list, err := a.ListSnapshots(); err == nil {
		s.Snapshots = &list.Count
		s.Baseline = list.HasBaseline
	}
	prev := a.updateBackupPath()
	if a.isDirectELFMode() {
		prev = a.directELFBackupPath()
	}
	_, s.RollbackFile = regularFile(prev)
	inv := a.RPKGList()
	s.Installed = len(inv.Items)
	if inv.Available {
		issues := inv.Quarantined
		for _, p := range inv.Items {
			if p.Manifest.Network != nil && (p.Manifest.Network.DNSPort > 0 || p.Manifest.Network.RedirectTCPPort > 0 || p.Manifest.Network.RedirectUDPPort > 0 || p.Manifest.Privileged) {
				s.HostNetwork++
			}
			if p.Running {
				s.Running++
			}
			if p.State == "backoff" || p.State == "failed" {
				issues++
			}
		}
		s.Issues = &issues
	}
	return s
}

func (a *App) targets() []rpkghost.EventTarget {
	if m := a.pluginHost.signed.Load(); m != nil && !a.pluginHost.closing.Load() {
		return m.EventTargets()
	}
	return nil
}
func hasTarget(targets []rpkghost.EventTarget, key string) bool {
	return slices.ContainsFunc(targets, func(t rpkghost.EventTarget) bool { return t.Target == key })
}
func (a *App) rulesLocked(targets []rpkghost.EventTarget) ([]config.Rule, string) {
	rules := a.store.Get().Automation
	for _, r := range a.automation.live {
		if hasTarget(targets, r.Target) {
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		rules = []config.Rule{}
	}
	data, _ := json.Marshal(rules)
	return rules, rpkg.Digest(data)
}
func (a *App) Automation() server.AutomationView {
	b := &a.automation
	b.mu.Lock()
	defer b.mu.Unlock()
	targets := a.targets()
	rules, revision := a.rulesLocked(targets)
	return server.AutomationView{Rules: rules, Revision: revision, Targets: targets, Current: a.healthSample(), Previous: b.sample, History: slices.Clone(b.runs)}
}

var errRule = errors.New("automation unavailable")

func (a *App) SaveAutomation(revision string, rules []config.Rule) error {
	if config.ValidateRules(rules, true) != nil {
		return errRule
	}
	b := &a.automation
	b.mu.Lock()
	defer b.mu.Unlock()
	targets := a.targets()
	_, cur := a.rulesLocked(targets)
	if revision != cur || a.UpdatePending() {
		return errRule
	}
	var durable, live []config.Rule
	for _, r := range rules {
		if r.Target == "" {
			durable = append(durable, r)
			continue
		}
		if !hasTarget(targets, r.Target) {
			return errRule
		}
		live = append(live, r)
	}
	if !slices.Equal(durable, a.store.Get().Automation) {
		h := &a.pluginHost
		h.mu.Lock()
		defer h.mu.Unlock()
		if err := a.store.Update(func(c *config.Config) error {
			c.Automation = durable
			data, err := util.EncodeJSON(*c)
			free, e := a.flashFree(c.Plugins.Dir)
			if err != nil || e != nil || free < int64(len(data))+65536+max(c.Plugins.FlashFloorBytes, 2621440) {
				return errRule
			}
			return nil
		}); err != nil {
			return errRule
		}
	}
	b.live = live
	// A newly authorized subscription cannot observe events queued before consent.
	b.drain("edit")
	for r := range b.last {
		if !slices.Contains(rules, r) {
			delete(b.last, r)
		}
	}
	a.recordEvent("automation.save", "success")
	return nil
}

func (b *automationState) due(r config.Rule, p map[string]bool, now time.Time) bool {
	last := b.last[r]
	if r.Trigger == "daily" {
		if now.Before(clock.BuildEpoch()) || now.UTC().Format("15:04") != r.At || !last.IsZero() && !now.UTC().Truncate(24*time.Hour).After(last.UTC().Truncate(24*time.Hour)) {
			return false
		}
	} else if !p[r.Trigger] || !last.IsZero() && now.Sub(last) < time.Minute {
		return false
	}
	if b.last == nil {
		b.last = map[config.Rule]time.Time{}
	}
	b.last[r] = now
	return true
}

var automationLabels = map[string]string{
	"startup": "主程序启动", "daily": "定时提醒", "dns_down": "本机 DNS 监听异常", "dns_recovered": "本机 DNS 监听恢复", "dns_switch": "已切换 DNS 上游", "plugin_exit": "插件异常退出", "cpu_high": "CPU 持续高负载", "memory_low": "可用内存过低", "plugin_low_space": "扩展区空间不足", "snapshot_restore": "配置快照已恢复",
}

func (a *App) automationLoop(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.runRules(a.now())
		}
	}
}
func (a *App) runRules(now time.Time) {
	b := &a.automation
	b.mu.Lock()
	defer b.mu.Unlock()
	a.pluginsDisabled()
	if reason := a.automationPause(); reason != "" {
		b.drain(reason)
		// Consume an elapsed daily minute once even when maintenance ends
		// before the minute does. Do not replay a missed delivery.
		for _, r := range append(a.store.AutomationRules(), b.live...) {
			if r.Trigger == "daily" && b.due(r, nil, now) {
				a.rememberRule(r, now, "skipped", reason)
			}
		}
		return
	}
	pending := b.drain("")
	if !b.started {
		b.started = true
		if pending == nil {
			pending = map[string]bool{}
		}
		pending["startup"] = true
	}
	if len(b.live) > 0 {
		targets := a.targets()
		b.live = slices.DeleteFunc(b.live, func(r config.Rule) bool {
			if hasTarget(targets, r.Target) {
				return false
			}
			if b.due(r, pending, now) {
				a.rememberRule(r, now, "skipped", "expired")
			}
			delete(b.last, r)
			return true
		})
	}
	rules := append(a.store.AutomationRules(), b.live...)
	for _, r := range rules {
		if !b.due(r, pending, now) {
			continue
		}
		if reason := a.automationPause(); reason != "" {
			a.rememberRule(r, now, "skipped", reason)
			continue
		}
		outcome := "success"
		switch r.Action {
		case "alert":
			a.raiseAlert(model.Alert{Code: "automation_" + r.Trigger, Level: "info", Message: "自动化事件 · " + automationLabels[r.Trigger]})
		case "sample":
			s := a.healthSample()
			b.sample = &s
		case "deliver":
			m := a.pluginHost.signed.Load()
			if m == nil || m.Deliver(r.Target, r.Trigger) != nil {
				outcome = "failed"
			}
		default:
			continue
		}
		a.rememberRule(r, now, outcome, "")
	}
}

// Called with automation.mu held.
func (a *App) rememberRule(r config.Rule, now time.Time, outcome, reason string) {
	b := &a.automation
	if outcome == "skipped" {
		b.queueMu.Lock()
		b.skipped++
		b.lastSkip = reason
		b.queueMu.Unlock()
	}
	a.recordEvent("automation."+r.Action, outcome)
	b.runs = append([]server.RuleRun{{Trigger: r.Trigger, Action: r.Action, Time: now.Unix(), Result: outcome}}, b.runs...)
	if len(b.runs) > 32 {
		b.runs = b.runs[:32]
	}
}
