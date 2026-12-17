package app

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

// outletCursorSlots covers failover tiers (0..finalTier), 4 per-device region
// slots (finalTier+1..finalTier+4), and custom ruleset region slots
// (finalTier+5..finalTier+5+config.MaxCustomRuleSets-1).
const outletCursorSlots = finalTier + 5 + config.MaxCustomRuleSets

type outletMonitor struct {
	scan                       sync.Mutex
	mu                         sync.Mutex
	status                     server.OutletStatus
	cursor                     [outletCursorSlots]int
	history                    map[string]*history
	init                       sync.Once
	slots                      chan struct{}
	recovery                   returnCheck
	peerCheck                  time.Time
	peerCursor                 int
	cooldown, lastOptimization time.Time
	optimizationTier           int
	recent                     []server.SwitchEvent
	last                       string
	reattach                   string
	candidate                  *config.Config
	generation                 atomic.Uint64
	providerLoadWait           time.Duration // default 5s when 0
	providerPollInterval       time.Duration // default 200ms when 0
}

func dailyEnabled(c config.Config) bool {
	return c.Proxy.Daily && c.Core.Driver == "meow-rs" && c.Core.GeoIPPath == "" && c.Dataplane.DefaultRole != model.RoleGlobal
}

func siteRules(c config.Config) []string {
	if !dailyEnabled(c) || c.Proxy.Sites == (config.SiteRules{}) {
		return nil
	}
	type siteRule struct {
		domain string
		target string
	}
	var sites []siteRule
	for _, domain := range strings.Fields(c.Proxy.Sites.Proxy) {
		sites = append(sites, siteRule{domain: domain, target: "PROXY"})
	}
	for _, domain := range strings.Fields(c.Proxy.Sites.Direct) {
		sites = append(sites, siteRule{domain: domain, target: "DIRECT"})
	}
	for i, domains := range c.Proxy.Sites.Routes {
		for _, domain := range strings.Fields(domains) {
			sites = append(sites, siteRule{domain: domain, target: core.RouteName(i)})
		}
	}
	// A more specific suffix must win regardless of whether its action is
	// DIRECT or PROXY, so order on the domain itself.
	slices.SortStableFunc(sites, func(a, b siteRule) int {
		return len(b.domain) - len(a.domain)
	})
	rules := make([]string, 0, len(sites))
	for _, site := range sites {
		rules = append(rules, "DOMAIN-SUFFIX,"+site.domain+","+site.target)
	}
	return rules
}

func (a *App) outletStatus() server.OutletStatus {
	c := a.store.Get()
	custom := a.customRules(c)
	a.outlet.mu.Lock()
	defer a.outlet.mu.Unlock()
	st := a.outlet.status
	st.Sites = c.Proxy.Sites
	st.Policy = c.Proxy.Policy
	st.Busy = a.health.busy()
	st.Custom = custom
	st.Daily = dailyEnabled(c) && !custom
	st.Automatic = c.Proxy.Automatic && st.Daily
	st.ChinaIPRulesReady = fileReady(a.chinaIPRuntime())
	return st
}

const errProxyOfflineLiveAction = "代理已关闭，开启代理后可选择或测速节点"

func (a *App) proxyOffline(cfg config.Config) bool {
	return cfg.Proxy.Mode == model.ModeBypass || a.drv == nil || !a.drv.Alive()
}

func (a *App) customRules(c config.Config) bool {
	if c.Proxy.Mode == model.ModeExplicit || c.Proxy.Mode == model.ModeBypass {
		return false
	}
	if (a.drv == nil || !a.drv.Alive()) && len(a.sup.ActiveConfig()) == 0 {
		return false
	}
	raw, err := a.buildCoreConfig(c)
	return err != nil || !bytes.Equal(a.sup.ActiveConfig(), raw)
}

func (m *outletMonitor) reset() { m.invalidate(-1) }

func (m *outletMonitor) invalidate(source int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.generation.Add(1)
	m.status = server.OutletStatus{}
	if source < 0 {
		m.history = nil
	} else {
		for name := range m.history {
			if i, _ := core.SplitNode(name); i == source {
				delete(m.history, name)
			}
		}
	}
	m.cursor = [outletCursorSlots]int{}
	m.last = ""
}

// Older snapshots stored an unqualified primary node name.
func savedNode(selected string, all []string) string {
	if selected == "" || slices.Contains(all, selected) {
		return selected
	}
	if qualified := core.Sources[0].Prefix + selected; slices.Contains(all, qualified) {
		return qualified
	}
	return selected
}

// hasRealProxyNodes reports whether PROXY contains any concrete proxy member
// beyond the built-in REJECT/DIRECT actions and internal ZTEPLUS-* groups.
func hasRealProxyNodes(all []string) bool {
	for _, name := range all {
		if name == "" || name == "DIRECT" || name == "REJECT" || strings.HasPrefix(name, "ZTEPLUS-") {
			continue
		}
		return true
	}
	return false
}

// hasConfiguredProxySource reports whether the user has configured at least one
// subscription or proxy feed source (even if currently disabled or errored).
func (a *App) hasConfiguredProxySource(cfg config.Config) bool {
	if strings.TrimSpace(cfg.Core.SubscriptionURL) != "" {
		return true
	}
	for i := range core.Sources {
		f := a.sourceFeed(i)
		f.statusMu.RLock()
		configured := f.url != "" || f.status.Count > 0 || f.status.Error != "" || f.status.Disabled
		f.statusMu.RUnlock()
		if configured {
			return true
		}
	}
	return false
}

const (
	defaultProviderLoadWait     = 5 * time.Second
	defaultProviderPollInterval = 200 * time.Millisecond
)

// hasEnabledProxySource reports whether the user has at least one active
// (non-disabled) subscription or proxy feed that meow-rs is expected to load.
func (a *App) hasEnabledProxySource(cfg config.Config) bool {
	if strings.TrimSpace(cfg.Core.SubscriptionURL) != "" {
		return true
	}
	for i := range core.Sources {
		f := a.sourceFeed(i)
		f.statusMu.RLock()
		active := !f.status.Disabled && (f.url != "" || f.status.Count > 0)
		f.statusMu.RUnlock()
		if active {
			return true
		}
	}
	return false
}

// hasCachedProxyNodes reports whether at least one enabled proxy source already
// has staged local/cached nodes on disk that meow-rs loads asynchronously.
func (a *App) hasCachedProxyNodes(cfg config.Config) bool {
	for i := range core.Sources {
		f := a.sourceFeed(i)
		f.statusMu.RLock()
		cached := !f.status.Disabled && f.status.Count > 0
		f.statusMu.RUnlock()
		if cached {
			return true
		}
	}
	return false
}

// awaitingInitialProxyFeed reports whether proxy sources are enabled and EVERY
// enabled proxy source is an unhydrated online subscription (url != "",
// Count == 0, Error == "") waiting for feedLoop's initial download after Start.
func (a *App) awaitingInitialProxyFeed(cfg config.Config) bool {
	if !a.hasEnabledProxySource(cfg) {
		return false
	}
	found := false
	for i := range core.Sources {
		f := a.sourceFeed(i)
		f.statusMu.RLock()
		disabled, feedURL, count, errMsg := f.status.Disabled, f.url, f.status.Count, f.status.Error
		f.statusMu.RUnlock()
		if disabled || (feedURL == "" && count == 0 && errMsg == "") {
			continue
		}
		if feedURL == "" || count > 0 || errMsg != "" {
			return false
		}
		found = true
	}
	return found
}

// waitForProxyNodes rides out the startup race where meow-rs opens its REST
// controller before async file proxy-providers finish populating PROXY.
func (a *App) waitForProxyNodes(ctx context.Context, s core.Selector) (core.Selector, error) {
	a.outlet.mu.Lock()
	wait := a.outlet.providerLoadWait
	interval := a.outlet.providerPollInterval
	a.outlet.mu.Unlock()
	if wait <= 0 {
		wait = defaultProviderLoadWait
	}
	if interval <= 0 {
		interval = defaultProviderPollInterval
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			return s, ctx.Err()
		case <-deadline.C:
			return s, lastErr
		case <-ticker.C:
			next, err := a.drv.Selector(ctx)
			if err != nil {
				lastErr = err
				continue
			}
			s = next
			lastErr = nil
			if hasRealProxyNodes(s.All) {
				return s, nil
			}
		}
	}
}

// Called after readiness and before transparent capture is reattached.
func (a *App) restoreOutlet(ctx context.Context) {
	a.outlet.reset()
	a.chains.reset()
	cfg := a.store.Get()

	selected := cfg.Proxy.Selected
	if cfg.Proxy.Chains != ([4]config.Chain{}) {
		defer a.refreshConfiguredRoutes(ctx, cfg)
	}
	if hasCustomRuleGroups(cfg) {
		defer a.syncCustomRuleGroups(ctx, cfg)
	}
	a.outlet.mu.Lock()
	if a.outlet.reattach != "" {
		selected = a.outlet.reattach
		if a.outlet.candidate != nil {
			cand := *a.outlet.candidate
			defer a.refreshConfiguredRoutes(ctx, cand)
			if hasCustomRuleGroups(cand) {
				defer a.syncCustomRuleGroups(ctx, cand)
			}
		}
	}
	a.outlet.mu.Unlock()
	auto := cfg.Proxy.Automatic && dailyEnabled(cfg)
	if !auto && selected == "" {
		if cfg.Core.Driver != "meow-rs" {
			return
		}
		selected = "DIRECT"
	}
	s, err := a.drv.Selector(ctx)
	if err == nil && a.hasCachedProxyNodes(cfg) && !hasRealProxyNodes(s.All) {
		s, err = a.waitForProxyNodes(ctx, s)
	}
	if err == nil && !hasRealProxyNodes(s.All) && a.awaitingInitialProxyFeed(cfg) && (auto || selected != "DIRECT") {
		// Online subscription URLs only persist the URL (not cached nodes), so
		// sub.yaml is empty until feedLoop runs right after Start() returns.
		// Fail closed to REJECT without wasting 5s polling or firing a spurious
		// node_missing alert; feedLoop will hydrate and select cleanly (or
		// report a real download error if fetching fails).
		if slices.Contains(s.All, "REJECT") && s.Now != "REJECT" {
			_ = a.drv.Select(ctx, "REJECT")
		}
		return
	}
	selected = savedNode(selected, s.All)
	if cfg.Proxy.Policy.Nodes[selected].Disabled {
		selected = "REJECT"
	}
	if err == nil && auto && (!eligible(selected, cfg.Proxy.Policy) || !slices.Contains(s.All, selected)) {
		// Unconfigured-proxy state: no real nodes exist, no proxy source is
		// configured, and Selected is empty or DIRECT. Stay on DIRECT cleanly
		// instead of tripping fail-closed REJECT or a spurious recovery alert.
		if !hasRealProxyNodes(s.All) && !a.hasConfiguredProxySource(cfg) &&
			(cfg.Proxy.Selected == "" || cfg.Proxy.Selected == "DIRECT") {
			if slices.Contains(s.All, "DIRECT") && s.Now != "DIRECT" {
				_ = a.drv.Select(ctx, "DIRECT")
			}
			return
		}
		if slices.Contains(s.All, "REJECT") && s.Now != "REJECT" {
			_ = a.drv.Select(ctx, "REJECT")
		}
		a.recoverNode(ctx, s.All)
		return
	}
	if err == nil && s.Now == selected {
		return
	}
	if err != nil || !slices.Contains(s.All, selected) || a.drv.Select(ctx, selected) != nil {
		if slices.Contains(s.All, "REJECT") {
			_ = a.drv.Select(ctx, "REJECT")
		}
		a.raiseAlert(model.Alert{Code: "node_missing", Level: "warn", Message: "上次选择的节点无法恢复，请检查订阅和当前出口。"})
	}
}

// Some providers publish quota and expiry messages as selectable proxies.
// Their names change on refresh even when the actual servers stay the same.
func subscriptionNotice(name string) bool {
	name = strings.ToLower(name)
	for _, marker := range server.NoticeMarkers() {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

const recoverNodeTimeout = 6 * time.Second

// Called during attach or provider replacement, before normal monitoring
// resumes. The generation invalidates results from in-flight probes.
func (a *App) recoverNode(ctx context.Context, names []string) {
	probe, cancel := context.WithTimeout(ctx, recoverNodeTimeout)
	defer cancel()
	generation := a.outlet.generation.Load()
	name, delay := a.outlet.pick(probe, a.drv, generation, names, "", false, a.store.Get().Proxy.Policy)
	if name == "" || a.drv.Select(ctx, name) != nil {
		a.raiseAlert(model.Alert{Code: "node_missing", Level: "warn", Message: "自动恢复出口失败，稍后重试。请检查当前节点。"})
		return
	}
	a.outlet.record(generation, name, delay, true)
}

func (a *App) updatePolicy(ctx context.Context, req server.OutletRequest) error {
	if req.Policy == nil {
		return errors.New("请提供选点策略")
	}
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if a.sup.SafeMode() {
		return errors.New("当前处于安全模式，请先退出安全模式")
	}
	cfg := a.store.Get()
	policy := cfg.Proxy.Policy
	policy.Regions, policy.Strict = req.Policy.Regions, req.Policy.Strict
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Proxy.Policy = policy
		return nil
	}); err != nil {
		return err
	}
	a.outlet.invalidate(len(core.Sources))
	if a.proxyOffline(cfg) {
		return nil
	}
	latest := a.store.Get()
	if hasDeviceRoutes(latest) && latest.Proxy.Mode == model.ModeHybrid {
		if _, err := a.syncDeviceRoutes(ctx, latest); err != nil {
			return err
		}
	}
	a.syncCustomRuleGroups(ctx, latest)
	a.refreshRoutes(ctx)
	return nil
}

func (a *App) updateSourcePreference(ctx context.Context, req server.OutletRequest) error {
	if req.Source == nil {
		return errors.New("请提供订阅来源设置")
	}
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cfg := a.store.Get()
	p := cfg.Proxy.Policy
	i := core.SourceIndex(req.Name)
	if i < 0 {
		return errors.New("请选择订阅来源")
	}
	pref := *req.Source
	pref.Label = strings.TrimSpace(pref.Label)
	p.Sources[i] = pref
	if err := p.Validate(); err != nil {
		return err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Proxy.Policy = p
		return nil
	}); err != nil {
		return err
	}
	a.outlet.invalidate(len(core.Sources))
	if a.proxyOffline(cfg) || a.sup.SafeMode() {
		return nil
	}
	latest := a.store.Get()
	if hasDeviceRoutes(latest) && latest.Proxy.Mode == model.ModeHybrid {
		if _, err := a.syncDeviceRoutes(ctx, latest); err != nil {
			return err
		}
	}
	a.syncCustomRuleGroups(ctx, latest)
	a.refreshRoutes(ctx)
	return nil
}

func (a *App) updateDaily(ctx context.Context, req server.OutletRequest) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cfg := a.store.Get()
	if a.sup.SafeMode() {
		return errors.New("当前处于安全模式，请先退出安全模式")
	}
	offline := a.proxyOffline(cfg)
	if !offline && cfg.Proxy.Mode != model.ModeHybrid {
		return errors.New("请先启用混合模式")
	}
	var old []byte
	var err error
	if !offline {
		old, err = a.buildCoreConfig(cfg)
		if err != nil || !bytes.Equal(a.sup.ActiveConfig(), old) {
			return errors.New("当前配置经过自定义，请先核对核心配置")
		}
	} else if a.customRules(cfg) {
		return errors.New("当前配置经过自定义，请先核对核心配置")
	}
	if req.Action == "sites" {
		if !dailyEnabled(cfg) || req.Sites == nil || req.Previous == nil || *req.Previous != cfg.Proxy.Sites {
			return errors.New("分流方案已变化，请重新打开网站规则")
		}
		sites, err := req.Sites.Normalize()
		if err != nil || sites == cfg.Proxy.Sites {
			return err
		}
		for i, v := range sites.Routes {
			if v != "" && cfg.Proxy.Chains[i].Label == "" {
				return errors.New("该代理链已被删除")
			}
		}
		cfg.Proxy.Sites = sites
	} else if req.Action == "chain" {
		if !dailyEnabled(cfg) || req.Slot < 0 || req.Slot >= 4 || req.Chain == nil || req.PreviousChain == nil || cfg.Proxy.Chains[req.Slot] != *req.PreviousChain {
			return errors.New("路线已变化，请重新打开")
		}
		if *req.Chain == (config.Chain{}) {
			if deviceUses(cfg, core.RouteName(req.Slot)) {
				return errors.New("请先在联网设备中解除对该路线的绑定")
			}
			if customRuleUses(cfg, core.RouteName(req.Slot)) {
				return errors.New("请先在分流规则库中解除对该代理链的引用")
			}
			if cfg.Proxy.Sites.Routes[req.Slot] != "" || cfg.Proxy.Selected == core.RouteName(req.Slot) {
				return errors.New("请先解除网站或默认出口对该路线的引用")
			}
		} else if offline {
			return errors.New(errProxyOfflineLiveAction)
		} else if _, err := a.testChain(ctx, *req.Chain, cfg); err != nil {
			return err
		}
		cfg.Proxy.Chains[req.Slot] = *req.Chain
		if err := cfg.Validate(); err != nil {
			return err
		}
	} else if dailyEnabled(cfg) {
		return nil
	}
	cfg.Proxy.Daily = true
	if !dailyEnabled(cfg) {
		return errors.New("当前核心或设备策略不支持网站分流")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	next, err := a.buildCoreConfig(cfg)
	if err != nil {
		return err
	}
	if offline {
		if err = a.store.Update(func(c *config.Config) error {
			c.Proxy.Daily = true
			c.Proxy.Sites = cfg.Proxy.Sites
			c.Proxy.Chains = cfg.Proxy.Chains
			return nil
		}); err != nil {
			return errors.New("规则保存失败，请重试")
		}
		if cfg.Proxy.Mode != model.ModeBypass && len(a.sup.ActiveConfig()) > 0 {
			a.sup.SetActive(next)
		}
		a.chains.reset()
		return nil
	}
	s, err := a.drv.Selector(ctx)
	if err != nil || s.Now == "" || (!cfg.Proxy.Automatic && s.Now != "DIRECT" && s.Now != savedNode(cfg.Proxy.Selected, s.All)) {
		return errors.New("请先在节点列表中确认并保存当前出口")
	}
	// A failover may have selected a different node since the last flash save.
	// Keep the live selection through both candidate startup and rollback.
	a.outlet.mu.Lock()
	a.outlet.reattach = s.Now
	if !bytes.Equal(old, next) {
		a.outlet.candidate = &cfg
	}
	a.outlet.mu.Unlock()
	defer func() {
		a.outlet.mu.Lock()
		a.outlet.reattach = ""
		a.outlet.candidate = nil
		a.outlet.mu.Unlock()
	}()
	if !bytes.Equal(old, next) {
		if err = a.applyCoreConfigLocked(ctx, next); err != nil {
			return errors.New("分流规则应用失败，请检查核心状态")
		}
	}
	if err = a.store.Update(func(c *config.Config) error {
		c.Proxy.Daily = true
		c.Proxy.Sites = cfg.Proxy.Sites
		c.Proxy.Chains = cfg.Proxy.Chains
		return nil
	}); err != nil {
		if !bytes.Equal(old, next) && a.applyCoreConfigLocked(context.Background(), old) != nil {
			return errors.New("规则保存及回退失败，请检查核心状态")
		}
		return errors.New("规则保存失败，已恢复原配置")
	}
	if bytes.Equal(old, next) {
		a.chains.reset()
	}
	a.refreshRoutes(ctx)
	return nil
}

func (a *App) Outlet(ctx context.Context, req server.OutletRequest) (server.OutletStatus, error) {
	var err error
	switch req.Action {
	case "":
	case "diagnose":
		query := strings.TrimSpace(req.Name)
		ip, ipErr := netip.ParseAddr(query)
		if ipErr != nil {
			var ok bool
			query, ok = config.SiteHost(query)
			if !ok {
				return server.OutletStatus{}, errors.New("请输入完整域名或设备 IPv4 地址")
			}
		} else if !ip.Is4() {
			return server.OutletStatus{}, errors.New("请输入设备 IPv4 地址")
		}
		if a.proxyOffline(a.store.Get()) {
			return server.OutletStatus{}, errors.New("代理已关闭，开启代理后可检查实际连接")
		}
		filter, e := a.lookupAd(query)
		if e != nil {
			return server.OutletStatus{}, e
		}
		items, e := a.drv.Connections(ctx, query)
		if e != nil {
			return server.OutletStatus{}, errors.New("无法读取当前连接，请检查代理核心")
		}
		result := server.OutletStatus{Connections: &items, Filter: &filter}
		if req.Resolve && ipErr != nil && filter.Decision != "blocked" && filter.Decision != "blacklisted" {
			result.DNSAnswers, e = a.drv.DNSAnswers(ctx, query)
			if e != nil {
				result.DNSError = e.Error()
			} else if len(result.DNSAnswers) == 0 {
				result.DNSError = "没有返回 IPv4 地址"
			}
		}
		return result, nil
	case "speed", "download":
		if a.proxyOffline(a.store.Get()) {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		return a.speedAction(ctx, req)
	case "cancel":
		return a.speedAction(ctx, req)
	case "source":
		err = a.updateSourcePreference(ctx, req)
	case "policy":
		err = a.updatePolicy(ctx, req)
	case "nodes":
		if req.Source != nil {
			err = a.updateSourcePreference(ctx, req)
		} else if a.proxyOffline(a.store.Get()) {
			err = errors.New(errProxyOfflineLiveAction)
		} else {
			err = a.updatePreferences(ctx, req)
		}
	case "probe", "test":
		if a.proxyOffline(a.store.Get()) {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		return a.probeNode(ctx, req.Name)
	case "test-chain":
		if a.proxyOffline(a.store.Get()) {
			return server.OutletStatus{}, errors.New(errProxyOfflineLiveAction)
		}
		if req.Chain == nil {
			return server.OutletStatus{}, errors.New("请填写路线")
		}
		a.modeMu.Lock()
		delay, e := a.testChain(ctx, *req.Chain, a.store.Get())
		a.modeMu.Unlock()
		return server.OutletStatus{Delay: delay}, e
	case "daily", "sites", "chain":
		err = a.updateDaily(ctx, req)
	case "select", "auto":
		err = a.changeOutlet(ctx, req, false)
	default:
		err = errors.New("未知节点操作")
	}
	st := a.outletStatus()
	cfg := a.store.Get()
	offline := a.proxyOffline(cfg)
	if err == nil {
		st.Chains = cfg.Proxy.Chains
	}
	if offline {
		st.Delay = 0
		st.Nodes = nil
		st.Routes = [4]server.RouteState{}
		st.DeviceRoutes = nil
		if err == nil && req.Action == "" && hasDeviceRoutes(cfg) && !st.Custom {
			st.DeviceRoutes = make(map[string]string)
			for _, dev := range cfg.Devices {
				if dev.Route != "" {
					st.DeviceRoutes[dev.Route] = ""
				}
			}
		}
		st.ChinaIPRulesLoaded = nil
		return st, err
	}
	if err == nil && req.Action == "" {
		if s, e := a.drv.Selector(ctx); e == nil {
			if cfg.Proxy.Mode == model.ModeHybrid && hasDeviceRoutes(cfg) && !st.Custom {
				st.DeviceRoutes = make(map[string]string)
				for _, dev := range cfg.Devices {
					if _, seen := st.DeviceRoutes[dev.Route]; dev.Route == "" || seen {
						continue
					}
					st.DeviceRoutes[dev.Route] = ""
					if g, e := a.drv.Group(ctx, core.DeviceGroup(dev.RouteSlot)); e == nil {
						st.DeviceRoutes[dev.Route] = g.Now
					}
				}
			}
			st.Routes = a.chains.snapshot()
			st.Nodes = a.outlet.describeNodes(s.All, st.Policy)
			a.outlet.mu.Lock()
			st.Recent = slices.Clone(a.outlet.recent)
			a.outlet.mu.Unlock()
		}
	}
	if err == nil && req.Action == "" && st.Daily && st.Sites.Routing == model.RoutingSmart {
		if n, e := a.drv.ChinaIPRuleCount(ctx); e == nil {
			st.ChinaIPRulesLoaded = &n
		}
	}
	return st, err
}

type outletDriver interface {
	Alive() bool
	Selector(context.Context) (core.Selector, error)
	Select(context.Context, string) error
	NodeDelay(context.Context, string, bool) int
}

func (m *outletMonitor) record(generation uint64, name string, delay int, switched bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if generation != m.generation.Load() {
		return 0
	}
	st := &m.status
	if name != m.last || delay > 0 {
		st.Failures = 0
	}
	m.last = name
	if delay == 0 {
		st.Failures++
	}
	if switched {
		st.Switches++
	}
	st.Checked = time.Now().Unix()
	st.Delay = delay
	return st.Failures
}

func (a *App) changeOutlet(ctx context.Context, req server.OutletRequest, background bool) error {
	return a.selectOutlet(ctx, a.drv, req, background)
}

func (a *App) selectOutlet(ctx context.Context, d outletDriver, req server.OutletRequest, background bool) error {
	m := &a.outlet
	// Only scans share rotation and recovery state. Manual selection can
	// commit under modeMu immediately and invalidate any in-flight scan.
	if req.Action == "auto" {
		if !m.scan.TryLock() {
			return errors.New("正在检查节点，请稍后重试")
		}
		defer m.scan.Unlock()
	}
	generation := m.generation.Load()
	cfg := a.store.Get()
	if background && !cfg.Proxy.Automatic {
		if d == a.drv && cfg.Proxy.Mode != model.ModeBypass && cfg.Core.Driver == "meow-rs" && d.Alive() && !a.sup.SafeMode() && !a.health.busy() {
			if s, err := d.Selector(ctx); err == nil && eligible(s.Now, config.OutletPolicy{}) {
				a.observeTraffic(ctx, generation, s.Now)
			}
		}
		return nil
	}
	if a.sup.SafeMode() {
		return errors.New("当前处于安全模式，请先退出安全模式")
	}
	if cfg.Proxy.Mode == model.ModeBypass || d == nil || !d.Alive() {
		if background || req.Action != "auto" {
			return errors.New(errProxyOfflineLiveAction)
		}
		a.modeMu.Lock()
		defer a.modeMu.Unlock()
		if a.sup.SafeMode() {
			return errors.New("当前处于安全模式，请先退出安全模式")
		}
		cfg = a.store.Get()
		if !dailyEnabled(cfg) || a.customRules(cfg) {
			return errors.New("请先启用网站分流")
		}
		policy := cfg.Proxy.Policy
		if req.Policy != nil {
			policy.Regions, policy.Strict = req.Policy.Regions, req.Policy.Strict
			if err := policy.Validate(); err != nil {
				return err
			}
		}
		if !cfg.Proxy.Automatic || !reflect.DeepEqual(cfg.Proxy.Policy, policy) {
			if err := a.store.Update(func(c *config.Config) error {
				c.Proxy.Automatic = true
				c.Proxy.Policy = policy
				return nil
			}); err != nil {
				return errors.New("节点选择未保存，请重试")
			}
		}
		return nil
	}
	s, err := d.Selector(ctx)
	if err != nil {
		return errors.New("无法读取节点组")
	}
	auto := req.Action == "auto"
	policy := cfg.Proxy.Policy
	if auto && req.Policy != nil {
		policy.Regions, policy.Strict = req.Policy.Regions, req.Policy.Strict
		if err := policy.Validate(); err != nil {
			return err
		}
	}
	name, delay := req.Name, 0
	reason := "手动选择"
	if policy.Nodes[name].Disabled {
		return errors.New("请先启用这个节点")
	}
	if auto {
		name = ""
		reason = "自动选点"
		failuresPending := &pendingFailures{}
		ctx = context.WithValue(ctx, failureKey{}, failuresPending)
		if !dailyEnabled(cfg) || a.customRules(cfg) {
			return errors.New("请先启用网站分流")
		}
		if !background && !slices.ContainsFunc(s.All, func(n string) bool { return eligible(n, policy) }) {
			return errors.New("当前范围内没有候选节点，请检查订阅和地区")
		}
		exclude := "DIRECT"
		alternate := a.outletStatus().Failures%2 == 1
		if background && eligible(s.Now, policy) {
			delay = m.probe(ctx, d, generation, s.Now, alternate)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if delay < 0 {
				return errProbeUnavailable
			}
			failures := m.record(generation, s.Now, delay, false)
			if generation != m.generation.Load() {
				return nil
			}
			if delay > 0 {
				defer m.finishChecks(generation, failuresPending, true)
				if a.health.busy() {
					return nil
				}
				if d == a.drv {
					a.observeTraffic(ctx, generation, s.Now)
				}
				now := time.Now()
				name, delay = m.improve(ctx, d, generation, s, policy, now)
				reason = "持续高延迟"
				if name == "" && m.lastOptimization != now && !now.Before(m.cooldown) {
					name, delay = m.preferred(ctx, d, generation, s, policy, now)
					reason = "优先地区恢复"
				}
				if name == "" {
					if m.recovery.checked != now && m.lastOptimization != now {
						m.checkPeers(ctx, d, generation, s, policy, now)
					}
					return nil
				}
			} else if failures < 2 {
				return nil
			}
			exclude = s.Now
		}
		if name == "" {
			name, delay = m.pick(ctx, d, generation, s.All, exclude, alternate, policy)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if delay >= 0 {
				m.finishChecks(generation, failuresPending, delay > 0)
			}
			if background {
				reason = "出口故障或超出选点范围"
			}
		}
		if name == "" {
			if delay < 0 {
				return errProbeUnavailable
			}
			// If both targets are unavailable, a live proxy can still carry
			// traffic. Only block an implicit direct or out-of-policy selection.
			if !background || eligible(s.Now, policy) || !slices.Contains(s.All, "REJECT") {
				return errors.New("本轮检测未找到可用节点，已保留当前出口")
			}
			name = "REJECT"
		}
	}
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	current, err := d.Selector(ctx)
	if err != nil || generation != m.generation.Load() || current.Now != s.Now || !slices.Contains(current.All, name) || !reflect.DeepEqual(a.store.Get().Proxy, cfg.Proxy) || a.sup.SafeMode() {
		return errors.New("出口或配置已变化，请刷新后再试")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Complete selection and rollback even if the browser closes mid-request.
	op, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	changed := current.Now != name
	if changed {
		err = d.Select(op, name)
	}
	// Persist explicit user choices only. Failover must not write to JFFS2.
	if err == nil && !background && (cfg.Proxy.Selected != name || cfg.Proxy.Automatic != auto || !reflect.DeepEqual(cfg.Proxy.Policy, policy)) {
		err = a.store.Update(func(c *config.Config) error {
			c.Proxy.Selected = name
			c.Proxy.Automatic = auto
			c.Proxy.Policy = policy
			return nil
		})
	}
	if err != nil {
		if changed && d.Select(op, current.Now) != nil {
			return errors.New("切换与回退失败，请核对当前出口")
		}
		return errors.New("节点选择未保存，请重试")
	}
	if changed {
		m.mu.Lock()
		m.recent = append([]server.SwitchEvent{{Time: time.Now().Unix(), Reason: reason, From: current.Now, To: name}}, m.recent[:min(19, len(m.recent))]...)
		m.mu.Unlock()
	}
	if auto {
		if changed || !background {
			if reason == "持续高延迟" {
				m.cooldown = time.Now().Add(15 * time.Minute)
			} else {
				m.cooldown = time.Time{}
			}
			m.optimizationTier = 0
			m.lastOptimization = time.Time{}
			m.recovery = returnCheck{generation: generation, current: name, since: time.Now()}
		}
		m.record(generation, name, delay, background && changed)
	} else {
		m.invalidate(len(core.Sources))
	}
	if !auto && strings.HasPrefix(name, "ZTEPLUS-R") {
		a.refreshRoutes(op)
	}
	return nil
}

func (a *App) outletLoop(ctx context.Context) {
	a.runOutletLoop(ctx, a.drv)
}

func (a *App) runOutletLoop(ctx context.Context, d outletDriver) {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = a.selectOutlet(ctx, d, server.OutletRequest{Action: "auto"}, true)
			if a.outletStatus().Failures == 1 {
				timer.Reset(15 * time.Second)
			} else {
				timer.Reset(time.Minute)
			}
		}
	}
}
