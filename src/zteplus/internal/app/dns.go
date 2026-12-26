package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// stockDNS adapts the legacy loopback default to the router's LAN listener.
func stockDNS(up, bind string) string {
	if ip := net.ParseIP(bind); up == "127.0.0.1:53" && ip.To4() != nil && ip.IsPrivate() {
		return net.JoinHostPort(bind, "53")
	}
	return up
}

// DNSPreset is one built-in recommended upstream shipped by the backend so the
// panel never has to hard-code addresses.
type DNSPreset struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Role     string   `json:"role"`
	Note     string   `json:"note,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Group    string   `json:"group,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// dnsPresets is the curated 25-upstream catalog across
// domestic encrypted (DoH/DoT) and domestic high-speed UDP.
func dnsPresets() []DNSPreset {
	return []DNSPreset{
		// Domestic encrypted (12): China 3-carrier DoH & DoT
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", Provider: "阿里 DNS", Tags: []string{"三网", "推荐"}, Note: "三网通用低延迟主力"},
		{ID: "alidns-doh-bak", Name: "阿里 DNS 备 (DoH)", Address: "https://223.6.6.6/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", Provider: "阿里 DNS", Tags: []string{"三网"}, Note: "阿里双活备用 IP"},
		{ID: "alidns-dot", Name: "阿里 DNS (DoT)", Address: "tls://223.5.5.5:853", Role: "domestic", Protocol: "dot", Group: "domestic_encrypted", Provider: "阿里 DNS", Tags: []string{"三网"}, Note: "DoT 加密，省 HTTP 开销"},
		{ID: "alidns-dot-bak", Name: "阿里 DNS 备 (DoT)", Address: "tls://223.6.6.6:853", Role: "domestic", Protocol: "dot", Group: "domestic_encrypted", Provider: "阿里 DNS", Tags: []string{"三网"}, Note: "阿里 DoT 双活备用"},
		{ID: "dnspod-doh", Name: "腾讯 DNSPod (DoH)", Address: "https://1.12.12.12/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", Provider: "腾讯 DNSPod", Tags: []string{"移动", "联通", "推荐"}, Note: "移动/联通优化主力"},
		{ID: "dnspod-doh-bak", Name: "腾讯 DNSPod 备 (DoH)", Address: "https://120.53.53.53/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", Provider: "腾讯 DNSPod", Tags: []string{"电信"}, Note: "电信/南方地区低延迟"},
		{ID: "dnspod-dot", Name: "腾讯 DNSPod (DoT)", Address: "tls://1.12.12.12:853", Role: "domestic", Protocol: "dot", Group: "domestic_encrypted", Provider: "腾讯 DNSPod", Tags: []string{"移动", "联通"}, Note: "腾讯 DoT 加密主力"},
		{ID: "dnspod-dot-bak", Name: "腾讯 DNSPod 备 (DoT)", Address: "tls://120.53.53.53:853", Role: "domestic", Protocol: "dot", Group: "domestic_encrypted", Provider: "腾讯 DNSPod", Tags: []string{"电信"}, Note: "腾讯 DoT 电信备用"},
		{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", Provider: "360 DNS", Tags: []string{"三网", "防钓鱼"}, Note: "北方多线独立备选"},
		{ID: "360-dot", Name: "360 安全 DNS (DoT)", Address: "tls://dot.360.cn:853", Role: "domestic", Protocol: "dot", Group: "domestic_encrypted", Provider: "360 DNS", Tags: []string{"三网", "防钓鱼"}, Note: "360 DoT 独立备选"},
		{ID: "onedns-doh", Name: "OneDNS 纯净 (DoH)", Address: "https://doh-pure.onedns.net/dns-query", Role: "domestic", Protocol: "doh", Group: "domestic_encrypted", Provider: "OneDNS", Tags: []string{"三网", "纯净"}, Note: "国内独立纯净 DoH"},
		{ID: "onedns-dot", Name: "OneDNS (DoT)", Address: "tls://dot.onedns.net:853", Role: "domestic", Protocol: "dot", Group: "domestic_encrypted", Provider: "OneDNS", Tags: []string{"三网", "防钓鱼"}, Note: "国内独立 DoT 备选"},

		// Domestic UDP (13): China 3-carrier high-speed public UDP (:53)
		{ID: "114dns-udp", Name: "114DNS 主 (UDP)", Address: "114.114.114.114:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "114DNS", Tags: []string{"三网", "经典"}, Note: "国内覆盖最广的经典公共 DNS"},
		{ID: "114dns-udp-bak", Name: "114DNS 备 (UDP)", Address: "114.114.115.115:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "114DNS", Tags: []string{"三网"}, Note: "114DNS 备用节点"},
		{ID: "114dns-sec-udp", Name: "114 安全拦截 (UDP)", Address: "114.114.114.119:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "114DNS", Tags: []string{"三网", "防钓鱼"}, Note: "拦截钓鱼病毒与木马站点"},
		{ID: "volc-udp", Name: "火山引擎 DNS 主 (UDP)", Address: "180.184.1.1:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "火山引擎", Tags: []string{"三网", "ECS", "推荐"}, Note: "字节跳动 TrafficRoute，支持 ECS"},
		{ID: "volc-udp-bak", Name: "火山引擎 DNS 备 (UDP)", Address: "180.184.2.2:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "火山引擎", Tags: []string{"三网", "ECS"}, Note: "火山引擎多线备用节点"},
		{ID: "baidu-udp", Name: "百度公共 DNS (UDP)", Address: "180.76.76.76:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "百度 DNS", Tags: []string{"三网"}, Note: "百度 Anycast 高速解析"},
		{ID: "alidns-udp", Name: "阿里 DNS 主 (UDP)", Address: "223.5.5.5:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "阿里 DNS", Tags: []string{"三网"}, Note: "阿里超低延迟 UDP 主节点"},
		{ID: "alidns-udp-bak", Name: "阿里 DNS 备 (UDP)", Address: "223.6.6.6:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "阿里 DNS", Tags: []string{"三网"}, Note: "阿里 UDP 双活备用"},
		{ID: "dnspod-udp", Name: "腾讯 DNSPod (UDP)", Address: "119.29.29.29:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "腾讯 DNSPod", Tags: []string{"三网", "ECS"}, Note: "腾讯 Anycast 高速 UDP"},
		{ID: "360-ct-udp", Name: "360 电信/移动 (UDP)", Address: "101.226.4.6:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "360 DNS", Tags: []string{"电信", "移动"}, Note: "电信/移动线路优化"},
		{ID: "360-cu-udp", Name: "360 联通 (UDP)", Address: "123.125.81.6:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "360 DNS", Tags: []string{"联通"}, Note: "北方联通线路优化"},
		{ID: "onedns-pure-udp", Name: "OneDNS 纯净 (UDP)", Address: "117.50.10.10:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "OneDNS", Tags: []string{"三网", "纯净"}, Note: "南北多线纯净无广告劫持"},
		{ID: "onedns-sec-udp", Name: "OneDNS 拦截 (UDP)", Address: "117.50.11.11:53", Role: "domestic", Protocol: "udp", Group: "domestic_udp", Provider: "OneDNS", Tags: []string{"三网", "防钓鱼"}, Note: "拦截恶意与钓鱼域名"},
	}
}

// effectiveStock is the resolver actually used for stock fallback.
func (a *App) effectiveStock(cfg config.Config) string {
	return stockDNS(firstNonEmpty(cfg.Adblock.Upstream, "127.0.0.1:53"), cfg.Dataplane.EffectiveBindAddress())
}

// resolverConfig converts the persisted DNS block into the :1054 real-IP
// engine contract via the shared builder, using the effective stock resolver.
func (a *App) resolverConfig(cfg config.Config) dnsguard.ResolverConfig {
	rc := buildResolverConfig(cfg, a.effectiveStock(cfg))
	rc.CacheSize = a.clampDNSCacheSize(rc.CacheSize)
	rc.CacheMaxBytes = a.hwLimits.DNSCacheMaxBytes
	if w2 := a.wan2ResolverConfig(cfg, a.dualWANDNSRoute()); w2 != nil {
		rc.CacheSize -= w2.CacheSize
		rc.CacheMaxBytes -= w2.CacheMaxBytes
	}
	return rc
}

func (a *App) dualWANDNSRoute() stewards.DualWANDNSRoute {
	if a.dualWANDNS == nil {
		return stewards.DualWANDNSRoute{}
	}
	var extra []string
	if a.mon != nil {
		if dw := a.mon.WAN().DualWAN; dw != nil {
			extra = dw.BoundIPs
		}
	}
	return a.dualWANDNS.Snapshot(extra)
}

func (a *App) wan2ResolverConfig(cfg config.Config, route stewards.DualWANDNSRoute) *dnsguard.ResolverConfig {
	if !route.Active || route.WAN2Mark == 0 || cfg.DNS.EffectiveDualWANMode() == "stock" {
		return nil
	}
	d := cfg.DNS
	selected := d.EnabledUpstreams()
	if len(selected) == 0 {
		return nil
	}
	if d.EffectiveDualWANMode() == "custom" {
		selected = d.EnabledWAN2Upstreams()
	}
	rc := dnsguard.ResolverConfig{
		Strategy:      d.Strategy,
		StockFallback: d.StockFallback,
		CacheEnabled:  d.CacheEnabled,
		CacheSize:     a.clampDNSCacheSize(d.CacheSize) / 2,
		CacheMaxBytes: a.hwLimits.DNSCacheMaxBytes / 2,
		MinTTL:        d.MinTTL,
		MaxTTL:        d.MaxTTL,
		OutboundMark:  route.WAN2Mark,
	}
	for _, u := range selected {
		if u.Role != "domestic" || strings.TrimSpace(u.Address) == "stock" {
			continue
		}
		rc.Upstreams = append(rc.Upstreams, dnsguard.ResolverUpstream{
			ID: u.ID, Name: u.Name, Address: u.Address, Role: u.Role,
		})
	}
	if d.StockFallback {
		if len(route.WAN2StockDNS) > 0 {
			rc.StockAddress = route.WAN2StockDNS[0]
		} else {
			rc.StockAddress = a.effectiveStock(cfg)
		}
	}
	if len(rc.Upstreams) == 0 && rc.StockAddress == "" {
		return nil
	}
	return &rc
}

func (a *App) syncDualWANDNSResolver(cfg config.Config, route stewards.DualWANDNSRoute, forcePrimary bool) error {
	w2 := a.wan2ResolverConfig(cfg, route)
	resize := (w2 != nil) != a.dns.WAN2ResolverEnabled()
	// Release WAN2's budget before expanding the primary cache.
	if w2 == nil && resize {
		if err := a.dns.ApplyWAN2ResolverConfig(nil, nil); err != nil {
			return err
		}
	}
	if forcePrimary || resize {
		rc := a.resolverConfig(cfg)
		if len(rc.Upstreams) == 0 && rc.StockAddress == "" {
			return errors.New("请至少启用一个 DNS 上游，或开启原厂 DNS 备用")
		}
		if err := a.dns.ApplyResolverConfig(rc); err != nil {
			return err
		}
	}
	if w2 != nil {
		return a.dns.ApplyWAN2ResolverConfig(w2, route.WAN2Clients)
	}
	return nil
}

func (a *App) refreshDualWANDNSLocked(ctx context.Context, cfg config.Config) error {
	route := a.dualWANDNSRoute()
	a.dualWANRouteMu.Lock()
	defer a.dualWANRouteMu.Unlock()
	prev := a.dualWANRoute
	if prev.Equal(route) {
		return nil
	}
	// If only bound clients changed, update in place without dropping cache.
	prev.WAN2Clients = route.WAN2Clients
	if prev.Equal(route) {
		a.dns.UpdateWAN2Clients(route.WAN2Clients)
	} else {
		if err := a.syncDualWANDNSResolver(cfg, route, false); err != nil {
			return fmt.Errorf("apply resolver: %w", err)
		}
		if a.localDNSNeeded(cfg) && a.dns.Running() {
			p := a.buildDevicePolicy(cfg, true)
			if err := a.dp.Apply(ctx, model.ModeBypass, p); err != nil {
				return fmt.Errorf("apply policy: %w", err)
			}
		}
	}
	a.dualWANRoute = route
	return nil
}

// applyDNS pushes the persisted DNS block into the running :1054 resolver.
func (a *App) applyDNS(cfg config.Config) error {
	route := a.dualWANDNSRoute()
	if err := a.syncDualWANDNSResolver(cfg, route, true); err != nil {
		return err
	}
	a.dualWANRouteMu.Lock()
	a.dualWANRoute = route
	a.dualWANRouteMu.Unlock()
	a.applyDNSHosts(cfg)
	return nil
}

// applyDNSHosts publishes the enabled LAN custom domains to the resolver.
func (a *App) applyDNSHosts(cfg config.Config) {
	entries := make([]dnsguard.HostEntry, 0, len(cfg.DNS.Hosts))
	for _, h := range cfg.DNS.Hosts {
		if !h.Enabled {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(h.IP))
		if err != nil {
			continue
		}
		domain, err := config.NormalizeHostDomain(h.Domain)
		if err != nil {
			continue
		}
		entries = append(entries, dnsguard.HostEntry{Domain: domain, IP: addr})
	}
	a.dns.SetHosts(entries)
}

// DNS implements server.Backend.
func (a *App) DNS() server.DNSStatus {
	cfg := a.store.Get()
	autoState, autoNext, autoRunning := a.dnsAutoProbeStatusSnapshot()
	view := server.DNSStatus{
		Config: server.DNSView{
			Strategy:       cfg.DNS.Strategy,
			Upstreams:      dnsUpstreamViews(cfg.DNS.Upstreams),
			Hosts:          dnsHostViews(cfg.DNS.Hosts),
			StockFallback:  cfg.DNS.StockFallback,
			CacheEnabled:   cfg.DNS.CacheEnabled,
			CacheSize:      a.clampDNSCacheSize(cfg.DNS.CacheSize),
			MinTTL:         cfg.DNS.MinTTL,
			MaxTTL:         cfg.DNS.MaxTTL,
			AntiPollution:  cfg.DNS.AntiPollution,
			AntiDOT:        cfg.Dataplane.AntiDOT,
			QuicReject:     cfg.Dataplane.QuicReject,
			AutoProbeHours: cfg.DNS.AutoProbeHours,
			AutoApply:      cfg.DNS.AutoApply,
			DualWANMode:    cfg.DNS.EffectiveDualWANMode(),
			WAN2Upstreams:  dnsUpstreamViews(cfg.DNS.WAN2Upstreams),
		},
		Presets:              dnsPresetViews(),
		UpstreamsHealth:      dnsHealthViews(a.dns.UpstreamHealth()),
		Cache:                dnsCacheView(a.dns.CacheStats()),
		CacheCeiling:         a.hwLimits.DNSCacheCeiling,
		EffectiveStock:       a.effectiveStock(cfg),
		Running:              a.dns.Running(),
		AppliedStrategy:      cfg.DNS.Strategy,
		ResolverActive:       a.dns.ResolverEnabled(),
		ProxyReady:           false,
		ProxyMode:            string(model.ModeBypass),
		ActiveScope:          a.dnsActiveScope(cfg),
		DNSCaptureActive:     a.dnsCaptureActive(),
		LastAutoApplyStatus:  autoState.LastAutoApplyStatus,
		LastAutoApplySummary: autoState.LastAutoApplySummary,
		AutoProbeRunning:     autoRunning,
	}
	if !autoState.LastAutoProbeAt.IsZero() {
		view.LastAutoProbeAt = autoState.LastAutoProbeAt.UTC().Format(time.RFC3339)
	}
	if !autoNext.IsZero() && cfg.DNS.AutoProbeHours > 0 {
		view.NextAutoProbeAt = autoNext.UTC().Format(time.RFC3339)
	}
	if !autoState.LastAutoApplyAt.IsZero() {
		view.LastAutoApplyAt = autoState.LastAutoApplyAt.UTC().Format(time.RFC3339)
	}
	if route := a.dualWANDNSRoute(); route.Active {
		w2Cache := dnsCacheView(a.dns.WAN2CacheStats())
		view.DualWANDNS = &server.DualWANDNSView{
			Active:          true,
			Mode:            cfg.DNS.EffectiveDualWANMode(),
			WAN1Iface:       route.WAN1Iface,
			WAN2Iface:       route.WAN2Iface,
			WAN2Mark:        route.WAN2Mark,
			WAN2BoundCount:  len(route.WAN2Clients),
			WAN2BoundIPs:    append([]string(nil), route.WAN2Clients...),
			WAN2StockDNS:    append([]string(nil), route.WAN2StockDNS...),
			WAN2Active:      a.dns.WAN2ResolverEnabled() && a.dns.Running(),
			UpstreamsHealth: dnsHealthViews(a.dns.WAN2UpstreamHealth()),
			Cache:           &w2Cache,
		}
	}
	return view
}

// dnsProxyReady always reports false because the built-in proxy core has been removed.
func (a *App) dnsProxyReady(_ context.Context, _ config.Config) bool {
	return false
}

// dnsActiveScope reports the active LAN DNS resolution scope:
//   - "local_resolver": local :1054 resolver is needed/active
//   - "stock":          pure stock router DNS (safe mode or all local DNS features off)
func (a *App) dnsActiveScope(cfg config.Config) string {
	if a.safeMode.Load() {
		return "stock"
	}
	if a.localDNSNeeded(cfg) {
		return "local_resolver"
	}
	return "stock"
}

func dnsProxyURL(_ context.Context, _ config.Config) string {
	return ""
}

func dnsPresetViews() []server.DNSViewPreset {
	presets := dnsPresets()
	out := make([]server.DNSViewPreset, 0, len(presets))
	for _, p := range presets {
		out = append(out, server.DNSViewPreset{
			ID: p.ID, Name: p.Name, Address: p.Address, Role: p.Role, Note: p.Note,
			Protocol: p.Protocol, Group: p.Group, Provider: p.Provider, Tags: append([]string(nil), p.Tags...),
		})
	}
	return out
}

func dnsHealthViews(list []dnsguard.Health) []server.DNSUpstreamHealth {
	out := make([]server.DNSUpstreamHealth, 0, len(list))
	for _, h := range list {
		view := server.DNSUpstreamHealth{
			ID: h.ID, Name: h.Name, Address: h.Address, Role: h.Role,
			Queries: h.Queries, Errors: h.Errors, ConsecutiveFails: h.ConsecutiveFails,
			EWMAMS: h.EWMAMS, LastRTTMS: h.LastRTTMS, LastError: h.LastError,
			Tripped: h.Tripped, SuccessRate: h.SuccessRate, Stock: h.Stock,
		}
		if !h.LastOK.IsZero() {
			view.LastOK = h.LastOK.UTC().Format(time.RFC3339)
		}
		if !h.CooldownUntil.IsZero() {
			view.CooldownUntil = h.CooldownUntil.UTC().Format(time.RFC3339)
		}
		out = append(out, view)
	}
	return out
}

func dnsCacheView(c dnsguard.CacheStats) server.DNSCacheStatus {
	return server.DNSCacheStatus{Entries: c.Entries, Capacity: c.Capacity, Hits: c.Hits, Misses: c.Misses, HitRate: c.HitRate}
}

func dnsUpstreamViews(list []config.DNSUpstream) []server.DNSUpstreamView {
	out := make([]server.DNSUpstreamView, 0, len(list))
	for _, u := range list {
		out = append(out, server.DNSUpstreamView{
			ID: u.ID, Name: u.Name, Address: u.Address, Role: u.Role, Enabled: u.Enabled,
		})
	}
	return out
}

func dnsHostViews(list []config.DNSHost) []server.DNSHostView {
	out := make([]server.DNSHostView, 0, len(list))
	for _, h := range list {
		out = append(out, server.DNSHostView{Domain: h.Domain, IP: h.IP, Enabled: h.Enabled, Note: h.Note})
	}
	return out
}

// applyDNSPatch merges the patch onto a copy of the config.
func applyDNSPatch(c *config.Config, patch server.DNSPatch) error {
	d := &c.DNS
	if patch.Strategy != nil {
		d.Strategy = *patch.Strategy
	}
	if patch.StockFallback != nil {
		d.StockFallback = *patch.StockFallback
	}
	if patch.CacheEnabled != nil {
		d.CacheEnabled = *patch.CacheEnabled
	}
	if patch.CacheSize != nil {
		d.CacheSize = *patch.CacheSize
	}
	if patch.MinTTL != nil {
		d.MinTTL = *patch.MinTTL
	}
	if patch.MaxTTL != nil {
		d.MaxTTL = *patch.MaxTTL
	}
	if patch.AntiPollution != nil {
		d.AntiPollution = *patch.AntiPollution
	}
	if patch.AutoProbeHours != nil {
		d.AutoProbeHours = *patch.AutoProbeHours
	}
	if patch.AutoApply != nil {
		d.AutoApply = *patch.AutoApply
	}
	if patch.DualWANMode != nil {
		d.DualWANMode = strings.ToLower(strings.TrimSpace(*patch.DualWANMode))
	}
	if patch.WAN2Upstreams != nil {
		ups := make([]config.DNSUpstream, 0, len(*patch.WAN2Upstreams))
		for _, u := range *patch.WAN2Upstreams {
			ups = append(ups, config.DNSUpstream{
				ID: strings.TrimSpace(u.ID), Name: strings.TrimSpace(u.Name),
				Address: strings.TrimSpace(u.Address), Role: u.Role, Enabled: u.Enabled,
			})
		}
		d.WAN2Upstreams = ups
	}
	if patch.Upstreams != nil {
		ups := make([]config.DNSUpstream, 0, len(*patch.Upstreams))
		for _, u := range *patch.Upstreams {
			ups = append(ups, config.DNSUpstream{
				ID: strings.TrimSpace(u.ID), Name: strings.TrimSpace(u.Name),
				Address: strings.TrimSpace(u.Address), Role: u.Role, Enabled: u.Enabled,
			})
		}
		d.Upstreams = ups
	}
	if patch.Hosts != nil {
		hosts := make([]config.DNSHost, 0, len(*patch.Hosts))
		for _, h := range *patch.Hosts {
			hosts = append(hosts, config.DNSHost{
				Domain: strings.TrimSpace(h.Domain), IP: strings.TrimSpace(h.IP),
				Enabled: h.Enabled, Note: strings.TrimSpace(h.Note),
			})
		}
		d.Hosts = hosts
	}
	if patch.AntiDOT != nil {
		c.Dataplane.AntiDOT = *patch.AntiDOT
	}
	if patch.QuicReject != nil {
		c.Dataplane.QuicReject = *patch.QuicReject
	}
	return nil
}

func equalUpstreams(a, b []config.DNSUpstream) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ProbeDNS implements server.Backend.
func (a *App) ProbeDNS(ctx context.Context, req server.DNSProbeRequest) (server.DNSProbeResult, error) {
	cfg := a.store.Get()
	targets, err := a.probeTargets(cfg, req)
	if err != nil {
		return server.DNSProbeResult{}, err
	}
	if len(targets) == 0 {
		return server.DNSProbeResult{}, errors.New("没有可测速的上游")
	}
	proxyReady := a.dnsProxyReady(ctx, cfg)
	proxyURL := ""
	if proxyReady {
		proxyURL = dnsProxyURL(ctx, cfg)
	}
	opts := dnsguard.ProbeOptions{
		ProbeDomain:              strings.TrimSpace(req.Domain),
		Timeout:                  3500 * time.Millisecond,
		ProxyURL:                 proxyURL,
		SkipOverseasWithoutProxy: true,
		Stock:                    a.effectiveStock(cfg),
		CAFile:                   a.caFile(),
	}
	if strings.EqualFold(strings.TrimSpace(req.WAN), "wan2") {
		route := a.dualWANDNSRoute()
		if !route.Active || route.WAN2Mark == 0 {
			return server.DNSProbeResult{}, errors.New("未检测到可用的双 WAN 第二出口")
		}
		opts.Dialer = dnsguard.NewMarkedDialer(route.WAN2Mark, opts.Timeout)
		if len(route.WAN2StockDNS) > 0 {
			opts.Stock = route.WAN2StockDNS[0]
		}
	}
	results := dnsguard.ProbeUpstreams(ctx, targets, opts)
	out := server.DNSProbeResult{
		Results:    make([]server.DNSProbeEntry, 0, len(results)),
		ProxyReady: proxyReady,
	}
	for _, r := range results {
		out.Results = append(out.Results, server.DNSProbeEntry{
			ID:       r.ID,
			Name:     r.Name,
			Address:  r.Address,
			Role:     r.Role,
			Protocol: r.Protocol,
			Group:    r.Group,
			OK:       r.OK,
			RTTMS:    r.RTTMS,
			ColdMS:   r.ColdMS,
			RCode:    r.RCode,
			Answers:  r.Answers,
			Error:    r.Error,
			ViaProxy: r.ViaProxy,
			Skipped:  r.Skipped,
			Stock:    r.Stock,
		})
	}
	out.RecommendedDomestic = recommend(results, "domestic")
	out.RecommendedDomesticUDP = recommendDomesticUDP(results)
	out.RecommendedOverseas = recommend(results, "overseas")
	return out, nil
}

func dnsProtocolFor(address string) string {
	switch {
	case strings.HasPrefix(address, "https://"):
		return "doh"
	case strings.HasPrefix(address, "tls://"):
		return "dot"
	default:
		return "udp"
	}
}

func dnsGroupFor(role, proto string) string {
	if role == "overseas" {
		return "overseas"
	}
	if proto == "doh" || proto == "dot" {
		return "domestic_encrypted"
	}
	return "domestic_udp"
}

// recommend returns the ids of the fastest successful candidates per role.
// For domestic upstreams, encrypted DoH/DoT resolvers are preferred first,
// falling back to domestic UDP if no encrypted upstream succeeded, and finally
// to the stock/ISP baseline only if no other domestic upstream succeeded.
func recommend(results []dnsguard.ProbeResult, role string) []string {
	sorted := dnsguard.SortByLatency(results)
	if role != "domestic" {
		out := make([]string, 0, 2)
		for _, r := range sorted {
			if r.Role != role || !r.OK || r.Skipped {
				continue
			}
			id := r.ID
			if id == "" {
				id = r.Address
			}
			out = append(out, id)
			if len(out) == 2 {
				break
			}
		}
		return out
	}
	enc := make([]string, 0, 2)
	udp := make([]string, 0, 2)
	var stockFallback string
	for _, r := range sorted {
		if r.Role != "domestic" || !r.OK || r.Skipped {
			continue
		}
		id := r.ID
		if id == "" {
			id = r.Address
		}
		if r.Stock || r.ID == "stock" {
			if stockFallback == "" {
				stockFallback = id
			}
			continue
		}
		proto := r.Protocol
		if proto == "" {
			proto = dnsProtocolFor(r.Address)
		}
		if proto == "doh" || proto == "dot" {
			if len(enc) < 2 {
				enc = append(enc, id)
			}
		} else if len(udp) < 2 {
			udp = append(udp, id)
		}
	}
	if len(enc) > 0 {
		return enc
	}
	if len(udp) > 0 {
		return udp
	}
	if stockFallback != "" {
		return []string{stockFallback}
	}
	return []string{}
}

// recommendDomesticUDP returns the top 2 fastest non-stock domestic UDP upstreams.
func recommendDomesticUDP(results []dnsguard.ProbeResult) []string {
	sorted := dnsguard.SortByLatency(results)
	out := make([]string, 0, 2)
	for _, r := range sorted {
		if r.Role != "domestic" || !r.OK || r.Skipped || r.Stock || r.ID == "stock" {
			continue
		}
		proto := r.Protocol
		if proto == "" {
			proto = dnsProtocolFor(r.Address)
		}
		if proto != "udp" {
			continue
		}
		id := r.ID
		if id == "" {
			id = r.Address
		}
		out = append(out, id)
		if len(out) == 2 {
			break
		}
	}
	return out
}

// probeTargets expands the request (or the current config plus curated
// presets, excluding the local stock dnsmasq to avoid meaningless 0 ms cache
// results). Caller-supplied addresses are validated against SSRF and bounded
// to prevent probe amplification.
func (a *App) probeTargets(cfg config.Config, req server.DNSProbeRequest) ([]dnsguard.ProbeTarget, error) {
	requested := req.Upstreams
	const maxProbeTargets = 64
	var targets []dnsguard.ProbeTarget
	seen := make(map[string]bool)
	add := func(id, name, address, role, proto, group string, stock bool) {
		if address == "" || address == "stock" || seen[address] {
			return
		}
		seen[address] = true
		if proto == "" {
			proto = dnsProtocolFor(address)
		}
		if group == "" {
			group = dnsGroupFor(role, proto)
		}
		targets = append(targets, dnsguard.ProbeTarget{
			ID: id, Name: name, Address: address, Role: role,
			Protocol: proto, Group: group, Stock: stock,
		})
	}
	if len(requested) > 0 {
		if len(requested) > maxProbeTargets {
			return nil, fmt.Errorf("单次最多测速 %d 个上游", maxProbeTargets)
		}
		for _, u := range requested {
			addr := strings.TrimSpace(u.Address)
			if addr == "" || addr == "stock" {
				continue
			}
			if err := config.ValidateDNSAddress(addr); err != nil {
				return nil, err
			}
			role := u.Role
			if role != "overseas" {
				role = "domestic"
			}
			if role == "overseas" && !strings.HasPrefix(addr, "https://") && !strings.HasPrefix(addr, "tls://") {
				return nil, fmt.Errorf("海外 DNS 测速仅支持 DoH (https://) 或 DoT (tls://): %q", addr)
			}
			add(u.ID, u.Name, addr, role, "", "", false)
		}
		return targets, nil
	}
	stockAddr := strings.TrimSpace(a.effectiveStock(cfg))
	upstreams := cfg.DNS.Upstreams
	if strings.EqualFold(strings.TrimSpace(req.WAN), "wan2") && cfg.DNS.EffectiveDualWANMode() == "custom" && len(cfg.DNS.WAN2Upstreams) > 0 {
		upstreams = cfg.DNS.WAN2Upstreams
	}
	for _, u := range upstreams {
		if !u.Enabled {
			continue
		}
		if stockAddr != "" && strings.TrimSpace(u.Address) == stockAddr {
			continue
		}
		add(u.ID, u.Name, u.Address, u.Role, "", "", false)
	}
	for _, p := range dnsPresets() {
		add(p.ID, p.Name, p.Address, p.Role, p.Protocol, p.Group, false)
	}
	return targets, nil
}

// caFile returns <configDir>/ca-certificates.crt for the BE5100 trust store.
func (a *App) caFile() string {
	path := a.store.Path()
	if path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(path), "ca-certificates.crt")
}

// ClearDNSCache implements server.Backend.
func (a *App) ClearDNSCache() int { return a.dns.ClearCache() }

// UpdateDNS implements server.Backend.  It is transactional: the persisted
// config and the running resolver move together, and any failure rolls every
// layer back.
func (a *App) UpdateDNS(ctx context.Context, patch server.DNSPatch) (outcomeErr error) {
	defer func() { a.recordOutcome("dns.update", outcomeErr) }()
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	before := a.store.Get()
	next := before.Clone()
	if err := applyDNSPatch(&next, patch); err != nil {
		return err
	}
	if err := next.DNS.Validate(); err != nil {
		return err
	}
	if ceiling := a.hwLimits.DNSCacheCeiling; ceiling > 0 && next.DNS.CacheSize > ceiling {
		if patch.CacheSize != nil && *patch.CacheSize != before.DNS.CacheSize {
			return fmt.Errorf("当前设备 DNS 缓存条数上限为 %d", ceiling)
		}
		next.DNS.CacheSize = ceiling
	}
	if err := next.Validate(); err != nil {
		return err
	}
	// 1. Persist first so a crash mid-way still boots into a valid config.
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS = next.DNS
		c.Dataplane.AntiDOT = next.Dataplane.AntiDOT
		c.Dataplane.QuicReject = next.Dataplane.QuicReject
		return nil
	}); err != nil {
		return err
	}
	var (
		guardApplied   bool
		localDNSSynced bool
	)
	guardSetter, hasGuardSetter := a.dp.(interface {
		SetBypassGuards(context.Context, bool, bool) error
	})
	rollback := func(cause error) error {
		rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		revert := a.store.Update(func(c *config.Config) error {
			c.DNS = cloneDNSConfig(before.DNS)
			c.Dataplane.AntiDOT = before.Dataplane.AntiDOT
			c.Dataplane.QuicReject = before.Dataplane.QuicReject
			return nil
		})
		restoreErr := a.applyDNS(before)
		var guardErr error
		if guardApplied && hasGuardSetter {
			guardErr = guardSetter.SetBypassGuards(rbCtx, before.Dataplane.AntiDOT, before.Dataplane.QuicReject)
		}
		var syncErr error
		if localDNSSynced {
			syncErr = a.syncLocalDNSLocked(rbCtx, before)
		}
		return errors.Join(cause, revert, restoreErr, guardErr, syncErr)
	}
	if err := a.applyDNS(next); err != nil {
		return rollback(err)
	}
	guardChanged := before.Dataplane.AntiDOT != next.Dataplane.AntiDOT ||
		before.Dataplane.QuicReject != next.Dataplane.QuicReject
	if guardChanged && hasGuardSetter {
		if err := guardSetter.SetBypassGuards(ctx, next.Dataplane.AntiDOT, next.Dataplane.QuicReject); err != nil {
			return rollback(errors.New("更新防绕过设置失败: " + err.Error()))
		}
		guardApplied = true
	}
	localDNSSynced = true
	if err := a.syncLocalDNSLocked(ctx, next); err != nil {
		return rollback(err)
	}
	a.syncDNSAutoProbeSchedule(next)
	return nil
}
