package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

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

// dnsPresets is the curated, live-verified 39-upstream catalog across
// domestic encrypted (DoH/DoT), domestic high-speed UDP, and proxy-routed overseas.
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

		// Overseas (14): proxy-routed anti-pollution DoH & DoT
		{ID: "cf-doh", Name: "Cloudflare (DoH)", Address: "https://1.1.1.1/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "Cloudflare", Tags: []string{"走代理", "推荐"}, Note: "走代理 · 全球高速防污染"},
		{ID: "cf-doh-bak", Name: "Cloudflare 备 (DoH)", Address: "https://1.0.0.1/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "Cloudflare", Tags: []string{"走代理"}, Note: "走代理 · Cloudflare 备用 IP"},
		{ID: "cf-dot", Name: "Cloudflare (DoT)", Address: "tls://1.1.1.1:853", Role: "overseas", Protocol: "dot", Group: "overseas", Provider: "Cloudflare", Tags: []string{"走代理"}, Note: "走代理 · Cloudflare DoT 加密"},
		{ID: "cf-dot-bak", Name: "Cloudflare 备 (DoT)", Address: "tls://1.0.0.1:853", Role: "overseas", Protocol: "dot", Group: "overseas", Provider: "Cloudflare", Tags: []string{"走代理"}, Note: "走代理 · Cloudflare DoT 备用"},
		{ID: "google-doh", Name: "Google DNS (DoH)", Address: "https://8.8.8.8/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "Google", Tags: []string{"走代理", "推荐"}, Note: "走代理 · 欧美/谷歌调度精准"},
		{ID: "google-doh-bak", Name: "Google DNS 备 (DoH)", Address: "https://8.8.4.4/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "Google", Tags: []string{"走代理"}, Note: "走代理 · Google 备用 IP"},
		{ID: "google-dot", Name: "Google DNS (DoT)", Address: "tls://8.8.8.8:853", Role: "overseas", Protocol: "dot", Group: "overseas", Provider: "Google", Tags: []string{"走代理"}, Note: "走代理 · Google DoT 加密"},
		{ID: "quad9-doh", Name: "Quad9 (DoH)", Address: "https://9.9.9.9/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "Quad9", Tags: []string{"走代理", "防钓鱼", "隐私"}, Note: "走代理 · 非商业安全防钓鱼"},
		{ID: "quad9-dot", Name: "Quad9 (DoT)", Address: "tls://9.9.9.9:853", Role: "overseas", Protocol: "dot", Group: "overseas", Provider: "Quad9", Tags: []string{"走代理", "防钓鱼", "隐私"}, Note: "走代理 · Quad9 DoT 加密"},
		{ID: "adguard-doh", Name: "AdGuard DNS (DoH)", Address: "https://dns.adguard-dns.com/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "AdGuard", Tags: []string{"走代理", "去广告"}, Note: "走代理 · 附带基础广告拦截"},
		{ID: "adguard-dot", Name: "AdGuard DNS (DoT)", Address: "tls://dns.adguard-dns.com:853", Role: "overseas", Protocol: "dot", Group: "overseas", Provider: "AdGuard", Tags: []string{"走代理", "去广告"}, Note: "走代理 · AdGuard DoT 去广告"},
		{ID: "opendns-doh", Name: "OpenDNS (DoH)", Address: "https://doh.opendns.com/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "OpenDNS", Tags: []string{"走代理", "防钓鱼"}, Note: "走代理 · Cisco 稳定防钓鱼"},
		{ID: "controld-doh", Name: "Control D (DoH)", Address: "https://freedns.controld.com/p0", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "Control D", Tags: []string{"走代理", "隐私"}, Note: "走代理 · 全球高速纯净解析"},
		{ID: "nextdns-doh", Name: "NextDNS (DoH)", Address: "https://dns.nextdns.io/dns-query", Role: "overseas", Protocol: "doh", Group: "overseas", Provider: "NextDNS", Tags: []string{"走代理", "隐私"}, Note: "走代理 · 低延迟隐私公共解析"},
	}
}

// effectiveStock is the resolver actually used for stock fallback.
func (a *App) effectiveStock(cfg config.Config) string {
	return core.StockDNS(firstNonEmpty(cfg.Adblock.Upstream, cfg.Proxy.DNSUpserver), cfg.Proxy.BindAddress)
}

// resolverConfig converts the persisted DNS block into the :1054 real-IP
// engine contract via the shared builder, using the effective stock resolver.
func (a *App) resolverConfig(cfg config.Config) dnsguard.ResolverConfig {
	rc := buildResolverConfig(cfg, a.effectiveStock(cfg))
	rc.CacheSize = a.clampDNSCacheSize(rc.CacheSize)
	rc.CacheMaxBytes = a.hwLimits.DNSCacheMaxBytes
	return rc
}

// applyDNS pushes the persisted DNS block into the running :1054 resolver.
// A configuration with no usable upstream is refused so the resolver can never
// be left without an answer path.
func (a *App) applyDNS(cfg config.Config) error {
	rc := a.resolverConfig(cfg)
	if len(rc.Upstreams) == 0 && rc.StockAddress == "" {
		return errors.New("请至少启用一个 DNS 上游，或开启原厂 DNS 备用")
	}
	if err := a.dns.ApplyResolverConfig(rc); err != nil {
		return err
	}
	a.applyDNSHosts(cfg)
	return nil
}

// applyDNSHosts publishes the enabled LAN custom domains to the resolver.  The
// table lives on the policy Server, so :1054 and :1055 share it.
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
		},
		Presets:              dnsPresetViews(),
		UpstreamsHealth:      dnsHealthViews(a.dns.UpstreamHealth()),
		Cache:                dnsCacheView(a.dns.CacheStats()),
		CacheCeiling:         a.hwLimits.DNSCacheCeiling,
		EffectiveStock:       a.effectiveStock(cfg),
		Running:              a.dns.Running(),
		SmartRunning:         a.smartDNS != nil && a.smartDNS.Running(),
		AppliedStrategy:      cfg.DNS.Strategy,
		ResolverActive:       a.dns.ResolverEnabled(),
		ProxyReady:           a.dnsProxyReady(context.Background(), cfg),
		ProxyMode:            string(cfg.Proxy.Mode),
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
	return view
}

// dnsProxyReady reports whether the proxy core is running in a non-bypass mode
// with the PROXY selector pointed at a real outbound node.
func (a *App) dnsProxyReady(ctx context.Context, cfg config.Config) bool {
	if cfg.Proxy.Mode == model.ModeBypass || a.drv == nil || !a.drv.Alive() {
		return false
	}
	return proxySelectorActive(ctx, a.drv.Selector)
}

func proxySelectorActive(ctx context.Context, selector func(context.Context) (core.Selector, error)) bool {
	if selector == nil {
		return false
	}
	selCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	sel, err := selector(selCtx)
	if err != nil {
		return false
	}
	now := strings.TrimSpace(sel.Now)
	return now != "" && !strings.EqualFold(now, "DIRECT") && !strings.EqualFold(now, "REJECT")
}

// dnsActiveScope reports the active LAN DNS resolution scope:
//   - "core_hybrid":    proxy core handles smart devices in hybrid/tun_only
//   - "local_resolver": local :1054 resolver is needed/active (standalone or core-down fallback)
//   - "stock":          pure stock router DNS (safe mode or all local DNS features off)
func (a *App) dnsActiveScope(cfg config.Config) string {
	if a.sup.SafeMode() {
		return "stock"
	}
	if (cfg.Proxy.Mode == model.ModeHybrid || cfg.Proxy.Mode == model.ModeTunOnly) && a.dnsCoreActive() {
		return "core_hybrid"
	}
	if a.localDNSNeeded(cfg) {
		return "local_resolver"
	}
	return "stock"
}

// dnsProxyURL returns the reachable local HTTP proxy URL for meow-rs mixed-port.
// On BE5100 meow-rs binds mixed-port to BindAddress (e.g. 192.168.5.1) rather
// than 127.0.0.1 when allow-lan is true, so probe BindAddress first and fall
// back to loopback.
func dnsProxyURL(ctx context.Context, cfg config.Config) string {
	if cfg.Proxy.MixedPort <= 0 {
		return ""
	}
	port := strconv.Itoa(cfg.Proxy.MixedPort)
	var candidates []string
	if cfg.Proxy.AllowLAN {
		if h := strings.TrimSpace(cfg.Proxy.BindAddress); h != "" && h != "*" && h != "0.0.0.0" && h != "::" && h != "127.0.0.1" {
			candidates = append(candidates, h)
		}
	}
	candidates = append(candidates, "127.0.0.1")
	dialer := &net.Dialer{Timeout: 150 * time.Millisecond}
	for _, h := range candidates {
		addr := net.JoinHostPort(h, port)
		if c, err := dialer.DialContext(ctx, "tcp", addr); err == nil {
			_ = c.Close()
			return "http://" + addr
		}
	}
	return "http://" + net.JoinHostPort(candidates[0], port)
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

// dnsNeedsCoreReload reports whether the patch changes what meow-rs renders.
func dnsNeedsCoreReload(old, next config.Config) bool {
	if old.DNS.AntiPollution != next.DNS.AntiPollution ||
		old.DNS.StockFallback != next.DNS.StockFallback ||
		!equalUpstreams(old.DNS.Upstreams, next.DNS.Upstreams) {
		return true
	}
	return false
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

// dnsProxyDomains returns the domains that should resolve through the
// overseas anti-pollution path.
func (a *App) dnsProxyDomains(cfg config.Config) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(list []string) {
		for _, d := range list {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if d == "" || seen[d] || len(d) > 253 {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	add(core.DailyDomains())
	add(strings.Fields(cfg.Proxy.Sites.Proxy))
	for _, routeDomains := range cfg.Proxy.Sites.Routes {
		add(strings.Fields(routeDomains))
	}
	add(core.SceneProxyDomains(core.Scenes{
		Apple: cfg.Proxy.Sites.Scenes.Apple, Microsoft: cfg.Proxy.Sites.Scenes.Microsoft,
		Steam: cfg.Proxy.Sites.Scenes.Steam,
	}))
	return out
}

// dnsDirectDomains returns the domains explicitly pinned to domestic DNS
// resolution (user direct overrides plus direct-mode built-in scenes).
func (a *App) dnsDirectDomains(cfg config.Config) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(list []string) {
		for _, d := range list {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if d == "" || seen[d] || len(d) > 253 {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	add(strings.Fields(cfg.Proxy.Sites.Direct))
	add(core.SceneDirectDomains(core.Scenes{
		Apple: cfg.Proxy.Sites.Scenes.Apple, Microsoft: cfg.Proxy.Sites.Scenes.Microsoft,
		Steam: cfg.Proxy.Sites.Scenes.Steam,
	}))
	return out
}

// dnsFallbackUpstreams returns the enabled overseas encrypted resolvers.
func dnsFallbackUpstreams(cfg config.Config) []string {
	var out []string
	for _, u := range cfg.DNS.EnabledUpstreams() {
		if u.Role == "overseas" && u.Address != "stock" {
			out = append(out, u.Address)
		}
	}
	return out
}

// dnsDomesticUpstreams returns the enabled domestic resolvers.
func dnsDomesticUpstreams(cfg config.Config) []string {
	var out []string
	for _, u := range cfg.DNS.EnabledUpstreams() {
		if u.Role == "domestic" && u.Address != "stock" {
			out = append(out, u.Address)
		}
	}
	return out
}

// DNSProbeRequest is the POST /api/v1/dns/probe body.
type DNSProbeRequest struct {
	Upstreams []server.DNSUpstreamView `json:"upstreams,omitempty"`
	Domain    string                   `json:"domain,omitempty"`
}

// ProbeDNS implements server.Backend.
func (a *App) ProbeDNS(ctx context.Context, req server.DNSProbeRequest) (server.DNSProbeResult, error) {
	cfg := a.store.Get()
	targets, err := a.probeTargets(cfg, req.Upstreams)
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
func (a *App) probeTargets(cfg config.Config, requested []server.DNSUpstreamView) ([]dnsguard.ProbeTarget, error) {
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
	for _, u := range cfg.DNS.EnabledUpstreams() {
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
// config, the running resolver and (when the proxy core is up) the meow-rs
// document all move together, and any failure rolls every layer back.
func (a *App) UpdateDNS(ctx context.Context, patch server.DNSPatch) error {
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
	guardApplied := false
	localDNSSynced := false
	var (
		coreReloadedMode model.Mode
		prevCore         []byte
		prevExplicitSel  string
	)
	guardSetter, hasGuardSetter := a.dp.(interface {
		SetBypassGuards(context.Context, bool, bool) error
	})
	rollback := func(cause error) error {
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 10*time.Second)
		defer cancel()
		revert := a.store.Update(func(c *config.Config) error {
			c.DNS = before.DNS
			c.Dataplane.AntiDOT = before.Dataplane.AntiDOT
			c.Dataplane.QuicReject = before.Dataplane.QuicReject
			return nil
		})
		restoreErr := a.applyDNS(before)
		var guardErr error
		if guardApplied && hasGuardSetter {
			guardErr = guardSetter.SetBypassGuards(rbCtx, before.Dataplane.AntiDOT, before.Dataplane.QuicReject)
		}
		var coreErr error
		if coreReloadedMode != "" {
			prevRaw := prevCore
			if len(prevRaw) == 0 {
				var buildErr error
				prevRaw, buildErr = a.buildCoreConfig(before)
				if buildErr != nil {
					coreErr = buildErr
				}
			}
			if coreErr == nil && len(prevRaw) > 0 {
				switch coreReloadedMode {
				case model.ModeHybrid, model.ModeTunOnly:
					coreErr = a.applyCoreConfigLocked(rbCtx, prevRaw)
				case model.ModeExplicit:
					if err := a.drv.WriteConfig(prevRaw); err != nil {
						coreErr = err
					} else if err := a.drv.ReloadConfig(rbCtx, a.drv.ConfigPath()); err != nil {
						coreErr = err
					} else {
						if prevExplicitSel != "" && prevExplicitSel != "REJECT" {
							_ = a.drv.Select(rbCtx, prevExplicitSel)
						}
						a.sup.SyncActive(prevRaw)
					}
				}
			}
		}
		var syncErr error
		if localDNSSynced {
			syncErr = a.syncLocalDNSLocked(rbCtx, before)
		}
		return errors.Join(cause, revert, restoreErr, guardErr, coreErr, syncErr)
	}
	// 2. Hot-swap the :1054 resolver.
	if err := a.applyDNS(next); err != nil {
		return rollback(err)
	}
	// 3. Sync the dataplane switches when they changed.
	guardChanged := before.Dataplane.AntiDOT != next.Dataplane.AntiDOT ||
		before.Dataplane.QuicReject != next.Dataplane.QuicReject
	if guardChanged && hasGuardSetter {
		if err := guardSetter.SetBypassGuards(ctx, next.Dataplane.AntiDOT, next.Dataplane.QuicReject); err != nil {
			return rollback(errors.New("更新防绕过设置失败: " + err.Error()))
		}
		guardApplied = true
	}
	// 4. Rebuild and validate meow-rs when it is actually running.
	if dnsNeedsCoreReload(before, next) {
		if a.dnsCoreActive() && (next.Proxy.Mode == model.ModeHybrid || next.Proxy.Mode == model.ModeTunOnly) {
			raw, err := a.buildCoreConfig(next)
			if err != nil {
				return rollback(err)
			}
			if err := a.validateCoreCandidate(ctx, raw); err != nil {
				return rollback(fmt.Errorf("代理核心拒绝了新的 DNS 配置: %w", err))
			}
			prevCore = a.sup.ActiveConfig()
			if len(prevCore) == 0 {
				prevCore, _ = a.buildCoreConfig(before)
			}
			if err := a.applyCoreConfigLocked(ctx, raw); err != nil {
				return rollback(fmt.Errorf("代理核心重载 DNS 配置失败: %w", err))
			}
			coreReloadedMode = next.Proxy.Mode
		} else if next.Proxy.Mode == model.ModeExplicit && next.Core.Driver == "meow-rs" && a.drv != nil && a.drv.Alive() && !a.sup.SafeMode() {
			raw, err := a.buildCoreConfig(next)
			if err != nil {
				return rollback(err)
			}
			if err := a.validateCoreCandidate(ctx, raw); err != nil {
				return rollback(fmt.Errorf("代理核心拒绝了新的 DNS 配置: %w", err))
			}
			prevCore = a.sup.ActiveConfig()
			if len(prevCore) == 0 {
				prevCore, _ = a.buildCoreConfig(before)
			}
			if sel, err := a.drv.Selector(ctx); err == nil {
				prevExplicitSel = sel.Now
			}
			if err := a.drv.WriteConfig(raw); err != nil {
				return rollback(fmt.Errorf("代理核心写入 DNS 配置失败: %w", err))
			}
			if err := a.drv.ReloadConfig(ctx, a.drv.ConfigPath()); err != nil {
				if len(prevCore) > 0 {
					_ = a.drv.WriteConfig(prevCore)
				}
				return rollback(fmt.Errorf("代理核心重载 DNS 配置失败: %w", err))
			}
			if prevExplicitSel != "" && prevExplicitSel != "REJECT" {
				_ = a.drv.Select(ctx, prevExplicitSel)
			}
			a.sup.SyncActive(raw)
			coreReloadedMode = model.ModeExplicit
		}
	}
	// 5. Converge dynamic :1054 / :1055 listeners and dataplane capture rules.
	localDNSSynced = true
	if err := a.syncLocalDNSLocked(ctx, next); err != nil {
		return rollback(err)
	}
	a.syncDNSAutoProbeSchedule(next)
	return nil
}

// dnsCoreActive reports whether meow-rs is genuinely up, so a DNS edit only
// touches it when there is something to reload.
func (a *App) dnsCoreActive() bool {
	if a.opts.DNSCoreActive != nil {
		return a.opts.DNSCoreActive()
	}
	return a.sup.State() == "running" && a.drv.Alive()
}

// validateCoreCandidate lets tests inject the meow-rs verdict.
func (a *App) validateCoreCandidate(ctx context.Context, raw []byte) error {
	if a.opts.DNSValidateCore != nil {
		return a.opts.DNSValidateCore(ctx, raw)
	}
	if err := a.drv.Prepare(ctx); err != nil {
		return err
	}
	return a.drv.Validate(ctx, raw)
}
