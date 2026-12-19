package devmock

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

// mockDNSCache is the simulated in-memory LRU counter set.
type mockDNSCache struct {
	entries int
	hits    int64
	misses  int64
}

func (b *Backend) mockProxySelected() string {
	b.coreMu.Lock()
	defer b.coreMu.Unlock()
	return strings.TrimSpace(b.coreSel["PROXY"])
}

func (b *Backend) mockProxyReadyLocked(selected string) bool {
	if b.mode == model.ModeBypass || !b.coreRunning {
		return false
	}
	return selected != "" && !strings.EqualFold(selected, "DIRECT") && !strings.EqualFold(selected, "REJECT")
}

func (b *Backend) mockActiveScopeLocked() string {
	if b.safeMode {
		return "stock"
	}
	if (b.mode == model.ModeHybrid || b.mode == model.ModeTunOnly) && b.coreRunning {
		return "core_hybrid"
	}
	if b.mockLocalDNSNeededLocked() {
		return "local_resolver"
	}
	return "stock"
}

// DNS returns a fully populated simulation of the DNS optimiser.
func (b *Backend) DNS() server.DNSStatus {
	sel := b.mockProxySelected()
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dnsStatusLocked(b.mockProxyReadyLocked(sel))
}

func (b *Backend) dnsStatusLocked(proxyReady bool) server.DNSStatus {
	cfg := b.cfg.DNS
	ceiling := b.Hardware().EffectiveLimits().DNSCacheCeiling
	cacheSize := cfg.CacheSize
	if ceiling > 0 && cacheSize > ceiling {
		cacheSize = ceiling
	}
	view := server.DNSStatus{
		Config: server.DNSView{
			Strategy:       cfg.Strategy,
			Upstreams:      mockDNSUpstreamViews(cfg.Upstreams),
			Hosts:          mockDNSHostViews(cfg.Hosts),
			StockFallback:  cfg.StockFallback,
			CacheEnabled:   cfg.CacheEnabled,
			CacheSize:      cacheSize,
			MinTTL:         cfg.MinTTL,
			MaxTTL:         cfg.MaxTTL,
			AntiPollution:  cfg.AntiPollution,
			AntiDOT:        b.cfg.Dataplane.AntiDOT,
			QuicReject:     b.cfg.Dataplane.QuicReject,
			AutoProbeHours: cfg.AutoProbeHours,
			AutoApply:      cfg.AutoApply,
		},
		Presets:              mockDNSPresets(),
		UpstreamsHealth:      b.dnsHealthLocked(),
		Cache:                b.dnsCacheLocked(),
		CacheCeiling:         ceiling,
		EffectiveStock:       "192.168.5.1:53",
		Running:              !b.safeMode && b.mockLocalDNSNeededLocked(),
		SmartRunning:         !b.safeMode && b.mockSmartDNSNeededLocked(),
		AppliedStrategy:      cfg.Strategy,
		ResolverActive:       len(cfg.Upstreams) > 0,
		ProxyReady:           proxyReady,
		ProxyMode:            string(b.mode),
		ActiveScope:          b.mockActiveScopeLocked(),
		DNSCaptureActive:     b.mockDNSCaptureLocked(),
		LastAutoApplyStatus:  b.dnsAutoApplyStatus,
		LastAutoApplySummary: b.dnsAutoApplyText,
	}
	if !b.dnsAutoLastProbe.IsZero() {
		view.LastAutoProbeAt = b.dnsAutoLastProbe.UTC().Format(time.RFC3339)
	}
	if !b.dnsAutoNextProbe.IsZero() && cfg.AutoProbeHours > 0 {
		view.NextAutoProbeAt = b.dnsAutoNextProbe.UTC().Format(time.RFC3339)
	}
	if !b.dnsAutoLastApply.IsZero() {
		view.LastAutoApplyAt = b.dnsAutoLastApply.UTC().Format(time.RFC3339)
	}
	return view
}

func mockDNSUpstreamViews(list []config.DNSUpstream) []server.DNSUpstreamView {
	out := make([]server.DNSUpstreamView, 0, len(list))
	for _, u := range list {
		out = append(out, server.DNSUpstreamView{ID: u.ID, Name: u.Name, Address: u.Address, Role: u.Role, Enabled: u.Enabled})
	}
	return out
}

func mockDNSHostViews(list []config.DNSHost) []server.DNSHostView {
	out := make([]server.DNSHostView, 0, len(list))
	for _, h := range list {
		out = append(out, server.DNSHostView{Domain: h.Domain, IP: h.IP, Enabled: h.Enabled, Note: h.Note})
	}
	return out
}

func mockDNSPresets() []server.DNSViewPreset {
	return []server.DNSViewPreset{
		// Domestic encrypted (12)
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

		// Domestic UDP (13)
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

		// Overseas (14)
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

// dnsHealthLocked fabricates plausible per-upstream metrics from the config.
func (b *Backend) dnsHealthLocked() []server.DNSUpstreamHealth {
	out := make([]server.DNSUpstreamHealth, 0, len(b.cfg.DNS.Upstreams)+1)
	for i, u := range b.cfg.DNS.Upstreams {
		if !u.Enabled || u.Role != "domestic" || u.Address == "stock" {
			continue
		}
		base := 12.0 + float64(i*7) + float64(b.rng.Intn(9))
		queries := int64(40 + b.rng.Intn(900))
		errs := int64(b.rng.Intn(3))
		view := server.DNSUpstreamHealth{
			ID: u.ID, Name: u.Name, Address: u.Address, Role: u.Role,
			Queries: queries, Errors: errs, EWMAMS: base,
			LastRTTMS: int64(base) + 2, SuccessRate: 1 - float64(errs)/float64(queries),
			LastOK: b.now().Add(-time.Duration(b.rng.Intn(300)) * time.Second).UTC().Format(time.RFC3339),
		}
		if b.mockDNSTripped[u.ID] {
			view.Tripped = true
			view.ConsecutiveFails = 3
			view.LastError = "连接超时"
			view.CooldownUntil = b.now().Add(18 * time.Second).UTC().Format(time.RFC3339)
		}
		out = append(out, view)
	}
	if b.cfg.DNS.StockFallback {
		out = append(out, server.DNSUpstreamHealth{
			ID: "stock", Name: "原厂 / 运营商本地 DNS", Address: "192.168.5.1:53", Role: "domestic",
			Queries: 320, Errors: 0, EWMAMS: 4, LastRTTMS: 4, SuccessRate: 1, Stock: true,
			LastOK: b.now().UTC().Format(time.RFC3339),
		})
	}
	return out
}

func (b *Backend) dnsCacheLocked() server.DNSCacheStatus {
	capacity := b.cfg.DNS.CacheSize
	if ceiling := b.Hardware().EffectiveLimits().DNSCacheCeiling; ceiling > 0 && capacity > ceiling {
		capacity = ceiling
	}
	if !b.cfg.DNS.CacheEnabled {
		return server.DNSCacheStatus{Capacity: capacity}
	}
	entries := b.dnsCache.entries
	if entries == 0 {
		entries = min(capacity, 137+b.rng.Intn(60))
		b.dnsCache.entries = entries
	}
	hits := b.dnsCache.hits + 1_240
	misses := b.dnsCache.misses + 312
	rate := float64(hits) / float64(hits+misses)
	return server.DNSCacheStatus{Entries: entries, Capacity: capacity, Hits: hits, Misses: misses, HitRate: rate}
}

// UpdateDNS simulates the transactional save.
func (b *Backend) UpdateDNS(_ context.Context, patch server.DNSPatch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := b.cfg.DNS
	if patch.Strategy != nil {
		next.Strategy = *patch.Strategy
	}
	if patch.StockFallback != nil {
		next.StockFallback = *patch.StockFallback
	}
	if patch.CacheEnabled != nil {
		next.CacheEnabled = *patch.CacheEnabled
	}
	if patch.CacheSize != nil {
		next.CacheSize = *patch.CacheSize
	}
	if patch.MinTTL != nil {
		next.MinTTL = *patch.MinTTL
	}
	if patch.MaxTTL != nil {
		next.MaxTTL = *patch.MaxTTL
	}
	if patch.AntiPollution != nil {
		next.AntiPollution = *patch.AntiPollution
	}
	if patch.AutoProbeHours != nil {
		next.AutoProbeHours = *patch.AutoProbeHours
	}
	if patch.AutoApply != nil {
		next.AutoApply = *patch.AutoApply
	}
	if patch.Upstreams != nil {
		ups := make([]config.DNSUpstream, 0, len(*patch.Upstreams))
		for _, u := range *patch.Upstreams {
			ups = append(ups, config.DNSUpstream{
				ID: strings.TrimSpace(u.ID), Name: strings.TrimSpace(u.Name),
				Address: strings.TrimSpace(u.Address), Role: u.Role, Enabled: u.Enabled,
			})
		}
		next.Upstreams = ups
	}
	if patch.Hosts != nil {
		hosts := make([]config.DNSHost, 0, len(*patch.Hosts))
		for _, h := range *patch.Hosts {
			hosts = append(hosts, config.DNSHost{
				Domain: strings.TrimSpace(h.Domain), IP: strings.TrimSpace(h.IP),
				Enabled: h.Enabled, Note: strings.TrimSpace(h.Note),
			})
		}
		next.Hosts = hosts
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if ceiling := b.Hardware().EffectiveLimits().DNSCacheCeiling; ceiling > 0 && next.CacheSize > ceiling {
		if patch.CacheSize != nil && *patch.CacheSize != b.cfg.DNS.CacheSize {
			return fmt.Errorf("当前设备 DNS 缓存条数上限为 %d", ceiling)
		}
		next.CacheSize = ceiling
	}
	prevHours := b.cfg.DNS.AutoProbeHours
	b.cfg.DNS = next
	if next.AutoProbeHours <= 0 {
		b.dnsAutoNextProbe = time.Time{}
	} else if b.dnsAutoNextProbe.IsZero() || next.AutoProbeHours != prevHours {
		b.dnsAutoNextProbe = b.now().Add(time.Duration(next.AutoProbeHours) * time.Hour)
	}
	if patch.AntiDOT != nil {
		b.cfg.Dataplane.AntiDOT = *patch.AntiDOT
	}
	if patch.QuicReject != nil {
		b.cfg.Dataplane.QuicReject = *patch.QuicReject
	}
	b.dnsCache.entries = 0
	b.lastAction = "dns config applied (dev-mock)"
	return nil
}

var mockPresetBaseRTT = map[string]int64{
	// domestic encrypted
	"alidns-dot":     12,
	"alidns-doh":     14,
	"alidns-dot-bak": 15,
	"dnspod-dot":     15,
	"dnspod-doh":     16,
	"alidns-doh-bak": 18,
	"dnspod-doh-bak": 20,
	"dnspod-dot-bak": 22,
	"360-dot":        24,
	"360-doh":        27,
	"onedns-doh":     29,
	"onedns-dot":     31,
	// domestic UDP
	"alidns-udp":      7,
	"alidns-udp-bak":  9,
	"volc-udp":        8,
	"volc-udp-bak":    10,
	"dnspod-udp":      11,
	"114dns-udp":      13,
	"baidu-udp":       14,
	"114dns-udp-bak":  15,
	"114dns-sec-udp":  16,
	"360-ct-udp":      17,
	"onedns-pure-udp": 18,
	"360-cu-udp":      19,
	"onedns-sec-udp":  21,
	// overseas
	"cf-doh":         62,
	"cf-dot":         66,
	"cf-doh-bak":     69,
	"cf-dot-bak":     73,
	"google-doh":     80,
	"google-doh-bak": 84,
	"google-dot":     86,
	"nextdns-doh":    88,
	"opendns-doh":    91,
	"controld-doh":   94,
	"quad9-doh":      96,
	"quad9-dot":      98,
	"adguard-doh":    104,
	"adguard-dot":    109,
}

type mockProbeTarget struct {
	id, name, address, role, protocol, group string
	stock                                    bool
}

func mockDNSProtocol(addr string) string {
	switch {
	case strings.HasPrefix(addr, "https://"):
		return "doh"
	case strings.HasPrefix(addr, "tls://"):
		return "dot"
	default:
		return "udp"
	}
}

func mockDNSGroup(role, proto string) string {
	if role == "overseas" {
		return "overseas"
	}
	if proto == "doh" || proto == "dot" {
		return "domestic_encrypted"
	}
	return "domestic_udp"
}

// ProbeDNS simulates a speed test without touching the network.
func (b *Backend) ProbeDNS(_ context.Context, req server.DNSProbeRequest) (server.DNSProbeResult, error) {
	sel := b.mockProxySelected()
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxProbeTargets = 64
	proxyReady := b.mockProxyReadyLocked(sel)

	var targets []mockProbeTarget
	seen := map[string]bool{}
	add := func(id, name, address, role, proto, group string, stock bool) {
		if address == "" || address == "stock" || seen[address] {
			return
		}
		seen[address] = true
		if proto == "" {
			proto = mockDNSProtocol(address)
		}
		if group == "" {
			group = mockDNSGroup(role, proto)
		}
		targets = append(targets, mockProbeTarget{
			id: id, name: name, address: address, role: role,
			protocol: proto, group: group, stock: stock,
		})
	}
	if len(req.Upstreams) > 0 {
		if len(req.Upstreams) > maxProbeTargets {
			return server.DNSProbeResult{}, fmt.Errorf("单次最多测速 %d 个上游", maxProbeTargets)
		}
		for _, t := range req.Upstreams {
			addr := strings.TrimSpace(t.Address)
			if addr == "" || addr == "stock" {
				continue
			}
			if err := config.ValidateDNSAddress(addr); err != nil {
				return server.DNSProbeResult{}, err
			}
			role := t.Role
			if role != "overseas" {
				role = "domestic"
			}
			if role == "overseas" && !strings.HasPrefix(addr, "https://") && !strings.HasPrefix(addr, "tls://") {
				return server.DNSProbeResult{}, fmt.Errorf("海外 DNS 测速仅支持 DoH (https://) 或 DoT (tls://): %q", addr)
			}
			add(t.ID, t.Name, addr, role, "", "", false)
		}
	} else {
		const stockAddr = "192.168.5.1:53"
		for _, u := range b.cfg.DNS.EnabledUpstreams() {
			if strings.TrimSpace(u.Address) == stockAddr {
				continue
			}
			add(u.ID, u.Name, u.Address, u.Role, "", "", false)
		}
		for _, p := range mockDNSPresets() {
			add(p.ID, p.Name, p.Address, p.Role, p.Protocol, p.Group, false)
		}
	}
	if len(targets) == 0 {
		return server.DNSProbeResult{}, errors.New("没有可测速的上游")
	}

	entries := make([]server.DNSProbeEntry, 0, len(targets))
	for _, t := range targets {
		if t.role == "overseas" {
			if !proxyReady {
				entries = append(entries, server.DNSProbeEntry{
					ID: t.id, Name: t.name, Address: t.address, Role: t.role,
					Protocol: t.protocol, Group: t.group,
					OK: false, RTTMS: 0, RCode: -1, ViaProxy: true, Skipped: true,
					Error: "未配置代理节点，已跳过直连测速",
				})
				continue
			}
			base := mockPresetBaseRTT[t.id]
			if base == 0 {
				base = 92
			}
			rtt := base + int64(b.rng.Intn(9))
			cold := rtt + int64(85+b.rng.Intn(60))
			entries = append(entries, server.DNSProbeEntry{
				ID: t.id, Name: t.name, Address: t.address, Role: t.role,
				Protocol: t.protocol, Group: t.group,
				OK: true, RTTMS: rtt, ColdMS: cold, RCode: 0, ViaProxy: true,
				Answers: []string{"104.16.132." + itoa(10+b.rng.Intn(200))},
			})
			continue
		}
		if t.stock {
			rtt := int64(4 + b.rng.Intn(5))
			entries = append(entries, server.DNSProbeEntry{
				ID: t.id, Name: t.name, Address: t.address, Role: t.role,
				Protocol: "udp", Group: "domestic_udp",
				OK: true, RTTMS: rtt, RCode: 0, Stock: true,
				Answers: []string{"110.242.68." + itoa(10+b.rng.Intn(200))},
			})
			continue
		}
		base := mockPresetBaseRTT[t.id]
		if base == 0 {
			if t.protocol == "udp" {
				base = 15
			} else {
				base = 28
			}
		}
		rtt := base + int64(b.rng.Intn(5))
		var cold int64
		if t.protocol != "udp" {
			cold = rtt + int64(55+b.rng.Intn(55))
		}
		entries = append(entries, server.DNSProbeEntry{
			ID: t.id, Name: t.name, Address: t.address, Role: t.role,
			Protocol: t.protocol, Group: t.group,
			OK: true, RTTMS: rtt, ColdMS: cold, RCode: 0,
			Answers: []string{"203.0.113." + itoa(10+b.rng.Intn(200))},
		})
	}
	out := server.DNSProbeResult{
		Results:                entries,
		RecommendedDomestic:    make([]string, 0, 2),
		RecommendedDomesticUDP: make([]string, 0, 2),
		RecommendedOverseas:    make([]string, 0, 2),
		ProxyReady:             proxyReady,
	}
	var encRecs, udpRecs []string
	var stockFallback string
	for _, e := range sortProbe(entries) {
		if !e.OK || e.Skipped {
			continue
		}
		id := e.ID
		if id == "" {
			id = e.Address
		}
		if e.Role == "overseas" {
			if len(out.RecommendedOverseas) < 2 {
				out.RecommendedOverseas = append(out.RecommendedOverseas, id)
			}
			continue
		}
		if e.Stock || e.ID == "stock" {
			if stockFallback == "" {
				stockFallback = id
			}
			continue
		}
		if e.Protocol == "doh" || e.Protocol == "dot" {
			if len(encRecs) < 2 {
				encRecs = append(encRecs, id)
			}
		} else if len(udpRecs) < 2 {
			udpRecs = append(udpRecs, id)
		}
	}
	out.RecommendedDomesticUDP = append(out.RecommendedDomesticUDP, udpRecs...)
	switch {
	case len(encRecs) > 0:
		out.RecommendedDomestic = append(out.RecommendedDomestic, encRecs...)
	case len(udpRecs) > 0:
		out.RecommendedDomestic = append(out.RecommendedDomestic, udpRecs...)
	case stockFallback != "":
		out.RecommendedDomestic = append(out.RecommendedDomestic, stockFallback)
	}
	if len(req.Upstreams) == 0 && b.cfg.DNS.AutoProbeHours > 0 {
		now := b.now()
		b.dnsAutoLastProbe = now
		b.dnsAutoNextProbe = now.Add(time.Duration(b.cfg.DNS.AutoProbeHours) * time.Hour)
		if b.dnsAutoApplyStatus == "" {
			b.dnsAutoApplyStatus = "probed"
		}
		if len(out.RecommendedDomestic) > 0 {
			bestID := out.RecommendedDomestic[0]
			for _, e := range out.Results {
				if e.ID == bestID {
					b.dnsAutoApplyText = fmt.Sprintf("检测完成：国内最优 %s (%d ms)", e.Name, e.RTTMS)
					break
				}
			}
		}
	}
	return out, nil
}

// ClearDNSCache implements server.Backend.
func (b *Backend) ClearDNSCache() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.dnsCache.entries
	b.dnsCache.entries = 0
	b.dnsCache.hits = 0
	b.dnsCache.misses = 0
	return n
}

func sortProbe(entries []server.DNSProbeEntry) []server.DNSProbeEntry {
	out := append([]server.DNSProbeEntry(nil), entries...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].OK != out[j].OK {
			return out[i].OK
		}
		return out[i].RTTMS < out[j].RTTMS
	})
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
