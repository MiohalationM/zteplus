// Package devmock provides a fully stateful simulation of the BE5100 router so
// the Web frontend can be developed and tested end-to-end on Windows without
// any hardware.
package devmock

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/plugins"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
	"zteplus/internal/util"
)

// Backend is the in-memory simulated router.
type Backend struct {
	speed         server.SpeedStatus
	previousFeeds map[string]server.FeedStatus
	feeds         map[string]server.FeedStatus
	mu            sync.Mutex
	// passwordHash is empty until setup so the setup flow is testable.
	passwordHash  string
	haToken       string
	sessionSecret string
	sessionEpoch  int64
	cfg           config.Config

	mode        model.Mode
	coreRunning bool
	safeMode    bool
	updating    bool
	crashes     []time.Time
	lastAction  string
	lkgAt       time.Time
	coreSHA     string
	coreYAML    string
	coreCustom  bool
	coreGen     uint64

	pausedUntil *time.Time
	blocked     int
	allowed     int
	logs        *util.Ring[dnsguard.LogEntry]
	whitelist   map[string]bool
	blacklist   map[string]bool
	blocklists  int

	devices map[string]*model.Device
	order   []string

	buckets []model.TrafficBucket
	samples *util.Ring[model.TrafficSample]
	wan     model.WANStatus
	started time.Time

	plugins map[string]*plugins.Installed
	porder  []string

	notifications server.NotificationView
	deliveries    *util.Ring[stewards.Delivery]
	sec           stewards.SecurityStatus
	vendor        stewards.VendorStatus
	wol           []config.WOLDevice
	ipv6          []config.IPv6Rule
	alerts        []model.Alert

	onboardingDone      bool
	onboardingDismissed bool
	onboardingForced    bool

	updateState     server.UpdateState
	updatePending   atomic.Bool
	updatePkgSHA    string
	updatePkgSize   int64
	updateBackup    *server.UpdateBackupInfo
	updateLastCheck *server.UpdateCheck
	updatePreview   *devUpdatePreview

	chinaIP            server.ChinaIPStatus
	chinaIPPreview     *devRulesPreview
	chinaDomain        server.ChinaIPStatus
	chinaDomainPreview *devRulesPreview
	gfw                server.ChinaIPStatus
	gfwPreview         *devRulesPreview
	customRuleSets     []server.CustomRuleSetStatus
	sideStoreEnabled   bool
	sideStorePackets   uint64
	sideStoreBytes     uint64
	sideStoreLastAt    string

	dnsCache           mockDNSCache
	mockDNSTripped     map[string]bool
	dnsAutoLastProbe   time.Time
	dnsAutoNextProbe   time.Time
	dnsAutoLastApply   time.Time
	dnsAutoApplyStatus string
	dnsAutoApplyText   string

	aiAudit        *util.Ring[server.AIAuditEvent]
	aiTotalCalls   int64
	aiWriteCalls   int64
	aiLastUsedAt   string
	aiLastClientIP string
	mockConns      []core.ConnectionSummary
	snapshots      []devSnapshot
	lastSnapTime   time.Time

	stockFS *mockStockFS
	stock   *stocktune.Engine

	// coreMu guards the mock core's mutable selector state.  The core API is
	// served by its own HTTP goroutines, so this deliberately does not share
	// Backend.mu.
	coreMu  sync.Mutex
	coreSel map[string]string

	teleMu   sync.Mutex
	teleSubs map[chan model.TrafficSample]struct{}

	coreSrv       *httptest.Server
	coreDone      chan struct{}
	coreCloseOnce sync.Once

	now func() time.Time
	rng *rand.Rand
}

// mockProxyGroups and mockProxyNodes mirror the selector surface of meow-rs.
var mockProxyGroups = []struct {
	Name    string
	Members []string
}{
	{"PROXY", []string{"香港 01", "日本 02", "DIRECT"}},
	{"GLOBAL", []string{"PROXY", "DIRECT"}},
}

var mockProxyNodes = map[string]string{
	"香港 01": "VLESS",
	"日本 02": "Hysteria2",
}

// Sample device identities (documentation-only MACs, locally administered).
var sampleDevices = []struct {
	mac, ip, host, alias, vendor string
	role                         model.Role
	uu, known, online            bool
}{
	{"02:11:22:33:44:01", "192.168.5.11", "iPhone-15", "我的手机", "Apple", model.RoleSmart, false, true, true},
	{"02:11:22:33:44:02", "192.168.5.12", "MacBook-Pro", "工作笔记本", "Apple", model.RoleSmart, false, true, true},
	{"02:11:22:33:44:03", "192.168.5.13", "MiTV-65", "客厅电视", "Xiaomi", model.RoleAdblockOnly, false, true, true},
	{"02:11:22:33:44:04", "192.168.5.14", "PS5-01", "游戏机 (UU)", "Sony", model.RoleDirectClean, true, true, true},
	{"02:11:22:33:44:05", "192.168.5.15", "Redmi-Note", "家人手机", "Xiaomi", model.RoleAdblockOnly, false, true, true},
	{"02:11:22:33:44:06", "192.168.5.96", "unknown-host", "", "", model.RoleSmart, false, false, true},
}

// DevMockCoreSecret is the documented --dev-mock core API bearer token.
const DevMockCoreSecret = "devmock-core-secret"

// New creates the simulator and starts a mock core API on loopback.
func New() (*Backend, error) {
	now := time.Now()
	b := &Backend{
		haToken:       "devmock-ha-token-not-for-production",
		sessionSecret: "devmock-session-secret-not-for-production",
		sessionEpoch:  1,
		cfg:           config.Default(),
		mode:          model.ModeHybrid,
		coreRunning:   true,
		lastAction:    "started and attached (dev-mock)",
		lkgAt:         now.Add(-2 * time.Hour),
		coreSHA:       strings.Repeat("a1b2c3d4", 8),
		logs:          util.NewRing[dnsguard.LogEntry](500),
		aiAudit:       util.NewRing[server.AIAuditEvent](50),
		samples:       util.NewRing[model.TrafficSample](120),
		whitelist:     map[string]bool{},
		blacklist:     map[string]bool{},
		blocklists:    91_742,
		devices:       map[string]*model.Device{},
		plugins:       map[string]*plugins.Installed{},
		deliveries:    util.NewRing[stewards.Delivery](100),
		coreSel:       map[string]string{"PROXY": "香港 01", "GLOBAL": "PROXY"},
		teleSubs:      map[chan model.TrafficSample]struct{}{},
		coreDone:      make(chan struct{}),
		started:       now,
		now:           time.Now,
		rng:           rand.New(rand.NewSource(20261213)),
	}
	b.cfg.Listen = "127.0.0.1:9099"
	b.cfg.Auth.HAToken = b.haToken
	b.cfg.Core.APISecret = DevMockCoreSecret
	b.cfg.Proxy.Mode = model.ModeHybrid
	b.cfg.Adblock.Enabled = true
	b.cfg.Adblock.Lists = []string{"/Plugin/zteplus/rules/ads.mrs"}
	b.cfg.DNS = config.DefaultDNS()
	b.cfg.DNS.Upstreams = []config.DNSUpstream{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		{ID: "dnspod-doh", Name: "腾讯 DNSPod (DoH)", Address: "https://1.12.12.12/dns-query", Role: "domestic", Enabled: true},
		{ID: "cf-doh", Name: "Cloudflare (DoH)", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: false},
	}
	b.mockDNSTripped = map[string]bool{}
	b.cfg.DNS.Hosts = []config.DNSHost{
		{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: "书房 NAS"},
		{Domain: "ha.lan", IP: "192.168.5.20", Enabled: false, Note: "Home Assistant"},
	}
	b.updatePkgSHA = strings.Repeat("a1", 32)
	b.updatePkgSize = 1_536_000
	ruleCount := 5431
	b.chinaIP = server.ChinaIPStatus{
		Path: config.DefaultChinaIPRulesPath, Exists: true, Size: 24_832,
		SHA256: strings.Repeat("c1", 32), ModTime: now.Add(-24 * time.Hour).UTC().Format(time.RFC3339),
		RulesCount: ruleCount, LoadedRules: &ruleCount,
		RuntimePath: "/var/run/zteplus/rules/china-ip.mrs", RuntimeReady: true,
		PluginFreeBytes: 22_564_480, PluginFloorBytes: config.DefaultFlashFloorBytes,
		Presets:       server.ChinaIPPresets(),
		AutoUpdate:    true,
		PresetID:      "metacubex-jsdelivr",
		IntervalHours: config.DefaultChinaIPIntervalHours,
		NextCheck:     now.Add(6 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}
	domainRuleCount := 220354
	b.chinaDomain = server.ChinaIPStatus{
		Path: config.DefaultChinaDomainRulesPath, Exists: true, Size: 532_480,
		SHA256: strings.Repeat("d2", 32), ModTime: now.Add(-24 * time.Hour).UTC().Format(time.RFC3339),
		RulesCount: domainRuleCount, LoadedRules: &domainRuleCount,
		RuntimePath: "/var/run/zteplus/rules/china-domain.mrs", RuntimeReady: true,
		PluginFreeBytes: 22_564_480, PluginFloorBytes: config.DefaultFlashFloorBytes,
		Presets:       server.ChinaDomainPresets(),
		AutoUpdate:    true,
		PresetID:      "metacubex-domain-jsdelivr",
		IntervalHours: config.DefaultChinaIPIntervalHours,
		NextCheck:     now.Add(6 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}
	gfwRuleCount := 8940
	b.gfw = server.ChinaIPStatus{
		Path: config.DefaultGFWRulesPath, Exists: true, Size: 34_816,
		SHA256: strings.Repeat("e3", 32), ModTime: now.Add(-24 * time.Hour).UTC().Format(time.RFC3339),
		RulesCount: gfwRuleCount, LoadedRules: &gfwRuleCount,
		RuntimePath: "/var/run/zteplus/rules/gfw.mrs", RuntimeReady: true,
		PluginFreeBytes: 22_564_480, PluginFloorBytes: config.DefaultFlashFloorBytes,
		Presets:       server.GFWPresets(),
		AutoUpdate:    true,
		PresetID:      "metacubex-gfw-jsdelivr",
		IntervalHours: config.DefaultChinaIPIntervalHours,
		NextCheck:     now.Add(6 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}
	aiCount := 433
	b.customRuleSets = []server.CustomRuleSetStatus{
		{
			ID: "ai", Name: "AI 服务", Behavior: "domain", PresetID: "ai",
			URL:    server.CustomRuleSetMirrorURL("geo/geosite/category-ai-!cn.mrs", "jsdelivr"),
			Action: "region:JP", Enabled: true, Exists: true, Size: 2_560,
			SHA256:     strings.Repeat("f4", 32),
			ModTime:    now.Add(-12 * time.Hour).UTC().Format(time.RFC3339),
			RulesCount: aiCount, LoadedRules: &aiCount,
			CurrentOutlet: "[S1] 日本 02",
		},
	}
	b.feeds = map[string]server.FeedStatus{
		"proxy": {Count: 2, Hours: 12, Updated: now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)},
	}
	b.buildDevices()
	b.buildHistory(now)
	b.buildLogs(now)
	b.buildMockConns(now)
	b.buildPlugins(now)
	b.buildNotifications()
	b.initMockStockTuning()
	b.sec = stewards.SecurityStatus{
		SecGuard: true, ProtectedPorts: []int{8085, 8086}, LanCIDR: "192.168.5.0/24",
		SilentUpgrade: stewards.SilentUpgrade{
			Known: true, ReadOnly: true, AllLocked: true,
		},
		LastCheck: now,
	}
	b.vendor = stewards.VendorStatus{
		UU:          stewards.VendorProcess{Detected: true, Running: true, PIDs: []int{1832}, Ports: []int{14554, 16363}, State: "coexist"},
		Wanchen:     stewards.VendorProcess{Detected: true, Running: true, PIDs: []int{1840}, State: "coexist"},
		UUPorts:     []int{14554, 16363},
		Recommended: "使用原厂加速的游戏机可设为纯净直连，跳过代理和 DNS 过滤。",
	}
	b.wol = []config.WOLDevice{
		{ID: "nas", Name: "书房 NAS", MAC: "02:aa:bb:cc:dd:01", Broadcast: "192.168.5.255", Port: 9},
		{ID: "desktop", Name: "台式机", MAC: "02:aa:bb:cc:dd:02", Broadcast: "192.168.5.255", Port: 9},
	}
	b.ipv6 = []config.IPv6Rule{
		{ID: "nas-v6", Name: "NAS 远程访问", Suffix: "::abcd:1234", Ports: []int{443, 22}, Proto: "both", Enabled: true},
	}
	b.alerts = []model.Alert{
		{ID: "a1", Level: "info", Code: "boot", Message: "控制面启动完成，保持原厂直连直至探活通过", Time: now.Add(-2 * time.Hour)},
	}
	b.wan = model.WANStatus{
		Iface: "ppp0", RxBytesTotal: 812_345_678_901, TxBytesTotal: 91_234_567_890,
		DailyRxBytes: 18_446_744_073, DailyTxBytes: 3_221_225_472,
		Ratio: 0.17, PCDNWindowMin: 60, PCDNThreshold: 0.8, PCDNMinUploadM: 512,
		Conntrack: 428, UpdatedAt: now,
	}
	if err := b.startCoreMock(); err != nil {
		return nil, err
	}
	return b, nil
}

// CoreAPIBase returns the mock core endpoint for the server config.
func (b *Backend) CoreAPIBase() string {
	if b.coreSrv == nil {
		return ""
	}
	return b.coreSrv.URL
}

// Close stops the mock core API.
func (b *Backend) Close() {
	b.coreCloseOnce.Do(func() {
		if b.coreDone != nil {
			close(b.coreDone)
		}
	})
	if b.stock != nil {
		b.stock.Close()
	}
	if b.coreSrv != nil {
		b.coreSrv.Close()
	}
}

func (b *Backend) buildDevices() {
	now := b.now()
	for i, s := range sampleDevices {
		d := &model.Device{
			MAC: s.mac, IP: s.ip, Hostname: s.host, Alias: s.alias, Vendor: s.vendor,
			Role: s.role, UUCoexist: s.uu, Known: s.known, Online: s.online,
			LastSeen: now.Add(-time.Duration(3+i) * time.Minute),
		}
		b.devices[s.mac] = d
		b.order = append(b.order, s.mac)
	}
}

func (b *Backend) buildHistory(now time.Time) {
	start := util.MinuteFloor(now).Add(-1440 * time.Minute)
	for i := 0; i < 1440; i++ {
		t := start.Add(time.Duration(i) * time.Minute)
		// A believable daily curve: quiet at night, peaks in the evening.
		hour := float64(t.Hour()) + float64(t.Minute())/60
		shape := 0.18 + 0.82*math.Exp(-math.Pow((hour-21)/3.4, 2)) + 0.25*math.Exp(-math.Pow((hour-12.5)/2.6, 2))
		base := shape * (3.1e6 + 1.2e6*math.Sin(float64(i)/37))
		rx := uint64(math.Max(0, base*(0.7+b.rng.Float64()*0.6)))
		tx := uint64(math.Max(0, base*0.17*(0.5+b.rng.Float64())))
		b.buckets = append(b.buckets, model.TrafficBucket{Time: t, RxBytes: rx, TxBytes: tx})
	}
	b.samples = util.NewRing[model.TrafficSample](120)
	for i := 120; i > 0; i-- {
		t := now.Add(-time.Duration(i) * 2 * time.Second)
		rx := int64(18e6 + 9e6*math.Sin(float64(i)/9))
		tx := int64(2.4e6 + 1.1e6*math.Sin(float64(i)/7))
		b.samples.Add(model.TrafficSample{
			Time: t, RxBps: rx, TxBps: tx,
			RxTotal: 812_345_678_901, TxTotal: 91_234_567_890,
			MemTotal: 432_799_744, MemAvailable: 261_095_424,
			CPUPercent: 11.4, Conntrack: 428,
		})
	}
}

func (b *Backend) buildLogs(now time.Time) {
	blocked := []struct{ domain, client string }{
		{"ads.tracking.example", "192.168.5.13"},
		{"splash.adserver.example", "192.168.5.11"},
		{"metrics.telemetry.example", "192.168.5.12"},
		{"ads.tracking.example", "192.168.5.15"},
		{"ott-ad.mitv.example", "192.168.5.13"},
		{"beacon.analytics.example", "192.168.5.11"},
		{"ad.doubleclick.example", "192.168.5.12"},
		{"privacy.track.example", "192.168.5.15"},
	}
	for i := 0; i < 60; i++ {
		e := blocked[i%len(blocked)]
		listener := "smart"
		if e.client == "192.168.5.13" || e.client == "192.168.5.15" {
			listener = "real"
		}
		b.logs.Add(dnsguard.LogEntry{
			Time: now.Add(-time.Duration(i*37) * time.Second), Domain: e.domain,
			QType: 1, Client: e.client, Action: "blocked", RCode: 3, Reason: "list match",
			ElapsedMS: 1, Listener: listener, Upstream: "adblock",
		})
		b.blocked++
	}
	allowed := []struct {
		domain, client, listener, upstream string
		cached                             bool
		answers                            []string
	}{
		{"video.example", "192.168.5.11", "smart", "127.0.0.1:1053", false, []string{"198.18.0.21"}},
		{"api.openai.com", "192.168.5.12", "smart", "127.0.0.1:1053", false, []string{"198.18.0.42"}},
		{"www.baidu.com", "192.168.5.13", "real", "alidns-doh", true, []string{"110.242.68.66"}},
		{"nas.lan", "192.168.5.12", "real", "lan-host", false, []string{"192.168.5.10"}},
		{"music.example", "192.168.5.11", "smart", "127.0.0.1:1053", false, []string{"198.18.0.35"}},
	}
	for i := 0; i < 30; i++ {
		e := allowed[i%len(allowed)]
		b.logs.Add(dnsguard.LogEntry{
			Time: now.Add(-time.Duration(i*61) * time.Second), Domain: e.domain,
			QType: 1, Client: e.client, Action: "allowed", RCode: 0,
			ElapsedMS: 12, Listener: e.listener, Upstream: e.upstream, Cached: e.cached, Answers: e.answers,
		})
		b.allowed++
	}
}

// sample plugin schemas are real ui-schema.json documents.
const wireguardSchema = `{
  "version": 1,
  "title": "WireGuard 远程回家",
  "description": "手机 5G 通过家庭公网 IPv6 直连回家，无中转限速。",
  "sections": [
    {
      "id": "tunnel",
      "title": "隧道",
      "fields": [
        {"key": "listen_port", "label": "监听端口", "type": "number", "min": 1024, "max": 65535, "default": 51820, "required": true, "help": "公网 IPv6 上开放的 UDP 端口"},
        {"key": "private_key", "label": "私钥", "type": "password", "required": true, "secret": true, "help": "只在路由器本地保存"},
        {"key": "address", "label": "接口地址", "type": "text", "default": "fd00::1/64", "required": true, "pattern": "^[0-9a-fA-F:]+/[0-9]{1,3}$"},
        {"key": "mtu", "label": "MTU", "type": "number", "min": 1280, "max": 1500, "default": 1420}
      ]
    },
    {
      "id": "peers",
      "title": "对端",
      "fields": [
        {"key": "peer_name", "label": "设备名", "type": "text", "max_length": 32, "default": "my-phone"},
        {"key": "peer_public_key", "label": "对端公钥", "type": "text", "required": true},
        {"key": "peer_allowed_ips", "label": "允许网段", "type": "text", "default": "fd00::/64,192.168.5.0/24"},
        {"key": "keepalive", "label": "保活秒数", "type": "select", "default": "25",
          "options": [{"value": "0", "label": "关闭"}, {"value": "25", "label": "25 秒"}, {"value": "60", "label": "60 秒"}]}
      ]
    }
  ]
}`

const socatSchema = `{
  "version": 1,
  "title": "IPv6 → IPv4 端口转发",
  "fields": [
    {"key": "listen_port", "label": "监听端口", "type": "number", "min": 1024, "max": 65535, "default": 8443, "required": true},
    {"key": "target_host", "label": "目标主机", "type": "text", "default": "192.168.5.20", "required": true, "placeholder": "NAS 的 IPv4 地址"},
    {"key": "target_port", "label": "目标端口", "type": "number", "min": 1, "max": 65535, "default": 443, "required": true},
    {"key": "proto", "label": "协议", "type": "select", "default": "tcp",
      "options": [{"value": "tcp", "label": "TCP"}, {"value": "udp", "label": "UDP"}]},
    {"key": "enabled", "label": "启用", "type": "boolean", "default": true}
  ]
}`

const gatewaySchema = `{
  "version": 1,
  "title": "HTTPS 反向代理",
  "sections": [
    {
      "id": "site",
      "title": "站点",
      "fields": [
        {"key": "domain", "label": "域名", "type": "text", "required": true, "placeholder": "home.example.com", "pattern": "^[a-z0-9.-]+$"},
        {"key": "upstream", "label": "后端地址", "type": "text", "default": "http://192.168.5.20:8123", "required": true},
        {"key": "listen_port", "label": "监听端口", "type": "number", "min": 1024, "max": 65535, "default": 9443}
      ]
    },
    {
      "id": "tls",
      "title": "证书",
      "fields": [
        {"key": "acme_email", "label": "ACME 邮箱", "type": "text", "placeholder": "you@example.com"},
        {"key": "acme_enabled", "label": "自动续期", "type": "boolean", "default": true},
        {"key": "hsts", "label": "HSTS", "type": "boolean", "default": true}
      ]
    }
  ]
}`

func (b *Backend) buildPlugins(now time.Time) {
	add := func(p plugins.Installed) {
		cp := p
		b.plugins[p.ID] = &cp
		b.porder = append(b.porder, p.ID)
	}
	add(plugins.Installed{
		ID: "vpn-wireguard", Name: "WireGuard 远程回家", Version: "1.0.2",
		Description: "手机 5G 经家庭公网 IPv6 直连回家", Author: "zteplus", License: "MIT",
		Enabled: true, Running: true, Autostart: true, MemoryMB: 12,
		Ports: []plugins.PortSpec{{Port: 51820, Proto: "udp", Purpose: "wireguard"}},
		Entry: "bin", BinarySHA256: strings.Repeat("1a", 32), PackageSHA256: strings.Repeat("2b", 32),
		Signed: true, InstalledAt: now.Add(-48 * time.Hour), Files: []string{"bin", "manifest.json", "ui-schema.json"},
		UI: json.RawMessage(wireguardSchema), PID: 2210,
		Config: map[string]any{"listen_port": 51820, "address": "fd00::1/64", "mtu": 1420, "peer_name": "my-phone", "keepalive": "25",
			"private_key": "devmock-only-not-a-real-key", "peer_public_key": "devmock-peer-pub"},
	})
	add(plugins.Installed{
		ID: "net-socat-relay", Name: "IPv6 端口转发", Version: "0.9.4",
		Description: "把公网 IPv6 端口转发到仅支持 IPv4 的 NAS 服务", Author: "zteplus", License: "GPL-2.0",
		Enabled: true, Running: true, Autostart: true, MemoryMB: 4,
		Ports: []plugins.PortSpec{{Port: 8443, Proto: "tcp", Purpose: "relay"}},
		Entry: "bin", BinarySHA256: strings.Repeat("3c", 32), PackageSHA256: strings.Repeat("4d", 32),
		Signed: false, InstalledAt: now.Add(-20 * time.Hour), Files: []string{"bin", "manifest.json", "ui-schema.json"},
		UI: json.RawMessage(socatSchema), PID: 2214,
		Config: map[string]any{"listen_port": 8443, "target_host": "192.168.5.20", "target_port": 443, "proto": "tcp", "enabled": true},
	})
	add(plugins.Installed{
		ID: "http-gateway", Name: "HTTPS 反向代理", Version: "1.1.0",
		Description: "给 NAS / Home Assistant 配独立 HTTPS 域名并自动续期", Author: "zteplus", License: "MIT",
		Enabled: false, Running: false, Autostart: false, MemoryMB: 18,
		Ports: []plugins.PortSpec{{Port: 9443, Proto: "tcp", Purpose: "https"}},
		Entry: "bin", BinarySHA256: strings.Repeat("5e", 32), PackageSHA256: strings.Repeat("6f", 32),
		Signed: true, InstalledAt: now.Add(-5 * time.Hour), Files: []string{"bin", "manifest.json", "ui-schema.json"},
		UI:     json.RawMessage(gatewaySchema),
		Config: map[string]any{"domain": "home.example.com", "upstream": "http://192.168.5.20:8123", "listen_port": 9443, "acme_email": "", "acme_enabled": true, "hsts": true},
	})
}

func (b *Backend) buildNotifications() {
	b.notifications = server.NotificationView{
		CooldownMinutes: 10,
		Preferences: map[string]bool{
			model.EventPCDN: true, model.EventSafeMode: true,
			model.EventCoreCrash: true, model.EventLowSpace: true,
		},
		Channels: []stewards.MaskedChannel{
			{ID: "pushplus", Enabled: true, Target: "token:abc…xyz"},
			{ID: "serverchan", Enabled: false},
			{ID: "wecom", Enabled: true, Target: "https://qyapi.weixin.qq.com/…"},
			{ID: "bark", Enabled: false},
			{ID: "telegram", Enabled: false},
			{ID: "webhook", Enabled: false},
		},
	}
	b.deliveries.Add(stewards.Delivery{Time: b.now().Add(-35 * time.Minute), Event: model.EventPCDN, Channel: "pushplus", OK: true})
	b.deliveries.Add(stewards.Delivery{Time: b.now().Add(-34 * time.Minute), Event: model.EventPCDN, Channel: "wecom", OK: true})
}

// startCoreMock runs a small mihomo/meow-compatible REST + WebSocket API.
func (b *Backend) startCoreMock() error {
	mux := http.NewServeMux()
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			secret := b.cfg.Core.APISecret
			if r.Header.Get("Authorization") != "Bearer "+secret && r.URL.Query().Get("token") != secret {
				http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/version", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"version": "v0.31.1-dev-mock", "meta": true})
	}))
	mux.HandleFunc("/configs", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, map[string]any{
			"port": 7890, "mixed-port": 7890, "redir-port": 7892, "mode": "rule",
			"allow-lan": false, "log-level": "info", "ipv6": false,
			"tun": map[string]any{"enable": b.mode == model.ModeTunOnly, "stack": "system", "device": "tun0"},
			"dns": map[string]any{"enable": true, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.0/16"},
		})
	}))
	// Proxy selectors are stateful: PUT /proxies/<group> persists `now`, and
	// the next GET /proxies reflects it (the same contract as meow-rs).
	mux.HandleFunc("/proxies", auth(func(w http.ResponseWriter, r *http.Request) {
		b.coreMu.Lock()
		now := map[string]string{}
		for k, v := range b.coreSel {
			now[k] = v
		}
		b.coreMu.Unlock()
		proxies := map[string]any{}
		for _, group := range mockProxyGroups {
			proxies[group.Name] = map[string]any{
				"name": group.Name, "type": "Selector", "now": now[group.Name],
				"all": group.Members, "alive": true, "udp": true, "xudp": true,
			}
		}
		for name, typ := range mockProxyNodes {
			proxies[name] = map[string]any{
				"name": name, "type": typ, "alive": true, "udp": true, "xudp": true,
				"history": []map[string]any{{"time": b.now().Format(time.RFC3339), "delay": 42}},
			}
		}
		proxies["DIRECT"] = map[string]any{"name": "DIRECT", "type": "Direct", "alive": true, "udp": true}
		proxies["REJECT"] = map[string]any{"name": "REJECT", "type": "Reject", "alive": true, "udp": true}
		writeJSON(w, map[string]any{"proxies": proxies})
	}))
	mux.HandleFunc("/proxies/", auth(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/")
		for _, group := range mockProxyGroups {
			if group.Name != name {
				continue
			}
			switch r.Method {
			case http.MethodPut:
				var body struct {
					Name string `json:"name"`
				}
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
					http.Error(w, `{"message":"invalid body"}`, http.StatusBadRequest)
					return
				}
				valid := false
				for _, m := range group.Members {
					if m == body.Name {
						valid = true
						break
					}
				}
				if !valid {
					http.Error(w, `{"message":"proxy not in group"}`, http.StatusBadRequest)
					return
				}
				b.coreMu.Lock()
				b.coreSel[name] = body.Name
				b.coreMu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			case http.MethodGet, http.MethodHead:
				b.coreMu.Lock()
				cur := b.coreSel[name]
				b.coreMu.Unlock()
				writeJSON(w, map[string]any{"name": group.Name, "type": "Selector", "now": cur, "all": group.Members, "alive": true})
				return
			default:
				http.Error(w, `{"message":"method not allowed"}`, http.StatusMethodNotAllowed)
				return
			}
		}
		// Node delay probes (and any unknown node) stay harmless.
		b.mu.Lock()
		delay := 40 + b.rng.Intn(60)
		b.mu.Unlock()
		writeJSON(w, map[string]any{"delay": delay})
	}))
	mux.HandleFunc("/group/", auth(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		d1 := 38 + b.rng.Intn(25)
		d2 := 52 + b.rng.Intn(35)
		b.mu.Unlock()
		writeJSON(w, map[string]int{"香港 01": d1, "日本 02": d2})
	}))
	mux.HandleFunc("/providers/proxies", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"providers": map[string]any{}})
	}))
	mux.HandleFunc("/providers/rules", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"providers": map[string]any{}})
	}))
	mux.HandleFunc("/rules", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"rules": []map[string]any{
			{"type": "RuleSet", "payload": "ads", "proxy": "REJECT"},
			{"type": "GeoIP", "payload": "CN", "proxy": "DIRECT"},
			{"type": "Match", "payload": "", "proxy": "PROXY"},
		}})
	}))
	mux.HandleFunc("/connections", auth(func(w http.ResponseWriter, r *http.Request) {
		snap := func() any {
			b.mu.Lock()
			rx, tx := b.wan.RxBytesTotal, b.wan.TxBytesTotal
			b.mu.Unlock()
			return map[string]any{
				"downloadTotal": rx, "uploadTotal": tx,
				"connections": []map[string]any{}, "memory": 13_348_864,
			}
		}
		if isWSUpgrade(r) {
			b.serveMockWS(w, r, 1500*time.Millisecond, snap)
			return
		}
		writeJSON(w, snap())
	}))
	mux.HandleFunc("/traffic", auth(func(w http.ResponseWriter, r *http.Request) {
		snap := func() any {
			b.mu.Lock()
			up := int64(b.wan.TxBps / 8)
			down := int64(b.wan.RxBps / 8)
			b.mu.Unlock()
			if up == 0 && down == 0 {
				up, down = 2_400_000, 18_000_000
			}
			return map[string]any{"up": up, "down": down}
		}
		if isWSUpgrade(r) {
			b.serveMockWS(w, r, time.Second, snap)
			return
		}
		writeJSON(w, snap())
	}))
	mux.HandleFunc("/memory", auth(func(w http.ResponseWriter, r *http.Request) {
		snap := func() any {
			return map[string]any{"inuse": 13_348_864, "oslimit": 0}
		}
		if isWSUpgrade(r) {
			b.serveMockWS(w, r, time.Second, snap)
			return
		}
		writeJSON(w, snap())
	}))
	mux.HandleFunc("/logs", auth(func(w http.ResponseWriter, r *http.Request) {
		snap := func() any {
			return map[string]any{"type": "info", "payload": "dev-mock: meow-rs core healthy"}
		}
		if isWSUpgrade(r) {
			b.serveMockWS(w, r, 4*time.Second, snap)
			return
		}
		writeJSON(w, snap())
	}))
	mux.HandleFunc("/", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"mock": true, "path": r.URL.Path})
	}))
	b.coreSrv = httptest.NewServer(mux)
	return nil
}

func isWSUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && r.Header.Get("Sec-WebSocket-Key") != ""
}

// serveMockWS completes an RFC 6455 handshake using only the standard library
// and pushes periodic JSON text frames until the client disconnects or Close().
func (b *Backend) serveMockWS(w http.ResponseWriter, r *http.Request, interval time.Duration, payload func() any) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, `{"message":"hijack unsupported"}`, http.StatusInternalServerError)
		return
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
	if err := rw.Flush(); err != nil {
		return
	}

	clientGone := make(chan struct{})
	go func() {
		defer close(clientGone)
		buf := make([]byte, 256)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()

	send := func() error {
		data, err := json.Marshal(payload())
		if err != nil {
			return err
		}
		var hdr []byte
		switch {
		case len(data) < 126:
			hdr = []byte{0x81, byte(len(data))}
		case len(data) < 65536:
			hdr = make([]byte, 4)
			hdr[0], hdr[1] = 0x81, 126
			binary.BigEndian.PutUint16(hdr[2:], uint16(len(data)))
		default:
			hdr = make([]byte, 10)
			hdr[0], hdr[1] = 0x81, 127
			binary.BigEndian.PutUint64(hdr[2:], uint64(len(data)))
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(hdr); err != nil {
			return err
		}
		_, err = conn.Write(data)
		return err
	}

	if err := send(); err != nil {
		return
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-clientGone:
			return
		case <-b.coreDone:
			return
		case <-r.Context().Done():
			return
		case <-tk.C:
			if err := send(); err != nil {
				return
			}
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// ---- server.Backend ----

// PasswordHash implements server.Backend.
func (b *Backend) PasswordHash() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.passwordHash
}

// SetPasswordHash implements server.Backend.
func (b *Backend) SetPasswordHash(hash string) error {
	b.mu.Lock()
	b.passwordHash = hash
	b.sessionEpoch++
	b.mu.Unlock()
	return nil
}

// SetInitialPassword implements server.Backend; the guard is atomic.
func (b *Backend) SetInitialPassword(hash string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.passwordHash != "" {
		return config.ErrAlreadySetup
	}
	b.passwordHash = hash
	return nil
}

// HAToken implements server.Backend.
func (b *Backend) HAToken() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.haToken
}

// HATokenStatus implements server.Backend without exposing the plaintext token.
func (b *Backend) HATokenStatus() server.HATokenStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.haToken == "" {
		return server.HATokenStatus{Configured: false}
	}
	return server.HATokenStatus{Configured: true, Masked: server.MaskToken(b.haToken)}
}

// RotateHAToken implements server.Backend.
func (b *Backend) RotateHAToken() (server.HATokenStatus, error) {
	tok, err := util.RandomToken(32)
	if err != nil {
		return server.HATokenStatus{}, err
	}
	b.mu.Lock()
	b.haToken = tok
	b.mu.Unlock()
	return server.HATokenStatus{
		Configured: true,
		Masked:     server.MaskToken(tok),
		Token:      tok,
	}, nil
}

// DeleteHAToken implements server.Backend.
func (b *Backend) DeleteHAToken() error {
	b.mu.Lock()
	b.haToken = ""
	b.mu.Unlock()
	return nil
}

// SessionSecret implements server.Backend.
func (b *Backend) SessionSecret() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sessionSecret
}

// SessionEpoch implements server.Backend.
func (b *Backend) SessionEpoch() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sessionEpoch < 1 {
		return 1
	}
	return b.sessionEpoch
}

// BumpSessionEpoch implements server.Backend.
func (b *Backend) BumpSessionEpoch() (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sessionEpoch++
	return b.sessionEpoch, nil
}

// Status implements server.Backend.
func (b *Backend) Status() model.Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	wan := b.wan
	wan.UpdatedAt = now
	ipv4Proxy := b.mockIPv4ProxyLocked()
	dnsCap := b.mockDNSCaptureLocked()
	adReal := !b.safeMode && b.cfg.Adblock.Enabled && b.mockLocalDNSNeededLocked()
	adSmart := !b.safeMode && b.cfg.Adblock.Enabled && b.mockSmartDNSNeededLocked()
	var rss uint64
	var pid int
	if b.coreRunning {
		rss = 12_884 * 1024
		pid = 1901
	}
	st := model.Status{
		Time: now, Version: model.Version, Build: "dev-mock",
		UptimeS:       int64(now.Sub(b.started).Seconds()),
		Mode:          b.mode,
		PreferredMode: b.cfg.Proxy.PreferredMode(),
		Explicit:      7890, SafeMode: b.safeMode,
		UpdatePending: b.updateState.Pending,
		Core: model.CoreStatus{
			Driver: "meow-rs", Running: b.coreRunning, State: b.coreStateLocked(),
			Version: "v0.31.1-dev-mock", Meta: true, TunStack: "system",
			ConfigSHA256: b.coreSHA, LKG: !b.lkgAt.IsZero(), LKGAt: b.lkgAt,
			RSSBytes: rss, PID: pid,
		},
		Recovery: model.RecoveryStatus{
			State: b.coreStateLocked(), CrashesInWindow: len(b.crashes), SafeMode: b.safeMode,
			LastAction: b.lastAction,
		},
		WAN: wan,
		Adblock: model.AdblockStatus{
			SmartRunning: adSmart, RealRunning: adReal,
			CaptureActive: !b.safeMode && b.cfg.Adblock.Enabled && dnsCap && (adSmart || adReal),
			Enabled:       b.cfg.Adblock.Enabled, Paused: b.pausedLocked() != nil,
			PausedUntil: b.pausedLocked(), PauseRemainingS: b.pauseLeftLocked(),
			BlockMode: "nxdomain", AntiDOT: b.cfg.Dataplane.AntiDOT, QuicReject: b.cfg.Dataplane.QuicReject,
			BlockedToday: b.blocked, AllowedToday: b.allowed,
			BlocklistDomains: b.blocklists, WhitelistDomains: len(b.whitelist), BlacklistDomains: len(b.blacklist),
			Lists: []string{"category-ads-all.mrs", "ott-ads.mrs"},
		},
		Devices: b.summaryLocked(),
		Plugins: b.pluginSummaryLocked(),
		Storage: model.StorageStatus{
			PluginFreeBytes: 22_564_480, PluginFloorBytes: config.DefaultFlashFloorBytes,
			PluginInstallableBytes: max(0, 22_564_480-config.DefaultFlashFloorBytes),
			PluginTotalBytes:       31_457_280, PluginInstalledBytes: 4_850_000, RuntimeFreeBytes: 67_108_864,
		},
		Stewards: []model.StewardStatus{
			{ID: "sec-guard", Name: "安全护盾", Enabled: true, State: "active", Summary: "8085/8086 仅 LAN 可达"},
			{ID: "net-monitor", Name: "流量监控", Enabled: true, State: "active", Summary: "2s 实时 + 24h 曲线"},
			{ID: "device-policy", Name: "设备分流", Enabled: true, State: "active"},
			{ID: "vendor-orch", Name: "UU/玩辰共存", Enabled: true, State: "coexist"},
			{ID: "notify-center", Name: "通知中心", Enabled: true, State: "ready"},
			{ID: "home-ha-bridge", Name: "Home Assistant", Enabled: true, State: "ready"},
			{ID: "ipv6-guard", Name: "IPv6 端口放行", Enabled: true, State: "ready"},
			{ID: "wol-pro", Name: "网络唤醒", Enabled: true, State: "ready"},
		},
		Alerts:     append([]model.Alert(nil), b.alerts...),
		Onboarding: b.onboardingStatusLocked(),
		Clock: &model.ClockStatus{
			Time: now.UTC().Format(time.RFC3339), BuildEpoch: clock.BuildEpoch().Format(time.RFC3339),
			SNTPOK: true, Suspect: now.Before(clock.BuildEpoch()),
		},
		IPv4Proxy:  ipv4Proxy,
		DNSCapture: dnsCap,
		IPv6Direct: true,
		Model:      "BE5100 / ZXSLC SR7100 (dev-mock)",
		Kernel:     "5.4.196",
	}
	return st
}

// Hardware implements server.Backend for dev-mock mode.
func (b *Backend) Hardware() hwprofile.Profile {
	return hwprofile.Profile{
		BoardType:     "SR7100",
		CPUName:       "ZX279133",
		CPUCores:      2,
		RAMMB:         512,
		MemTotalBytes: 422 << 20,
		FlashMB:       128,
		Tier:          hwprofile.TierStandard,
		ConntrackMax:  20000,
		FFEMaxFlows:   40000,
		WiFiVendor:    "mediatek",
		HasMLO:        false,
		Ports: []hwprofile.EthPort{
			{Name: "eth0", MaxSpeedMbps: 1000, Role: "wan", LinkUp: true},
			{Name: "eth1", MaxSpeedMbps: 1000, Role: "lan", LinkUp: true},
			{Name: "eth2", MaxSpeedMbps: 1000, Role: "lan", LinkUp: false},
			{Name: "eth3", MaxSpeedMbps: 1000, Role: "lan", LinkUp: false},
		},
		Radios: []hwprofile.RadioSummary{
			{Iface: "wlan0", Band: "2.4G", Channel: 6, WidthMHz: 20, TxPowerDBm: 20, ClientCount: 2},
			{Iface: "wlan1", Band: "5G", Channel: 149, WidthMHz: 160, TxPowerDBm: 23, ClientCount: 3},
		},
		USB:          hwprofile.USBInfo{Present: false},
		Capabilities: []string{hwprofile.CapWiFiMediaTek},
		Limits:       hwprofile.LimitsForTier(hwprofile.TierStandard),
	}
}

func (b *Backend) mockHasActiveLANHostsLocked() bool {
	for _, h := range b.cfg.DNS.Hosts {
		if h.Enabled {
			return true
		}
	}
	return false
}

func (b *Backend) mockLocalDNSNeededLocked() bool {
	return b.cfg.Adblock.Enabled || len(b.cfg.DNS.Upstreams) > 0 || b.mockHasActiveLANHostsLocked()
}

func (b *Backend) mockSmartDNSNeededLocked() bool {
	return (b.mode == model.ModeHybrid || b.mode == model.ModeTunOnly) &&
		(b.cfg.Adblock.Enabled || b.mockHasActiveLANHostsLocked())
}

func (b *Backend) mockIPv4ProxyLocked() bool {
	return !b.safeMode && b.coreRunning && (b.mode == model.ModeHybrid || b.mode == model.ModeTunOnly)
}

func (b *Backend) mockDNSCaptureLocked() bool {
	if b.safeMode {
		return false
	}
	if b.mockIPv4ProxyLocked() {
		return true
	}
	return (b.mode == model.ModeBypass || b.mode == model.ModeExplicit) && b.mockLocalDNSNeededLocked()
}

func (b *Backend) coreStateLocked() string {
	if b.safeMode {
		return "safe_mode"
	}
	if !b.coreRunning {
		return "stopped"
	}
	return "running"
}

func (b *Backend) pausedLocked() *time.Time {
	if b.pausedUntil == nil {
		return nil
	}
	if !b.now().Before(*b.pausedUntil) {
		b.pausedUntil = nil
		return nil
	}
	u := *b.pausedUntil
	return &u
}

func (b *Backend) pauseLeftLocked() int {
	u := b.pausedLocked()
	if u == nil {
		return 0
	}
	return int(u.Sub(b.now()).Seconds() + 0.999)
}

func (b *Backend) summaryLocked() model.DeviceSummary {
	sum := model.DeviceSummary{Total: len(b.order)}
	for _, mac := range b.order {
		d := b.devices[mac]
		if d.Online {
			sum.Online++
		}
	}
	return sum
}

func (b *Backend) pluginSummaryLocked() model.PluginSummary {
	sum := model.PluginSummary{Installed: len(b.porder), MemoryCapMB: 32, FlashFreeBytes: 22_564_480, FlashFloorBytes: config.DefaultFlashFloorBytes}
	for _, id := range b.porder {
		p := b.plugins[id]
		if p.Enabled {
			sum.MemoryUsedMB += p.MemoryMB
		}
		if p.Running {
			sum.Running++
		}
	}
	return sum
}

// History implements server.Backend.
func (b *Backend) History() []model.TrafficBucket {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]model.TrafficBucket, len(b.buckets))
	copy(out, b.buckets)
	return out
}

// Live implements server.Backend.
func (b *Backend) Live(n int) []model.TrafficSample { return b.samples.Tail(n) }

// SubscribeTelemetry implements server.Backend.
func (b *Backend) SubscribeTelemetry() (<-chan model.TrafficSample, func()) {
	ch := make(chan model.TrafficSample, 8)
	b.teleMu.Lock()
	b.teleSubs[ch] = struct{}{}
	b.teleMu.Unlock()
	return ch, func() {
		b.teleMu.Lock()
		if _, ok := b.teleSubs[ch]; ok {
			delete(b.teleSubs, ch)
			close(ch)
		}
		b.teleMu.Unlock()
	}
}

// Tick advances the simulation by one 2 s sample and publishes it.
func (b *Backend) Tick() {
	b.mu.Lock()
	now := b.now()
	prev, _ := b.lastSampleLocked()
	rx := int64(16e6 + 10e6*math.Sin(float64(now.Unix())/11))
	tx := int64(2.2e6 + 1.4e6*math.Sin(float64(now.Unix())/7))
	if rx < 0 {
		rx = 0
	}
	if tx < 0 {
		tx = 0
	}
	s := model.TrafficSample{
		Time: now, RxBps: rx, TxBps: tx,
		RxTotal: prev.RxTotal + uint64(rx/8*2), TxTotal: prev.TxTotal + uint64(tx/8*2),
		MemTotal: 432_799_744, MemAvailable: 258_000_000 + uint64(b.rng.Intn(8_000_000)),
		CPUPercent: 8 + float64(b.rng.Intn(90))/10, Conntrack: 380 + b.rng.Intn(120),
	}
	if s.RxTotal < prev.RxTotal {
		s.RxTotal = prev.RxTotal
	}
	if s.TxTotal < prev.TxTotal {
		s.TxTotal = prev.TxTotal
	}
	b.samples.Add(s)
	b.wan.RxBps, b.wan.TxBps = rx, tx
	b.wan.RxBytesTotal, b.wan.TxBytesTotal = s.RxTotal, s.TxTotal
	b.wan.DailyRxBytes += uint64(rx / 8 * 2)
	b.wan.DailyTxBytes += uint64(tx / 8 * 2)
	b.wan.Conntrack = s.Conntrack
	b.wan.Ratio = float64(b.wan.DailyTxBytes) / math.Max(1, float64(b.wan.DailyRxBytes))
	// Roll the 1-minute bucket.
	if len(b.buckets) > 0 {
		last := &b.buckets[len(b.buckets)-1]
		if now.Sub(last.Time) >= time.Minute {
			b.buckets = append(b.buckets, model.TrafficBucket{Time: util.MinuteFloor(now), RxBytes: uint64(rx / 8 * 2), TxBytes: uint64(tx / 8 * 2)})
			if len(b.buckets) > 1440 {
				b.buckets = b.buckets[len(b.buckets)-1440:]
			}
		} else {
			last.RxBytes += uint64(rx / 8 * 2)
			last.TxBytes += uint64(tx / 8 * 2)
		}
	}
	b.mu.Unlock()
	b.teleMu.Lock()
	for ch := range b.teleSubs {
		select {
		case ch <- s:
		default:
		}
	}
	b.teleMu.Unlock()
}

func (b *Backend) lastSampleLocked() (model.TrafficSample, bool) {
	ss := b.samples.Tail(1)
	if len(ss) == 0 {
		return model.TrafficSample{}, false
	}
	return ss[0], true
}

// Devices implements server.Backend.
func (b *Backend) Devices() []model.Device {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]model.Device, 0, len(b.order))
	for _, mac := range b.order {
		if d := b.devices[mac]; d.PauseUntil > 0 && time.Now().Unix() >= d.PauseUntil {
			d.Paused, d.PauseUntil = false, 0
		}
		d := *b.devices[mac]
		if d.Online {
			share := 1.0 / float64(len(b.order))
			d.RxBpsEst = int64(float64(b.wan.RxBps) * share * 2)
			d.TxBpsEst = int64(float64(b.wan.TxBps) * share * 2)
			d.ConnCount = 40 + b.rng.Intn(80)
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Online && !out[j].Online })
	return out
}

func (b *Backend) LabelDevices(req server.DeviceLabels) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, mac := range req.MACs {
		if b.devices[mac] == nil || b.devices[mac].Internal {
			return errors.New("device not found")
		}
	}
	for _, mac := range req.MACs {
		if req.SmartHome != nil {
			b.devices[mac].SmartHome = *req.SmartHome
		}
		if req.Known != nil {
			b.devices[mac].Known = *req.Known
		}
	}
	return nil
}

// UpdateDevice implements server.Backend.
func (b *Backend) UpdateDevice(mac string, patch server.DevicePatch) (model.Device, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	norm, err := util.NormalizeMAC(mac)
	if err != nil {
		return model.Device{}, err
	}
	d, ok := b.devices[norm]
	if !ok {
		return model.Device{}, errors.New("device not found")
	}
	if patch.Alias != nil {
		d.Alias = strings.TrimSpace(*patch.Alias)
	}
	if patch.Role != nil {
		if !patch.Role.Valid() {
			return model.Device{}, errors.New("invalid role")
		}
		d.Role = *patch.Role
	}
	if patch.Route != nil {
		d.Route = *patch.Route
	}
	if d.Role != model.RoleSmart && d.Role != model.RoleGlobal {
		d.Route = ""
	}
	if patch.AdblockBypass != nil {
		d.AdblockBypass = *patch.AdblockBypass
	}
	if patch.Known != nil {
		d.Known = *patch.Known
	}
	if patch.UUCoexist != nil {
		d.UUCoexist = *patch.UUCoexist
	}
	if patch.SmartHome != nil {
		d.SmartHome = *patch.SmartHome
	}
	if patch.Paused != nil {
		if *patch.Paused && (patch.PauseMinutes < 0 || patch.PauseMinutes > 1440) {
			return model.Device{}, errors.New("暂停时长需在 1 至 1440 分钟之间")
		}
		d.Paused = *patch.Paused
		d.PauseUntil = 0
		if d.Paused && patch.PauseMinutes > 0 {
			d.PauseUntil = time.Now().Add(time.Duration(patch.PauseMinutes) * time.Minute).Unix()
		}
	}
	b.lastAction = "device policy updated: " + norm
	return *d, nil
}

// SetMode implements server.Backend.
func (b *Backend) SetMode(ctx context.Context, mode model.Mode) error {
	if !mode.Valid() {
		return errors.New("invalid mode")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.safeMode && mode != model.ModeBypass {
		return errors.New("safe mode: only bypass is allowed until you exit safe mode")
	}
	old := b.mode
	if mode == model.ModeBypass {
		if old == model.ModeHybrid || old == model.ModeExplicit || old == model.ModeTunOnly {
			b.cfg.Proxy.LastActiveMode = old
		}
	} else {
		b.cfg.Proxy.LastActiveMode = mode
	}
	b.mode = mode
	b.cfg.Proxy.Mode = mode
	b.coreRunning = mode != model.ModeBypass
	b.lastAction = "mode switched to " + string(mode)
	return nil
}

// CoreStatus implements server.Backend.
func (b *Backend) CoreStatus() model.CoreStatus {
	return b.Status().Core
}

// RestartCore implements server.Backend.
func (b *Backend) RestartCore(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.coreRunning = b.mode != model.ModeBypass
	b.coreSHA = strings.Repeat("d4c3b2a1", 8)
	b.lastAction = "core restarted"
	return nil
}

const defaultMockCoreYAML = "# generated by zteplus (dev-mock)\nmixed-port: 7890\nredir-port: 7892\nmode: rule\n" +
	"external-controller: \"127.0.0.1:9090\"\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: \"198.18.0.0/16\"\n" +
	"  nameserver:\n    - \"127.0.0.1:53\"\n"

// CoreConfig implements server.Backend.
func (b *Backend) CoreConfig() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.coreYAML != "" {
		return b.coreYAML, nil
	}
	return defaultMockCoreYAML, nil
}

// UpdateCoreConfig implements server.Backend.
func (b *Backend) UpdateCoreConfig(ctx context.Context, yamlText string) error {
	if strings.TrimSpace(yamlText) == "" {
		return errors.New("empty config")
	}
	b.mu.Lock()
	b.coreGen++
	gen := b.coreGen
	b.coreYAML = yamlText
	b.coreCustom = yamlText != defaultMockCoreYAML
	b.updating = true
	b.lastAction = "candidate config validating"
	b.mu.Unlock()
	go func() {
		select {
		case <-time.After(1500 * time.Millisecond):
		case <-b.coreDone:
			return
		}
		b.mu.Lock()
		if b.coreGen == gen {
			b.updating = false
			b.coreSHA = util.SHA256Hex([]byte(yamlText))
			b.lkgAt = b.now()
			b.lastAction = "config promoted to LKG"
		}
		b.mu.Unlock()
	}()
	return nil
}

// ResetCoreConfig implements server.Backend.
func (b *Backend) ResetCoreConfig(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mode == model.ModeBypass {
		return errors.New("当前为原厂直连模式，请先切换至智能代理模式")
	}
	if b.safeMode {
		return errors.New("当前处于安全模式，请先退出安全模式")
	}
	b.coreGen++
	b.coreYAML = defaultMockCoreYAML
	b.coreCustom = false
	b.updating = false
	b.coreSHA = util.SHA256Hex([]byte(defaultMockCoreYAML))
	b.lkgAt = b.now()
	b.lastAction = "core config reset to managed defaults"
	return nil
}

// Adblock implements server.Backend.
func (b *Backend) Adblock() model.AdblockStatus {
	return b.Status().Adblock
}

// SetAdblockEnabled implements server.Backend.
func (b *Backend) SetAdblockEnabled(ctx context.Context, enabled bool) (model.AdblockStatus, error) {
	b.mu.Lock()
	b.cfg.Adblock.Enabled = enabled
	b.pausedUntil = nil
	if enabled {
		b.lastAction = "adblock enabled"
	} else {
		b.lastAction = "adblock disabled"
	}
	b.mu.Unlock()
	return b.Status().Adblock, nil
}

// PauseAdblock implements server.Backend.
func (b *Backend) PauseAdblock(minutes int) (time.Time, error) {
	if minutes <= 0 {
		minutes = 5
	}
	if minutes > 1440 {
		return time.Time{}, errors.New("minutes must be 1..1440")
	}
	b.mu.Lock()
	until := b.now().Add(time.Duration(minutes) * time.Minute)
	b.pausedUntil = &until
	b.lastAction = "adblock paused"
	b.mu.Unlock()
	return until, nil
}

// ResumeAdblock implements server.Backend.
func (b *Backend) ResumeAdblock() error {
	b.mu.Lock()
	b.pausedUntil = nil
	b.lastAction = "adblock resumed"
	b.mu.Unlock()
	return nil
}

// AdblockLogs implements server.Backend.
func (b *Backend) AdblockLogs(n int) []dnsguard.LogEntry {
	if n <= 0 {
		return b.logs.Snapshot()
	}
	return b.logs.Tail(n)
}

func (b *Backend) ManualRules() ([]string, []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Sorted(maps.Keys(b.whitelist)), slices.Sorted(maps.Keys(b.blacklist))
}

// AddWhitelist implements server.Backend.
func (b *Backend) AddWhitelist(domain string) error {
	d, err := dnsguard.NormalizeDomain(domain)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.whitelist[d] = true
	delete(b.blacklist, d)
	b.logs.Add(dnsguard.LogEntry{Time: b.now(), Domain: d, QType: 1, Client: "console", Action: "whitelisted", RCode: 0, Reason: "user whitelist"})
	b.mu.Unlock()
	return nil
}

// RemoveWhitelist implements server.Backend.
func (b *Backend) RemoveWhitelist(domain string) error {
	d, err := dnsguard.NormalizeDomain(domain)
	if err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.whitelist, d)
	b.mu.Unlock()
	return nil
}

// AddBlacklist implements server.Backend.
func (b *Backend) AddBlacklist(domain string) error {
	d, err := dnsguard.NormalizeDomain(domain)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.blacklist[d] = true
	delete(b.whitelist, d)
	b.mu.Unlock()
	return nil
}

// RemoveBlacklist implements server.Backend.
func (b *Backend) RemoveBlacklist(domain string) error {
	d, err := dnsguard.NormalizeDomain(domain)
	if err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.blacklist, d)
	b.mu.Unlock()
	return nil
}

// Plugins implements server.Backend.  Secret config fields are masked in the
// list view, exactly like the production manager.
func (b *Backend) Plugins() []plugins.Installed {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]plugins.Installed, 0, len(b.porder))
	for _, id := range b.porder {
		p := *b.plugins[id]
		if b.plugins[id].Enabled {
			p.Running = b.plugins[id].PID != 0
		}
		if schema, err := plugins.ParseUISchema(p.UI); err == nil {
			p.Config = schema.MaskSecrets(p.Config)
		}
		out = append(out, p)
	}
	return out
}

// InstallPlugin implements server.Backend.  The dev mock parses the real
// archive so the UI can exercise the upload path end-to-end.
func (b *Backend) InstallPlugin(ctx context.Context, cpkPath string) (plugins.Installed, error) {
	return b.PluginPackage(ctx, cpkPath, plugins.PackageRequest{})
}
func (b *Backend) PluginPackage(ctx context.Context, cpkPath string, req plugins.PackageRequest) (plugins.Installed, error) {
	dir, err := osMkdirTemp()
	if err != nil {
		return plugins.Installed{}, err
	}
	defer osRemoveAll(dir)
	arch, err := plugins.ParseArchive(cpkPath, dir)
	if err != nil {
		return plugins.Installed{}, err
	}
	defer arch.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.plugins[arch.Manifest.ID]
	if err := req.Check(arch, old); err != nil {
		return plugins.Installed{}, err
	}
	rec := plugins.Installed{
		ID: arch.Manifest.ID, Name: arch.Manifest.Name, Version: arch.Manifest.Version,
		Description: arch.Manifest.Description, Author: arch.Manifest.Author,
		License: arch.Manifest.License, Enabled: true, Autostart: arch.Manifest.Autostart,
		MemoryMB: arch.Manifest.MemoryMB, Ports: arch.Manifest.Ports, Entry: arch.Manifest.Entry,
		BinarySHA256: arch.Manifest.BinarySHA256, PackageSHA256: arch.SHA256,
		Signed: len(arch.Signature) > 0, InstalledAt: b.now(),
		Files: []string{"bin", "manifest.json", "ui-schema.json"}, UI: json.RawMessage(arch.UISchema),
		Config: map[string]any{},
	}
	if schema, err := plugins.ParseUISchema(arch.UISchema); err == nil {
		rec.Config = schema.Defaults()
	}
	if old != nil {
		rec.Enabled = old.Enabled
		rec.Running = old.Running
		rec.Autostart = old.Autostart
	}
	if req.Preview {
		rec.UI = nil
		rec.Config = nil
		rec.FlashBytes = arch.Size
		if old != nil {
			rec.PreviousVersion = old.Version
			rec.PreviousSHA = old.PackageSHA256
		}
		return rec, nil
	}
	if old == nil {
		b.porder = append(b.porder, rec.ID)
	} else {
		rec.Config = old.Config
	}
	b.plugins[rec.ID] = &rec
	rec.Config = nil
	return rec, nil
}

// UninstallPlugin implements server.Backend.
func (b *Backend) UninstallPlugin(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.plugins[id]; !ok {
		return errors.New("plugin not found")
	}
	delete(b.plugins, id)
	kept := b.porder[:0]
	for _, x := range b.porder {
		if x != id {
			kept = append(kept, x)
		}
	}
	b.porder = kept
	return nil
}

// StartPlugin implements server.Backend.
func (b *Backend) StartPlugin(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.plugins[id]
	if !ok {
		return errors.New("plugin not found")
	}
	if !p.Enabled {
		return errors.New("plugin is disabled")
	}
	p.Running = true
	p.PID = 3000 + len(b.porder)
	return nil
}

// StopPlugin implements server.Backend.
func (b *Backend) StopPlugin(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.plugins[id]
	if !ok {
		return errors.New("plugin not found")
	}
	p.Running = false
	p.PID = 0
	return nil
}

// SetPluginEnabled implements server.Backend.
func (b *Backend) SetPluginEnabled(id string, enabled bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.plugins[id]
	if !ok {
		return errors.New("plugin not found")
	}
	if enabled {
		capMB := b.pluginSummaryLocked().MemoryCapMB
		if capMB <= 0 {
			capMB = 32
		}
		used := 0
		for _, other := range b.plugins {
			if other.Enabled && other.ID != id {
				used += other.MemoryMB
			}
		}
		if used+p.MemoryMB > capMB {
			return fmt.Errorf("plugins: gate memory: enabling would need %d MiB, cap %d MiB", used+p.MemoryMB, capMB)
		}
	} else {
		p.Running = false
		p.PID = 0
	}
	p.Enabled = enabled
	return nil
}

// PluginSchema implements server.Backend.
func (b *Backend) PluginSchema(id string) (json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.plugins[id]
	if !ok {
		return nil, errors.New("plugin not found")
	}
	return p.UI, nil
}

// PluginConfig implements server.Backend.  Secret fields are blanked, matching
// the production backend: an empty secret on PUT means "keep the stored value".
func (b *Backend) PluginConfig(id string) (map[string]any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.plugins[id]
	if !ok {
		return nil, errors.New("plugin not found")
	}
	out := map[string]any{}
	for k, v := range p.Config {
		out[k] = v
	}
	if schema, err := plugins.ParseUISchema(p.UI); err == nil {
		for k := range schema.SecretKeys() {
			if _, exists := out[k]; exists {
				out[k] = ""
			}
		}
	}
	return out, nil
}

// PutPluginConfig implements server.Backend.  Secret fields that arrive absent
// or empty keep their stored value (GET never returns them).
func (b *Backend) PutPluginConfig(id string, values map[string]any) (map[string]any, error) {
	b.mu.Lock()
	p, ok := b.plugins[id]
	if !ok {
		b.mu.Unlock()
		return nil, errors.New("plugin not found")
	}
	schema, err := plugins.ParseUISchema(p.UI)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}
	prev := map[string]any{}
	for k, v := range p.Config {
		prev[k] = v
	}
	b.mu.Unlock()

	values = plugins.PreserveSecrets(schema, values, prev)
	merged := plugins.MergeDefaults(schema, values)
	if err := schema.ValidateConfig(merged); err != nil {
		return nil, err
	}
	norm, err := jsonRoundTrip(merged)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.plugins[id].Config = norm
	b.mu.Unlock()
	return schema.MaskSecrets(norm), nil
}

// Notifications implements server.Backend.
func (b *Backend) Notifications() server.NotificationView {
	b.mu.Lock()
	defer b.mu.Unlock()
	v := b.notifications
	v.History = b.deliveries.Tail(50)
	return v
}

// UpdateNotifications implements server.Backend.
func (b *Backend) UpdateNotifications(p server.NotificationPatch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.CooldownMinutes != nil {
		if *p.CooldownMinutes < 0 || *p.CooldownMinutes > 1440 {
			return errors.New("通知冷却时间需在 0 至 1440 分钟之间")
		}
		b.notifications.CooldownMinutes = *p.CooldownMinutes
	}
	for k, v := range p.Preferences {
		if k != "new_device" {
			b.notifications.Preferences[k] = v
		}
	}
	for name, ch := range p.Channels {
		meta := p.ChannelMeta[name]
		found := false
		for i := range b.notifications.Channels {
			if b.notifications.Channels[i].ID == name {
				b.notifications.Channels[i].Enabled = ch.Enabled
				if ch.URL != "" {
					b.notifications.Channels[i].Target = "https://…/"
				}
				if ch.Token != "" {
					b.notifications.Channels[i].Target = "token:…"
				}
				if ch.ChatID != "" {
					b.notifications.Channels[i].ChatID = strings.TrimSpace(ch.ChatID)
				}
				if meta.HasTopic || ch.Topic != "" {
					b.notifications.Channels[i].Topic = strings.TrimSpace(ch.Topic)
				}
				if meta.HasGroup || ch.Group != "" {
					b.notifications.Channels[i].Group = strings.TrimSpace(ch.Group)
				}
				found = true
			}
		}
		if !found {
			return fmt.Errorf("未知的通知渠道 %q", name)
		}
	}
	return nil
}

// TestNotification implements server.Backend.
func (b *Backend) TestNotification(ctx context.Context, channel string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.notifications.Channels {
		if ch.ID != channel {
			continue
		}
		if !ch.Enabled {
			return fmt.Errorf("notify: channel %q is not enabled", channel)
		}
		b.deliveries.Add(stewards.Delivery{Time: b.now(), Event: model.EventTest, Channel: channel, OK: true})
		return nil
	}
	return fmt.Errorf("notify: unknown channel %q", channel)
}

// Security implements server.Backend.
func (b *Backend) Security() stewards.SecurityStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sec.LastCheck = b.now()
	return b.sec
}

// Vendors implements server.Backend.
func (b *Backend) Vendors() stewards.VendorStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.vendor
}

// HAState implements server.Backend.
func (b *Backend) HAState() stewards.HAState {
	st := b.Status()
	out := stewards.HAState{ProxyMode: st.Mode, Adblock: st.Adblock, SafeMode: st.SafeMode, WAN: st.WAN, Core: st.Core}
	devs := b.Devices()
	out.Devices = devs
	for _, d := range devs {
		if d.Online {
			out.Presence.MACs = append(out.Presence.MACs, d.MAC)
		}
	}
	out.Presence.Online = len(out.Presence.MACs) > 0
	out.UpdatedAt = b.now().UTC().Format(time.RFC3339)
	return out
}

// HAAction implements server.Backend.
func (b *Backend) HAAction(ctx context.Context, a stewards.HAAction) error {
	if err := stewards.ValidHAAction(a); err != nil {
		return err
	}
	switch a.Action {
	case "wol":
		return b.WakeWOL(ctx, "")
	case "proxy_mode":
		return b.SetMode(ctx, model.Mode(a.Mode))
	case "adblock_pause":
		m := a.Minutes
		if m <= 0 {
			m = 5
		}
		_, err := b.PauseAdblock(m)
		return err
	case "adblock_resume":
		return b.ResumeAdblock()
	case "adblock_toggle":
		b.mu.Lock()
		paused := b.pausedLocked() != nil
		b.mu.Unlock()
		if paused {
			return b.ResumeAdblock()
		}
		_, err := b.PauseAdblock(5)
		return err
	case "state":
		return nil
	}
	return errors.New("unsupported action")
}

// WOLDevices implements server.Backend.
func (b *Backend) WOLDevices() []config.WOLDevice {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]config.WOLDevice(nil), b.wol...)
}

// AddWOL implements server.Backend.
func (b *Backend) AddWOL(d config.WOLDevice) (config.WOLDevice, error) {
	norm, err := stewards.ValidateWOLDevice(d)
	if err != nil {
		return d, err
	}
	if norm.ID == "" {
		norm.ID = norm.MAC
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range b.wol {
		if x.ID == norm.ID {
			return d, errors.New("WOL device already exists")
		}
	}
	b.wol = append(b.wol, norm)
	return norm, nil
}

// DeleteWOL implements server.Backend.
func (b *Backend) DeleteWOL(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.wol[:0]
	found := false
	for _, x := range b.wol {
		if x.ID == id {
			found = true
			continue
		}
		out = append(out, x)
	}
	if !found {
		return errors.New("WOL device not found")
	}
	b.wol = out
	return nil
}

// WakeWOL implements server.Backend.
func (b *Backend) WakeWOL(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if id == "" {
		return nil // Home Assistant ad-hoc wake: simulated success
	}
	for _, d := range b.wol {
		if d.ID == id {
			b.alerts = append(b.alerts, model.Alert{ID: "wol-" + id, Level: "info", Code: "wol", Message: "已发送魔术包到 " + d.Name, Time: b.now()})
			return nil
		}
	}
	return errors.New("WOL device not found")
}

// IPv6Rules implements server.Backend.
func (b *Backend) IPv6Rules() []config.IPv6Rule {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]config.IPv6Rule(nil), b.ipv6...)
}

// AddIPv6Rule implements server.Backend.
func (b *Backend) AddIPv6Rule(ctx context.Context, r config.IPv6Rule) (config.IPv6Rule, error) {
	if r.ID == "" {
		r.ID = fmt.Sprintf("v6-%d", b.now().UnixNano())
	}
	norm, err := stewards.ValidateIPv6Rule(r)
	if err != nil {
		return r, err
	}
	b.mu.Lock()
	b.ipv6 = append(b.ipv6, norm)
	b.mu.Unlock()
	return norm, nil
}

// UpdateIPv6Rule implements server.Backend.
func (b *Backend) UpdateIPv6Rule(ctx context.Context, id string, patch server.IPv6RulePatch) (config.IPv6Rule, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	idx := -1
	for i, r := range b.ipv6 {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return config.IPv6Rule{}, server.ErrIPv6RuleNotFound
	}
	updated := b.ipv6[idx]
	updated.Ports = slices.Clone(updated.Ports)
	if patch.Name != nil {
		updated.Name = *patch.Name
	} else if patch.Note != nil {
		updated.Name = *patch.Note
	}
	if patch.Suffix != nil {
		updated.Suffix = *patch.Suffix
	}
	if patch.Ports != nil {
		updated.Ports = slices.Clone(*patch.Ports)
	}
	if patch.Proto != nil {
		updated.Proto = *patch.Proto
	}
	if patch.Enabled != nil {
		updated.Enabled = *patch.Enabled
	}
	norm, err := stewards.ValidateIPv6Rule(updated)
	if err != nil {
		return config.IPv6Rule{}, err
	}
	b.ipv6[idx] = norm
	return norm, nil
}

// DeleteIPv6Rule implements server.Backend.
func (b *Backend) DeleteIPv6Rule(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.ipv6[:0]
	found := false
	for _, r := range b.ipv6 {
		if r.ID == id {
			found = true
			continue
		}
		out = append(out, r)
	}
	if !found {
		return server.ErrIPv6RuleNotFound
	}
	b.ipv6 = out
	return nil
}

// ExitSafeMode implements server.Backend.
func (b *Backend) ExitSafeMode(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.safeMode {
		return nil
	}
	b.safeMode = false
	b.coreRunning = b.mode != model.ModeBypass
	b.crashes = nil
	b.lastAction = "left safe mode"
	return nil
}

// SimulateCrash implements the dev-mock crash path.
func (b *Backend) SimulateCrash(ctx context.Context) {
	b.mu.Lock()
	now := b.now()
	b.crashes = append(b.crashes, now)
	if len(b.crashes) >= 3 {
		if b.mode == model.ModeHybrid || b.mode == model.ModeExplicit || b.mode == model.ModeTunOnly {
			b.cfg.Proxy.LastActiveMode = b.mode
		}
		b.safeMode = true
		b.coreRunning = false
		b.mode = model.ModeBypass
		b.cfg.Proxy.Mode = model.ModeBypass
		b.lastAction = "safe mode: 3 crashes within 120 s"
		b.alerts = append(b.alerts, model.Alert{ID: "safe", Level: "error", Code: "safe_mode", Message: "120 秒内 3 次崩溃，已锁定安全模式", Time: now})
	} else {
		b.lastAction = "core crashed; capture detached, restarting"
		b.alerts = append(b.alerts, model.Alert{ID: fmt.Sprintf("crash-%d", len(b.crashes)), Level: "warn", Code: "core_crash", Message: "代理核心异常退出，已恢复原厂直连", Time: now})
	}
	b.mu.Unlock()
}

// ClearAdblockLogs empties the in-memory ring.
func (b *Backend) ClearAdblockLogs() { b.logs.Reset() }

// ---- small helpers (kept local to avoid importing os in many places) ----

func jsonRoundTrip(in map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func osMkdirTemp() (string, error) { return os.MkdirTemp("", "zteplus-devmock-cpk-*") }

func osRemoveAll(dir string) { _ = os.RemoveAll(dir) }
