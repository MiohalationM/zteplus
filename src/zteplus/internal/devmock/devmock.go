// Package devmock provides a fully stateful simulation of the BE5100 router so
// the Web frontend can be developed and tested end-to-end on Windows without
// any hardware.
package devmock

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
	"zteplus/internal/util"
)

// Backend is the in-memory simulated router.
type Backend struct {
	ruleRevision  int
	previousFeeds map[string]server.FeedStatus
	feeds         map[string]server.FeedStatus
	mu            sync.Mutex
	// passwordHash is empty until setup so the setup flow is testable.
	passwordHash  string
	haToken       string
	sessionSecret string
	sessionEpoch  int64
	cfg           config.Config

	safeMode bool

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

	sideStoreEnabled bool
	sideStorePackets uint64
	sideStoreBytes   uint64
	sideStoreLastAt  string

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
	snapshots      []devSnapshot
	lastSnapTime   time.Time
	lastAction     string

	stockFS *mockStockFS
	stock   *stocktune.Engine

	stockWebSaved      bool
	stockWebVerifiedAt string
	stockWebNATMode    string
	stockWebAntiAttack bool
	stockWebDMZEnable  bool
	stockWebDMZIP      string
	stockWebRebootEn   bool
	stockWebRebootTime string
	stockWebRoam24     int
	stockWebRoam5      int
	stockWebQoSEn      bool
	stockWebSambaEn    bool

	teleMu   sync.Mutex
	teleSubs map[chan model.TrafficSample]struct{}

	now func() time.Time
	rng *rand.Rand
}

// Sample device identities (documentation-only MACs, locally administered).
var sampleDevices = []struct {
	mac, ip, host, alias, vendor string
	role                         model.Role
	uu, known, online            bool
}{
	{"02:11:22:33:44:01", "192.168.5.11", "iPhone-15", "我的手机", "Apple", model.RoleAdblockOnly, false, true, true},
	{"02:11:22:33:44:02", "192.168.5.12", "MacBook-Pro", "工作笔记本", "Apple", model.RoleAdblockOnly, false, true, true},
	{"02:11:22:33:44:03", "192.168.5.13", "MiTV-65", "客厅电视", "Xiaomi", model.RoleAdblockOnly, false, true, true},
	{"02:11:22:33:44:04", "192.168.5.14", "PS5-01", "游戏机 (UU)", "Sony", model.RoleDirectClean, true, true, true},
	{"02:11:22:33:44:05", "192.168.5.15", "Redmi-Note", "家人手机", "Xiaomi", model.RoleAdblockOnly, false, true, true},
	{"02:11:22:33:44:06", "192.168.5.96", "unknown-host", "", "", model.RoleAdblockOnly, false, false, true},
}

// New creates the simulator without starting any proxy core server.
func New() (*Backend, error) {
	now := time.Now()
	b := &Backend{
		haToken:       "devmock-ha-token-not-for-production",
		sessionSecret: "devmock-session-secret-not-for-production",
		sessionEpoch:  1,
		cfg:           config.Default(),
		lastAction:    "started (dev-mock)",
		logs:          util.NewRing[dnsguard.LogEntry](500),
		aiAudit:       util.NewRing[server.AIAuditEvent](50),
		samples:       util.NewRing[model.TrafficSample](120),
		whitelist:     map[string]bool{},
		blacklist:     map[string]bool{},
		blocklists:    91_742,
		dnsCache:      mockDNSCache{entries: 184, hits: 1_240, misses: 312},
		devices:       map[string]*model.Device{},
		deliveries:    util.NewRing[stewards.Delivery](100),
		teleSubs:      map[chan model.TrafficSample]struct{}{},
		started:       now,
		now:           time.Now,
		rng:           rand.New(rand.NewSource(20261213)),
	}
	b.cfg.Listen = "127.0.0.1:9099"
	b.cfg.Auth.HAToken = b.haToken
	b.cfg.Adblock.Enabled = true
	b.cfg.Adblock.Lists = []string{"/Plugin/zteplus/rules/ads.mrs"}
	b.cfg.DNS = config.DefaultDNS()
	b.cfg.DNS.Upstreams = []config.DNSUpstream{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		{ID: "dnspod-doh", Name: "腾讯 DNSPod (DoH)", Address: "https://1.12.12.12/dns-query", Role: "domestic", Enabled: true},
	}
	b.mockDNSTripped = map[string]bool{}
	b.cfg.DNS.Hosts = []config.DNSHost{
		{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: "书房 NAS"},
		{Domain: "ha.lan", IP: "192.168.5.20", Enabled: false, Note: "Home Assistant"},
	}
	b.updatePkgSHA = strings.Repeat("a1", 32)
	b.updatePkgSize = 1_536_000
	b.feeds = map[string]server.FeedStatus{}
	b.buildDevices()
	b.buildHistory(now)
	b.buildLogs(now)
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
		Recommended: "使用原厂加速的游戏机可设为纯净直连，跳过 DNS 过滤。",
	}
	b.wol = []config.WOLDevice{
		{ID: "nas", Name: "书房 NAS", MAC: "02:aa:bb:cc:dd:01", Broadcast: "192.168.5.255", Port: 9},
		{ID: "desktop", Name: "台式机", MAC: "02:aa:bb:cc:dd:02", Broadcast: "192.168.5.255", Port: 9},
	}
	b.ipv6 = []config.IPv6Rule{
		{ID: "nas-v6", Name: "NAS 远程访问", Suffix: "::abcd:1234", Ports: []int{443, 22}, Proto: "both", Enabled: true},
	}
	b.alerts = []model.Alert{
		{ID: "a1", Level: "info", Code: "boot", Message: "控制面启动完成，运行在原厂硬件直连模式", Time: now.Add(-2 * time.Hour)},
	}
	b.wan = model.WANStatus{
		Iface: "ppp0", RxBytesTotal: 812_345_678_901, TxBytesTotal: 91_234_567_890,
		DailyRxBytes: 18_446_744_073, DailyTxBytes: 3_221_225_472,
		Ratio: 0.17, PCDNWindowMin: 60, PCDNThreshold: 0.8, PCDNMinUploadM: 512,
		Conntrack: 428, UpdatedAt: now,
	}
	return b, nil
}

// Close releases background resources held by the simulator.
func (b *Backend) Close() {
	if b.stock != nil {
		b.stock.Close()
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
	dnsCap := b.mockDNSCaptureLocked()
	adReal := !b.safeMode && b.cfg.Adblock.Enabled && b.mockLocalDNSNeededLocked()
	recoveryState := "bypass"
	if b.safeMode {
		recoveryState = "safe_mode"
	}
	st := model.Status{
		Time: now, Version: model.Version, Build: "dev-mock",
		UptimeS:       int64(now.Sub(b.started).Seconds()),
		Mode:          model.ModeBypass,
		SafeMode:      b.safeMode,
		UpdatePending: b.updateState.Pending,
		Core:          model.CoreStatus{Running: false, State: "disabled"},
		Recovery:      model.RecoveryStatus{State: recoveryState, SafeMode: b.safeMode, LastAction: b.lastAction},
		WAN:           wan,
		Adblock: model.AdblockStatus{
			RealRunning:      adReal,
			CaptureActive:    !b.safeMode && b.cfg.Adblock.Enabled && dnsCap && adReal,
			Enabled:          b.cfg.Adblock.Enabled,
			Paused:           b.pausedLocked() != nil,
			PausedUntil:      b.pausedLocked(),
			PauseRemainingS:  b.pauseLeftLocked(),
			BlockMode:        "nxdomain",
			AntiDOT:          b.cfg.Dataplane.AntiDOT,
			QuicReject:       b.cfg.Dataplane.QuicReject,
			BlockedToday:     b.blocked,
			AllowedToday:     b.allowed,
			BlocklistDomains: b.blocklists,
			WhitelistDomains: len(b.whitelist),
			BlacklistDomains: len(b.blacklist),
			Lists:            []string{"category-ads-all.mrs", "ott-ads.mrs"},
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
			{ID: "device-policy", Name: "设备策略", Enabled: true, State: "active"},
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
		IPv4Proxy:  false,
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
	return false
}

func (b *Backend) mockDNSCaptureLocked() bool {
	if b.safeMode {
		return false
	}
	return b.mockLocalDNSNeededLocked()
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
	return model.PluginSummary{MemoryCapMB: 32, FlashFreeBytes: 22_564_480, FlashFloorBytes: config.DefaultFlashFloorBytes}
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
	if patch.Icon != nil {
		icon := strings.ToLower(strings.TrimSpace(*patch.Icon))
		if !config.ValidDeviceIcon(icon) {
			return model.Device{}, errors.New("invalid device icon")
		}
		d.Icon = icon
	}
	if patch.Role != nil {
		if !patch.Role.Valid() {
			return model.Device{}, errors.New("invalid role")
		}
		d.Role = *patch.Role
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

func (b *Backend) editManual(domains []string, apply func(string)) error {
	names, err := dnsguard.NormalizeDomains(domains)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range names {
		apply(d)
	}
	return nil
}

// AddWhitelist implements server.Backend.
func (b *Backend) AddWhitelist(domains ...string) error {
	return b.editManual(domains, func(d string) {
		b.whitelist[d] = true
		delete(b.blacklist, d)
		b.logs.Add(dnsguard.LogEntry{Time: b.now(), Domain: d, QType: 1, Client: "console", Action: "whitelisted", RCode: 0, Reason: "user whitelist"})
	})
}

// RemoveWhitelist implements server.Backend.
func (b *Backend) RemoveWhitelist(domains ...string) error {
	return b.editManual(domains, func(d string) { delete(b.whitelist, d) })
}

// AddBlacklist implements server.Backend.
func (b *Backend) AddBlacklist(domains ...string) error {
	return b.editManual(domains, func(d string) {
		b.blacklist[d] = true
		delete(b.whitelist, d)
	})
}

// RemoveBlacklist implements server.Backend.
func (b *Backend) RemoveBlacklist(domains ...string) error {
	return b.editManual(domains, func(d string) { delete(b.blacklist, d) })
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
		if model.Mode(a.Mode) != model.ModeBypass {
			return errors.New("当前公开版本仅支持 bypass 模式")
		}
		return nil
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
	b.lastAction = "left safe mode"
	return nil
}

// ClearAdblockLogs empties the in-memory ring.
func (b *Backend) ClearAdblockLogs() { b.logs.Reset() }
