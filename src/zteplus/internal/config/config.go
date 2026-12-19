// Package config implements the on-flash configuration store.
//
// Only configuration lives here.  Logs, subscriptions, rulesets and runtime
// state belong to the 64 MiB tmpfs runtime directory.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// JFFS2 GC floor mandated by the architecture: never go below 2.5 MiB free.
const DefaultFlashFloorBytes int64 = 2_621_440

// DefaultChinaIPRulesPath is the install path for the compact mainland IP MRS
// rule set. The runtime reads the file without modifying it.
const DefaultChinaIPRulesPath = "/Plugin/zteplus/rules/china-ip.mrs"

// DefaultChinaDomainRulesPath is the install path for the mainland domain MRS
// rule set (MetaCubeX geosite/cn.mrs).
const DefaultChinaDomainRulesPath = "/Plugin/zteplus/rules/china-domain.mrs"

// DefaultGFWRulesPath is the install path for the overseas GFW domain MRS
// rule set (MetaCubeX geosite/gfw.mrs).
const DefaultGFWRulesPath = "/Plugin/zteplus/rules/gfw.mrs"

// MaxCustomRuleSets bounds the number of user-enabled scene / custom .mrs
// routing rulesets so flash and memory budgets stay bounded on BE5100.
const MaxCustomRuleSets = 16

// CustomRuleSet is one user-enabled scene or custom .mrs routing rule set with
// a dedicated exit action (direct, proxy, dual-hop chain, region or node).
type CustomRuleSet struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Behavior string `json:"behavior"`            // domain | ipcidr
	PresetID string `json:"preset_id,omitempty"` // built-in preset ID or "" for custom
	URL      string `json:"url,omitempty"`       // HTTPS .mrs source URL or "" for local upload
	Action   string `json:"action"`              // direct | proxy | ZTEPLUS-R1..R4 | region:<CC> | [S1..4] <node>
	Enabled  bool   `json:"enabled"`
}

// SideStoreConfig controls the lightweight 10.7.0.1 LAN loopback reflector
// used by iOS SideStore for wireless app refresh.
type SideStoreConfig struct {
	Enabled bool `json:"enabled"`
}

// CoreConfig selects and launches the Tier-1 proxy core.
type CoreConfig struct {
	Driver                    string          `json:"driver"` // meow-rs (default) | mihomo-lite
	XZPath                    string          `json:"xz_path"`
	XZSHA256                  string          `json:"xz_sha256,omitempty"`
	RawSHA256                 string          `json:"raw_sha256,omitempty"`
	APISecret                 string          `json:"api_secret"`
	GeoIPPath                 string          `json:"geoip_path,omitempty"` // Country.mmdb; empty disables GEOIP,CN
	ChinaIPRulesPath          string          `json:"china_ip_rules_path,omitempty"`
	ChinaIPAutoUpdate         *bool           `json:"china_ip_auto_update,omitempty"`
	ChinaIPPresetID           string          `json:"china_ip_preset_id,omitempty"`
	ChinaIPIntervalHours      int             `json:"china_ip_interval_hours,omitempty"`
	ChinaDomainRulesPath      string          `json:"china_domain_rules_path,omitempty"`
	ChinaDomainAutoUpdate     *bool           `json:"china_domain_auto_update,omitempty"`
	ChinaDomainPresetID       string          `json:"china_domain_preset_id,omitempty"`
	ChinaDomainIntervalHours  int             `json:"china_domain_interval_hours,omitempty"`
	GFWRulesPath              string          `json:"gfw_rules_path,omitempty"`
	GFWAutoUpdate             *bool           `json:"gfw_auto_update,omitempty"`
	GFWPresetID               string          `json:"gfw_preset_id,omitempty"`
	GFWIntervalHours          int             `json:"gfw_interval_hours,omitempty"`
	CustomRuleSets            []CustomRuleSet `json:"custom_rule_sets,omitempty"`
	SubscriptionURL           string          `json:"subscription_url,omitempty"`
	SubscriptionIntervalHours int             `json:"subscription_interval_hours"`
	SubscriptionMaxBytes      int64           `json:"subscription_max_bytes"`
	LogLevel                  string          `json:"log_level"`
	MemoryLimitMB             int             `json:"memory_limit_mb"`
	PinCPU                    int             `json:"pin_cpu"` // -1 disables, 1 pins to CPU1
}

// DefaultChinaIPIntervalHours is the weekly background check period (7 days).
const DefaultChinaIPIntervalHours = 168

// ChinaIPAutoUpdateEnabled reports whether periodic China IP rule updates are
// enabled (default true).
func (c CoreConfig) ChinaIPAutoUpdateEnabled() bool {
	return c.ChinaIPAutoUpdate == nil || *c.ChinaIPAutoUpdate
}

// EffectiveChinaIPIntervalHours returns the bounded auto-update interval.
func (c CoreConfig) EffectiveChinaIPIntervalHours() int {
	if c.ChinaIPIntervalHours >= 24 && c.ChinaIPIntervalHours <= 720 {
		return c.ChinaIPIntervalHours
	}
	return DefaultChinaIPIntervalHours
}

// ChinaDomainAutoUpdateEnabled reports whether periodic domestic domain rule
// updates are enabled (default true).
func (c CoreConfig) ChinaDomainAutoUpdateEnabled() bool {
	return c.ChinaDomainAutoUpdate == nil || *c.ChinaDomainAutoUpdate
}

// EffectiveChinaDomainIntervalHours returns the bounded auto-update interval.
func (c CoreConfig) EffectiveChinaDomainIntervalHours() int {
	if c.ChinaDomainIntervalHours >= 24 && c.ChinaDomainIntervalHours <= 720 {
		return c.ChinaDomainIntervalHours
	}
	return DefaultChinaIPIntervalHours
}

// GFWAutoUpdateEnabled reports whether periodic GFW domain rule updates are
// enabled (default true).
func (c CoreConfig) GFWAutoUpdateEnabled() bool {
	return c.GFWAutoUpdate == nil || *c.GFWAutoUpdate
}

// EffectiveGFWIntervalHours returns the bounded auto-update interval.
func (c CoreConfig) EffectiveGFWIntervalHours() int {
	if c.GFWIntervalHours >= 24 && c.GFWIntervalHours <= 720 {
		return c.GFWIntervalHours
	}
	return DefaultChinaIPIntervalHours
}

type NodePreference struct {
	Region   string `json:"region,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

type SourcePreference struct {
	Label         string `json:"label,omitempty"`
	Priority      int    `json:"priority,omitempty"`
	Usage         string `json:"usage,omitempty"`
	ManualRefresh bool   `json:"manual_refresh,omitempty"`
}

type OutletPolicy struct {
	Sources [4]SourcePreference       `json:"sources,omitzero"`
	Nodes   map[string]NodePreference `json:"nodes,omitempty"`
	Regions string                    `json:"regions"` // ordered ISO codes, separated by spaces
	Strict  bool                      `json:"strict"`  // skip unlisted daily regions
}

func (p OutletPolicy) Validate() error {
	if len(p.Nodes) > 512 {
		return errors.New("已达到 512 个节点设置上限")
	}
	for name, n := range p.Nodes {
		if name == "" || len(name) > 512 || (n.Region != "" && (len(n.Region) != 2 || n.Region[0] < 'A' || n.Region[0] > 'Z' || n.Region[1] < 'A' || n.Region[1] > 'Z')) {
			return errors.New("节点名称或地区代码无效")
		}
	}
	for i, s := range p.Sources {
		if len([]rune(s.Label)) > 32 || strings.ContainsAny(s.Label, "\r\n\t") || s.Priority < 0 || s.Priority > 3 || !slices.Contains([]string{"", "daily", "backup", "manual"}, s.Usage) || i == 3 && (s.Priority != 0 || s.Usage != "") {
			return errors.New("请检查订阅名称、用途和优先级")
		}
	}
	codes := strings.Fields(p.Regions)
	if len(codes) > 3 || (len(codes) == 0 && p.Strict) || strings.Join(codes, " ") != p.Regions {
		return errors.New("请选择一至三个地区，或使用全部地区")
	}
	for i, code := range codes {
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' || slices.Contains(codes[:i], code) {
			return errors.New("地区代码无效或重复")
		}
	}
	return nil
}

// ProxyConfig holds listener ports and DNS policy.
type Chain struct {
	Label  string `json:"label"`
	Front  string `json:"front"`
	Region string `json:"region"`
	Source string `json:"source"`
	Exit   string `json:"exit"`
	Backup string `json:"backup"`
}

type ProxyConfig struct {
	Chains         [4]Chain     `json:"chains,omitzero"`
	Policy         OutletPolicy `json:"outlet_policy,omitzero"`
	Daily          bool         `json:"daily"`
	Sites          SiteRules    `json:"sites,omitzero"`
	Automatic      bool         `json:"automatic,omitempty"`
	Selected       string       `json:"selected,omitempty"`
	Mode           model.Mode   `json:"mode"`
	LastActiveMode model.Mode   `json:"last_active_mode,omitempty"`
	MixedPort      int          `json:"mixed_port"`
	RedirPort      int          `json:"redir_port"`
	FakeDNSPort    int          `json:"fake_dns_port"`
	RealDNSPort    int          `json:"real_dns_port"`
	APIPort        int          `json:"api_port"`
	DNSUpserver    string       `json:"dns_upstream"`
	ResponseRules  bool         `json:"dns_response_rules"`
	TunName        string       `json:"tun_name"`
	TunStack       string       `json:"tun_stack"` // always system
	BindAddress    string       `json:"bind_address"`
	AllowLAN       bool         `json:"allow_lan"`
	FakeIPCIDR     string       `json:"fake_ip_cidr"`
	AdsRulesetPath string       `json:"ads_ruleset_path,omitempty"`
	AdsEnabled     bool         `json:"ads_enabled"`
}

// PreferredMode returns the active proxy mode to restore when toggling Proxy ON.
func (p ProxyConfig) PreferredMode() model.Mode {
	switch p.LastActiveMode {
	case model.ModeHybrid, model.ModeExplicit, model.ModeTunOnly:
		return p.LastActiveMode
	default:
		return model.ModeHybrid
	}
}

// DataplaneConfig controls the iptables / ip-rule engine.
type DataplaneConfig struct {
	BrIface     string     `json:"br_iface"`
	WanIface    string     `json:"wan_iface,omitempty"`
	LanCIDR     string     `json:"lan_cidr"`
	FwMark      string     `json:"fwmark"`
	RouteTable  int        `json:"route_table"`
	RulePref    int        `json:"rule_pref"`
	AntiDOT     bool       `json:"anti_dot"`
	QuicReject  bool       `json:"quic_reject"`
	UUDPorts    []int      `json:"uu_ports"`
	DefaultRole model.Role `json:"default_role"`
}

// DefaultAdblockRefreshHours is the default global auto-refresh cadence for
// online adblock filter lists (24 hours).
const DefaultAdblockRefreshHours = 24

// AdblockConfig is the shared adblock policy.
type AdblockConfig struct {
	Enabled      bool     `json:"enabled"`
	BlockMode    string   `json:"block_mode"` // nxdomain | refused
	PauseMinutes int      `json:"pause_minutes"`
	Lists        []string `json:"lists"`
	Whitelist    []string `json:"whitelist"`
	Blacklist    []string `json:"blacklist"`
	RingSize     int      `json:"ring_size"`
	Upstream     string   `json:"upstream,omitempty"`
	AutoRefresh  *bool    `json:"auto_refresh,omitempty"`  // nil => true (default on); false => manual only
	RefreshHours int      `json:"refresh_hours,omitempty"` // 0 => default 24; valid 1..168
}

// AutoRefreshEnabled reports whether scheduled background refreshes for online
// adblock lists are enabled (default true).
func (a AdblockConfig) AutoRefreshEnabled() bool {
	return a.AutoRefresh == nil || *a.AutoRefresh
}

// EffectiveRefreshHours returns the bounded global adblock refresh interval.
func (a AdblockConfig) EffectiveRefreshHours() int {
	if a.RefreshHours >= 1 && a.RefreshHours <= 168 {
		return a.RefreshHours
	}
	return DefaultAdblockRefreshHours
}

// DNSUpstream is one resolver candidate for the lightweight DNS optimiser.
// Address accepts "stock", an RFC 8484 DoH URL, a DoT endpoint (tls://) or a
// plaintext local ip:port.
type DNSUpstream struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Role    string `json:"role"` // domestic | overseas
	Enabled bool   `json:"enabled"`
}

// DNSHost is one LAN custom-domain override (dns.hosts).  Both the :1054
// real-IP resolver and the :1055 Smart listener answer it locally, so a
// hairpin/NAT name never resolves to a public address.
type DNSHost struct {
	Domain  string `json:"domain"`
	IP      string `json:"ip"`
	Enabled bool   `json:"enabled"`
	Note    string `json:"note,omitempty"`
}

// DNSConfig is the optional lightweight DNS optimiser.  Every field has a safe
// default so an old config.json without a "dns" block keeps working.
type DNSConfig struct {
	Strategy       string        `json:"strategy,omitempty"`   // fastest | race | failover
	Upstreams      []DNSUpstream `json:"upstreams,omitempty"`  // max 12
	StockFallback  bool          `json:"stock_fallback"`       // default true
	CacheEnabled   bool          `json:"cache_enabled"`        // default true
	CacheSize      int           `json:"cache_size,omitempty"` // default 2048
	MinTTL         int           `json:"min_ttl,omitempty"`    // default 30
	MaxTTL         int           `json:"max_ttl,omitempty"`    // default 600
	AntiPollution  bool          `json:"anti_pollution,omitempty"`
	Hosts          []DNSHost     `json:"hosts,omitempty"`            // max 256
	AutoProbeHours int           `json:"auto_probe_hours,omitempty"` // 0 = off (default); valid: 0 or 1..168
	AutoApply      bool          `json:"auto_apply,omitempty"`       // default false; active only when AutoProbeHours > 0
}

const (
	// MaxDNSUpstreams bounds the candidate list.
	MaxDNSUpstreams = 12
	// MaxDNSHosts bounds the LAN custom-domain override table.
	MaxDNSHosts = 256
	// DefaultDNSCacheSize is the shipped in-memory LRU capacity.
	DefaultDNSCacheSize = 2048
	// DNSCacheFloor / DNSCacheCeiling bound the persisted capacity across all
	// hardware tiers. Runtime tier enforcement caps standard (512 MiB) routers
	// at 8192 while allowing Pro (1 GiB) up to 24576 and Ultra (2 GiB+) up to
	// 32768.
	DNSCacheFloor   = 256
	DNSCacheCeiling = 32768
)

// DefaultDNS returns the shipped, zero-risk defaults.
func DefaultDNS() DNSConfig {
	return DNSConfig{
		Strategy:      "fastest",
		StockFallback: true,
		CacheEnabled:  true,
		CacheSize:     DefaultDNSCacheSize,
		MinTTL:        30,
		MaxTTL:        600,
	}
}

// Normalize fills unset fields from the shipped defaults.  It is idempotent and
// keeps a JSON document that only sets one field consistent.  An unknown
// strategy is left untouched so Validate can reject it explicitly.
func (d *DNSConfig) Normalize() {
	def := DefaultDNS()
	// An entirely zero block means the file predates the optimiser.
	if d.Strategy == "" && len(d.Upstreams) == 0 && len(d.Hosts) == 0 && d.CacheSize == 0 && d.MinTTL == 0 && d.MaxTTL == 0 &&
		!d.StockFallback && !d.CacheEnabled && !d.AntiPollution && d.AutoProbeHours == 0 && !d.AutoApply {
		*d = def
		return
	}
	if d.Strategy == "" {
		d.Strategy = def.Strategy
	}
	if d.CacheSize == 0 {
		d.CacheSize = def.CacheSize
	}
	if d.MaxTTL == 0 {
		d.MaxTTL = def.MaxTTL
	}
	if d.AutoProbeHours == 0 {
		d.AutoApply = false
	}
}

// NormalizeLoaded is kept as an alias for readers that unmarshal a dns block
// outside config.Open.  Open itself pre-seeds Default() before unmarshalling,
// so an omitted "stock_fallback" / "cache_enabled" key keeps the safe true
// value while an explicit false is honoured.
func (d *DNSConfig) NormalizeLoaded() { d.Normalize() }

// EnabledUpstreams returns the enabled candidates in configured order.
func (d DNSConfig) EnabledUpstreams() []DNSUpstream {
	out := make([]DNSUpstream, 0, len(d.Upstreams))
	for _, u := range d.Upstreams {
		if u.Enabled {
			out = append(out, u)
		}
	}
	return out
}

// HasDomestic reports whether at least one enabled domestic upstream exists.
func (d DNSConfig) HasDomestic() bool {
	for _, u := range d.EnabledUpstreams() {
		if u.Role == "domestic" {
			return true
		}
	}
	return false
}

// HasOverseas reports whether at least one enabled overseas upstream exists.
func (d DNSConfig) HasOverseas() bool {
	for _, u := range d.EnabledUpstreams() {
		if u.Role == "overseas" {
			return true
		}
	}
	return false
}

// Validate enforces the DNS optimiser contract.  It never accepts a
// configuration that could leave the router without a working domestic
// resolver.
func (d *DNSConfig) Validate() error {
	d.Normalize()
	switch d.Strategy {
	case "fastest", "race", "failover":
	default:
		return fmt.Errorf("不支持的 DNS 调度策略 %q", d.Strategy)
	}
	if len(d.Upstreams) > MaxDNSUpstreams {
		return fmt.Errorf("最多支持 %d 个 DNS 上游服务器", MaxDNSUpstreams)
	}
	if d.CacheSize < DNSCacheFloor || d.CacheSize > DNSCacheCeiling {
		return fmt.Errorf("DNS 缓存条数需在 %d 至 %d 之间", DNSCacheFloor, DNSCacheCeiling)
	}
	if d.MinTTL < 0 || d.MinTTL > 300 {
		return errors.New("DNS 最小缓存时间需在 0 至 300 秒之间")
	}
	if d.MaxTTL < 30 || d.MaxTTL > 86400 {
		return errors.New("DNS 最大缓存时间需在 30 至 86400 秒之间")
	}
	if d.MinTTL > d.MaxTTL {
		return errors.New("DNS 最小缓存时间不能大于最大缓存时间")
	}
	if d.AutoProbeHours < 0 || d.AutoProbeHours > 168 {
		return errors.New("DNS 自动检测周期需在 0 至 168 小时之间")
	}
	seen := make(map[string]bool, len(d.Upstreams))
	for i, u := range d.Upstreams {
		if !validDNSID(u.ID) {
			return fmt.Errorf("第 %d 个 DNS 上游的标识无效", i+1)
		}
		if seen[u.ID] {
			return fmt.Errorf("DNS 上游标识 %q 重复", u.ID)
		}
		seen[u.ID] = true
		name := strings.TrimSpace(u.Name)
		if name == "" || len([]rune(name)) > 48 || strings.ContainsFunc(name, unicode.IsControl) {
			return fmt.Errorf("DNS 上游 %q 的名称无效", u.ID)
		}
		if u.Role != "domestic" && u.Role != "overseas" {
			return fmt.Errorf("DNS 上游 %q 的分组类型 %q 无效", u.ID, u.Role)
		}
		if err := ValidateDNSAddress(u.Address); err != nil {
			return err
		}
		if u.Role == "overseas" {
			addr := strings.TrimSpace(u.Address)
			if !strings.HasPrefix(addr, "https://") && !strings.HasPrefix(addr, "tls://") {
				return fmt.Errorf("海外 DNS 上游 %q 必须使用加密协议 DoH（https://）或 DoT（tls://）", u.ID)
			}
		}
	}
	if !d.HasDomestic() && !d.StockFallback {
		return errors.New("至少保留一个国内上游或开启原厂 DNS 备用，避免断网")
	}
	if err := d.validateHosts(); err != nil {
		return err
	}
	return nil
}

// validateHosts enforces the LAN custom-domain override contract.  It rewrites
// every Domain to its normalized form so the persisted config and the runtime
// host table always agree.
func (d *DNSConfig) validateHosts() error {
	if len(d.Hosts) > MaxDNSHosts {
		return fmt.Errorf("最多支持 %d 条内网域名", MaxDNSHosts)
	}
	seen := make(map[string]bool, len(d.Hosts))
	for i := range d.Hosts {
		h := &d.Hosts[i]
		domain, err := NormalizeHostDomain(h.Domain)
		if err != nil {
			return err
		}
		if seen[domain] {
			return fmt.Errorf("config: 内网域名重复：%s", domain)
		}
		seen[domain] = true
		h.Domain = domain
		if err := ValidateHostIP(h.IP); err != nil {
			return err
		}
		h.IP = strings.TrimSpace(h.IP)
		if len([]rune(h.Note)) > 64 || strings.ContainsFunc(h.Note, unicode.IsControl) {
			return fmt.Errorf("config: 内网域名 %s 的备注无效", domain)
		}
	}
	return nil
}

// NormalizeHostDomain lowercases, strips a trailing dot and validates a LAN
// custom-domain key.  Single-label LAN names ("nas") and multi-label names
// ("nas.lan", "home.example.com") are both accepted; IP literals, wildcards,
// whitespace and control characters are rejected.
func NormalizeHostDomain(raw string) (string, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", fmt.Errorf("config: 内网域名为空或含空白：%q", raw)
	}
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return "", fmt.Errorf("config: 内网域名含控制字符：%q", raw)
	}
	if strings.ContainsAny(raw, "*+/\\?#@|^") {
		return "", fmt.Errorf("config: 内网域名含非法字符：%q", raw)
	}
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if name == "" || len(name) > 253 {
		return "", fmt.Errorf("config: 内网域名长度无效：%q", raw)
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", fmt.Errorf("config: 内网域名不能是 IP 地址：%q", raw)
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 {
			return "", fmt.Errorf("config: 内网域名标签长度无效：%q", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("config: 内网域名标签不能以连字符开头或结尾：%q", raw)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", fmt.Errorf("config: 内网域名标签含非法字符：%q", raw)
			}
		}
	}
	return name, nil
}

// ValidateHostIP accepts a usable IPv4 or global IPv6 unicast address.
// Unspecified, multicast and IPv4-mapped IPv6 addresses are rejected.
func ValidateHostIP(raw string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("config: 内网域名 IP 无效：%q", raw)
	}
	if addr.Is4() {
		if addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("config: 内网域名 IP 不能是 0.0.0.0 或组播地址：%q", raw)
		}
		return nil
	}
	if addr.Is6() && !addr.Is4In6() && !addr.IsUnspecified() && !addr.IsMulticast() {
		return nil
	}
	return fmt.Errorf("config: 内网域名 IP 无效：%q", raw)
}

func validDNSID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// ValidateDNSAddress accepts the supported resolver shapes: encrypted DoH/DoT
// targeting public endpoints, local/private ip:port on any valid port (stock
// dnsmasq), and global unicast public IPv4/IPv6 UDP strictly on port 53.
func ValidateDNSAddress(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("config: dns address must not be empty")
	}
	if addr == "stock" {
		return nil
	}
	switch {
	case strings.HasPrefix(addr, "https://"):
		u, err := url.Parse(addr)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("config: invalid DoH address %q", addr)
		}
		if u.Path == "" || u.Path == "/" {
			return fmt.Errorf("config: DoH address %q must include a query path", addr)
		}
		if strings.ContainsAny(u.Path, " \t\r\n") {
			return fmt.Errorf("config: invalid DoH address %q", addr)
		}
		return validatePublicHost(u.Host, addr)
	case strings.HasPrefix(addr, "tls://"):
		rest := strings.TrimPrefix(addr, "tls://")
		if rest == "" || strings.ContainsAny(rest, "/?# \t\r\n") {
			return fmt.Errorf("config: invalid DoT address %q", addr)
		}
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = rest, "853"
		}
		if port == "" || !validPort(port) {
			return fmt.Errorf("config: invalid DoT port in %q", addr)
		}
		return validatePublicHost(net.JoinHostPort(host, port), addr)
	}
	if strings.Contains(addr, "://") {
		return fmt.Errorf("config: unsupported dns scheme in %q", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: plaintext dns address %q must be ip:port", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("config: plaintext dns host %q must be an IP address", host)
	}
	if !validPort(port) {
		return fmt.Errorf("config: invalid dns port in %q", addr)
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return nil
	}
	if !isPublicUnicastIP(ip) {
		return fmt.Errorf("config: invalid plaintext dns ip in %q", addr)
	}
	if port != "53" {
		return fmt.Errorf("config: public plaintext dns %q must use port 53", addr)
	}
	return nil
}

func isPublicUnicastIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil && ip4.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

// validatePublicHost rejects credentials, private ranges and single-label
// hostnames for encrypted upstreams.
func validatePublicHost(hostport, addr string) error {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return fmt.Errorf("config: missing dns host in %q", addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || !isPublicUnicastIP(ip) {
			return fmt.Errorf("config: encrypted dns must target a public address, got %q", addr)
		}
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if len(name) > 253 || !strings.Contains(name, ".") {
		return fmt.Errorf("config: encrypted dns host must be a public domain, got %q", addr)
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".internal") || strings.HasSuffix(name, ".lan") || strings.HasSuffix(name, ".home.arpa") {
		return fmt.Errorf("config: encrypted dns host must be a public domain, got %q", addr)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("config: invalid dns host %q", addr)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("config: invalid dns host %q", addr)
			}
		}
	}
	return nil
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// AuthConfig stores only password hashes and bearer tokens, never plaintext.
type AuthConfig struct {
	SetupComplete       bool     `json:"setup_complete"`
	PasswordHash        string   `json:"password_hash,omitempty"`
	HAToken             string   `json:"ha_token"`
	HATokenDisabled     bool     `json:"ha_token_disabled,omitempty"`
	SessionSecret       string   `json:"session_secret,omitempty"`
	SessionEpoch        int64    `json:"session_epoch,omitempty"`
	SessionTTLHours     int      `json:"session_ttl_hours"`
	LoginMaxFailures    int      `json:"login_max_failures"`
	LoginWindowSeconds  int      `json:"login_window_seconds"`
	LoginLockoutSeconds int      `json:"login_lockout_seconds"`
	TrustedKeys         []string `json:"trusted_ed25519_keys,omitempty"`
	RequireSignature    bool     `json:"require_signature"`
	OnboardingDone      bool     `json:"onboarding_done,omitempty"`
	OnboardingDismissed bool     `json:"onboarding_dismissed,omitempty"`
}

// AIConfig controls the LAN-only AI debugging / MCP Streamable HTTP endpoint.
type AIConfig struct {
	Enabled          bool     `json:"enabled"`
	AllowWrite       *bool    `json:"allow_write,omitempty"`        // nil => true (Full Debug & Tune); false => Read-Only Diagnostics
	AllowStockTuning bool     `json:"allow_stock_tuning,omitempty"` // default false; requires valid ZTEPlus-Tool firmware-bound attestation
	Token            string   `json:"token,omitempty"`              // 32-byte RawURLEncoding Bearer token; minted lazily on first enable or rotate
	DisabledTools    []string `json:"disabled_tools,omitempty"`     // individual MCP tool names disabled by admin
}

// AllowWriteEnabled reports whether AI write/tuning tools are allowed (default true).
func (a AIConfig) AllowWriteEnabled() bool {
	return a.AllowWrite == nil || *a.AllowWrite
}

// DefaultUpdateManifestURL points to the official ZTEPlus GitHub Release manifest.
const DefaultUpdateManifestURL = "https://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json"

// UpdateConfig configures ZTEPlus's own signed release manifest.  All fields
// are optional; older configurations keep working with the zero value.
type UpdateConfig struct {
	OnlineEnabled     *bool  `json:"online_enabled,omitempty"`
	AutoCheck         *bool  `json:"auto_check,omitempty"`
	ManifestURL       string `json:"manifest_url,omitempty"`
	PublicKeyPath     string `json:"public_key_path,omitempty"`
	ReleasePubkeyPath string `json:"release_pubkey_path,omitempty"`
}

// OnlineEnabledOrDefault reports whether online update checks/downloads are
// allowed (default true).  When false, ZTEPlus makes zero outbound update calls.
func (u UpdateConfig) OnlineEnabledOrDefault() bool {
	return u.OnlineEnabled == nil || *u.OnlineEnabled
}

// AutoCheckOrDefault reports whether periodic background version checks are
// enabled (default true when online updates are enabled).  Background checks
// are read-only in memory and never auto-install.
func (u UpdateConfig) AutoCheckOrDefault() bool {
	return u.OnlineEnabledOrDefault() && (u.AutoCheck == nil || *u.AutoCheck)
}

// EffectiveManifestURL returns the configured manifest URL or the built-in
// GitHub Releases default.
func (u UpdateConfig) EffectiveManifestURL() string {
	if s := strings.TrimSpace(u.ManifestURL); s != "" {
		return s
	}
	return DefaultUpdateManifestURL
}

// ChannelConfig is one notification channel.  Secrets live in the 0600 config
// file and are never returned unmasked by the HTTP API.
type ChannelConfig struct {
	Enabled bool   `json:"enabled"`
	Token   string `json:"token,omitempty"`
	URL     string `json:"url,omitempty"`
	ChatID  string `json:"chat_id,omitempty"`
	Topic   string `json:"topic,omitempty"`
	Group   string `json:"group,omitempty"`
}

// NotificationConfig configures notify-center.
type NotificationConfig struct {
	CooldownMinutes int             `json:"cooldown_minutes"`
	PushPlus        ChannelConfig   `json:"pushplus"`
	ServerChan      ChannelConfig   `json:"serverchan"`
	WeCom           ChannelConfig   `json:"wecom"`
	Bark            ChannelConfig   `json:"bark"`
	Telegram        ChannelConfig   `json:"telegram"`
	Webhook         ChannelConfig   `json:"webhook"`
	Preferences     map[string]bool `json:"preferences"` // event type -> enabled
}

// PCDNConfig tunes the upload-ratio alert.
type PCDNConfig struct {
	Enabled        bool    `json:"enabled"`
	RatioThreshold float64 `json:"ratio_threshold"`
	MinUploadMiB   uint64  `json:"min_upload_mib"`
	WindowMinutes  int     `json:"window_minutes"`
}

// MaxCoreMemoryLimitMB is the global upper bound for persisted proxy core
// cgroup memory limits across hardware tiers (0 means auto per hardware tier).
const MaxCoreMemoryLimitMB = 1024

// MaxPluginMemoryCapMB is the global upper bound for persisted plugin memory
// caps across hardware tiers (runtime auto-tier sets 32 MiB standard / 96 MiB
// pro / 192 MiB ultra).
const MaxPluginMemoryCapMB = 256

// PluginConfig controls the .cpk engine.
type PluginConfig struct {
	Dir              string `json:"dir"`
	ConfigDir        string `json:"config_dir"`
	FlashFloorBytes  int64  `json:"flash_floor_bytes"`
	MemoryCapMB      int    `json:"memory_cap_mb"`
	CurrentFirmware  string `json:"current_firmware"`
	RequireSignature bool   `json:"require_signature"`
	PublicKeyPath    string `json:"public_key_path,omitempty"`
}

// Leave room for a second daemon image during a firmware-independent upgrade.
func (c PluginConfig) InstallFloor() int64 { return max(5<<20, c.FlashFloorBytes) }

// DeviceOverride is the persisted per-MAC state.
type DeviceOverride struct {
	Route         string     `json:"route,omitempty"`
	RouteSlot     int        `json:"route_slot,omitempty"`
	Alias         string     `json:"alias,omitempty"`
	Role          model.Role `json:"role"`
	AdblockBypass bool       `json:"adblock_bypass"`
	Known         bool       `json:"known"`
	UUCoexist     bool       `json:"uu_coexist"`
	SmartHome     bool       `json:"smart_home,omitempty"`
	Paused        bool       `json:"internet_paused,omitempty"`
}

// WOLDevice is a saved Wake-on-LAN target.
type WOLDevice struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast,omitempty"`
	Port      int    `json:"port,omitempty"`
}

// IPv6Rule allows a low-64 suffix through ip6tables for a port set.
type IPv6Rule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Suffix  string `json:"suffix"`
	Ports   []int  `json:"ports"`
	Proto   string `json:"proto"` // tcp | udp | both
	Enabled bool   `json:"enabled"`
}

// Config is the complete persisted configuration.
type Config struct {
	RestoreID     string                    `json:"restore_id,omitempty"`
	SchemaVersion int                       `json:"schema_version"`
	Listen        string                    `json:"listen"`
	RuntimeDir    string                    `json:"runtime_dir"`
	PanelDir      string                    `json:"panel_dir,omitempty"`
	ModelName     string                    `json:"model_name"`
	Core          CoreConfig                `json:"core"`
	Proxy         ProxyConfig               `json:"proxy"`
	Dataplane     DataplaneConfig           `json:"dataplane"`
	Adblock       AdblockConfig             `json:"adblock"`
	DNS           DNSConfig                 `json:"dns,omitzero"`
	Auth          AuthConfig                `json:"auth"`
	AI            AIConfig                  `json:"ai,omitzero"`
	Notifications NotificationConfig        `json:"notifications"`
	PCDN          PCDNConfig                `json:"pcdn"`
	Plugins       PluginConfig              `json:"plugins"`
	Update        UpdateConfig              `json:"update,omitzero"`
	Devices       map[string]DeviceOverride `json:"devices"`
	WOL           []WOLDevice               `json:"wol_devices"`
	IPv6          []IPv6Rule                `json:"ipv6_rules"`
	SideStore     SideStoreConfig           `json:"sidestore,omitzero"`
	QuietHours    bool                      `json:"quiet_hours,omitempty"`
}

// Default returns the production defaults for a fresh installation.
func Default() Config {
	return Config{
		SchemaVersion: 1,
		Listen:        "0.0.0.0:9099",
		RuntimeDir:    DefaultRuntimeDir(),
		ModelName:     "BE5100 / ZXSLC SR7100",
		Core: CoreConfig{
			Driver:                    "meow-rs",
			XZPath:                    "/Plugin/zteplus/core/meow-rs.xz",
			ChinaIPRulesPath:          DefaultChinaIPRulesPath,
			SubscriptionIntervalHours: 12,
			SubscriptionMaxBytes:      2 << 20,
			LogLevel:                  "warning",
			MemoryLimitMB:             128,
			PinCPU:                    1,
		},
		Proxy: ProxyConfig{
			Daily:         true,
			Mode:          model.ModeHybrid,
			MixedPort:     7890,
			RedirPort:     7892,
			FakeDNSPort:   1053,
			RealDNSPort:   1054,
			APIPort:       9090,
			DNSUpserver:   "127.0.0.1:53",
			ResponseRules: true,
			TunName:       "tun0",
			TunStack:      "system",
			BindAddress:   "192.168.5.1",
			AllowLAN:      true,
			FakeIPCIDR:    "198.18.0.0/16",
			AdsEnabled:    true,
		},
		Dataplane: DataplaneConfig{
			BrIface:     "br0",
			LanCIDR:     "192.168.5.0/24",
			FwMark:      "0x00100000",
			RouteTable:  1000,
			RulePref:    100,
			AntiDOT:     false,
			QuicReject:  true,
			UUDPorts:    []int{14554, 16363},
			DefaultRole: model.RoleSmart,
		},
		Adblock: AdblockConfig{
			Enabled:      true,
			BlockMode:    "nxdomain",
			PauseMinutes: 5,
			Lists:        []string{"/Plugin/zteplus/rules/ads.txt"},
			RingSize:     500,
			RefreshHours: DefaultAdblockRefreshHours,
		},
		DNS: DefaultDNS(),
		Auth: AuthConfig{
			SessionTTLHours:     12,
			LoginMaxFailures:    5,
			LoginWindowSeconds:  60,
			LoginLockoutSeconds: 300,
		},
		Notifications: NotificationConfig{
			CooldownMinutes: 10,
			Preferences: map[string]bool{
				model.EventPCDN:      true,
				model.EventSafeMode:  true,
				model.EventCoreCrash: true,
				model.EventLowSpace:  true,
			},
		},
		PCDN: PCDNConfig{
			// Opt-in: a home NAS / iCloud / photo backup upload looks exactly
			// like PCDN seeding, so the shipped default must stay quiet.
			Enabled:        false,
			RatioThreshold: 0.80,
			MinUploadMiB:   512,
			WindowMinutes:  60,
		},
		Plugins: PluginConfig{
			Dir:             "/Plugin/zteplus/plugins",
			ConfigDir:       "/Plugin/zteplus/plugin-config",
			FlashFloorBytes: DefaultFlashFloorBytes,
			MemoryCapMB:     32,
			CurrentFirmware: model.FirmwareBaseline,
		},
		Devices: map[string]DeviceOverride{},
	}
}

// DefaultConfigPath returns the platform default config file path.
func DefaultConfigPath() string {
	if runtime.GOOS == "linux" {
		return "/Plugin/zteplus/config/config.json"
	}
	return filepath.Join("work", "zteplus", "config", "config.json")
}

// DefaultRuntimeDir returns the platform default 64 MiB tmpfs mount point.
func DefaultRuntimeDir() string {
	if runtime.GOOS == "linux" {
		return "/var/run/zteplus"
	}
	return filepath.Join("work", "zteplus", "run")
}

// Validate enforces architectural redlines that must never be configurable.
func (c *Config) Validate() error {
	delete(c.Notifications.Preferences, "new_device")
	if c.Listen == "" {
		return errors.New("config: listen must not be empty")
	}
	if !c.Proxy.Mode.Valid() {
		return fmt.Errorf("config: invalid proxy mode %q", c.Proxy.Mode)
	}
	switch c.Proxy.LastActiveMode {
	case "", model.ModeHybrid, model.ModeExplicit, model.ModeTunOnly:
	default:
		return fmt.Errorf("config: invalid last_active_mode %q", c.Proxy.LastActiveMode)
	}
	sites, err := c.Proxy.Sites.Normalize()
	if err != nil {
		return err
	}
	c.Proxy.Sites = sites
	for i, r := range c.Proxy.Chains {
		if r.Label == "" && (r != (Chain{}) || sites.Routes[i] != "") {
			return errors.New("网站引用的代理链不存在")
		}
		if r.Label != "" && (len([]rune(r.Label)) > 32 || r.Exit == "" || r.Exit == r.Front || r.Exit == r.Backup || r.Front != "" && r.Front == r.Backup) {
			return errors.New("代理链节点重复或出口无效")
		}
	}
	if err := c.Proxy.Policy.Validate(); err != nil {
		return err
	}
	if c.Dataplane.DefaultRole != model.RoleSmart &&
		c.Dataplane.DefaultRole != model.RoleAdblockOnly &&
		c.Dataplane.DefaultRole != model.RoleDirectClean &&
		c.Dataplane.DefaultRole != model.RoleGlobal {
		return fmt.Errorf("config: invalid default role %q", c.Dataplane.DefaultRole)
	}
	if c.Core.Driver != "meow-rs" && c.Core.Driver != "mihomo-lite" {
		return fmt.Errorf("config: unsupported core driver %q", c.Core.Driver)
	}
	if c.Core.MemoryLimitMB < 0 || c.Core.MemoryLimitMB > MaxCoreMemoryLimitMB {
		return fmt.Errorf("代理核心内存上限应为 0（自动）至 %d MiB", MaxCoreMemoryLimitMB)
	}
	if c.Proxy.TunStack != "system" {
		return fmt.Errorf("config: tun.stack must be system, got %q (gVisor is forbidden on 4B8)", c.Proxy.TunStack)
	}
	if c.Plugins.FlashFloorBytes < DefaultFlashFloorBytes {
		return fmt.Errorf("config: flash floor %d below mandatory JFFS2 GC floor %d", c.Plugins.FlashFloorBytes, DefaultFlashFloorBytes)
	}
	if c.Plugins.MemoryCapMB < 1 || c.Plugins.MemoryCapMB > MaxPluginMemoryCapMB {
		return fmt.Errorf("插件内存预算应为 1 至 %d MiB", MaxPluginMemoryCapMB)
	}
	if c.Adblock.BlockMode != "nxdomain" && c.Adblock.BlockMode != "refused" {
		return fmt.Errorf("config: block_mode must be nxdomain or refused")
	}
	if c.Adblock.RefreshHours < 0 || c.Adblock.RefreshHours > 168 {
		return errors.New("广告过滤刷新间隔需在 1 至 168 小时之间")
	}
	if err := c.DNS.Validate(); err != nil {
		return err
	}
	for _, p := range []int{c.Proxy.MixedPort, c.Proxy.RedirPort, c.Proxy.FakeDNSPort, c.Proxy.RealDNSPort, c.Proxy.APIPort} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("config: port %d out of range", p)
		}
	}
	if _, _, err := net.ParseCIDR(c.Proxy.FakeIPCIDR); err != nil {
		return fmt.Errorf("config: fake_ip_cidr: %w", err)
	}
	if _, _, err := net.ParseCIDR(c.Dataplane.LanCIDR); err != nil {
		return fmt.Errorf("config: lan_cidr: %w", err)
	}
	if c.Auth.SetupComplete && c.Auth.PasswordHash == "" {
		return errors.New("config: setup_complete without password hash")
	}
	if c.PCDN.RatioThreshold <= 0 || c.PCDN.RatioThreshold > 10 {
		return errors.New("config: pcdn ratio threshold must be in (0,10]")
	}
	if c.PCDN.WindowMinutes < 1 || c.PCDN.WindowMinutes > 1440 {
		return errors.New("config: pcdn window must be 1..1440 minutes")
	}
	var targets [5]string
	for mac, dev := range c.Devices {
		if dev.Route != "" {
			if dev.RouteSlot < 1 || dev.RouteSlot > 4 || len(dev.Route) > 512 || (dev.Role != model.RoleSmart && dev.Role != model.RoleGlobal) {
				return errors.New("设备出口设置无效")
			}
			if prev := targets[dev.RouteSlot]; prev != "" && prev != dev.Route {
				return errors.New("设备出口冲突")
			}
			targets[dev.RouteSlot] = dev.Route
			if strings.HasPrefix(dev.Route, "ZTEPLUS-") {
				if len(dev.Route) != 10 || !strings.HasPrefix(dev.Route, "ZTEPLUS-R") || dev.Route[9] < '1' || dev.Route[9] > '4' || c.Proxy.Chains[dev.Route[9]-'1'].Label == "" {
					return errors.New("请先解除设备对代理链的引用")
				}
			} else if strings.HasPrefix(dev.Route, "region:") {
				code := strings.TrimPrefix(dev.Route, "region:")
				if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
					return errors.New("设备地区无效")
				}
			} else if len(dev.Route) < 6 || !strings.HasPrefix(dev.Route, "[S") || dev.Route[2] < '1' || dev.Route[2] > '4' || dev.Route[3:5] != "] " || c.Proxy.Policy.Nodes[dev.Route].Disabled {
				return errors.New("请检查设备绑定的节点是否可用")
			}
		} else if dev.RouteSlot != 0 {
			return errors.New("设备出口编号无效")
		}

		if _, err := util.NormalizeMAC(mac); err != nil {
			return fmt.Errorf("config: device key %q: %w", mac, err)
		}
		if !dev.Role.Valid() {
			return fmt.Errorf("config: device %s has invalid role %q", mac, dev.Role)
		}
	}
	for _, r := range c.IPv6 {
		if r.Proto != "tcp" && r.Proto != "udp" && r.Proto != "both" {
			return fmt.Errorf("config: ipv6 rule %s has invalid proto %q", r.ID, r.Proto)
		}
	}
	if err := c.validateCustomRuleSets(); err != nil {
		return err
	}
	if err := c.validateAI(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateAI() error {
	if c.AI.Enabled && strings.TrimSpace(c.AI.Token) == "" {
		return errors.New("config: ai enabled without token")
	}
	if c.AI.Token != "" {
		if len(c.AI.Token) < 16 || len(c.AI.Token) > 128 {
			return errors.New("config: ai token length must be 16..128")
		}
		for _, r := range c.AI.Token {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return errors.New("config: ai token must not contain whitespace or control characters")
			}
		}
	}
	if len(c.AI.DisabledTools) > 64 {
		return errors.New("config: ai disabled_tools exceeds limit (64)")
	}
	for _, name := range c.AI.DisabledTools {
		if name == "" || len(name) > 64 {
			return errors.New("config: invalid ai disabled tool name")
		}
		for _, r := range name {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return errors.New("config: ai disabled tool name must not contain whitespace or control characters")
			}
		}
	}
	return nil
}

func validCustomRuleSetID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	switch id {
	case "ads", "china-ip", "china-domain", "gfw":
		return false
	}
	for i, r := range id {
		if i == 0 && ((r < 'a' || r > 'z') && (r < '0' || r > '9')) {
			return false
		}
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func (c *Config) validateCustomRuleSets() error {
	if len(c.Core.CustomRuleSets) > MaxCustomRuleSets {
		return fmt.Errorf("最多支持 %d 个场景或自定义规则库", MaxCustomRuleSets)
	}
	seen := make(map[string]bool, len(c.Core.CustomRuleSets))
	for i := range c.Core.CustomRuleSets {
		rs := &c.Core.CustomRuleSets[i]
		rs.ID = strings.TrimSpace(rs.ID)
		rs.Name = strings.TrimSpace(rs.Name)
		rs.Behavior = strings.TrimSpace(rs.Behavior)
		rs.PresetID = strings.TrimSpace(rs.PresetID)
		rs.URL = strings.TrimSpace(rs.URL)
		rs.Action = strings.TrimSpace(rs.Action)
		if !validCustomRuleSetID(rs.ID) {
			return fmt.Errorf("自定义规则库标识 %q 无效", rs.ID)
		}
		if seen[rs.ID] {
			return fmt.Errorf("自定义规则库标识 %q 重复", rs.ID)
		}
		seen[rs.ID] = true
		if rs.Name == "" || len([]rune(rs.Name)) > 48 || strings.ContainsFunc(rs.Name, unicode.IsControl) {
			return fmt.Errorf("规则库 %q 的名称无效", rs.ID)
		}
		if rs.Behavior != "domain" && rs.Behavior != "ipcidr" {
			return fmt.Errorf("规则库 %q 的匹配类型必须为 domain 或 ipcidr", rs.ID)
		}
		if rs.URL != "" {
			if len(rs.URL) > 512 || !strings.HasPrefix(rs.URL, "https://") || strings.ContainsAny(rs.URL, " \t\r\n") || strings.ContainsFunc(rs.URL, unicode.IsControl) {
				return fmt.Errorf("规则库 %q 的下载地址无效，必须为 HTTPS 地址", rs.ID)
			}
		}
		if rs.Action == "" {
			rs.Action = "proxy"
		}
		switch {
		case rs.Action == "direct" || rs.Action == "proxy":
		case strings.HasPrefix(rs.Action, "ZTEPLUS-"):
			if len(rs.Action) != 10 || !strings.HasPrefix(rs.Action, "ZTEPLUS-R") || rs.Action[9] < '1' || rs.Action[9] > '4' || c.Proxy.Chains[rs.Action[9]-'1'].Label == "" {
				return errors.New("请先解除规则库对代理链的引用")
			}
		case strings.HasPrefix(rs.Action, "region:"):
			code := strings.TrimPrefix(rs.Action, "region:")
			if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
				return fmt.Errorf("规则库 %q 的指定地区无效", rs.Name)
			}
		case len(rs.Action) >= 6 && len(rs.Action) <= 512 && strings.HasPrefix(rs.Action, "[S") && rs.Action[2] >= '1' && rs.Action[2] <= '4' && rs.Action[3:5] == "] " && !strings.ContainsFunc(rs.Action, unicode.IsControl):
			if c.Proxy.Policy.Nodes[rs.Action].Disabled {
				return errors.New("请检查规则库绑定的节点是否可用")
			}
		default:
			return fmt.Errorf("规则库 %q 的分流出口无效", rs.Name)
		}
	}
	return nil
}

// EnsureSecrets generates the core API secret and HA bearer token when absent.
// It reports whether the config changed.
func (c *Config) EnsureSecrets() (bool, error) {
	changed := false
	if c.Core.APISecret == "" {
		s, err := util.RandomToken(24)
		if err != nil {
			return false, err
		}
		c.Core.APISecret = s
		changed = true
	}
	if c.Auth.HAToken == "" && !c.Auth.HATokenDisabled {
		s, err := util.RandomToken(24)
		if err != nil {
			return false, err
		}
		c.Auth.HAToken = s
		changed = true
	}
	if c.Auth.SessionSecret == "" {
		s, err := util.RandomToken(32)
		if err != nil {
			return false, err
		}
		c.Auth.SessionSecret = s
		changed = true
	}
	if c.Auth.SessionEpoch < 1 {
		c.Auth.SessionEpoch = 1
		changed = true
	}
	if c.AI.Enabled && c.AI.Token == "" {
		s, err := util.RandomToken(32)
		if err != nil {
			return false, err
		}
		c.AI.Token = s
		changed = true
	}
	return changed, nil
}

// Clone isolates mutable fields for Store.Get and transactional updates.
// Strings and other scalar fields can be copied by value.
func (c Config) Clone() Config {
	c.Dataplane.UUDPorts = slices.Clone(c.Dataplane.UUDPorts)
	c.Adblock.Lists = slices.Clone(c.Adblock.Lists)
	c.Adblock.Whitelist = slices.Clone(c.Adblock.Whitelist)
	c.Adblock.Blacklist = slices.Clone(c.Adblock.Blacklist)
	if c.Adblock.AutoRefresh != nil {
		v := *c.Adblock.AutoRefresh
		c.Adblock.AutoRefresh = &v
	}
	c.Auth.TrustedKeys = slices.Clone(c.Auth.TrustedKeys)
	if c.AI.AllowWrite != nil {
		v := *c.AI.AllowWrite
		c.AI.AllowWrite = &v
	}
	c.AI.DisabledTools = slices.Clone(c.AI.DisabledTools)
	if c.Core.ChinaIPAutoUpdate != nil {
		v := *c.Core.ChinaIPAutoUpdate
		c.Core.ChinaIPAutoUpdate = &v
	}
	if c.Core.ChinaDomainAutoUpdate != nil {
		v := *c.Core.ChinaDomainAutoUpdate
		c.Core.ChinaDomainAutoUpdate = &v
	}
	if c.Core.GFWAutoUpdate != nil {
		v := *c.Core.GFWAutoUpdate
		c.Core.GFWAutoUpdate = &v
	}
	c.Core.CustomRuleSets = slices.Clone(c.Core.CustomRuleSets)
	if c.Update.OnlineEnabled != nil {
		v := *c.Update.OnlineEnabled
		c.Update.OnlineEnabled = &v
	}
	if c.Update.AutoCheck != nil {
		v := *c.Update.AutoCheck
		c.Update.AutoCheck = &v
	}
	c.Notifications.Preferences = maps.Clone(c.Notifications.Preferences)
	c.DNS.Upstreams = slices.Clone(c.DNS.Upstreams)
	c.DNS.Hosts = slices.Clone(c.DNS.Hosts)
	c.Devices = maps.Clone(c.Devices)
	c.Proxy.Policy.Nodes = maps.Clone(c.Proxy.Policy.Nodes)
	c.WOL = slices.Clone(c.WOL)
	c.IPv6 = slices.Clone(c.IPv6)
	for i := range c.IPv6 {
		c.IPv6[i].Ports = slices.Clone(c.IPv6[i].Ports)
	}
	return c
}

// Store is a concurrency-safe, atomically persisted config store.
type Store struct {
	mu         sync.RWMutex
	path       string
	cfg        Config
	restarting bool
}

// ErrAlreadySetup is returned when first-time console setup already happened.
var ErrAlreadySetup = errors.New("config: console setup is already complete")

// Open loads path, creating defaults (and secrets) when missing.
func Open(path string) (*Store, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	s := &Store{path: path}
	// Start from the production defaults so a JSON file written by an older
	// tool (or by zteplus_setup.py) that omits whole blocks still yields a valid
	// configuration instead of zero-valued ports and thresholds.
	s.cfg = Default()
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		s.cfg = Default()
		if _, err := s.cfg.EnsureSecrets(); err != nil {
			return nil, err
		}
		if err := s.cfg.Validate(); err != nil {
			return nil, err
		}
		if err := s.persist(s.cfg); err != nil {
			return nil, err
		}
		return s, nil
	case err != nil:
		return nil, err
	}
	// Upgrades keep their previous MATCH policy. Only fresh installs opt in.
	s.cfg.Proxy.Daily = false
	if err := json.Unmarshal(data, &s.cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	// Fill zero values that older files may not have.
	def := Default()
	if s.cfg.Listen == "" {
		s.cfg.Listen = def.Listen
	}
	if s.cfg.RuntimeDir == "" {
		s.cfg.RuntimeDir = def.RuntimeDir
	}
	if s.cfg.Proxy.Mode == "" {
		s.cfg.Proxy.Mode = def.Proxy.Mode
	}
	if s.cfg.Proxy.TunStack == "" {
		s.cfg.Proxy.TunStack = "system"
	}
	if s.cfg.Core.ChinaIPRulesPath == "" {
		s.cfg.Core.ChinaIPRulesPath = def.Core.ChinaIPRulesPath
	}
	if s.cfg.Dataplane.BrIface == "" {
		s.cfg.Dataplane.BrIface = def.Dataplane.BrIface
	}
	if s.cfg.Plugins.FlashFloorBytes == 0 {
		s.cfg.Plugins.FlashFloorBytes = def.Plugins.FlashFloorBytes
	}
	if s.cfg.Plugins.MemoryCapMB <= 0 {
		s.cfg.Plugins.MemoryCapMB = def.Plugins.MemoryCapMB
	}
	if s.cfg.Plugins.MemoryCapMB > MaxPluginMemoryCapMB {
		s.cfg.Plugins.MemoryCapMB = MaxPluginMemoryCapMB
	}
	if s.cfg.Auth.SessionTTLHours == 0 {
		s.cfg.Auth.SessionTTLHours = def.Auth.SessionTTLHours
	}
	if s.cfg.Auth.LoginMaxFailures == 0 {
		s.cfg.Auth.LoginMaxFailures = def.Auth.LoginMaxFailures
	}
	if s.cfg.Auth.LoginWindowSeconds == 0 {
		s.cfg.Auth.LoginWindowSeconds = def.Auth.LoginWindowSeconds
	}
	if s.cfg.Auth.LoginLockoutSeconds == 0 {
		s.cfg.Auth.LoginLockoutSeconds = def.Auth.LoginLockoutSeconds
	}
	if s.cfg.Adblock.RingSize == 0 {
		s.cfg.Adblock.RingSize = 500
	}
	// A file written before the DNS optimiser existed has no "dns" key at all;
	// unmarshalling into the pre-seeded Default() value keeps StockFallback and
	// CacheEnabled true, and Normalize fills any partially specified block.
	s.cfg.DNS.NormalizeLoaded()
	if s.cfg.PCDN.RatioThreshold == 0 {
		s.cfg.PCDN.RatioThreshold = def.PCDN.RatioThreshold
	}
	if s.cfg.PCDN.WindowMinutes == 0 {
		s.cfg.PCDN.WindowMinutes = def.PCDN.WindowMinutes
	}
	if s.cfg.Notifications.CooldownMinutes == 0 {
		s.cfg.Notifications.CooldownMinutes = def.Notifications.CooldownMinutes
	}
	if s.cfg.Devices == nil {
		s.cfg.Devices = map[string]DeviceOverride{}
	}
	if len(s.cfg.Notifications.Preferences) == 0 {
		s.cfg.Notifications.Preferences = def.Notifications.Preferences
	}
	changed, err := s.cfg.EnsureSecrets()
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Validate(); err != nil {
		return nil, err
	}
	if changed {
		if err := s.persist(s.cfg); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Path returns the config file path.
func (s *Store) Path() string { return s.path }

// Get returns a deep copy of the current config.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Clone()
}

// Update applies fn to a copy, validates, persists, then swaps it in.  On any
// error the in-memory and on-disk config are unchanged.
func (s *Store) Update(fn func(*Config) error) error {
	return s.update(fn, true)
}

// UpdateHotRestore applies fn atomically like Update, but keeps the store
// writable in-process even when RestoreID advances (used by hot-reloaded
// configuration snapshot restores that do not exec-restart the daemon).
func (s *Store) UpdateHotRestore(fn func(*Config) error) error {
	return s.update(fn, false)
}

func (s *Store) update(fn func(*Config) error, markRestartOnRestore bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.restarting {
		return errors.New("服务正在重启")
	}
	next := s.cfg.Clone()
	next.SchemaVersion = 1
	if fn != nil {
		if err := fn(&next); err != nil {
			return err
		}
	}
	if _, err := next.EnsureSecrets(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if err := s.persist(next); err != nil {
		return err
	}
	if markRestartOnRestore {
		s.restarting = next.RestoreID != s.cfg.RestoreID
	}
	s.cfg = next
	return nil
}

func (s *Store) persist(c Config) error {
	data, err := util.EncodeJSON(c)
	if err != nil {
		return err
	}
	return util.AtomicWriteFile(s.path, data, 0o600)
}
