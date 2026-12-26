// Package config implements the on-flash configuration store.
//
// Only configuration lives here.  Logs, filter lists and runtime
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

// DefaultDataDir is the platform default persistent data root on ZTE routers.
// Override via --data-dir, ZTEPLUS_DATA_DIR, or Config.DataDir.
const DefaultDataDir = "/Plugin/zteplus"

// EnvDataDir is the environment variable that overrides DefaultDataDir.
const EnvDataDir = "ZTEPLUS_DATA_DIR"

// JFFS2 GC floor mandated by the architecture: never go below 2.5 MiB free.
const DefaultFlashFloorBytes int64 = 2_621_440

// DefaultDataDirPath returns the platform default persistent data root.
func DefaultDataDirPath() string {
	if runtime.GOOS == "linux" {
		return DefaultDataDir
	}
	return filepath.Join("work", "zteplus")
}

// ResolveDataDir returns the effective data root from an explicit override,
// ZTEPLUS_DATA_DIR, or DefaultDataDirPath.
func ResolveDataDir(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return filepath.Clean(s)
	}
	if s := strings.TrimSpace(os.Getenv(EnvDataDir)); s != "" {
		return filepath.Clean(s)
	}
	return DefaultDataDirPath()
}

func defaultDataDirForConfig() string {
	if s := strings.TrimSpace(os.Getenv(EnvDataDir)); s != "" {
		return filepath.Clean(s)
	}
	return DefaultDataDir
}

// ConfigPathForDataDir returns the config file path under dataDir.
func ConfigPathForDataDir(dataDir string) string {
	return filepath.Join(ResolveDataDir(dataDir), "config", "config.json")
}

// BinDirForDataDir returns the binary/self-update directory under dataDir.
func BinDirForDataDir(dataDir string) string {
	return filepath.Join(ResolveDataDir(dataDir), "bin")
}

// SideStoreConfig controls the lightweight 10.7.0.1 LAN loopback reflector
// used by iOS SideStore for wireless app refresh.
type SideStoreConfig struct {
	Enabled bool `json:"enabled"`
}

// DataplaneConfig controls the iptables / ip-rule engine.
type DataplaneConfig struct {
	BrIface     string     `json:"br_iface"`
	WanIface    string     `json:"wan_iface,omitempty"`
	BindAddress string     `json:"bind_address,omitempty"`
	LanCIDR     string     `json:"lan_cidr"`
	FwMark      string     `json:"fwmark"`
	RouteTable  int        `json:"route_table"`
	RulePref    int        `json:"rule_pref"`
	AntiDOT     bool       `json:"anti_dot"`
	QuicReject  bool       `json:"quic_reject"`
	UUDPorts    []int      `json:"uu_ports"`
	DefaultRole model.Role `json:"default_role"`
}

// EffectiveBindAddress returns the configured LAN bind IP or the BE5100 default.
func (d DataplaneConfig) EffectiveBindAddress() string {
	if s := strings.TrimSpace(d.BindAddress); s != "" {
		return s
	}
	return "192.168.5.1"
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
	Strategy        string        `json:"strategy,omitempty"`   // fastest | race | failover
	Upstreams       []DNSUpstream `json:"upstreams,omitempty"`  // max 12
	StockFallback   bool          `json:"stock_fallback"`       // default true
	CacheEnabled    bool          `json:"cache_enabled"`        // default true
	CacheSize       int           `json:"cache_size,omitempty"` // default 2048
	MinTTL          int           `json:"min_ttl,omitempty"`    // default 30
	MaxTTL          int           `json:"max_ttl,omitempty"`    // default 600
	AntiPollution   bool          `json:"anti_pollution,omitempty"`
	Hosts           []DNSHost     `json:"hosts,omitempty"`            // max 256
	AutoProbeHours  int           `json:"auto_probe_hours,omitempty"` // 0 = off (default); valid: 0 or 1..168
	AutoApply       bool          `json:"auto_apply,omitempty"`       // default false; active only when AutoProbeHours > 0
	DualWANMode     string        `json:"dual_wan_mode,omitempty"`    // "" | "auto" | "custom" | "stock"
	WAN2Upstreams   []DNSUpstream `json:"wan2_upstreams,omitempty"`   // max 12; used when DualWANMode == "custom"
	RealDNSPort     int           `json:"real_dns_port,omitempty"`    // default 1054
	FilteredDNSPort int           `json:"filtered_dns_port,omitempty"`
}

// DefaultRealDNSPort and DefaultFilteredDNSPort are the local DNS listener ports.
const (
	DefaultRealDNSPort     = 1054
	DefaultFilteredDNSPort = 1055
)

// EffectiveRealDNSPort returns the configured local real-IP DNS port or 1054.
func (d DNSConfig) EffectiveRealDNSPort() int {
	if d.RealDNSPort > 0 && d.RealDNSPort <= 65535 {
		return d.RealDNSPort
	}
	return DefaultRealDNSPort
}

// EffectiveFilteredDNSPort returns the configured local filtered DNS port or 1055.
func (d DNSConfig) EffectiveFilteredDNSPort() int {
	if d.FilteredDNSPort > 0 && d.FilteredDNSPort <= 65535 {
		return d.FilteredDNSPort
	}
	return DefaultFilteredDNSPort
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
	if d.Strategy == "" && d.DualWANMode == "" && len(d.WAN2Upstreams) == 0 && len(d.Upstreams) == 0 && len(d.Hosts) == 0 && d.CacheSize == 0 && d.MinTTL == 0 && d.MaxTTL == 0 &&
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

// EffectiveDualWANMode returns the normalized dual-WAN DNS strategy.
func (d DNSConfig) EffectiveDualWANMode() string {
	switch strings.ToLower(strings.TrimSpace(d.DualWANMode)) {
	case "custom":
		return "custom"
	case "stock":
		return "stock"
	default:
		return "auto"
	}
}

// EnabledWAN2Upstreams returns the enabled WAN2-specific candidates in configured order.
func (d DNSConfig) EnabledWAN2Upstreams() []DNSUpstream {
	out := make([]DNSUpstream, 0, len(d.WAN2Upstreams))
	for _, u := range d.WAN2Upstreams {
		if u.Enabled && u.Role == "domestic" && strings.TrimSpace(u.Address) != "stock" && ValidateDNSAddress(u.Address) == nil {
			out = append(out, u)
		}
	}
	return out
}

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
	switch strings.ToLower(strings.TrimSpace(d.DualWANMode)) {
	case "", "auto", "custom", "stock":
	default:
		return fmt.Errorf("不支持的双 WAN DNS 策略 %q", d.DualWANMode)
	}
	if len(d.WAN2Upstreams) > MaxDNSUpstreams {
		return fmt.Errorf("WAN2 最多支持 %d 个 DNS 上游服务器", MaxDNSUpstreams)
	}
	seenW2 := make(map[string]bool, len(d.WAN2Upstreams))
	for i, u := range d.WAN2Upstreams {
		if !validDNSID(u.ID) {
			return fmt.Errorf("第 %d 个 WAN2 DNS 上游的标识无效", i+1)
		}
		if seenW2[u.ID] {
			return fmt.Errorf("WAN2 DNS 上游标识 %q 重复", u.ID)
		}
		seenW2[u.ID] = true
		name := strings.TrimSpace(u.Name)
		if name == "" || len([]rune(name)) > 48 || strings.ContainsFunc(name, unicode.IsControl) {
			return fmt.Errorf("WAN2 DNS 上游 %q 的名称无效", u.ID)
		}
		if u.Role != "domestic" && u.Role != "overseas" {
			return fmt.Errorf("WAN2 DNS 上游 %q 的分组类型 %q 无效", u.ID, u.Role)
		}
		if err := ValidateDNSAddress(u.Address); err != nil {
			return fmt.Errorf("WAN2 DNS 上游 %q 地址无效：%w", u.ID, err)
		}
		if u.Role == "overseas" {
			addr := strings.TrimSpace(u.Address)
			if !strings.HasPrefix(addr, "https://") && !strings.HasPrefix(addr, "tls://") {
				return fmt.Errorf("海外 WAN2 DNS 上游 %q 必须使用加密协议 DoH（https://）或 DoT（tls://）", u.ID)
			}
		}
	}
	if d.EffectiveDualWANMode() == "custom" && len(d.EnabledWAN2Upstreams()) == 0 {
		return errors.New("自定义 WAN2 DNS 请至少启用一个非原厂的国内上游")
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
	AllowWrite       *bool    `json:"allow_write,omitempty"`        // nil => false (Read-Only Diagnostics by default); true => Full Debug & Tune
	AllowStockTuning bool     `json:"allow_stock_tuning,omitempty"` // default false; Level-3 stock tuning opt-in
	AllowStockWeb    bool     `json:"allow_stock_web,omitempty"`    // default false; requires verified 0600 stock-web.cred outside config.json
	Token            string   `json:"token,omitempty"`              // 32-byte RawURLEncoding Bearer token; minted lazily on first enable or rotate
	DisabledTools    []string `json:"disabled_tools,omitempty"`     // individual MCP tool names disabled by admin
}

// AllowWriteEnabled reports whether AI write/tuning tools are allowed (default false, read-only).
func (a AIConfig) AllowWriteEnabled() bool {
	return a.AllowWrite != nil && *a.AllowWrite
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
	USBVolumeID      string `json:"usb_volume_id,omitempty"`
	USBEvents        bool   `json:"usb_events,omitempty"`
	USBPluginLogs    bool   `json:"usb_plugin_logs,omitempty"`
}

// Leave room for a second daemon image during a firmware-independent upgrade.
func (c PluginConfig) InstallFloor() int64 { return max(5<<20, c.FlashFloorBytes) }

// DeviceOverride is the persisted per-MAC state.
type DeviceOverride struct {
	Alias         string     `json:"alias,omitempty"`
	Icon          string     `json:"icon,omitempty"`
	Role          model.Role `json:"role"`
	AdblockBypass bool       `json:"adblock_bypass"`
	Known         bool       `json:"known"`
	UUCoexist     bool       `json:"uu_coexist"`
	SmartHome     bool       `json:"smart_home,omitempty"`
	Paused        bool       `json:"internet_paused,omitempty"`
}

// ValidDeviceIcon reports whether icon is empty (auto-detect) or one of the
// supported console device glyph keys.
func ValidDeviceIcon(icon string) bool {
	switch icon {
	case "", "phone", "laptop", "tablet", "tv", "gamepad", "nas",
		"speaker", "watch", "camera", "light", "printer", "smarthome",
		"iot", "router", "wired", "wifi":
		return true
	default:
		return false
	}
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
// Legacy "core", "proxy", and "feed" keys in older config.json files are
// silently ignored by json.Unmarshal.
type Config struct {
	Automation    []Rule                    `json:"automation,omitempty"`
	RestoreID     string                    `json:"restore_id,omitempty"`
	SchemaVersion int                       `json:"schema_version"`
	Listen        string                    `json:"listen"`
	DataDir       string                    `json:"data_dir,omitempty"`
	RuntimeDir    string                    `json:"runtime_dir"`
	PanelDir      string                    `json:"panel_dir,omitempty"`
	ModelName     string                    `json:"model_name"`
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

// EffectiveDataDir returns the configured persistent data root or the
// environment/default root.
func (c Config) EffectiveDataDir() string {
	if s := strings.TrimSpace(c.DataDir); s != "" {
		return filepath.Clean(s)
	}
	return defaultDataDirForConfig()
}

// ConfigDir returns the config directory derived from DataDir.
func (c Config) ConfigDir() string { return filepath.Join(c.EffectiveDataDir(), "config") }

// BinDir returns the binary/self-update directory derived from DataDir.
func (c Config) BinDir() string { return filepath.Join(c.EffectiveDataDir(), "bin") }

// RulesDir returns the filter rules directory derived from DataDir.
func (c Config) RulesDir() string { return filepath.Join(c.EffectiveDataDir(), "rules") }

// SnapshotsDir returns the config snapshots directory derived from DataDir.
func (c Config) SnapshotsDir() string { return filepath.Join(c.ConfigDir(), "snapshots") }

// Default returns the production defaults for a fresh installation.
func Default() Config {
	return DefaultWithDataDir(defaultDataDirForConfig())
}

// DefaultWithDataDir returns fresh installation defaults rooted under dataDir.
func DefaultWithDataDir(dataDir string) Config {
	root := ResolveDataDir(dataDir)
	return Config{
		SchemaVersion: 1,
		Listen:        "0.0.0.0:9099",
		DataDir:       root,
		RuntimeDir:    DefaultRuntimeDir(),
		ModelName:     "BE5100 / ZXSLC SR7100",
		Dataplane: DataplaneConfig{
			BrIface:     "br0",
			BindAddress: "192.168.5.1",
			LanCIDR:     "192.168.5.0/24",
			FwMark:      "0x00100000",
			RouteTable:  1000,
			RulePref:    100,
			AntiDOT:     false,
			QuicReject:  true,
			UUDPorts:    []int{14554, 16363},
			DefaultRole: model.RoleAdblockOnly,
		},
		Adblock: AdblockConfig{
			Enabled:      true,
			BlockMode:    "nxdomain",
			PauseMinutes: 5,
			Lists:        []string{filepath.Join(root, "rules", "ads.txt")},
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
			Dir:             filepath.Join(root, "plugins"),
			ConfigDir:       filepath.Join(root, "plugin-config"),
			FlashFloorBytes: DefaultFlashFloorBytes,
			MemoryCapMB:     32,
			CurrentFirmware: model.FirmwareBaseline,
		},
		Devices: map[string]DeviceOverride{},
	}
}

// DefaultConfigPath returns the platform default config file path.
func DefaultConfigPath() string {
	return ConfigPathForDataDir(ResolveDataDir(""))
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
	if err := ValidateRules(c.Automation, false); err != nil {
		return err
	}
	delete(c.Notifications.Preferences, "new_device")
	if c.Listen == "" {
		return errors.New("config: listen must not be empty")
	}
	if c.Dataplane.DefaultRole != model.RoleSmart &&
		c.Dataplane.DefaultRole != model.RoleAdblockOnly &&
		c.Dataplane.DefaultRole != model.RoleDirectClean &&
		c.Dataplane.DefaultRole != model.RoleGlobal {
		return fmt.Errorf("config: invalid default role %q", c.Dataplane.DefaultRole)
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
	for _, p := range []int{c.DNS.EffectiveRealDNSPort(), c.DNS.EffectiveFilteredDNSPort()} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("config: port %d out of range", p)
		}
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
	for mac, dev := range c.Devices {
		if _, err := util.NormalizeMAC(mac); err != nil {
			return fmt.Errorf("config: device key %q: %w", mac, err)
		}
		if !dev.Role.Valid() {
			return fmt.Errorf("config: device %s has invalid role %q", mac, dev.Role)
		}
		if !ValidDeviceIcon(dev.Icon) {
			return fmt.Errorf("config: device %s has invalid icon %q", mac, dev.Icon)
		}
	}
	for _, r := range c.IPv6 {
		if r.Proto != "tcp" && r.Proto != "udp" && r.Proto != "both" {
			return fmt.Errorf("config: ipv6 rule %s has invalid proto %q", r.ID, r.Proto)
		}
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

// EnsureSecrets generates the HA bearer token and session secret when absent.
// It reports whether the config changed.
func (c *Config) EnsureSecrets() (bool, error) {
	changed := false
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
	c.Automation = slices.Clone(c.Automation)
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
	c.DNS.WAN2Upstreams = slices.Clone(c.DNS.WAN2Upstreams)
	c.DNS.Hosts = slices.Clone(c.DNS.Hosts)
	c.Devices = maps.Clone(c.Devices)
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
	options    FileOptions
	cfg        Config
	restarting bool
}

// ErrAlreadySetup is returned when first-time console setup already happened.
var ErrAlreadySetup = errors.New("config: console setup is already complete")

// FileOptions controls optional strict layout validation when opening or
// validating a configuration file. The zero value preserves legacy /Plugin and
// br0 defaults unchanged.
type FileOptions struct {
	DataDir          string
	ExplicitPlatform bool
}

func (opts *FileOptions) resolvePath(path string) (string, error) {
	opts.DataDir = strings.TrimSpace(opts.DataDir)
	if opts.ExplicitPlatform {
		opts.DataDir = ResolveDataDir(opts.DataDir)
		if !filepath.IsAbs(opts.DataDir) || opts.DataDir == DefaultDataDir {
			return "", errors.New("config: specify an absolute --data-dir or ZTEPLUS_DATA_DIR outside the default /Plugin layout")
		}
	}
	if path == "" {
		path = ConfigPathForDataDir(opts.DataDir)
	}
	if opts.ExplicitPlatform {
		return filepath.Abs(path)
	}
	return path, nil
}

func (opts FileOptions) validatePlatform(cfg *Config) error {
	if !opts.ExplicitPlatform {
		return nil
	}
	if filepath.Clean(cfg.DataDir) != opts.DataDir {
		return errors.New("config: data_dir must match --data-dir or ZTEPLUS_DATA_DIR")
	}
	lan := cfg.Dataplane
	bridge := lan.BrIface
	if bridge == "" || bridge == "lo" || len(bridge) > 15 || strings.ContainsAny(bridge, "/:+\x00") || strings.IndexFunc(bridge, unicode.IsSpace) >= 0 {
		return errors.New("config: explicit LAN bridge name required in br_iface")
	}
	addr, addrErr := netip.ParseAddr(lan.BindAddress)
	prefix, prefixErr := netip.ParsePrefix(lan.LanCIDR)
	if addrErr != nil || !addr.Is4() || !addr.IsGlobalUnicast() || prefixErr != nil || prefix.Bits() == 0 || !prefix.Contains(addr) {
		return errors.New("config: router bind_address must lie within lan_cidr")
	}
	if cfg.Listen == "" {
		return errors.New("config: listen must not be empty")
	}
	return nil
}

func (opts FileOptions) decode(path string, data []byte) (Config, error) {
	cfg := Default()
	if opts.DataDir != "" {
		cfg = DefaultWithDataDir(opts.DataDir)
	}
	if opts.ExplicitPlatform {
		cfg.Listen = "127.0.0.1:9099"
		cfg.ModelName = ""
		cfg.Plugins.CurrentFirmware = ""
		cfg.Dataplane.BrIface = ""
		cfg.Dataplane.BindAddress = ""
		cfg.Dataplane.LanCIDR = ""
		cfg.Dataplane.DefaultRole = model.RoleDirectClean
		cfg.Adblock.Enabled = false
		cfg.Update.OnlineEnabled = new(false)
		cfg.Update.AutoCheck = new(false)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
	}
	if err := opts.validatePlatform(&cfg); err != nil {
		return Config{}, err
	}
	fillZeroDefaultsWithDataDir(&cfg, opts.DataDir)
	return cfg, nil
}

// ValidateFile performs a zero-side-effect read-only parse and validation of path.
// It never creates missing files, generates secrets, or rewrites the file on disk.
func ValidateFile(path string) (Config, error) {
	return FileOptions{}.ValidateFile(path)
}

func (opts FileOptions) ValidateFile(path string) (Config, error) {
	path, err := opts.resolvePath(path)
	if err != nil {
		return Config{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	cfg, err := opts.decode(path, data)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func fillZeroDefaultsWithDataDir(cfg *Config, dataDir string) {
	def := Default()
	if strings.TrimSpace(dataDir) != "" {
		def = DefaultWithDataDir(dataDir)
	}
	if cfg.Listen == "" {
		cfg.Listen = def.Listen
	}
	if cfg.DataDir == "" {
		cfg.DataDir = def.DataDir
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = def.RuntimeDir
	}
	if cfg.Dataplane.BrIface == "" {
		cfg.Dataplane.BrIface = def.Dataplane.BrIface
	}
	if cfg.Dataplane.BindAddress == "" {
		cfg.Dataplane.BindAddress = def.Dataplane.BindAddress
	}
	if cfg.Plugins.FlashFloorBytes == 0 {
		cfg.Plugins.FlashFloorBytes = def.Plugins.FlashFloorBytes
	}
	if cfg.Plugins.MemoryCapMB <= 0 {
		cfg.Plugins.MemoryCapMB = def.Plugins.MemoryCapMB
	}
	if cfg.Plugins.MemoryCapMB > MaxPluginMemoryCapMB {
		cfg.Plugins.MemoryCapMB = MaxPluginMemoryCapMB
	}
	if cfg.Auth.SessionTTLHours == 0 {
		cfg.Auth.SessionTTLHours = def.Auth.SessionTTLHours
	}
	if cfg.Auth.LoginMaxFailures == 0 {
		cfg.Auth.LoginMaxFailures = def.Auth.LoginMaxFailures
	}
	if cfg.Auth.LoginWindowSeconds == 0 {
		cfg.Auth.LoginWindowSeconds = def.Auth.LoginWindowSeconds
	}
	if cfg.Auth.LoginLockoutSeconds == 0 {
		cfg.Auth.LoginLockoutSeconds = def.Auth.LoginLockoutSeconds
	}
	if cfg.Adblock.RingSize == 0 {
		cfg.Adblock.RingSize = 500
	}
	cfg.DNS.NormalizeLoaded()
	if cfg.PCDN.RatioThreshold == 0 {
		cfg.PCDN.RatioThreshold = def.PCDN.RatioThreshold
	}
	if cfg.PCDN.WindowMinutes == 0 {
		cfg.PCDN.WindowMinutes = def.PCDN.WindowMinutes
	}
	if cfg.Notifications.CooldownMinutes == 0 {
		cfg.Notifications.CooldownMinutes = def.Notifications.CooldownMinutes
	}
	if cfg.Devices == nil {
		cfg.Devices = map[string]DeviceOverride{}
	} else {
		for mac, dev := range cfg.Devices {
			icon := strings.ToLower(strings.TrimSpace(dev.Icon))
			if !ValidDeviceIcon(icon) {
				icon = ""
			}
			if icon != dev.Icon {
				dev.Icon = icon
				cfg.Devices[mac] = dev
			}
		}
	}
	if len(cfg.Notifications.Preferences) == 0 {
		cfg.Notifications.Preferences = def.Notifications.Preferences
	}
}

// Open loads path, creating defaults (and secrets) when missing.
func Open(path string) (*Store, error) {
	return OpenWithDataDir(path, "")
}

// OpenWithDataDir loads path, using dataDir to derive default paths when
// creating a new config or resolving the default config path.
func OpenWithDataDir(path, dataDir string) (*Store, error) {
	return FileOptions{DataDir: dataDir}.Open(path)
}

func (opts FileOptions) Open(path string) (*Store, error) {
	path, err := opts.resolvePath(path)
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, options: opts}
	data, err := os.ReadFile(path)
	create := errors.Is(err, os.ErrNotExist) && !opts.ExplicitPlatform
	if create {
		data = []byte("{}")
	} else if err != nil {
		return nil, err
	}
	s.cfg, err = opts.decode(path, data)
	if err != nil {
		return nil, err
	}
	changed, err := s.cfg.EnsureSecrets()
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Validate(); err != nil {
		return nil, err
	}
	if create || changed {
		if err := s.persist(s.cfg); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Path returns the config file path.
func (s *Store) Path() string { return s.path }

func (s *Store) ValidateFile() (Config, error) {
	return s.options.ValidateFile(s.path)
}

// Plugins contains only scalar fields. Polling USB state must not clone
// the full device table or DNS rules on each supervisor tick.
func (s *Store) Plugins() PluginConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Plugins
}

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
	if err := s.options.validatePlatform(&next); err != nil {
		return err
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
