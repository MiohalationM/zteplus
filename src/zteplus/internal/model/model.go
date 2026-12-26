// Package model contains the shared data model of zteplus.
//
// The JSON tags in this package are part of docs/design/API-CONTRACT.md.  Do not
// rename a field without updating the contract and the Web frontend together.
package model

import (
	"strings"
	"time"
)

// Version is the zteplus product version.
var Version = "2.0.1"

// APIVersion is the stable HTTP API version prefix.
const APIVersion = "v1"

// FirmwareBaseline is the verified BE5100 firmware baseline.
const FirmwareBaseline = "V1.0.0.4B8.8000"

// FirmwareBaselineFor keeps system info and exported diagnostics consistent.
// Prefer an explicit board code to a configurable display name.
func FirmwareBaselineFor(board, name, current string) string {
	board = strings.ToUpper(strings.TrimSpace(board))
	name = strings.ToUpper(strings.TrimSpace(name))
	if board == "SR7420" || (board == "" && (name == "ZXSLC SR7420" || name == "BE7200 MAX / ZXSLC SR7420")) {
		return "V1.0.0.2B4.8000"
	}
	if board == "SR1010" || (board == "" && (name == "ZXSLC SR1010" || name == "星云 MAX / ZXSLC SR1010")) {
		return "V1.0.0.2B7.8000"
	}
	ident := board + " " + name
	isBE5100 := strings.Contains(ident, "SR7100") || (strings.Contains(ident, "BE5100") &&
		!strings.Contains(ident, "BE5100 PRO") && !strings.Contains(ident, "SR7110") && !strings.Contains(ident, "E3710P"))
	if current != "" && !isBE5100 {
		return current
	}
	return FirmwareBaseline
}

// Mode is a legacy dataplane mode (public builds run bypass only).
type Mode string

const (
	ModeBypass   Mode = "bypass"
	ModeExplicit Mode = "explicit"
	ModeHybrid   Mode = "hybrid"
	ModeTunOnly  Mode = "tun_only"
)

var allModes = []Mode{ModeBypass, ModeExplicit, ModeHybrid, ModeTunOnly}

// Valid reports whether m is one of the four supported modes.
func (m Mode) Valid() bool {
	for _, v := range allModes {
		if m == v {
			return true
		}
	}
	return false
}

// String implements fmt.Stringer.
func (m Mode) String() string { return string(m) }

// Routing sets the default for destinations without a site override. Existing
// installations and backups omit it and therefore use smart routing.
type Routing string

const (
	RoutingSmart     Routing = ""
	RoutingGlobal    Routing = "global"
	RoutingSelective Routing = "selective"
)

// Role is the per-device traffic policy role.
type Role string

const (
	RoleSmart       Role = "smart"
	RoleAdblockOnly Role = "adblock_only"
	RoleDirectClean Role = "direct_clean"
	RoleGlobal      Role = "global"
)

var allRoles = []Role{RoleSmart, RoleAdblockOnly, RoleDirectClean, RoleGlobal}

// Valid reports whether r is one of the four supported roles.
func (r Role) Valid() bool {
	for _, v := range allRoles {
		if r == v {
			return true
		}
	}
	return false
}

// Label returns the human readable Chinese label used by the UI.
func (r Role) Label() string {
	switch r {
	case RoleSmart:
		return "兼容映射 · 域名过滤"
	case RoleAdblockOnly:
		return "仅去广告 · 真实 IP 直连"
	case RoleDirectClean:
		return "纯净直连 · UU 共存"
	case RoleGlobal:
		return "兼容映射 · 域名过滤"
	default:
		return string(r)
	}
}

// Device is one LAN client as seen by device-policy.
type Device struct {
	AccessV4      string    `json:"access_ipv4,omitempty"`
	AccessV6      string    `json:"access_ipv6,omitempty"`
	Route         string    `json:"route,omitempty"`
	RouteSlot     int       `json:"route_slot,omitempty"`
	MAC           string    `json:"mac"`
	IP            string    `json:"ip,omitempty"`
	Hostname      string    `json:"hostname,omitempty"`
	Alias         string    `json:"alias,omitempty"`
	Icon          string    `json:"icon,omitempty"`
	Role          Role      `json:"role"`
	AdblockBypass bool      `json:"adblock_bypass"`
	Known         bool      `json:"known"`
	Online        bool      `json:"online"`
	LastSeen      time.Time `json:"last_seen"`
	Vendor        string    `json:"vendor,omitempty"`
	Interface     string    `json:"interface,omitempty"`
	UUCoexist     bool      `json:"uu_coexist"`
	SmartHome     bool      `json:"smart_home"`
	Paused        bool      `json:"internet_paused"`
	PauseUntil    int64     `json:"pause_until,omitempty"`
	ConnCount     int       `json:"conn_count"`
	RateSource    string    `json:"rate_source,omitempty"`
	RxBps         int64     `json:"rx_bps"`
	TxBps         int64     `json:"tx_bps"`
	Signal        int       `json:"signal_dbm,omitempty"`
	LinkMbps      float64   `json:"link_mbps,omitempty"`
	WiFiMode      string    `json:"wifi_mode,omitempty"`
	Internal      bool      `json:"internal,omitempty"`
	RxBpsEst      int64     `json:"rx_bps_est"`
	TxBpsEst      int64     `json:"tx_bps_est"`
	RxBytesEst    uint64    `json:"rx_bytes_est"`
	TxBytesEst    uint64    `json:"tx_bytes_est"`
}

// WANLinkSample is one per-WAN live 2 s rate sample embedded in TrafficSample
// when multi-WAN is active.
type WANLinkSample struct {
	ID    string `json:"id"`
	Iface string `json:"iface"`
	Up    bool   `json:"up"`
	RxBps int64  `json:"rx_bps"`
	TxBps int64  `json:"tx_bps"`
}

// WANBucketBytes stores per-WAN byte totals inside a 1-minute TrafficBucket.
type WANBucketBytes struct {
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// WANInterfaceStatus holds per-WAN real-time and daily traffic metrics.
type WANInterfaceStatus struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	Iface        string `json:"iface"`
	Proto        string `json:"proto,omitempty"`
	Role         string `json:"role,omitempty"`
	Up           bool   `json:"up"`
	RxBps        int64  `json:"rx_bps"`
	TxBps        int64  `json:"tx_bps"`
	RxBytesTotal uint64 `json:"rx_bytes_total"`
	TxBytesTotal uint64 `json:"tx_bytes_total"`
	DailyRxBytes uint64 `json:"daily_rx_bytes"`
	DailyTxBytes uint64 `json:"daily_tx_bytes"`
}

// DualWANInfo describes stock dual-WAN mode and policy metadata when detected.
type DualWANInfo struct {
	Enabled  bool     `json:"enabled"`
	Mode     string   `json:"mode"` // "load_balance" | "policy_bind" | "failover" | "multi_wan"
	Ratio    string   `json:"ratio,omitempty"`
	BoundIPs []string `json:"bound_ips,omitempty"`
}

// TrafficSample is a live point (2 s cadence).
type TrafficSample struct {
	Time         time.Time       `json:"time"`
	RxBps        int64           `json:"rx_bps"`
	TxBps        int64           `json:"tx_bps"`
	RxTotal      uint64          `json:"rx_bytes_total"`
	TxTotal      uint64          `json:"tx_bytes_total"`
	MemTotal     uint64          `json:"mem_total_bytes"`
	MemAvailable uint64          `json:"mem_available_bytes"`
	CPUPercent   float64         `json:"cpu_percent"`
	Conntrack    int             `json:"conntrack_entries"`
	WANs         []WANLinkSample `json:"wans,omitempty"`
}

// TrafficBucket is one minute of WAN traffic kept for the 24 h history.
type TrafficBucket struct {
	SampledSeconds float64                   `json:"sampled_seconds,omitempty"`
	Time           time.Time                 `json:"time"`
	RxBytes        uint64                    `json:"rx_bytes"`
	TxBytes        uint64                    `json:"tx_bytes"`
	WANs           map[string]WANBucketBytes `json:"wans,omitempty"`
}

// WANStatus is the derived WAN / PCDN state.
type WANStatus struct {
	Iface          string               `json:"iface"`
	RxBps          int64                `json:"rx_bps"`
	TxBps          int64                `json:"tx_bps"`
	RxBytesTotal   uint64               `json:"rx_bytes_total"`
	TxBytesTotal   uint64               `json:"tx_bytes_total"`
	DailyRxBytes   uint64               `json:"daily_rx_bytes"`
	DailyTxBytes   uint64               `json:"daily_tx_bytes"`
	Ratio          float64              `json:"upload_download_ratio"`
	PCDNAlert      bool                 `json:"pcdn_alert"`
	PCDNWindowMin  int                  `json:"pcdn_window_minutes"`
	PCDNThreshold  float64              `json:"pcdn_ratio_threshold"`
	PCDNMinUploadM uint64               `json:"pcdn_min_upload_mib"`
	Conntrack      int                  `json:"conntrack_entries"`
	UpdatedAt      time.Time            `json:"updated_at"`
	Interfaces     []WANInterfaceStatus `json:"interfaces,omitempty"`
	DualWAN        *DualWANInfo         `json:"dual_wan,omitempty"`
}

// AdblockStatus is the aggregate adblock state.
type AdblockStatus struct {
	SmartRunning     bool       `json:"smart_running"`
	RealRunning      bool       `json:"real_running"`
	CaptureActive    bool       `json:"capture_active"`
	Enabled          bool       `json:"enabled"`
	Paused           bool       `json:"paused"`
	PausedUntil      *time.Time `json:"paused_until,omitempty"`
	PauseRemainingS  int        `json:"pause_remaining_seconds"`
	BlockMode        string     `json:"block_mode"`
	AntiDOT          bool       `json:"anti_dot"`
	QuicReject       bool       `json:"quic_reject"`
	BlockedToday     int        `json:"blocked_today"`
	AllowedToday     int        `json:"allowed_today"`
	ErrorsToday      int        `json:"errors_today"`
	RecoveredToday   int        `json:"recovered_today"`
	BlocklistDomains int        `json:"blocklist_domains"`
	WhitelistDomains int        `json:"whitelist_domains"`
	BlacklistDomains int        `json:"blacklist_domains"`
	Lists            []string   `json:"lists"`
	LastError        string     `json:"last_error,omitempty"`
}

// CoreStatus retains legacy status schema fields for API compatibility.
type CoreStatus struct {
	Driver       string    `json:"driver"`
	Running      bool      `json:"running"`
	State        string    `json:"state"`
	Version      string    `json:"version,omitempty"`
	Meta         bool      `json:"meta"`
	TunStack     string    `json:"tun_stack,omitempty"`
	ConfigSHA256 string    `json:"config_sha256,omitempty"`
	LKG          bool      `json:"lkg_available"`
	LKGAt        time.Time `json:"lkg_updated_at,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	RSSBytes     uint64    `json:"rss_bytes,omitempty"`
	PID          int       `json:"pid,omitempty"`
}

// RecoveryStatus describes the resilience state machine.
type RecoveryStatus struct {
	State           string    `json:"state"`
	CrashesInWindow int       `json:"crashes_in_120s"`
	LastCrash       time.Time `json:"last_crash,omitempty"`
	SafeMode        bool      `json:"safe_mode"`
	SafeModeSince   time.Time `json:"safe_mode_since,omitempty"`
	BypassSince     time.Time `json:"bypass_since,omitempty"`
	LastAction      string    `json:"last_action,omitempty"`
}

// PluginHookBadge summarizes an active plugin DNS or redirect hook for overview views.
type PluginHookBadge struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	DNS           bool     `json:"dns,omitempty"`
	Redirect      bool     `json:"redirect,omitempty"`
	Scope         string   `json:"scope,omitempty"`          // "lan" | "devices"
	DNSScope      string   `json:"dns_scope,omitempty"`      // "lan" | "devices"
	RedirectScope string   `json:"redirect_scope,omitempty"` // "lan" | "devices"
	Devices       []string `json:"devices,omitempty"`
}

// PluginSummary is the plugin subsystem budget view.
type PluginSummary struct {
	Installed       int               `json:"installed"`
	Running         int               `json:"running"`
	MemoryCapMB     int               `json:"memory_cap_mb"`
	MemoryUsedMB    int               `json:"memory_used_mb"`
	FlashFreeBytes  int64             `json:"flash_free_bytes"`
	FlashFloorBytes int64             `json:"flash_floor_bytes"`
	ActiveHooks     []PluginHookBadge `json:"active_hooks,omitempty"`
}

// StorageStatus is the /Plugin and tmpfs space view.
type StorageStatus struct {
	PluginFreeBytes        int64 `json:"plugin_free_bytes"`
	PluginFloorBytes       int64 `json:"plugin_floor_bytes"`
	PluginInstallableBytes int64 `json:"plugin_installable_bytes"`
	PluginTotalBytes       int64 `json:"plugin_total_bytes"`
	PluginInstalledBytes   int64 `json:"plugin_installed_bytes"`
	RuntimeFreeBytes       int64 `json:"runtime_free_bytes"`
}

// DeviceSummary is the headline device counters.
type DeviceSummary struct {
	Total   int `json:"total"`
	Online  int `json:"online"`
	Unknown int `json:"unknown"`
}

// StewardStatus is one built-in steward state.
type StewardStatus struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	State   string `json:"state"`
	Summary string `json:"summary,omitempty"`
}

// Alert is a UI-visible operational alert.
type Alert struct {
	ID      string    `json:"id"`
	Level   string    `json:"level"`
	Code    string    `json:"code"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
}

// OnboardingStatus is the lightweight first-run wizard state exposed by
// GET /api/v1/status and POST /api/v1/system/onboarding.
type OnboardingStatus struct {
	Needed          bool `json:"needed"`
	Completed       bool `json:"completed"`
	HasSubscription bool `json:"has_subscription"`
	SmartRouting    bool `json:"smart_routing"`
	HasAdblock      bool `json:"has_adblock"`
}

// ClockStatus is the forward-only clock guard view exposed by
// GET /api/v1/status and POST /api/v1/system/clock/sync.
type ClockStatus struct {
	Time       string `json:"time"`
	BuildEpoch string `json:"build_epoch"`
	Clamped    bool   `json:"clamped"`
	SNTPOK     bool   `json:"sntp_ok"`
	Suspect    bool   `json:"suspect"` // true if system time < BuildEpoch (e.g. 1970 cold boot)
	Error      string `json:"error,omitempty"`
}

// CPUStatus separates Linux online/allowed masks from Go's scheduling limit.
// An omitted list means that the corresponding kernel data was unavailable.
type CPUStatus struct {
	Online      string `json:"online,omitempty"`
	HostAllowed string `json:"host_allowed,omitempty"`
	MaxProcs    int    `json:"max_procs"`
}

// MeshNode describes one EasyMesh / 1905 sub-router node attached to the main router.
type MeshNode struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Model         string `json:"model,omitempty"`
	MAC           string `json:"mac,omitempty"`
	IP            string `json:"ip,omitempty"`
	Online        bool   `json:"online"`
	Backhaul      string `json:"backhaul,omitempty"` // "wired" | "wireless" | "unknown"
	Interface     string `json:"interface,omitempty"`
	PortLabel     string `json:"port_label,omitempty"`
	Band          string `json:"band,omitempty"`
	RSSI          int    `json:"rssi_dbm,omitempty"`
	LinkMbps      int    `json:"link_mbps,omitempty"`
	ClientCount   int    `json:"client_count"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
	ParentName    string `json:"parent_name,omitempty"`
	ParentMAC     string `json:"parent_mac,omitempty"`
	Hops          int    `json:"hops,omitempty"`
}

// MeshTopology summarizes stock EasyMesh / 1905 sub-router nodes when detected.
type MeshTopology struct {
	Enabled     bool       `json:"enabled"`
	Role        string     `json:"role,omitempty"` // "master" | "slave" | "auto"
	OnlineCount int        `json:"online_count"`
	TotalCount  int        `json:"total_count"`
	MainClients int        `json:"main_clients,omitempty"`
	Nodes       []MeshNode `json:"nodes,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at,omitempty"`
}

// Status is the aggregate polling fallback response.
type Status struct {
	Time          time.Time        `json:"time"`
	Version       string           `json:"version"`
	Build         string           `json:"build"`
	UptimeS       int64            `json:"uptime_seconds"`
	Mode          Mode             `json:"mode"`
	PreferredMode Mode             `json:"preferred_mode,omitempty"`
	Explicit      int              `json:"explicit_port"`
	SafeMode      bool             `json:"safe_mode"`
	UpdatePending bool             `json:"update_pending,omitempty"`
	CPU           *CPUStatus       `json:"cpu,omitempty"`
	Core          CoreStatus       `json:"core"`
	Recovery      RecoveryStatus   `json:"recovery"`
	WAN           WANStatus        `json:"wan"`
	Mesh          *MeshTopology    `json:"mesh,omitempty"`
	Adblock       AdblockStatus    `json:"adblock"`
	Devices       DeviceSummary    `json:"devices"`
	Plugins       PluginSummary    `json:"plugins"`
	Storage       StorageStatus    `json:"storage"`
	Stewards      []StewardStatus  `json:"stewards"`
	Alerts        []Alert          `json:"alerts"`
	Onboarding    OnboardingStatus `json:"onboarding"`
	Clock         *ClockStatus     `json:"clock,omitempty"`
	IPv4Proxy     bool             `json:"ipv4_transparent_proxy"`
	DNSCapture    bool             `json:"dns_capture_active"`
	IPv6Direct    bool             `json:"ipv6_stock_direct"`
	Model         string           `json:"model"`
	Kernel        string           `json:"kernel,omitempty"`
}

// Event types used by notify-center.
const (
	EventPCDN         = "pcdn_ratio"
	EventSafeMode     = "safe_mode"
	EventCoreCrash    = "core_crash"
	EventLowSpace     = "plugin_low_space"
	EventTest         = "test"
	EventAdblockPause = "adblock_pause"
)

// Event is a notification-center event.
type Event struct {
	Type    string            `json:"type"`
	Title   string            `json:"title"`
	Message string            `json:"message"`
	Data    map[string]string `json:"data,omitempty"`
	Time    time.Time         `json:"time"`
}
