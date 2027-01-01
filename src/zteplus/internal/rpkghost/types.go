// Package rpkghost manages installed .rpkg plugins on the full ZTEPlus router:
// installation, configuration, process supervision, live logs, native DNS and
// iptables REDIRECT hooks, Web UI proxy/static serving, rollback, and rescue.
package rpkghost

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"zteplus/internal/rpkg"
)

const (
	StorageInternal = "internal"
	StorageUSB      = "usb"

	USBMaxPackage  = 128 << 20 // 128 MiB USB plugin upload cap
	USBMaxExpanded = 256 << 20 // 256 MiB USB plugin extracted cap
	USBFloorBytes  = 64 << 20  // 64 MiB minimum free space retained on USB volume
)

var (
	ErrNotFound          = errors.New("未找到指定插件")
	ErrUnavailable       = errors.New("插件宿主尚未就绪")
	ErrSpace             = errors.New("可用闪存空间不足，已拒绝写入以保护安全底线")
	ErrBusy              = errors.New("插件正在操作中，请稍后重试")
	ErrNotifyDisabled    = errors.New("未启用任何通知渠道")
	ErrDependencyMissing = errors.New("缺少插件依赖的公共组件")
	ErrDependencyInUse   = errors.New("仍有已安装插件依赖此公共组件，无法卸载")
	ErrIncompatibleHost  = errors.New("当前 ZTEPlus 版本低于插件要求")
	ErrPortConflict      = errors.New("插件端口与已运行插件冲突")
	ErrNetworkConflict   = errors.New("插件网络作用域与已运行插件冲突")
	ErrUSBUnavailable    = errors.New("未检测到已挂载且已绑定的 USB 扩展存储卷")
	ErrUSBRequired       = errors.New("该插件要求安装到外接 USB 扩展存储")
	ErrUSBIntegrity      = errors.New("USB 插件内容校验失败，已隔离")
)

type spaceError struct {
	msg string
}

func (e *spaceError) Error() string { return e.msg }

func (e *spaceError) Is(target error) bool { return target == ErrSpace }

func newSpaceErrorf(format string, args ...any) error {
	return &spaceError{msg: fmt.Sprintf(format, args...)}
}

// MissingDependencyError wraps ErrDependencyMissing with structured metadata
// so API handlers can offer one-click runtime install or upgrade flows.
type MissingDependencyError struct {
	ID               string
	MinVersion       string
	InstalledVersion string
	Repo             string
	Reason           string // "missing" | "outdated" | "usb_detached" | "quarantined"
	Detail           string
}

func (e *MissingDependencyError) Error() string {
	if e == nil {
		return ErrDependencyMissing.Error()
	}
	detail := strings.TrimSpace(e.Detail)
	if detail == "" {
		detail = e.ID
		switch {
		case e.MinVersion != "" && e.InstalledVersion != "":
			detail = fmt.Sprintf("%s (>= %s, 当前 %s)", e.ID, e.MinVersion, e.InstalledVersion)
		case e.MinVersion != "":
			detail = fmt.Sprintf("%s (>= %s)", e.ID, e.MinVersion)
		}
	}
	return fmt.Sprintf("%s: %s", ErrDependencyMissing, detail)
}

func (e *MissingDependencyError) Unwrap() error {
	return ErrDependencyMissing
}

// HostPluginSummary is the strictly sanitized read-only plugin descriptor
// exposed by GET $RPKG_HOST_API/v1/plugins (scope plugins:read).
type HostPluginSummary struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	Running         bool     `json:"running"`
	State           string   `json:"state"`
	WebUIPath       string   `json:"web_ui_path,omitempty"`
	DirectUIURL     string   `json:"direct_ui_url,omitempty"`
	ActiveAdminPort int      `json:"active_admin_port,omitempty"`
	LANPorts        []string `json:"lan_ports,omitempty"`
}

// InstallOptions configures optional placement settings for InstallWithOptions.
type InstallOptions struct {
	Storage   string // "" | "internal" | "usb"
	CheckDeps bool
}

// RuntimeSummary holds optional bounded status text and metrics pushed by a
// running plugin through POST $RPKG_HOST_API/v1/summary (kept in RAM only).
type RuntimeSummary struct {
	Text      string            `json:"text,omitempty"`
	Metrics   map[string]string `json:"metrics,omitempty"`
	UpdatedAt string            `json:"updated_at,omitempty"`
}

// PluginNotifyMessage is an outbound notification requested by a running plugin
// through the host loopback notification bridge.
type PluginNotifyMessage struct {
	PluginID   string
	PluginName string
	Title      string
	Message    string
	Level      string // info | warn | error
	EventKey   string // optional category/dedup key
}

// NetworkHook wires plugin DNS upstream and native iptables REDIRECT chains
// into ZTEPlus's dnsguard and dataplane managers.
type NetworkHook interface {
	AttachPluginDNS(pluginID string, port int, scope string, devices []string) error
	DetachPluginDNS(pluginID string)
	PluginDNSStats(pluginID string) (active bool, answered, fallback uint64)
	AttachPluginRedirect(ctx context.Context, pluginID string, tcpPort, udpPort int, scope string, macs, cidrs []string) (chain string, ipv6NAT bool, err error)
	DetachPluginRedirect(ctx context.Context, pluginID string) error
	PluginRedirectState(pluginID string) (active bool, chain string, ipv6NAT bool)
}

// Options configures a Manager.
type Options struct {
	Root                   string
	Runtime                string
	Floor                  int64
	MemoryCapMB            int
	HostVersion            string
	HostVendor             string
	HWTier                 string
	LANIP                  netip.Addr
	LANBridge              string
	DNSPort                int
	CAFile                 string
	UpstreamDNS            func() string
	DevicesSnapshot        func() any
	NetworkSnapshot        func() any
	TrafficSummarySnapshot func() any
	DeviceTrafficSnapshot  func(days int, includeDaily bool) any
	// DNSStatsSnapshot supplies privacy-safe aggregate DNS statistics only.
	// Hosts MUST never expose raw browsing query logs or per-client domain histories.
	DNSStatsSnapshot     func() any
	SystemHealthSnapshot func() any
	EnableHostBridge     bool
	Free                 func(string) (int64, error)
	USBFree              func(string) (int64, error)
	USBActiveVolume      func() (mountPoint, volumeID string, execCapable bool)
	// USBVolumeProbe (optional) reports the bound USB volume's live attachment
	// state independently of writability and distinguishes discovery errors
	// (known=false) from confirmed physical absence (present=false, known=true).
	USBVolumeProbe func(force bool) (mountPoint, volumeID string, execCapable, readOnly, present, known bool)
	// Optional shared authoritative eject-latch hooks owned by the host app.
	USBIsVolumeEjected     func(volID string) bool
	USBSetVolumeEjected    func(volID string, ejected bool)
	USBClearEjected        func(keepVolID string)
	BuiltinBoxPath         string
	BuiltinApplets         []string
	HostRAMMB              int
	HostCapabilities       []string
	HostCapabilitiesSet    bool
	MaxExecCacheBytes      int64
	ExecCacheHeadroomBytes int64
	ExecCacheMemFloorBytes int64
	MemAvailable           func() (int64, error)
	Guard                  func() error
	Now                    func() time.Time
	Network                NetworkHook
	Notify                 func(ctx context.Context, msg PluginNotifyMessage) error
	Event                  func(kind, result string)
	DisableCgroup          bool
}

// NetworkConfig is the persisted per-plugin network integration config.
// Both DNS and Redirect can be enabled simultaneously and survive reboot.
type NetworkConfig struct {
	DNSScope      string   `json:"dns_scope,omitempty"`      // off | lan | devices
	RedirectScope string   `json:"redirect_scope,omitempty"` // off | lan | devices
	Devices       []string `json:"devices,omitempty"`        // MACs (or IPs for DNS) when scope == devices
}

// NetworkStatus reports live network hook states and counters.
type NetworkStatus struct {
	DNSActive      bool   `json:"dns_active"`
	DNSAnswered    uint64 `json:"dns_answered"`
	DNSFallback    uint64 `json:"dns_fallback"`
	RedirectActive bool   `json:"redirect_active"`
	RedirectChain  string `json:"redirect_chain,omitempty"`
	IPv6NAT        bool   `json:"ipv6_nat"`
}

// ConfigPatch updates a plugin's form values, raw config files, network hooks, and flags.
type ConfigPatch struct {
	Values     map[string]any    `json:"values,omitempty"`
	Files      map[string]string `json:"files,omitempty"`
	Autostart  *bool             `json:"autostart,omitempty"`
	Network    *NetworkConfig    `json:"network,omitempty"`
	MCPEnabled *bool             `json:"mcp_enabled,omitempty"`
	AutoUpdate *bool             `json:"auto_update,omitempty"`
	Restart    bool              `json:"restart,omitempty"`
}

// ScriptSpec defines an inline shell script plugin created or updated from the console.
type ScriptSpec struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	RunScript   string `json:"run_script"`
	StopScript  string `json:"stop_script,omitempty"`
	ConfigFile  string `json:"config_file,omitempty"`
	ConfigRaw   string `json:"config_raw,omitempty"`
	MemoryMB    int    `json:"memory_mb,omitempty"`
	CPUAffinity string `json:"cpu_affinity,omitempty"`
	Autostart   bool   `json:"autostart,omitempty"`
	CreateOnly  bool   `json:"create_only,omitempty"`
}

// ConfigBundle returns a plugin's editable config files and optional inline shell scripts.
type ConfigBundle struct {
	ConfigFiles map[string]string `json:"config_files"`
	RunScript   string            `json:"run_script,omitempty"`
	StopScript  string            `json:"stop_script,omitempty"`
}

// Item is the public API representation of an installed plugin.
type Item struct {
	ID                string            `json:"id"`
	Manifest          rpkg.Manifest     `json:"manifest"`
	Schema            *rpkg.UISchema    `json:"schema,omitempty"`
	SignatureStatus   string            `json:"signature_status"`
	Publisher         string            `json:"publisher,omitempty"`
	PackageSHA256     string            `json:"package_sha256"`
	StorageLocation   string            `json:"storage_location,omitempty"`
	USBVolumeID       string            `json:"usb_volume_id,omitempty"`
	State             string            `json:"state"` // stopped | running | backoff | failed | waiting_usb | usb_detached
	Running           bool              `json:"running"`
	Autostart         bool              `json:"autostart"`
	PID               int               `json:"pid,omitempty"`
	RSSBytes          int64             `json:"rss_bytes,omitempty"`
	CgroupActive      bool              `json:"cgroup_active,omitempty"`
	StartedAt         string            `json:"started_at,omitempty"`
	LastError         string            `json:"last_error,omitempty"`
	CrashCount        int               `json:"crash_count,omitempty"`
	Config            map[string]any    `json:"config,omitempty"`
	SecretSet         []string          `json:"secret_set,omitempty"`
	ConfigFileNames   []string          `json:"config_file_names,omitempty"`
	EditableScript    bool              `json:"editable_script,omitempty"`
	CanAutoUpdate     bool              `json:"can_auto_update,omitempty"`
	ConfigFiles       map[string]string `json:"config_files,omitempty"`
	NetworkConfig     NetworkConfig     `json:"network_config"`
	NetworkStatus     NetworkStatus     `json:"network_status"`
	ActiveAdminPort   int               `json:"active_admin_port,omitempty"`
	ActiveDNSPort     int               `json:"active_dns_port,omitempty"`
	ActiveRedirectTCP int               `json:"active_redirect_tcp,omitempty"`
	ActiveRedirectUDP int               `json:"active_redirect_udp,omitempty"`
	MissingDependency string            `json:"missing_dependency,omitempty"`
	DependedBy        []string          `json:"depended_by,omitempty"`
	LastRunAt         string            `json:"last_run_at,omitempty"`
	LastRunOK         *bool             `json:"last_run_ok,omitempty"`
	NextRunAt         string            `json:"next_run_at,omitempty"`
	HealthState       string            `json:"health_state,omitempty"`
	RuntimeSummary    *RuntimeSummary   `json:"runtime_summary,omitempty"`
	WebUIPath         string            `json:"web_ui_path,omitempty"`
	DirectUIURL       string            `json:"direct_ui_url,omitempty"`
	IconURL           string            `json:"icon_url,omitempty"`
	CustomIcon        bool              `json:"custom_icon,omitempty"`
	MCPEnabled        bool              `json:"mcp_enabled"`
	MarketRepo        string            `json:"market_repo,omitempty"`
	AutoUpdate        bool              `json:"auto_update,omitempty"`
	UpdateStatus      string            `json:"update_status,omitempty"`
	LatestVersion     string            `json:"latest_version,omitempty"`
	DiskBytes         int64             `json:"disk_bytes,omitempty"`
	PrevBytes         int64             `json:"prev_bytes,omitempty"`
	InternalPrevBytes int64             `json:"internal_prev_bytes,omitempty"`
	RollbackAvailable bool              `json:"rollback_available"`
	PreviousVersion   string            `json:"previous_version,omitempty"`
	InstalledAt       string            `json:"installed_at,omitempty"`
	ETag              string            `json:"etag"`
}

// Inventory is returned by GET /api/v1/rpkg.
type Inventory struct {
	Items       []Item `json:"items"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
	Quarantined int    `json:"quarantined"`
}

// ActionResult is returned by POST /api/v1/rpkg/{id}/action/{action}.
type ActionResult struct {
	started  bool   // the hook actually ran, even if it later failed
	OK       bool   `json:"ok"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

// Placement describes a plugin Web UI mount for the console navigation.
type Placement struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Mount       string `json:"mount"`
	WebUIPath   string `json:"web_ui_path"`
	DirectUIURL string `json:"direct_ui_url,omitempty"`
	IconURL     string `json:"icon_url,omitempty"`
	Running     bool   `json:"running"`
	Kind        string `json:"kind"`
}

// RescueItem matches companion/core/workflow/plugin_rescue_item.go.
type RescueItem struct {
	ID         string `json:"id"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version"`
	ETag       string `json:"etag"`
	Authorized bool   `json:"authorized"`
	Autostart  bool   `json:"autostart"`
	Running    bool   `json:"running"`
	Trial      bool   `json:"trial"`
	Previous   string `json:"previous,omitempty"`
	Failures   int    `json:"failures"`
	Business   string `json:"business,omitempty"`
}

// MCPStatus describes one plugin's opt-in MCP read-only status tool.
type MCPStatus struct {
	ID             string          `json:"id"`
	Name           string          `json:"name,omitempty"`
	Revision       int64           `json:"revision"`
	Publisher      string          `json:"publisher"`
	Tool           string          `json:"tool,omitempty"`
	Enabled        bool            `json:"enabled"`
	Available      bool            `json:"available"`
	State          string          `json:"state,omitempty"`
	RSSBytes       int64           `json:"rss_bytes,omitempty"`
	CgroupActive   bool            `json:"cgroup_active,omitempty"`
	CPUAffinity    string          `json:"cpu_affinity,omitempty"`
	CrashCount     int             `json:"crash_count,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	HealthState    string          `json:"health_state,omitempty"`
	RuntimeSummary *RuntimeSummary `json:"runtime_summary,omitempty"`
	Network        NetworkStatus   `json:"network"`
}

// UpdateTarget identifies a marketplace-installed plugin eligible for update checks.
type UpdateTarget struct {
	ETag                  string
	ID                    string
	Version               string
	Repo                  string
	AssetID               int64
	Auto                  bool
	Verified              bool
	DiskBytes             int64
	StorageLocation       string
	RequiresSharedRuntime bool
	IsRuntime             bool
}

// EventTarget identifies a running plugin for automation summaries.
type EventTarget struct {
	Target string `json:"target"`
	ID     string `json:"id"`
	Name   string `json:"name"`
}
