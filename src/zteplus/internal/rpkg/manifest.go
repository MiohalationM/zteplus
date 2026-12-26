// Package rpkg defines the Router Package (.rpkg) v1 format: manifest,
// declarative UI schema, template rendering, archive packing/extraction,
// and optional Ed25519 signature verification.
package rpkg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	FormatVersion   = 1
	PublicKeyPrefix = "rpkg-v1-public "
	SignDomain      = "rpkg-v1\n"

	ArchARM64 = "arm64"
	ArchARMv5 = "armv5"
	ArchAny   = "any"

	KindService = "service"
	KindTask    = "task"
	KindPage    = "page"
	KindRuntime = "runtime"

	EntryModeExtract   = "extract"
	EntryModeXZRuntime = "xz_runtime"

	StorageAny          = "any"
	StorageUSBPreferred = "usb_preferred"
	StorageUSBRequired  = "usb_required"

	ScopeNotify       = "notify"
	ScopeDevicesRead  = "devices:read"
	ScopeNetworkRead  = "network:read"
	ScopeEventsSub    = "events:sub"
	ScopeSummaryWrite = "summary:write"
	ScopePluginsRead  = "plugins:read"

	MaxPackage      = 32 << 20 // 32 MiB full host upload cap
	MaxExpanded     = 64 << 20 // 64 MiB full host extracted cap
	LiteMaxPackage  = 4 << 20  // 4 MiB Lite slot upload cap
	LiteMaxExpanded = 8 << 20  // 8 MiB Lite slot extracted cap
	MaxManifestSize = 64 << 10
	MaxSchemaSize   = 128 << 10
	MaxIconSize     = 64 << 10
)

var (
	idRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	versionRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}$`)
	semverRE  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	repoRE    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,38}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$`)
	capRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)
	lanPortRE = regexp.MustCompile(`^([1-9][0-9]{0,4})/(tcp|udp)$`)
)

// Manifest is the package descriptor stored as manifest.json at the root of an .rpkg archive.
type Manifest struct {
	Format         int                `json:"format"`
	ID             string             `json:"id"`
	Name           string             `json:"name"`
	Version        string             `json:"version"`
	Revision       int64              `json:"revision,omitempty"`
	MinHostVersion string             `json:"min_host_version,omitempty"`
	Description    string             `json:"description,omitempty"`
	Icon           string             `json:"icon,omitempty"`
	Author         string             `json:"author,omitempty"`
	Homepage       string             `json:"homepage,omitempty"`
	Publisher      string             `json:"publisher,omitempty"`
	Arch           string             `json:"arch"`
	Kind           string             `json:"kind"`
	Entry          string             `json:"entry,omitempty"`
	EntryMode      string             `json:"entry_mode,omitempty"`
	Stop           string             `json:"stop,omitempty"`
	Reload         string             `json:"reload,omitempty"`
	Schedule       string             `json:"schedule,omitempty"`
	Healthcheck    *HealthcheckSpec   `json:"healthcheck,omitempty"`
	Requires       *Requirements      `json:"requires,omitempty"`
	RequiresPkg    *PackageDependency `json:"requires_pkg,omitempty"`
	HostAPI        []string           `json:"host_api,omitempty"`
	ConfigFile     string             `json:"config_file,omitempty"`
	Files          map[string]string  `json:"files,omitempty"`
	Args           []string           `json:"args,omitempty"`
	Restart        string             `json:"restart,omitempty"`
	MemoryMB       int                `json:"memory_mb,omitempty"`
	CPUAffinity    string             `json:"cpu_affinity,omitempty"`
	Privileged     bool               `json:"privileged,omitempty"`
	ConfigFiles    []ConfigFile       `json:"config_files,omitempty"`
	Network        *NetworkSpec       `json:"network,omitempty"`
	WebUI          *WebUISpec         `json:"web_ui,omitempty"`
	Actions        []ActionSpec       `json:"actions,omitempty"`
	MCP            *MCPSpec           `json:"mcp,omitempty"`
}

// PackageDependency declares a single-level flat runtime package dependency.
// When Optional is true, the plugin runs standalone if the runtime is absent
// and automatically reuses RPKG_DEP_BIN when a compatible runtime is installed.
type PackageDependency struct {
	ID         string `json:"id"`
	MinVersion string `json:"min_version,omitempty"`
	Repo       string `json:"repo,omitempty"`
	Optional   bool   `json:"optional,omitempty"`
}

// Requirements declares optional hardware, capability, and storage gates.
type Requirements struct {
	MinRAMMB     int      `json:"min_ram_mb,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Storage      string   `json:"storage,omitempty"` // "" | "any" | "usb_preferred" | "usb_required"
}

// HealthcheckSpec declares an optional runtime liveness probe for service plugins.
type HealthcheckSpec struct {
	HTTPPath  string `json:"http_path,omitempty"`
	IntervalS int    `json:"interval_s,omitempty"`
	TimeoutS  int    `json:"timeout_s,omitempty"`
	Retries   int    `json:"retries,omitempty"`
}

// ConfigFile declares a raw editable config file placed in RPKG_CONFIG_DIR.
type ConfigFile struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Default     string `json:"default,omitempty"`
}

// NetworkSpec declares optional composable, reboot-persistent network hooks.
type NetworkSpec struct {
	DNSPort         int      `json:"dns_port,omitempty"`
	AutoDNSPort     bool     `json:"auto_dns_port,omitempty"`
	RedirectTCPPort int      `json:"redirect_tcp_port,omitempty"`
	AutoRedirectTCP bool     `json:"auto_redirect_tcp,omitempty"`
	RedirectUDPPort int      `json:"redirect_udp_port,omitempty"`
	AutoRedirectUDP bool     `json:"auto_redirect_udp,omitempty"`
	RedirectCIDRs   []string `json:"redirect_cidrs,omitempty"`
	LANPorts        []string `json:"lan_ports,omitempty"`
	NetUp           string   `json:"net_up,omitempty"`
	NetDown         string   `json:"net_down,omitempty"`
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// DeviceActionSpec declares an optional per-device entry point shown inside
// the host Devices modal when this plugin is installed and running.
type DeviceActionSpec struct {
	Label string `json:"label"`
	Path  string `json:"path,omitempty"`
}

// WebUISpec declares an optional plugin Web UI (reverse-proxied HTTP server or static dir).
type WebUISpec struct {
	Port         int               `json:"port,omitempty"`
	AutoPort     bool              `json:"auto_port,omitempty"`
	UnixSocket   bool              `json:"unix_socket,omitempty"`
	Path         string            `json:"path,omitempty"`
	StaticDir    string            `json:"static_dir,omitempty"`
	Mount        string            `json:"mount,omitempty"` // panel | menu | standalone
	Title        string            `json:"title,omitempty"`
	DeviceAction *DeviceActionSpec `json:"device_action,omitempty"`
}

// ActionSpec declares an operator-triggered custom command button.
type ActionSpec struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Timeout int      `json:"timeout_s,omitempty"`
}

// MCPSpec declares optional read-only MCP status/tool exposure (defaults to enabled
// on fresh install when expose_status is true, gated by the global AI switch and per-plugin toggle).
type MCPSpec struct {
	ExposeStatus bool   `json:"expose_status,omitempty"`
	Socket       string `json:"socket,omitempty"`
}

// UISchema defines declarative configuration form fields rendered by the Web console.
type UISchema struct {
	Version  int         `json:"version,omitempty"`
	Sections []UISection `json:"sections,omitempty"`
	Fields   []UIField   `json:"fields,omitempty"`
}

type UISection struct {
	ID     string    `json:"id"`
	Title  string    `json:"title"`
	Fields []UIField `json:"fields"`
}

type UIField struct {
	Key         string     `json:"key"`
	Label       string     `json:"label"`
	Type        string     `json:"type"` // text | number | bool | select | secret | textarea | address | port
	Default     any        `json:"default,omitempty"`
	Required    bool       `json:"required,omitempty"`
	Secret      bool       `json:"secret,omitempty"`
	Placeholder string     `json:"placeholder,omitempty"`
	Help        string     `json:"help,omitempty"`
	Min         *int64     `json:"min,omitempty"`
	Max         *int64     `json:"max,omitempty"`
	Options     []UIOption `json:"options,omitempty"`
}

type UIOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// AllFields returns every field across top-level Fields and Sections.
func (s *UISchema) AllFields() []UIField {
	if s == nil {
		return nil
	}
	var out []UIField
	out = append(out, s.Fields...)
	for _, sec := range s.Sections {
		out = append(out, sec.Fields...)
	}
	return out
}

// Digest returns the lowercase hex SHA-256 of data.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// NormalizeArch maps legacy/verbose arch names to canonical arm64, armv5, or any.
func NormalizeArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "arm64", "aarch64", "linux-arm64":
		return ArchARM64
	case "armv5", "arm5", "arm", "linux-armv5-soft":
		return ArchARMv5
	case "any", "all", "noarch":
		return ArchAny
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

// ValidID reports whether s is a valid plugin slug ID.
func ValidID(s string) bool {
	return idRE.MatchString(s)
}

// SafeRelPath validates that p is a clean, relative, non-escaping POSIX path.
func SafeRelPath(p string) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("rpkg: invalid path %q", p)
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("rpkg: escaping path %q", p)
	}
	return clean, nil
}

// ValidIconPath validates a relative icon path inside an .rpkg archive.
func ValidIconPath(p string) (string, error) {
	clean, err := SafeRelPath(p)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(path.Ext(clean)) {
	case ".png", ".webp", ".jpg", ".jpeg", ".svg":
		return clean, nil
	default:
		return "", fmt.Errorf("rpkg: unsupported icon extension %q", path.Ext(clean))
	}
}

// DetectIconMIME validates icon size, extension, and file header magic bytes.
// It returns a canonical extension (.png/.webp/.jpg/.svg) and safe MIME type.
func DetectIconMIME(filename string, raw []byte) (ext string, mimeType string, err error) {
	if len(raw) == 0 {
		return "", "", errors.New("图标文件不能为空")
	}
	if len(raw) > MaxIconSize {
		return "", "", errors.New("图标文件超过 64 KiB 限制")
	}
	switch strings.ToLower(path.Ext(strings.TrimSpace(filename))) {
	case ".png":
		if len(raw) < 8 || !bytes.Equal(raw[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			return "", "", errors.New("PNG 图标文件头无效")
		}
		return ".png", "image/png", nil
	case ".webp":
		if len(raw) < 12 || !bytes.Equal(raw[:4], []byte("RIFF")) || !bytes.Equal(raw[8:12], []byte("WEBP")) {
			return "", "", errors.New("WebP 图标文件头无效")
		}
		return ".webp", "image/webp", nil
	case ".jpg", ".jpeg":
		if len(raw) < 3 || raw[0] != 0xff || raw[1] != 0xd8 || raw[2] != 0xff {
			return "", "", errors.New("JPEG 图标文件头无效")
		}
		return ".jpg", "image/jpeg", nil
	case ".svg":
		if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
			return "", "", errors.New("SVG 图标不是有效的 UTF-8 文本")
		}
		trimmed := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff")))
		if (!strings.HasPrefix(trimmed, "<svg") && !strings.HasPrefix(trimmed, "<?xml")) || !strings.Contains(trimmed, "<svg") {
			return "", "", errors.New("SVG 图标缺少有效的 <svg> 根节点")
		}
		return ".svg", "image/svg+xml", nil
	default:
		return "", "", errors.New("图标仅支持 PNG、WebP、JPG 或 SVG 格式")
	}
}

// ParseManifest parses and normalizes a manifest.json payload.
func ParseManifest(raw []byte) (Manifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestSize {
		return Manifest{}, errors.New("rpkg: manifest size out of range")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("rpkg: parse manifest: %w", err)
	}
	if err := m.NormalizeAndValidate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// NormalizeAndValidate applies sensible defaults and validates Manifest fields.
func (m *Manifest) NormalizeAndValidate() error {
	if m.Format == 0 {
		m.Format = FormatVersion
	}
	if m.Format != FormatVersion {
		return fmt.Errorf("rpkg: unsupported format version %d", m.Format)
	}
	m.ID = strings.TrimSpace(m.ID)
	if !ValidID(m.ID) {
		return fmt.Errorf("rpkg: invalid plugin id %q", m.ID)
	}
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" || len([]rune(m.Name)) > 64 {
		return errors.New("rpkg: invalid plugin name")
	}
	m.Version = strings.TrimSpace(m.Version)
	if !versionRE.MatchString(m.Version) {
		return fmt.Errorf("rpkg: invalid version %q", m.Version)
	}
	if m.Revision < 1 {
		m.Revision = 1
	}
	if m.MinHostVersion = strings.TrimSpace(m.MinHostVersion); m.MinHostVersion != "" {
		m.MinHostVersion = strings.TrimPrefix(m.MinHostVersion, "v")
		if !semverRE.MatchString(m.MinHostVersion) {
			return fmt.Errorf("rpkg: invalid min_host_version %q (want X.Y.Z)", m.MinHostVersion)
		}
	}
	if m.Icon = strings.TrimSpace(m.Icon); m.Icon != "" {
		cleanIcon, err := ValidIconPath(m.Icon)
		if err != nil {
			return fmt.Errorf("rpkg: invalid icon: %w", err)
		}
		m.Icon = cleanIcon
	}
	m.Arch = NormalizeArch(m.Arch)
	switch m.Arch {
	case ArchARM64, ArchARMv5, ArchAny:
	default:
		return fmt.Errorf("rpkg: unsupported arch %q", m.Arch)
	}
	if m.Kind == "" {
		m.Kind = KindService
	}
	switch m.Kind {
	case KindService, KindTask, KindPage, KindRuntime:
	default:
		return fmt.Errorf("rpkg: unsupported kind %q", m.Kind)
	}
	switch m.Kind {
	case KindPage:
		if m.Entry != "" {
			return errors.New("rpkg: page plugin cannot set entry")
		}
		if len(m.Actions) > 0 {
			return errors.New("rpkg: page plugin cannot declare actions")
		}
		if m.WebUI == nil || strings.TrimSpace(m.WebUI.StaticDir) == "" {
			return errors.New("rpkg: page plugin requires web_ui.static_dir")
		}
		if m.WebUI.Port != 0 || m.WebUI.AutoPort || m.WebUI.UnixSocket {
			return errors.New("rpkg: page plugin only supports static_dir (cannot set port, auto_port, or unix_socket)")
		}
	case KindRuntime:
		if m.Privileged {
			return errors.New("rpkg: runtime package cannot set privileged=true")
		}
		if m.Network != nil {
			return errors.New("rpkg: runtime package cannot declare network hooks")
		}
		if m.RequiresPkg != nil {
			return errors.New("rpkg: runtime package cannot declare requires_pkg (flat 1-level dependencies only)")
		}
		if m.WebUI != nil {
			return errors.New("rpkg: runtime package cannot declare web_ui")
		}
		if m.Entry != "" {
			cleanEntry, err := SafeRelPath(m.Entry)
			if err != nil {
				return fmt.Errorf("rpkg: invalid entry: %w", err)
			}
			m.Entry = cleanEntry
		}
	default:
		cleanEntry, err := SafeRelPath(m.Entry)
		if err != nil {
			return fmt.Errorf("rpkg: invalid entry: %w", err)
		}
		m.Entry = cleanEntry
	}
	m.EntryMode = strings.ToLower(strings.TrimSpace(m.EntryMode))
	switch m.EntryMode {
	case "", EntryModeExtract, EntryModeXZRuntime:
	default:
		return fmt.Errorf("rpkg: unsupported entry_mode %q", m.EntryMode)
	}
	if m.EntryMode == EntryModeXZRuntime && m.Entry == "" {
		return errors.New("rpkg: entry_mode=xz_runtime requires entry")
	}
	if m.Reload = strings.TrimSpace(m.Reload); m.Reload != "" {
		if strings.EqualFold(m.Reload, "sighup") {
			m.Reload = "sighup"
		} else {
			clean, err := SafeRelPath(m.Reload)
			if err != nil {
				return fmt.Errorf("rpkg: invalid reload hook: %w", err)
			}
			m.Reload = clean
		}
	}
	if m.Schedule = strings.TrimSpace(m.Schedule); m.Schedule != "" {
		if m.Kind != KindTask {
			return errors.New("rpkg: schedule is only allowed for kind=task")
		}
		if _, err := ParseSchedule(m.Schedule); err != nil {
			return err
		}
	}
	if dep := m.RequiresPkg; dep != nil {
		dep.ID = strings.TrimSpace(dep.ID)
		if !ValidID(dep.ID) {
			return fmt.Errorf("rpkg: invalid requires_pkg.id %q", dep.ID)
		}
		if dep.ID == m.ID {
			return errors.New("rpkg: requires_pkg cannot reference self")
		}
		dep.MinVersion = strings.TrimSpace(dep.MinVersion)
		if dep.MinVersion != "" && !versionRE.MatchString(dep.MinVersion) {
			return fmt.Errorf("rpkg: invalid requires_pkg.min_version %q", dep.MinVersion)
		}
		dep.Repo = strings.TrimSpace(dep.Repo)
		if dep.Repo != "" && !repoRE.MatchString(dep.Repo) {
			return fmt.Errorf("rpkg: invalid requires_pkg.repo %q (want owner/repo)", dep.Repo)
		}
	}
	if req := m.Requires; req != nil {
		if req.MinRAMMB < 0 || req.MinRAMMB > 4096 {
			return fmt.Errorf("rpkg: requires.min_ram_mb %d out of range (0..4096)", req.MinRAMMB)
		}
		req.Storage = strings.ToLower(strings.TrimSpace(req.Storage))
		switch req.Storage {
		case "", StorageAny, StorageUSBPreferred, StorageUSBRequired:
		default:
			return fmt.Errorf("rpkg: invalid requires.storage %q", req.Storage)
		}
		if len(req.Capabilities) > 16 {
			return errors.New("rpkg: requires.capabilities exceeds 16 entries")
		}
		seenCap := make(map[string]bool, len(req.Capabilities))
		normCaps := make([]string, 0, len(req.Capabilities))
		for _, raw := range req.Capabilities {
			c := strings.ToLower(strings.TrimSpace(raw))
			if !capRE.MatchString(c) {
				return fmt.Errorf("rpkg: invalid requires.capabilities entry %q", raw)
			}
			if !seenCap[c] {
				seenCap[c] = true
				normCaps = append(normCaps, c)
			}
		}
		req.Capabilities = normCaps
	}
	if len(m.HostAPI) > 0 {
		seenScope := make(map[string]bool, len(m.HostAPI))
		normScopes := make([]string, 0, len(m.HostAPI))
		for _, raw := range m.HostAPI {
			sc := strings.ToLower(strings.TrimSpace(raw))
			switch sc {
			case ScopeNotify, ScopeDevicesRead, ScopeNetworkRead, ScopeEventsSub, ScopeSummaryWrite, ScopePluginsRead:
			default:
				return fmt.Errorf("rpkg: unsupported host_api scope %q", raw)
			}
			if !seenScope[sc] {
				seenScope[sc] = true
				normScopes = append(normScopes, sc)
			}
		}
		m.HostAPI = normScopes
	}
	if m.Restart == "" {
		if m.Kind == KindService {
			m.Restart = "on_failure"
		} else {
			m.Restart = "never"
		}
	}
	if m.Restart != "on_failure" && m.Restart != "never" {
		return fmt.Errorf("rpkg: invalid restart policy %q", m.Restart)
	}
	if m.MemoryMB < 0 || m.MemoryMB > 512 {
		return fmt.Errorf("rpkg: memory_mb %d out of range (0..512)", m.MemoryMB)
	}
	if m.MemoryMB == 0 && m.Kind != KindPage && m.Kind != KindRuntime {
		if m.Arch == ArchARMv5 {
			m.MemoryMB = 16
		} else {
			m.MemoryMB = 32
		}
	}
	m.CPUAffinity = strings.ToLower(strings.TrimSpace(m.CPUAffinity))
	switch m.CPUAffinity {
	case "", "auto", "non_cpu0":
	default:
		cpu, err := strconv.Atoi(m.CPUAffinity)
		if err != nil || cpu < 0 || cpu > 15 || strconv.Itoa(cpu) != m.CPUAffinity {
			return fmt.Errorf("rpkg: invalid cpu_affinity %q", m.CPUAffinity)
		}
	}
	seenFiles := map[string]bool{}
	for i := range m.ConfigFiles {
		name, err := SafeRelPath(m.ConfigFiles[i].Name)
		if err != nil {
			return fmt.Errorf("rpkg: invalid config_file: %w", err)
		}
		if seenFiles[name] {
			return fmt.Errorf("rpkg: duplicate config_file %q", name)
		}
		seenFiles[name] = true
		m.ConfigFiles[i].Name = name
	}
	if n := m.Network; n != nil {
		if n.DNSPort != 0 && n.AutoDNSPort {
			return errors.New("rpkg: network.dns_port and auto_dns_port are mutually exclusive")
		}
		if n.RedirectTCPPort != 0 && n.AutoRedirectTCP {
			return errors.New("rpkg: network.redirect_tcp_port and auto_redirect_tcp are mutually exclusive")
		}
		if n.RedirectUDPPort != 0 && n.AutoRedirectUDP {
			return errors.New("rpkg: network.redirect_udp_port and auto_redirect_udp are mutually exclusive")
		}
		if n.DNSPort != 0 && (n.DNSPort < 1024 || n.DNSPort > 65535) {
			return fmt.Errorf("rpkg: invalid network.dns_port %d", n.DNSPort)
		}
		if n.RedirectTCPPort != 0 && (n.RedirectTCPPort < 1024 || n.RedirectTCPPort > 65535) {
			return fmt.Errorf("rpkg: invalid network.redirect_tcp_port %d", n.RedirectTCPPort)
		}
		if n.RedirectUDPPort != 0 && (n.RedirectUDPPort < 1024 || n.RedirectUDPPort > 65535) {
			return fmt.Errorf("rpkg: invalid network.redirect_udp_port %d", n.RedirectUDPPort)
		}
		if len(n.RedirectCIDRs) > 0 {
			if n.RedirectTCPPort == 0 && n.RedirectUDPPort == 0 && !n.AutoRedirectTCP && !n.AutoRedirectUDP {
				return errors.New("rpkg: network.redirect_cidrs requires redirect_tcp_port or redirect_udp_port")
			}
			if len(n.RedirectCIDRs) > 16 {
				return errors.New("rpkg: network.redirect_cidrs exceeds 16 entries")
			}
			seenCIDR := make(map[string]bool, len(n.RedirectCIDRs))
			normCIDRs := make([]string, 0, len(n.RedirectCIDRs))
			for _, raw := range n.RedirectCIDRs {
				p, err := netip.ParsePrefix(strings.TrimSpace(raw))
				if err != nil || !p.IsValid() || p.Bits() == 0 {
					return fmt.Errorf("rpkg: invalid network.redirect_cidrs entry %q", raw)
				}
				canon := p.Masked().String()
				if !seenCIDR[canon] {
					seenCIDR[canon] = true
					normCIDRs = append(normCIDRs, canon)
				}
			}
			n.RedirectCIDRs = normCIDRs
		}
		for _, spec := range n.LANPorts {
			matches := lanPortRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(spec)))
			if len(matches) != 3 {
				return fmt.Errorf("rpkg: invalid lan_port %q", spec)
			}
			portNum, _ := strconv.Atoi(matches[1])
			if portNum < 1 || portNum > 65535 {
				return fmt.Errorf("rpkg: invalid lan_port %q", spec)
			}
		}
		if n.NetUp != "" {
			if !m.Privileged {
				return errors.New("rpkg: network.net_up requires privileged=true")
			}
			clean, err := SafeRelPath(n.NetUp)
			if err != nil {
				return fmt.Errorf("rpkg: invalid network.net_up: %w", err)
			}
			n.NetUp = clean
		}
		if n.NetDown != "" {
			if !m.Privileged {
				return errors.New("rpkg: network.net_down requires privileged=true")
			}
			clean, err := SafeRelPath(n.NetDown)
			if err != nil {
				return fmt.Errorf("rpkg: invalid network.net_down: %w", err)
			}
			n.NetDown = clean
		}
	}
	if u := m.WebUI; u != nil {
		if u.Port != 0 && (u.AutoPort || u.UnixSocket) {
			return errors.New("rpkg: web_ui.port cannot be combined with auto_port or unix_socket")
		}
		if u.AutoPort && u.UnixSocket {
			return errors.New("rpkg: web_ui.auto_port and unix_socket are mutually exclusive")
		}
		if u.Port != 0 && (u.Port < 1024 || u.Port > 65535 || u.Port == 9099) {
			return fmt.Errorf("rpkg: invalid web_ui.port %d", u.Port)
		}
		if u.StaticDir = strings.TrimSpace(u.StaticDir); u.StaticDir != "" {
			clean, err := SafeRelPath(u.StaticDir)
			if err != nil {
				return fmt.Errorf("rpkg: invalid web_ui.static_dir: %w", err)
			}
			u.StaticDir = clean
		}
		if u.Path == "" {
			u.Path = "/"
		}
		if !strings.HasPrefix(u.Path, "/") {
			u.Path = "/" + u.Path
		}
		if u.Mount == "" {
			u.Mount = "panel"
		}
		switch u.Mount {
		case "panel", "menu", "standalone":
		default:
			return fmt.Errorf("rpkg: invalid web_ui.mount %q", u.Mount)
		}
		if da := u.DeviceAction; da != nil {
			if u.Port == 0 && !u.AutoPort && !u.UnixSocket && u.StaticDir == "" {
				return errors.New("rpkg: web_ui.device_action requires active web_ui listener or static_dir")
			}
			da.Label = strings.TrimSpace(da.Label)
			if da.Label == "" || utf8.RuneCountInString(da.Label) > 32 || hasControlChar(da.Label) {
				return fmt.Errorf("rpkg: invalid web_ui.device_action.label %q", da.Label)
			}
			da.Path = strings.TrimSpace(da.Path)
			if da.Path == "" {
				da.Path = "/#mac={mac}"
			}
			if len(da.Path) > 128 || (!strings.HasPrefix(da.Path, "/") && !strings.HasPrefix(da.Path, "#")) ||
				strings.HasPrefix(da.Path, "//") || strings.Contains(da.Path, "..") ||
				strings.Contains(da.Path, "://") || strings.Contains(da.Path, "\\") ||
				strings.ContainsAny(da.Path, " \r\n\t") || hasControlChar(da.Path) {
				return fmt.Errorf("rpkg: invalid web_ui.device_action.path %q", da.Path)
			}
		}
	}
	if hc := m.Healthcheck; hc != nil {
		if m.Kind != KindService {
			return errors.New("rpkg: healthcheck is only allowed for kind=service")
		}
		hc.HTTPPath = strings.TrimSpace(hc.HTTPPath)
		if hc.HTTPPath != "" {
			if !strings.HasPrefix(hc.HTTPPath, "/") || strings.ContainsAny(hc.HTTPPath, " \r\n\t") {
				return fmt.Errorf("rpkg: invalid healthcheck.http_path %q", hc.HTTPPath)
			}
			if m.WebUI == nil || (m.WebUI.Port == 0 && !m.WebUI.AutoPort && !m.WebUI.UnixSocket) {
				return errors.New("rpkg: healthcheck.http_path requires an active web_ui backend")
			}
		}
		if hc.IntervalS == 0 {
			hc.IntervalS = 30
		}
		if hc.IntervalS < 10 || hc.IntervalS > 300 {
			return fmt.Errorf("rpkg: healthcheck.interval_s %d out of range (10..300)", hc.IntervalS)
		}
		if hc.TimeoutS == 0 {
			hc.TimeoutS = 3
		}
		if hc.TimeoutS < 1 || hc.TimeoutS > 15 {
			return fmt.Errorf("rpkg: healthcheck.timeout_s %d out of range (1..15)", hc.TimeoutS)
		}
		if hc.Retries == 0 {
			hc.Retries = 3
		}
		if hc.Retries < 1 || hc.Retries > 10 {
			return fmt.Errorf("rpkg: healthcheck.retries %d out of range (1..10)", hc.Retries)
		}
	}
	seenAct := map[string]bool{}
	for i := range m.Actions {
		a := &m.Actions[i]
		if !ValidID(a.ID) || seenAct[a.ID] {
			return fmt.Errorf("rpkg: invalid or duplicate action id %q", a.ID)
		}
		seenAct[a.ID] = true
		if strings.TrimSpace(a.Label) == "" {
			return fmt.Errorf("rpkg: action %q requires label", a.ID)
		}
		clean, err := SafeRelPath(a.Command)
		if err != nil {
			return fmt.Errorf("rpkg: invalid action command: %w", err)
		}
		a.Command = clean
		if a.Timeout <= 0 {
			a.Timeout = 15
		}
		if a.Timeout > 60 {
			a.Timeout = 60
		}
	}
	return nil
}

// ParseUISchema decodes and validates an optional ui-schema.json payload.
func ParseUISchema(raw []byte) (*UISchema, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxSchemaSize {
		return nil, errors.New("rpkg: ui-schema.json too large")
	}
	var s UISchema
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("rpkg: parse ui-schema.json: %w", err)
	}
	seen := map[string]bool{}
	for _, f := range s.AllFields() {
		if strings.TrimSpace(f.Key) == "" || seen[f.Key] {
			return nil, fmt.Errorf("rpkg: invalid or duplicate field key %q", f.Key)
		}
		seen[f.Key] = true
		switch f.Type {
		case "", "text", "number", "integer", "bool", "boolean", "select", "secret", "password", "textarea", "address", "port", "device", "devices", "interface", "usb_path":
		default:
			return nil, fmt.Errorf("rpkg: unsupported field type %q", f.Type)
		}
	}
	return &s, nil
}
