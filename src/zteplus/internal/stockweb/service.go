package stockweb

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AllSections lists every whitelisted stock :80 management domain supported by Service.
var AllSections = []string{
	"nat_mode",
	"firewall",
	"smart_reboot",
	"mesh_roam",
	"dmz",
	"mac_rate_limits",
	"samba",
}

// Section views (strictly secret-free: passwords and keys are never read or returned).

type NATModeState struct {
	hasMode   bool
	Available bool   `json:"available"`
	Mode      string `json:"mode,omitempty"` // "fullcone" | "port_restricted" | "unknown"
	RawValue  string `json:"raw_value,omitempty"`
	Error     string `json:"error,omitempty"`
}

type FirewallState struct {
	Available  bool   `json:"available"`
	AntiAttack bool   `json:"anti_attack"`
	DualStack  bool   `json:"dual_stack"`
	IPv4Enable bool   `json:"ipv4_enable,omitempty"`
	IPv6Enable bool   `json:"ipv6_enable,omitempty"`
	IPv4Level  string `json:"ipv4_level,omitempty"` // High | Middle | Low
	IPv6Level  string `json:"ipv6_level,omitempty"` // High | Middle | Low
	Level      string `json:"level,omitempty"`      // Legacy single-stack level
	Error      string `json:"error,omitempty"`

	hasAntiAttack bool
	hasV4Enable   bool
	hasV6Enable   bool
	hasV4Level    bool
	hasV6Level    bool
	hasLevel      bool
}

type SmartRebootState struct {
	Available bool     `json:"available"`
	Enable    bool     `json:"enable"`
	Days      []string `json:"days,omitempty"` // sun..sat
	DayMask   int      `json:"day_mask"`
	Time      string   `json:"time,omitempty"` // HH:MM
	Minutes   int      `json:"minutes"`
	Error     string   `json:"error,omitempty"`

	hasEnable  bool
	hasDay     bool
	hasMinutes bool
}

type MeshRoamState struct {
	Available           bool   `json:"available"`
	RSSI24G             int    `json:"rssi_24g"`
	RSSI5G              int    `json:"rssi_5g"`
	SupportsMasterFlags bool   `json:"supports_master_flags"`
	SignalConverse      *bool  `json:"signal_converse,omitempty"`
	SupportsVBSS        bool   `json:"supports_vbss,omitempty"`
	VBSS                *bool  `json:"vbss,omitempty"`
	Error               string `json:"error,omitempty"`

	// Presence and raw per-field values prevent clobbering missing or mixed firmware states.
	hasRSSI24G bool
	hasRSSI5G  bool
	rawLegacy  string
	rawBtm     string
	rawKick    string
	rawVBSS    string
}

type DMZState struct {
	Available bool   `json:"available"`
	InstID    string `json:"inst_id,omitempty"`
	Enable    bool   `json:"enable"`
	IP        string `json:"ip,omitempty"`
	Error     string `json:"error,omitempty"`

	hasEnable bool
	hasIP     bool
}

type MACRateLimitRule struct {
	InstID   string  `json:"inst_id,omitempty"`
	MAC      string  `json:"mac"`
	DownMbps float64 `json:"down_mbps"`
	UpMbps   float64 `json:"up_mbps"`
	DownKbps int64   `json:"down_kbps"`
	UpKbps   int64   `json:"up_kbps"`
	UserName string  `json:"user_name,omitempty"`
}

type MACRateLimitsState struct {
	Available  bool               `json:"available"`
	QoSEnabled bool               `json:"qos_enabled"`
	Rules      []MACRateLimitRule `json:"rules"`
	Error      string             `json:"error,omitempty"`

	qosKnown bool
	qosErr   string
}

type SambaState struct {
	Available bool   `json:"available"`
	Enable    bool   `json:"enable"`
	AutoRun   bool   `json:"auto_run"`
	AuthType  string `json:"auth_type,omitempty"`
	UserName  string `json:"user_name,omitempty"`
	Error     string `json:"error,omitempty"`

	hasEnable  bool
	hasAutoRun bool
}

// Snapshot aggregates secret-free read-only views from whitelisted stock :80 pages.
type Snapshot struct {
	Warnings      []string            `json:"warnings,omitempty"`
	Sections      []string            `json:"sections"`
	NATMode       *NATModeState       `json:"nat_mode,omitempty"`
	Firewall      *FirewallState      `json:"firewall,omitempty"`
	SmartReboot   *SmartRebootState   `json:"smart_reboot,omitempty"`
	MeshRoam      *MeshRoamState      `json:"mesh_roam,omitempty"`
	DMZ           *DMZState           `json:"dmz,omitempty"`
	MACRateLimits *MACRateLimitsState `json:"mac_rate_limits,omitempty"`
	Samba         *SambaState         `json:"samba,omitempty"`
}

// StatusView is the secret-free runtime status exposed in GET /api/v1/ai.
type StatusView struct {
	Supported       bool   `json:"supported"`
	Enabled         bool   `json:"enabled"`
	CredentialSaved bool   `json:"credential_saved"`
	VerifiedAt      string `json:"verified_at,omitempty"`
	Model           string `json:"model,omitempty"`
	Firmware        string `json:"firmware,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

// ManageRequest configures one whitelisted stock :80 feature.
// DryRun defaults to true in the MCP layer so AI previews diffs first.
type ManageRequest struct {
	Target string `json:"target"` // nat_mode | firewall | smart_reboot | mesh_roam | dmz | mac_rate_limit | samba
	DryRun bool   `json:"dry_run"`

	// nat_mode
	NATMode string `json:"nat_mode,omitempty"` // fullcone | port_restricted

	// firewall
	AntiAttack *bool  `json:"anti_attack,omitempty"`
	IPv4Enable *bool  `json:"ipv4_enable,omitempty"`
	IPv6Enable *bool  `json:"ipv6_enable,omitempty"`
	IPv4Level  string `json:"ipv4_level,omitempty"` // High | Middle | Low
	IPv6Level  string `json:"ipv6_level,omitempty"` // High | Middle | Low
	Level      string `json:"level,omitempty"`      // Legacy single-stack level

	// smart_reboot
	Enable *bool    `json:"enable,omitempty"`
	Days   []string `json:"days,omitempty"` // sun..sat or ["daily"]
	Time   string   `json:"time,omitempty"` // HH:MM

	// mesh_roam
	RSSI24G        *int  `json:"rssi_24g,omitempty"`
	RSSI5G         *int  `json:"rssi_5g,omitempty"`
	SignalConverse *bool `json:"signal_converse,omitempty"`
	VBSS           *bool `json:"vbss,omitempty"`

	// dmz
	DMZIP string `json:"ip,omitempty"`

	// mac_rate_limit
	Action    string   `json:"action,omitempty"` // set | delete
	MAC       string   `json:"mac,omitempty"`
	DownMbps  *float64 `json:"down_mbps,omitempty"`
	UpMbps    *float64 `json:"up_mbps,omitempty"`
	EnableQoS *bool    `json:"enable_qos,omitempty"`

	// samba
	AutoRun *bool `json:"auto_run,omitempty"`
}

// Change describes one field-level before/after diff.
type Change struct {
	Field  string `json:"field"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

// ManageResult reports the outcome of a dry-run preview or live apply.
type ManageResult struct {
	OK             bool     `json:"ok"`
	Target         string   `json:"target"`
	DryRun         bool     `json:"dry_run"`
	Applied        bool     `json:"applied"`
	NoChange       bool     `json:"no_change,omitempty"`
	PartialFailure bool     `json:"partial_failure,omitempty"`
	Summary        string   `json:"summary"`
	Changes        []Change `json:"changes"`
	Warnings       []string `json:"warnings,omitempty"`
	Before         any      `json:"before,omitempty"`
	After          any      `json:"after,omitempty"`
}

// ServiceOptions configures Service.
type ServiceOptions struct {
	BaseURL    string
	CredPath   string
	HTTPClient *http.Client
	Now        func() time.Time
}

// Service serializes on-demand Login -> Op -> Logout calls against local ZTE stock :80 httpd.
type Service struct {
	baseURL    string
	httpClient *http.Client
	creds      *CredStore
	now        func() time.Time

	mu      sync.Mutex // serializes stock :80 sessions
	errMu   sync.RWMutex
	lastErr string
}

// NewService creates a new stock :80 service.
func NewService(opts ServiceOptions) *Service {
	baseURL := strings.TrimSpace(opts.BaseURL)
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Service{
		baseURL:    baseURL,
		httpClient: opts.HTTPClient,
		creds:      NewCredStore(opts.CredPath),
		now:        nowFn,
	}
}

// CredMeta returns secret-free metadata about the persisted credential.
func (s *Service) CredMeta() CredMeta {
	if s == nil || s.creds == nil {
		return CredMeta{}
	}
	return s.creds.Meta()
}

// LastError returns the latest session/auth error, if any.
func (s *Service) LastError() string {
	if s == nil {
		return ""
	}
	s.errMu.RLock()
	defer s.errMu.RUnlock()
	return s.lastErr
}

func (s *Service) setLastError(msg string) {
	if s == nil {
		return
	}
	s.errMu.Lock()
	s.lastErr = strings.TrimSpace(msg)
	s.errMu.Unlock()
}

// ClearCredential removes the saved 0600 credential file and clears lastErr.
func (s *Service) ClearCredential() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setLastError("")
	if s.creds == nil {
		return nil
	}
	return s.creds.Clear()
}

// withSessionLocked requires s.mu to be held by the caller across credential
// loading, session execution, and persistence/cleanup so concurrent deletions
// or verifications can never interleave.
func (s *Service) withSessionLocked(ctx context.Context, password string, fn func(c *Client) error) (logoutWarn string, retErr error) {
	client, err := NewClient(ClientConfig{
		BaseURL:    s.baseURL,
		HTTPClient: s.httpClient,
	})
	if err != nil {
		return "", err
	}
	if err := client.Login(ctx, password); err != nil {
		if errors.Is(err, ErrLoginRejected) {
			s.setLastError("原厂后台密码验证失败，如已修改原厂密码请在「AI 与 MCP」重新验证")
		} else if errors.Is(err, ErrUnreachable) {
			s.setLastError(err.Error())
		} else {
			s.setLastError("原厂后台连接或认证失败")
		}
		return "", err
	}

	opErr := fn(client)

	lctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	logoutErr := client.Logout(lctx)
	cancel()
	if logoutErr != nil {
		logoutWarn = logoutErr.Error()
	}

	if opErr == nil {
		if logoutWarn != "" {
			s.setLastError(logoutWarn)
		} else {
			s.setLastError("")
		}
		return logoutWarn, nil
	}
	if errors.Is(opErr, ErrLoginRejected) || errors.Is(opErr, ErrSessionExpired) {
		if logoutWarn != "" {
			s.setLastError(opErr.Error() + "；" + logoutWarn)
		} else {
			s.setLastError(opErr.Error())
		}
	} else if logoutWarn != "" {
		s.setLastError(logoutWarn)
	}
	if logoutWarn != "" {
		return logoutWarn, fmt.Errorf("%w（另：%s）", opErr, logoutWarn)
	}
	return "", opErr
}

func (s *Service) loadPasswordLocked() (string, error) {
	if s == nil || s.creds == nil {
		return "", errors.New("原厂网页接口未初始化")
	}
	c, ok, err := s.creds.Load()
	if err != nil {
		return "", err
	}
	if !ok || c.Password == "" {
		return "", errors.New("尚未验证并保存原厂后台密码，请在面板「AI 与 MCP」先开启并验证")
	}
	return c.Password, nil
}

// VerifyAndSave tests password (or the currently saved password when useSaved is true)
// against live 127.0.0.1:80, logs out immediately, and persists it in 0600 stock-web.cred.
func (s *Service) VerifyAndSave(ctx context.Context, password string, useSaved bool) (CredMeta, error) {
	if s == nil {
		return CredMeta{}, errors.New("原厂网页接口未初始化")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if useSaved && password == "" {
		saved, err := s.loadPasswordLocked()
		if err != nil {
			return CredMeta{}, err
		}
		password = saved
	}
	if password == "" {
		return CredMeta{}, errors.New("请输入路由器原厂管理后台密码")
	}
	var ident DeviceIdentity
	if _, err := s.withSessionLocked(ctx, password, func(c *Client) error {
		var verr error
		ident, verr = c.VerifyIdentity(ctx)
		return verr
	}); err != nil {
		return CredMeta{}, err
	}
	cred := Credential{
		Password:   password,
		VerifiedAt: s.now().UTC().Format(time.RFC3339),
		Model:      ident.Model,
		Firmware:   ident.Firmware,
	}
	if err := s.creds.Save(cred); err != nil {
		return CredMeta{}, err
	}
	return CredMeta{
		Saved:      true,
		VerifiedAt: cred.VerifiedAt,
		Model:      cred.Model,
		Firmware:   cred.Firmware,
	}, nil
}

// ReadStatus logs into stock :80 on demand, reads the requested sections, and logs out.
func (s *Service) ReadStatus(ctx context.Context, requested []string) (Snapshot, error) {
	return s.ReadStatusWithCheck(ctx, requested, nil)
}

// ReadStatusWithCheck re-runs authorize while holding the session mutex before
// loading credentials or logging in, preventing revoked callers from executing.
func (s *Service) ReadStatusWithCheck(ctx context.Context, requested []string, authorize func() error) (Snapshot, error) {
	sections, err := normalizeSections(requested)
	if err != nil {
		return Snapshot{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if authorize != nil {
		if err := authorize(); err != nil {
			return Snapshot{}, err
		}
	}
	password, err := s.loadPasswordLocked()
	if err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{Sections: sections}
	logoutWarn, err := s.withSessionLocked(ctx, password, func(c *Client) error {
		for _, sec := range sections {
			switch sec {
			case "nat_mode":
				st := readNATMode(ctx, c)
				snap.NATMode = &st
			case "firewall":
				st := readFirewall(ctx, c)
				snap.Firewall = &st
			case "smart_reboot":
				st := readSmartReboot(ctx, c)
				snap.SmartReboot = &st
			case "mesh_roam":
				st := readMeshRoam(ctx, c)
				snap.MeshRoam = &st
			case "dmz":
				st := readDMZ(ctx, c)
				snap.DMZ = &st
			case "mac_rate_limits":
				st := readMACRateLimits(ctx, c)
				snap.MACRateLimits = &st
			case "samba":
				st := readSamba(ctx, c)
				snap.Samba = &st
			}
		}
		return nil
	})
	if err == nil && logoutWarn != "" {
		snap.Warnings = append(snap.Warnings, logoutWarn)
	}
	return snap, err
}

// Manage previews (dry_run=true) or applies (dry_run=false) one whitelisted stock :80 setting.
func (s *Service) Manage(ctx context.Context, req ManageRequest) (ManageResult, error) {
	return s.ManageWithCheck(ctx, req, nil)
}

// ManageWithCheck re-runs authorize while holding the session mutex before
// loading credentials or executing any preview/write against stock :80.
func (s *Service) ManageWithCheck(ctx context.Context, req ManageRequest, authorize func() error) (ManageResult, error) {
	req.Target = strings.ToLower(strings.TrimSpace(req.Target))
	s.mu.Lock()
	defer s.mu.Unlock()

	if authorize != nil {
		if err := authorize(); err != nil {
			return ManageResult{}, err
		}
	}
	password, err := s.loadPasswordLocked()
	if err != nil {
		return ManageResult{}, err
	}
	var res ManageResult
	logoutWarn, err := s.withSessionLocked(ctx, password, func(c *Client) error {
		var opErr error
		switch req.Target {
		case "nat_mode":
			res, opErr = manageNATMode(ctx, c, req)
		case "firewall":
			res, opErr = manageFirewall(ctx, c, req)
		case "smart_reboot":
			res, opErr = manageSmartReboot(ctx, c, req)
		case "mesh_roam":
			res, opErr = manageMeshRoam(ctx, c, req)
		case "dmz":
			res, opErr = manageDMZ(ctx, c, req)
		case "mac_rate_limit":
			res, opErr = manageMACRateLimit(ctx, c, req)
		case "samba":
			res, opErr = manageSamba(ctx, c, req)
		default:
			return fmt.Errorf("不支持的原厂目标 target=%q，可选：nat_mode / firewall / smart_reboot / mesh_roam / dmz / mac_rate_limit / samba", req.Target)
		}
		return opErr
	})
	if err == nil && logoutWarn != "" {
		res.Warnings = append(res.Warnings, logoutWarn)
	}
	return res, err
}

func normalizeSections(requested []string) ([]string, error) {
	if len(requested) == 0 {
		return slices.Clone(AllSections), nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if s == "all" {
			return slices.Clone(AllSections), nil
		}
		if s == "mac_rate_limit" {
			s = "mac_rate_limits"
		}
		if !slices.Contains(AllSections, s) {
			return nil, fmt.Errorf("未知的原厂配置分区 %q", raw)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return slices.Clone(AllSections), nil
	}
	return out, nil
}

// ---- 1. NAT Mode (natmode_data / OBJ_FW_NATMODE_ID) ----

func readNATMode(ctx context.Context, c *Client) NATModeState {
	doc, err := c.GetVueXML(ctx, "vueData", "natmode_data")
	if err != nil {
		return NATModeState{Error: err.Error()}
	}
	inst := doc.First("OBJ_FW_NATMODE_ID")
	if inst == nil {
		return NATModeState{Error: "固件未返回 OBJ_FW_NATMODE_ID"}
	}
	raw := strings.TrimSpace(inst["NatMode"])
	mode := "unknown"
	switch raw {
	case "1":
		mode = "fullcone"
	case "3":
		mode = "port_restricted"
	}
	return NATModeState{Available: true, Mode: mode, RawValue: raw, hasMode: mode != "unknown"}
}

func manageNATMode(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	want := strings.ToLower(strings.TrimSpace(req.NATMode))
	var wantRaw string
	switch want {
	case "fullcone", "full_cone", "1":
		want = "fullcone"
		wantRaw = "1"
	case "port_restricted", "restricted", "symmetric", "3":
		want = "port_restricted"
		wantRaw = "3"
	default:
		return ManageResult{}, errors.New("nat_mode 必须为 fullcone（全锥型 NAT）或 port_restricted（端口受限 NAT）")
	}

	cur := readNATMode(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持原厂 NAT 类型接口: " + cur.Error)
	}
	after := cur
	after.hasMode = true
	after.Mode = want
	after.RawValue = wantRaw

	var changes []Change
	if !cur.hasMode || cur.Mode != want {
		changes = append(changes, Change{Field: "nat_mode", Before: cur.Mode, After: want})
	}
	var warnings []string
	if want == "fullcone" {
		warnings = append(warnings, "全锥型 NAT 有利于游戏联机与 P2P 穿透，但会放宽入站端口映射限制")
	}
	res := ManageResult{
		OK:       true,
		Target:   "nat_mode",
		DryRun:   req.DryRun,
		NoChange: len(changes) == 0,
		Changes:  changes,
		Warnings: warnings,
		Before:   cur,
		After:    after,
	}
	if len(changes) == 0 {
		res.Summary = "NAT 类型已是 " + want + "，无需修改"
		return res, nil
	}
	if req.DryRun {
		res.Summary = fmt.Sprintf("dry_run: NAT 类型将由 %s 改为 %s", cur.Mode, want)
		return res, nil
	}
	form := url.Values{
		"IF_ACTION": {"Apply"},
		"_InstID":   {"IGD"},
		"NatMode":   {wantRaw},
	}
	if _, err := c.PostVueXML(ctx, "natmode_data", form); err != nil {
		return ManageResult{}, err
	}
	res.Applied = true
	res.Summary = fmt.Sprintf("已将 NAT 类型切换为 %s", want)
	return res, nil
}

// ---- 2. Firewall Level & Anti-DoS (security_firewall_data / OBJ_FWLEVEL_ID) ----

func normalizeFWLevel(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "high", "3":
		return "High", nil
	case "middle", "medium", "6":
		return "Middle", nil
	case "low", "9":
		return "Low", nil
	default:
		return "", fmt.Errorf("防火墙等级 %q 无效，可选 High / Middle / Low", raw)
	}
}

func parseStrictBool01(inst map[string]string, key string) (bool, bool) {
	raw, exists := inst[key]
	if !exists {
		return false, false
	}
	switch strings.TrimSpace(raw) {
	case "0":
		return false, true
	case "1":
		return true, true
	default:
		return false, false
	}
}

func readFirewall(ctx context.Context, c *Client) FirewallState {
	doc, err := c.GetVueXML(ctx, "vueData", "security_firewall_data")
	if err != nil {
		return FirewallState{Error: err.Error()}
	}
	inst := doc.First("OBJ_FWLEVEL_ID")
	if inst == nil {
		return FirewallState{Error: "固件未返回 OBJ_FWLEVEL_ID"}
	}
	_, hasV4Key := inst["Ipv4Enable"]
	_, hasV6Key := inst["Ipv6Enable"]
	_, hasV4LvKey := inst["Ipv4Level"]
	_, hasV6LvKey := inst["Ipv6Level"]
	dual := hasV4Key || hasV6Key || hasV4LvKey || hasV6LvKey

	anti, hasAnti := parseStrictBool01(inst, "AntiAttack")
	st := FirewallState{
		Available:     true,
		AntiAttack:    anti,
		DualStack:     dual,
		hasAntiAttack: hasAnti,
	}
	if dual {
		v4En, hasV4En := parseStrictBool01(inst, "Ipv4Enable")
		v6En, hasV6En := parseStrictBool01(inst, "Ipv6Enable")
		st.IPv4Enable = v4En
		st.IPv6Enable = v6En
		st.hasV4Enable = hasV4En
		st.hasV6Enable = hasV6En
		if lv, err := normalizeFWLevel(inst["Ipv4Level"]); err == nil {
			st.IPv4Level = lv
			st.hasV4Level = true
		} else {
			st.IPv4Level = strings.TrimSpace(inst["Ipv4Level"])
		}
		if lv, err := normalizeFWLevel(inst["Ipv6Level"]); err == nil {
			st.IPv6Level = lv
			st.hasV6Level = true
		} else {
			st.IPv6Level = strings.TrimSpace(inst["Ipv6Level"])
		}
	} else {
		if lv, err := normalizeFWLevel(inst["Level"]); err == nil {
			st.Level = lv
			st.hasLevel = true
		} else {
			st.Level = strings.TrimSpace(inst["Level"])
		}
	}
	return st
}

func appendBoolChange(changes []Change, field string, known, before, after bool) []Change {
	if !known {
		return append(changes, Change{Field: field, Before: "unknown", After: after})
	}
	if before != after {
		return append(changes, Change{Field: field, Before: before, After: after})
	}
	return changes
}

func manageFirewall(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	if req.AntiAttack == nil && req.IPv4Enable == nil && req.IPv6Enable == nil &&
		strings.TrimSpace(req.IPv4Level) == "" && strings.TrimSpace(req.IPv6Level) == "" && strings.TrimSpace(req.Level) == "" {
		return ManageResult{}, errors.New("请至少提供一项防火墙参数（anti_attack / ipv4_enable / ipv6_enable / ipv4_level / ipv6_level / level）")
	}
	cur := readFirewall(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持原厂防火墙接口: " + cur.Error)
	}
	next := cur
	if req.AntiAttack != nil {
		next.AntiAttack = *req.AntiAttack
	} else if !cur.hasAntiAttack {
		return ManageResult{}, errors.New("原厂防火墙响应缺少 AntiAttack 字段，为避免误覆盖已拒绝修改")
	}
	if cur.DualStack {
		if req.IPv4Enable != nil {
			next.IPv4Enable = *req.IPv4Enable
		} else if !cur.hasV4Enable {
			return ManageResult{}, errors.New("原厂防火墙响应缺少 Ipv4Enable 字段，为避免误关闭 IPv4 防火墙已拒绝修改")
		}
		if req.IPv6Enable != nil {
			next.IPv6Enable = *req.IPv6Enable
		} else if !cur.hasV6Enable {
			return ManageResult{}, errors.New("原厂防火墙响应缺少 Ipv6Enable 字段，为避免误关闭 IPv6 防火墙已拒绝修改")
		}
		v4LevelProvided := false
		if strings.TrimSpace(req.IPv4Level) != "" {
			if !next.IPv4Enable {
				return ManageResult{}, errors.New("IPv4 防火墙当前未开启，请同时传入 ipv4_enable=true 再修改 ipv4_level")
			}
			lv, err := normalizeFWLevel(req.IPv4Level)
			if err != nil {
				return ManageResult{}, err
			}
			next.IPv4Level = lv
			v4LevelProvided = true
		} else if strings.TrimSpace(req.Level) != "" {
			if !next.IPv4Enable {
				return ManageResult{}, errors.New("IPv4 防火墙当前未开启，请同时传入 ipv4_enable=true 再修改防火墙等级")
			}
			lv, err := normalizeFWLevel(req.Level)
			if err != nil {
				return ManageResult{}, err
			}
			next.IPv4Level = lv
			v4LevelProvided = true
		}
		v6LevelProvided := false
		if strings.TrimSpace(req.IPv6Level) != "" {
			if !next.IPv6Enable {
				return ManageResult{}, errors.New("IPv6 防火墙当前未开启，请同时传入 ipv6_enable=true 再修改 ipv6_level")
			}
			lv, err := normalizeFWLevel(req.IPv6Level)
			if err != nil {
				return ManageResult{}, err
			}
			next.IPv6Level = lv
			v6LevelProvided = true
		}
		if next.IPv4Enable && !v4LevelProvided && !cur.hasV4Level {
			return ManageResult{}, errors.New("原厂防火墙响应缺少合法的 Ipv4Level 字段，为避免误覆盖已拒绝修改")
		}
		if next.IPv6Enable && !v6LevelProvided && !cur.hasV6Level {
			return ManageResult{}, errors.New("原厂防火墙响应缺少合法的 Ipv6Level 字段，为避免误覆盖已拒绝修改")
		}
	} else {
		lvIn := strings.TrimSpace(req.Level)
		if lvIn == "" {
			lvIn = strings.TrimSpace(req.IPv4Level)
		}
		if lvIn != "" {
			lv, err := normalizeFWLevel(lvIn)
			if err != nil {
				return ManageResult{}, err
			}
			next.Level = lv
		} else if !cur.hasLevel {
			return ManageResult{}, errors.New("原厂防火墙响应缺少合法的 Level 字段，为避免误覆盖已拒绝修改")
		}
	}

	var changes []Change
	changes = appendBoolChange(changes, "anti_attack", cur.hasAntiAttack, cur.AntiAttack, next.AntiAttack)
	if cur.DualStack {
		changes = appendBoolChange(changes, "ipv4_enable", cur.hasV4Enable, cur.IPv4Enable, next.IPv4Enable)
		changes = appendBoolChange(changes, "ipv6_enable", cur.hasV6Enable, cur.IPv6Enable, next.IPv6Enable)
		if cur.IPv4Level != next.IPv4Level {
			changes = append(changes, Change{Field: "ipv4_level", Before: cur.IPv4Level, After: next.IPv4Level})
		}
		if cur.IPv6Level != next.IPv6Level {
			changes = append(changes, Change{Field: "ipv6_level", Before: cur.IPv6Level, After: next.IPv6Level})
		}
	} else if cur.Level != next.Level {
		changes = append(changes, Change{Field: "level", Before: cur.Level, After: next.Level})
	}

	res := ManageResult{
		OK:       true,
		Target:   "firewall",
		DryRun:   req.DryRun,
		NoChange: len(changes) == 0,
		Changes:  changes,
		Before:   cur,
		After:    next,
	}
	if len(changes) == 0 {
		res.Summary = "原厂防火墙设置未变化"
		return res, nil
	}
	if req.DryRun {
		res.Summary = fmt.Sprintf("dry_run: 将更新 %d 项原厂防火墙配置", len(changes))
		return res, nil
	}

	form := url.Values{
		"IF_ACTION":               {"Apply"},
		"_InstID":                 {"IGD"},
		"AntiAttack":              {bool01(next.AntiAttack)},
		"Btn_cancel_FirewallConf": {""},
		"Btn_apply_FirewallConf":  {""},
	}
	if cur.DualStack {
		form.Set("Ipv4Enable", bool01(next.IPv4Enable))
		form.Set("Ipv6Enable", bool01(next.IPv6Enable))
		if next.IPv4Enable {
			form.Set("Ipv4Level", next.IPv4Level)
		}
		if next.IPv6Enable {
			form.Set("Ipv6Level", next.IPv6Level)
		}
	} else {
		form.Set("Level", next.Level)
	}
	if _, err := c.PostVueXML(ctx, "security_firewall_data", form); err != nil {
		return ManageResult{}, err
	}
	res.Applied = true
	res.Summary = fmt.Sprintf("已更新 %d 项原厂防火墙配置", len(changes))
	return res, nil
}

// ---- 3. Scheduled Smart Reboot (smart_restart_data / OBJ_SMART_REBOOT_ID) ----

// weekdayOrder matches ZTE Vue parent_004: ["周日","周一","周二","周三","周四","周五","周六"]
// encoded MSB-first in a 7-bit integer (index 0 => bit 6 = 64, index 6 => bit 0 = 1).
var weekdayOrder = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func decodeDayMask(mask int) []string {
	if mask <= 0 {
		return nil
	}
	var out []string
	for i, name := range weekdayOrder {
		if mask&(1<<(6-i)) != 0 {
			out = append(out, name)
		}
	}
	return out
}

func encodeDayMask(days []string) (int, []string, error) {
	if len(days) == 0 {
		return 0, nil, nil
	}
	mask := 0
	for _, raw := range days {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "daily", "all", "everyday", "每天":
			mask = 0x7f
		case "sun", "sunday", "0", "周日", "星期日", "星期天":
			mask |= 1 << 6
		case "mon", "monday", "1", "周一", "星期一":
			mask |= 1 << 5
		case "tue", "tuesday", "2", "周二", "星期二":
			mask |= 1 << 4
		case "wed", "wednesday", "3", "周三", "星期三":
			mask |= 1 << 3
		case "thu", "thursday", "4", "周四", "星期四":
			mask |= 1 << 2
		case "fri", "friday", "5", "周五", "星期五":
			mask |= 1 << 1
		case "sat", "saturday", "6", "周六", "星期六":
			mask |= 1 << 0
		default:
			return 0, nil, fmt.Errorf("无效星期 %q，可选 sun/mon/tue/wed/thu/fri/sat 或 daily", raw)
		}
	}
	return mask, decodeDayMask(mask), nil
}

func formatMinutesHHMM(mins int) string {
	if mins < 0 || mins >= 24*60 {
		mins = 0
	}
	return fmt.Sprintf("%02d:%02d", mins/60, mins%60)
}

func parseHHMM(raw string) (hour, minute, total int, err error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, 0, 0, fmt.Errorf("时间格式 %q 无效，请使用 HH:MM（如 04:00）", raw)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, 0, fmt.Errorf("时间 %q 超出 00:00-23:59 范围", raw)
	}
	return h, m, h*60 + m, nil
}

func readSmartReboot(ctx context.Context, c *Client) SmartRebootState {
	doc, err := c.GetVueXML(ctx, "vueData", "smart_restart_data")
	if err != nil {
		return SmartRebootState{Error: err.Error()}
	}
	inst := doc.First("OBJ_SMART_REBOOT_ID")
	if inst == nil {
		return SmartRebootState{Error: "固件未返回 OBJ_SMART_REBOOT_ID"}
	}
	en, hasEn := parseStrictBool01(inst, "Enable")
	mask, errDay := strconv.Atoi(strings.TrimSpace(inst["Day"]))
	hasDay := errDay == nil && mask >= 0 && mask <= 0x7f
	if !hasDay {
		mask = 0
	}
	mins, errMins := strconv.Atoi(strings.TrimSpace(inst["RealTime1"]))
	hasMins := errMins == nil && mins >= 0 && mins < 24*60
	if !hasMins {
		mins = 0
	}
	return SmartRebootState{
		Available:  true,
		Enable:     en,
		DayMask:    mask,
		Days:       decodeDayMask(mask),
		Minutes:    mins,
		Time:       formatMinutesHHMM(mins),
		hasEnable:  hasEn,
		hasDay:     hasDay,
		hasMinutes: hasMins,
	}
}

func manageSmartReboot(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	if req.Enable == nil && len(req.Days) == 0 && strings.TrimSpace(req.Time) == "" {
		return ManageResult{}, errors.New("请至少提供 enable、days 或 time 参数")
	}
	cur := readSmartReboot(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持定时智能重启接口: " + cur.Error)
	}
	next := cur
	if req.Enable != nil {
		next.Enable = *req.Enable
	} else if !cur.hasEnable {
		return ManageResult{}, errors.New("原厂定时重启响应缺少 Enable 字段，为避免误覆盖已拒绝修改")
	}
	if len(req.Days) > 0 {
		mask, decoded, err := encodeDayMask(req.Days)
		if err != nil {
			return ManageResult{}, err
		}
		next.DayMask = mask
		next.Days = decoded
	} else if !cur.hasDay {
		return ManageResult{}, errors.New("原厂定时重启响应缺少合法的 Day 字段，为避免误覆盖已拒绝修改")
	}
	if strings.TrimSpace(req.Time) != "" {
		_, _, total, err := parseHHMM(req.Time)
		if err != nil {
			return ManageResult{}, err
		}
		next.Minutes = total
		next.Time = formatMinutesHHMM(total)
	} else if !cur.hasMinutes {
		return ManageResult{}, errors.New("原厂定时重启响应缺少合法的 RealTime1 字段，为避免误覆盖已拒绝修改")
	}
	if next.Enable && next.DayMask == 0 {
		return ManageResult{}, errors.New("开启定时重启时请至少选择一天（days，如 [\"daily\"] 或 [\"sun\"]）")
	}

	var changes []Change
	changes = appendBoolChange(changes, "enable", cur.hasEnable, cur.Enable, next.Enable)
	if cur.DayMask != next.DayMask {
		changes = append(changes, Change{Field: "days", Before: cur.Days, After: next.Days})
	}
	if cur.Minutes != next.Minutes {
		changes = append(changes, Change{Field: "time", Before: cur.Time, After: next.Time})
	}

	res := ManageResult{
		OK:       true,
		Target:   "smart_reboot",
		DryRun:   req.DryRun,
		NoChange: len(changes) == 0,
		Changes:  changes,
		Before:   cur,
		After:    next,
	}
	if len(changes) == 0 {
		res.Summary = "定时重启设置未变化"
		return res, nil
	}
	if req.DryRun {
		res.Summary = fmt.Sprintf("dry_run: 定时重启 enable=%v days=%v time=%s", next.Enable, next.Days, next.Time)
		return res, nil
	}
	form := url.Values{
		"IF_ACTION": {"Apply"},
		"_InstID":   {"IGD"},
		"Enable":    {bool01(next.Enable)},
		"Day":       {strconv.Itoa(next.DayMask)},
		"RealTime1": {strconv.Itoa(next.Minutes)},
		"StartHour": {strconv.Itoa(next.Minutes / 60)},
		"StartMin":  {strconv.Itoa(next.Minutes % 60)},
	}
	if _, err := c.PostVueXML(ctx, "smart_restart_data", form); err != nil {
		return ManageResult{}, err
	}
	res.Applied = true
	res.Summary = fmt.Sprintf("已更新定时重启（enable=%v time=%s）", next.Enable, next.Time)
	return res, nil
}

// ---- 4. EasyMesh Roaming Thresholds (mesh_threshold_data) ----

func readMeshRoam(ctx context.Context, c *Client) MeshRoamState {
	doc, err := c.GetVueXML(ctx, "vueData", "mesh_threshold_data")
	if err != nil {
		return MeshRoamState{Error: err.Error()}
	}
	roam := doc.First("OBJ_MULTIAP_ROAM_ID")
	if roam == nil {
		return MeshRoamState{Error: "固件未返回 OBJ_MULTIAP_ROAM_ID"}
	}
	r24, err24 := strconv.Atoi(strings.TrimSpace(roam["RoamRssiLmt24G"]))
	has24 := err24 == nil && r24 >= -90 && r24 <= -40
	r5, err5 := strconv.Atoi(strings.TrimSpace(roam["RoamRssiLmt5G"]))
	has5 := err5 == nil && r5 >= -90 && r5 <= -40
	st := MeshRoamState{
		Available:  true,
		RSSI24G:    r24,
		RSSI5G:     r5,
		hasRSSI24G: has24,
		hasRSSI5G:  has5,
	}
	master := doc.First("OBJ_MULTIAP_MASTERCFG_ID")
	if master != nil {
		legacyVal, hasLegacy := parseStrictBool01(roam, "EnLegacyStaRoam")
		btmVal, hasBtm := parseStrictBool01(master, "EnBtmKickoff")
		kickVal, hasKick := parseStrictBool01(master, "EnRoamKick")
		if hasLegacy && hasBtm && hasKick {
			st.SupportsMasterFlags = true
			st.rawLegacy = bool01(legacyVal)
			st.rawBtm = bool01(btmVal)
			st.rawKick = bool01(kickVal)
			v := legacyVal && btmVal && kickVal
			st.SignalConverse = &v
		}
		if vbssVal, ok := parseStrictBool01(master, "EnVbss"); ok {
			st.SupportsVBSS = true
			st.rawVBSS = bool01(vbssVal)
			v := vbssVal
			st.VBSS = &v
		}
	}
	return st
}

func manageMeshRoam(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	if req.RSSI24G == nil && req.RSSI5G == nil && req.SignalConverse == nil && req.VBSS == nil {
		return ManageResult{}, errors.New("请至少提供 rssi_24g、rssi_5g、signal_converse 或 vbss 参数")
	}
	cur := readMeshRoam(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持 Mesh 漫游阈值接口: " + cur.Error)
	}
	next := cur
	if req.RSSI24G != nil {
		if *req.RSSI24G < -90 || *req.RSSI24G > -40 {
			return ManageResult{}, errors.New("rssi_24g 必须在 -90 到 -40 dBm 之间")
		}
		next.RSSI24G = *req.RSSI24G
	} else if !cur.hasRSSI24G {
		return ManageResult{}, errors.New("原厂 Mesh 漫游响应缺少合法的 2.4G RSSI 阈值（RoamRssiLmt24G），为避免误覆盖已拒绝修改")
	}
	if req.RSSI5G != nil {
		if *req.RSSI5G < -90 || *req.RSSI5G > -40 {
			return ManageResult{}, errors.New("rssi_5g 必须在 -90 到 -40 dBm 之间")
		}
		next.RSSI5G = *req.RSSI5G
	} else if !cur.hasRSSI5G {
		return ManageResult{}, errors.New("原厂 Mesh 漫游响应缺少合法的 5G RSSI 阈值（RoamRssiLmt5G），为避免误覆盖已拒绝修改")
	}
	if req.SignalConverse != nil {
		if !cur.SupportsMasterFlags {
			return ManageResult{}, errors.New("当前机型固件不支持弱信号引导开关（仅支持 2.4G/5G 漫游 RSSI 阈值）")
		}
		v := *req.SignalConverse
		next.SignalConverse = &v
		raw := bool01(v)
		next.rawLegacy = raw
		next.rawBtm = raw
		next.rawKick = raw
	}
	if req.VBSS != nil {
		if !cur.SupportsVBSS {
			return ManageResult{}, errors.New("当前机型固件不支持 VBSS 开关")
		}
		v := *req.VBSS
		next.VBSS = &v
		next.rawVBSS = bool01(v)
	}

	var changes []Change
	if cur.RSSI24G != next.RSSI24G {
		changes = append(changes, Change{Field: "rssi_24g", Before: cur.RSSI24G, After: next.RSSI24G})
	}
	if cur.RSSI5G != next.RSSI5G {
		changes = append(changes, Change{Field: "rssi_5g", Before: cur.RSSI5G, After: next.RSSI5G})
	}
	if cur.SupportsMasterFlags && (cur.rawLegacy != next.rawLegacy || cur.rawBtm != next.rawBtm || cur.rawKick != next.rawKick) {
		var before any = *cur.SignalConverse
		if cur.rawLegacy != cur.rawBtm || cur.rawBtm != cur.rawKick {
			before = fmt.Sprintf("mixed(legacy=%s,btm=%s,kick=%s)", cur.rawLegacy, cur.rawBtm, cur.rawKick)
		}
		changes = append(changes, Change{Field: "signal_converse", Before: before, After: *next.SignalConverse})
	}
	if cur.VBSS != nil && next.VBSS != nil && *cur.VBSS != *next.VBSS {
		changes = append(changes, Change{Field: "vbss", Before: *cur.VBSS, After: *next.VBSS})
	}

	res := ManageResult{
		OK:       true,
		Target:   "mesh_roam",
		DryRun:   req.DryRun,
		NoChange: len(changes) == 0,
		Changes:  changes,
		Before:   cur,
		After:    next,
	}
	if len(changes) == 0 {
		res.Summary = "Mesh 漫游阈值未变化"
		return res, nil
	}
	if req.DryRun {
		res.Summary = fmt.Sprintf("dry_run: Mesh 漫游阈值 2.4G=%d dBm, 5G=%d dBm", next.RSSI24G, next.RSSI5G)
		return res, nil
	}
	form := url.Values{
		"IF_ACTION":      {"Apply"},
		"_InstID":        {"IGD"},
		"RoamRssiLmt24G": {strconv.Itoa(next.RSSI24G)},
		"RoamRssiLmt5G":  {strconv.Itoa(next.RSSI5G)},
	}
	if next.SupportsMasterFlags {
		// Preserve each individual raw firmware flag on RSSI-only edits so mixed flags are never clobbered.
		form.Set("EnLegacyStaRoam", next.rawLegacy)
		form.Set("EnBtmKickoff", next.rawBtm)
		form.Set("EnRoamKick", next.rawKick)
	}
	if next.SupportsVBSS {
		form.Set("EnVbss", next.rawVBSS)
	}
	if _, err := c.PostVueXML(ctx, "mesh_threshold_data", form); err != nil {
		return ManageResult{}, err
	}
	res.Applied = true
	res.Summary = fmt.Sprintf("已更新 Mesh 漫游阈值（2.4G=%d dBm, 5G=%d dBm）", next.RSSI24G, next.RSSI5G)
	return res, nil
}

// ---- 5. DMZ Host (localnet_dmz_lua / OBJ_FWDMZ_ID) ----

func readDMZ(ctx context.Context, c *Client) DMZState {
	doc, err := c.GetVueXML(ctx, "vueData", "localnet_dmz_lua")
	if err != nil {
		return DMZState{Error: err.Error()}
	}
	inst := doc.First("OBJ_FWDMZ_ID")
	if inst == nil {
		return DMZState{Error: "固件未返回 OBJ_FWDMZ_ID"}
	}
	instID := strings.TrimSpace(inst["_InstID"])
	if instID == "" {
		instID = "IGD"
	}
	en, hasEn := parseStrictBool01(inst, "Enable")
	ipRaw, hasIP := inst["InternalClient"]
	return DMZState{
		Available: true,
		InstID:    instID,
		Enable:    en,
		IP:        strings.TrimSpace(ipRaw),
		hasEnable: hasEn,
		hasIP:     hasIP,
	}
}

func validateLANHostIPv4(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("DMZ 地址 %q 不是合法的 IPv4 地址", raw)
	}
	if !addr.IsPrivate() || addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return "", fmt.Errorf("DMZ 地址 %q 必须是局域网私有 IPv4 地址", raw)
	}
	octets := addr.As4()
	if octets[3] == 0 || octets[3] == 255 {
		return "", fmt.Errorf("DMZ 地址 %q 不能是网段地址或广播地址", raw)
	}
	return addr.String(), nil
}

func manageDMZ(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	if req.Enable == nil && strings.TrimSpace(req.DMZIP) == "" {
		return ManageResult{}, errors.New("请提供 enable 或 ip 参数")
	}
	cur := readDMZ(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持原厂 DMZ 接口: " + cur.Error)
	}
	next := cur
	if req.Enable != nil {
		next.Enable = *req.Enable
	} else if !cur.hasEnable {
		return ManageResult{}, errors.New("原厂 DMZ 响应缺少 Enable 字段，为避免误覆盖已拒绝修改")
	}
	if strings.TrimSpace(req.DMZIP) != "" {
		ip, err := validateLANHostIPv4(req.DMZIP)
		if err != nil {
			return ManageResult{}, err
		}
		next.IP = ip
	} else if !cur.hasIP {
		return ManageResult{}, errors.New("原厂 DMZ 响应缺少 InternalClient 字段，为避免误清空目标地址已拒绝修改")
	}
	if next.Enable {
		if next.IP == "" {
			return ManageResult{}, errors.New("开启 DMZ 必须提供合法的局域网目标 IPv4（ip）")
		}
		if _, err := validateLANHostIPv4(next.IP); err != nil {
			return ManageResult{}, err
		}
	}

	var changes []Change
	changes = appendBoolChange(changes, "enable", cur.hasEnable, cur.Enable, next.Enable)
	if cur.IP != next.IP {
		changes = append(changes, Change{Field: "ip", Before: cur.IP, After: next.IP})
	}
	var warnings []string
	if next.Enable {
		warnings = append(warnings, "开启 DMZ 会将未匹配端口转发的入站流量直接暴露给目标主机，请确保该设备防火墙配置完善")
	}
	res := ManageResult{
		OK:       true,
		Target:   "dmz",
		DryRun:   req.DryRun,
		NoChange: len(changes) == 0,
		Changes:  changes,
		Warnings: warnings,
		Before:   cur,
		After:    next,
	}
	if len(changes) == 0 {
		res.Summary = "DMZ 设置未变化"
		return res, nil
	}
	if req.DryRun {
		res.Summary = fmt.Sprintf("dry_run: DMZ enable=%v ip=%s", next.Enable, next.IP)
		return res, nil
	}
	instID := cur.InstID
	if instID == "" {
		instID = "IGD"
	}
	form := url.Values{
		"IF_ACTION":      {"Apply"},
		"_InstID":        {instID},
		"Enable":         {bool01(next.Enable)},
		"InternalClient": {next.IP},
	}
	if _, err := c.PostVueXML(ctx, "localnet_dmz_lua", form); err != nil {
		return ManageResult{}, err
	}
	res.Applied = true
	res.Summary = fmt.Sprintf("已更新 DMZ（enable=%v ip=%s）", next.Enable, next.IP)
	return res, nil
}

// ---- 6. Per-MAC Stock Bandwidth Limit (localnet_qosdyn_*) ----

func normalizeMACUpper(raw string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("MAC 地址 %q 格式无效（应为 AA:BB:CC:DD:EE:FF）", raw)
	}
	return strings.ToUpper(hw.String()), nil
}

func mbpsToKbps(mbps float64) (int64, error) {
	if math.IsNaN(mbps) || math.IsInf(mbps, 0) || mbps < 0.1 || mbps > 10000 {
		return 0, fmt.Errorf("限速值 %.2f Mbps 超出允许范围（0.1 - 10000 Mbps）", mbps)
	}
	return int64(math.Round(mbps * 1000)), nil
}

func readMACRateLimits(ctx context.Context, c *Client) MACRateLimitsState {
	st := MACRateLimitsState{Rules: []MACRateLimitRule{}}
	if qdoc, err := c.GetVueXML(ctx, "vueData", "localnet_qosdyn_lua"); err == nil {
		if inst := qdoc.First("OBJ_QOSDYN_ID"); inst != nil {
			if en, ok := parseStrictBool01(inst, "Enable"); ok {
				st.QoSEnabled = en
				st.qosKnown = true
			} else {
				st.qosErr = "原厂动态 QoS 开关响应缺少合法的 Enable 字段"
			}
		} else {
			st.qosErr = "固件未返回 OBJ_QOSDYN_ID"
		}
	} else {
		st.qosErr = err.Error()
	}
	doc, err := c.GetVueXML(ctx, "vueData", "localnet_qosdyn_bandwithrule_lua")
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Available = true
	for _, inst := range doc.Objects["OBJ_QOS_BCRULE_ID"] {
		rawMAC := strings.TrimSpace(inst["MACDev"])
		if rawMAC == "" {
			continue
		}
		mac := strings.ToUpper(rawMAC)
		if norm, err := normalizeMACUpper(rawMAC); err == nil {
			mac = norm
		}
		downK, _ := strconv.ParseInt(strings.TrimSpace(inst["BandwithRateMaxDown"]), 10, 64)
		upK, _ := strconv.ParseInt(strings.TrimSpace(inst["BandwithRateMaxUp"]), 10, 64)
		st.Rules = append(st.Rules, MACRateLimitRule{
			InstID:   strings.TrimSpace(inst["_InstID"]),
			MAC:      mac,
			DownKbps: downK,
			UpKbps:   upK,
			DownMbps: float64(downK) / 1000.0,
			UpMbps:   float64(upK) / 1000.0,
			UserName: strings.TrimSpace(inst["UserName"]),
		})
	}
	sort.Slice(st.Rules, func(i, j int) bool { return st.Rules[i].MAC < st.Rules[j].MAC })
	return st
}

func lookupMACRuleByJSON(ctx context.Context, c *Client, mac string) (*MACRateLimitRule, error) {
	var payload struct {
		Rows []struct {
			ViewName string `json:"ViewName"`
			UserName string `json:"UserName"`
			MACDev   string `json:"MACDev"`
			Down     any    `json:"BandwithRateMaxDown"`
			Up       any    `json:"BandwithRateMaxUp"`
		} `json:"OBJ_QOS_BCRULE_BYMAC"`
	}
	q := url.Values{"_InstID": {mac}}
	if err := c.GetVueJSON(ctx, "localnet_qosdyn_rulebymac", q, &payload); err != nil {
		return nil, fmt.Errorf("按 MAC 查询原厂限速规则失败: %w", err)
	}
	if payload.Rows == nil {
		return nil, errors.New("原厂按 MAC 查询缺少有效的规则列表")
	}
	if len(payload.Rows) == 0 {
		return nil, nil
	}
	var matched *MACRateLimitRule
	for _, row := range payload.Rows {
		rowMAC, err := normalizeMACUpper(row.MACDev)
		if err != nil || rowMAC != mac {
			return nil, errors.New("原厂按 MAC 查询返回了不匹配的设备记录，为避免误操作已中止")
		}
		viewName := strings.TrimSpace(row.ViewName)
		if viewName == "" || viewName == "-1" {
			return nil, errors.New("原厂按 MAC 查询返回了空实例标识，为避免误操作已中止")
		}
		if matched != nil {
			return nil, errors.New("原厂按 MAC 查询返回了多条冲突限速实例，为避免误操作已中止")
		}
		downK := parseAnyInt64(row.Down)
		upK := parseAnyInt64(row.Up)
		matched = &MACRateLimitRule{
			InstID:   viewName,
			MAC:      mac,
			DownKbps: downK,
			UpKbps:   upK,
			DownMbps: float64(downK) / 1000.0,
			UpMbps:   float64(upK) / 1000.0,
			UserName: strings.TrimSpace(row.UserName),
		}
	}
	return matched, nil
}

func parseAnyInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(math.Round(x))
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}

func rollbackQoS(c *Client, enabled bool) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.PostVueXML(ctx, "localnet_qosdyn_lua", url.Values{
		"IF_ACTION": {"Apply"}, "_InstID": {"IGD"}, "Enable": {bool01(enabled)},
	}); err != nil {
		return false
	}
	doc, err := c.GetVueXML(ctx, "vueData", "localnet_qosdyn_lua")
	if err != nil {
		return false
	}
	got, known := parseStrictBool01(doc.First("OBJ_QOSDYN_ID"), "Enable")
	return known && got == enabled
}

func manageMACRateLimit(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" && req.EnableQoS != nil && strings.TrimSpace(req.MAC) == "" {
		action = "qos_toggle"
	}
	cur := readMACRateLimits(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持原厂按 MAC 限速接口: " + cur.Error)
	}

	if action == "qos_toggle" {
		if req.EnableQoS == nil {
			return ManageResult{}, errors.New("切换原厂动态 QoS 总开关时必须提供 enable_qos 参数")
		}
		if !cur.qosKnown {
			return ManageResult{}, errors.New("无法读取当前原厂动态 QoS 总开关状态，已中止修改: " + cur.qosErr)
		}
		wantQoS := *req.EnableQoS
		var changes []Change
		if cur.QoSEnabled != wantQoS {
			changes = append(changes, Change{Field: "qos_enabled", Before: cur.QoSEnabled, After: wantQoS})
		}
		res := ManageResult{
			OK:       true,
			Target:   "mac_rate_limit",
			DryRun:   req.DryRun,
			NoChange: len(changes) == 0,
			Changes:  changes,
			Before:   map[string]any{"qos_enabled": cur.QoSEnabled},
			After:    map[string]any{"qos_enabled": wantQoS},
		}
		if len(changes) == 0 {
			res.Summary = "原厂动态 QoS 总开关未变化"
			return res, nil
		}
		if req.DryRun {
			res.Summary = fmt.Sprintf("dry_run: 原厂动态 QoS 总开关将设为 %v", wantQoS)
			return res, nil
		}
		if _, err := c.PostVueXML(ctx, "localnet_qosdyn_lua", url.Values{
			"IF_ACTION": {"Apply"},
			"_InstID":   {"IGD"},
			"Enable":    {bool01(wantQoS)},
		}); err != nil {
			return ManageResult{}, err
		}
		res.Applied = true
		res.Summary = fmt.Sprintf("已将原厂动态 QoS 总开关设为 %v", wantQoS)
		return res, nil
	}

	mac, err := normalizeMACUpper(req.MAC)
	if err != nil {
		return ManageResult{}, err
	}
	var existing *MACRateLimitRule
	for i := range cur.Rules {
		if strings.EqualFold(cur.Rules[i].MAC, mac) {
			if existing != nil {
				return ManageResult{}, errors.New("原厂限速规则表中存在多条重复 MAC 实例，为避免误操作已中止")
			}
			cp := cur.Rules[i]
			existing = &cp
		}
	}
	if existing == nil || existing.InstID == "" || existing.InstID == "-1" {
		resolved, err := lookupMACRuleByJSON(ctx, c, mac)
		if err != nil {
			return ManageResult{}, err
		}
		if existing != nil && resolved == nil {
			return ManageResult{}, errors.New("已有原厂限速规则缺少有效实例标识，已中止修改")
		}
		if existing != nil {
			existing.InstID = resolved.InstID
		} else {
			existing = resolved
		}
	}

	switch action {
	case "set":
		if req.DownMbps == nil && req.UpMbps == nil {
			return ManageResult{}, errors.New("设置限速时请提供 down_mbps 和 up_mbps（单位 Mbps）")
		}
		var downK, upK int64
		if req.DownMbps != nil {
			downK, err = mbpsToKbps(*req.DownMbps)
			if err != nil {
				return ManageResult{}, err
			}
		} else if existing != nil && existing.DownKbps > 0 {
			downK = existing.DownKbps
		} else {
			return ManageResult{}, errors.New("新建限速规则时必须同时提供 down_mbps 与 up_mbps")
		}
		if req.UpMbps != nil {
			upK, err = mbpsToKbps(*req.UpMbps)
			if err != nil {
				return ManageResult{}, err
			}
		} else if existing != nil && existing.UpKbps > 0 {
			upK = existing.UpKbps
		} else {
			return ManageResult{}, errors.New("新建限速规则时必须同时提供 down_mbps 与 up_mbps")
		}

		userName := mac
		if existing != nil && strings.TrimSpace(existing.UserName) != "" {
			userName = strings.TrimSpace(existing.UserName)
		}
		afterRule := MACRateLimitRule{
			InstID:   "-1",
			MAC:      mac,
			DownKbps: downK,
			UpKbps:   upK,
			DownMbps: float64(downK) / 1000.0,
			UpMbps:   float64(upK) / 1000.0,
			UserName: userName,
		}
		if existing != nil && existing.InstID != "" {
			afterRule.InstID = existing.InstID
		}

		var changes []Change
		if existing == nil || existing.DownKbps != downK {
			var before any
			if existing != nil {
				before = existing.DownMbps
			}
			changes = append(changes, Change{Field: "down_mbps", Before: before, After: afterRule.DownMbps})
		}
		if existing == nil || existing.UpKbps != upK {
			var before any
			if existing != nil {
				before = existing.UpMbps
			}
			changes = append(changes, Change{Field: "up_mbps", Before: before, After: afterRule.UpMbps})
		}
		wantQoS := cur.QoSEnabled
		if req.EnableQoS != nil {
			if !cur.qosKnown {
				return ManageResult{}, errors.New("无法读取当前原厂动态 QoS 总开关状态，已中止修改: " + cur.qosErr)
			}
			wantQoS = *req.EnableQoS
			if wantQoS != cur.QoSEnabled {
				changes = append(changes, Change{Field: "qos_enabled", Before: cur.QoSEnabled, After: wantQoS})
			}
		}
		var warnings []string
		if !cur.qosKnown {
			warnings = append(warnings, "未能读取原厂动态 QoS 总开关状态（"+cur.qosErr+"），若限速未生效请在原厂后台核对 QoS 开关")
		} else if !wantQoS {
			warnings = append(warnings, "原厂动态 QoS 总开关当前未开启，若限速未生效可传 enable_qos=true（注意部分双 WAN 模式下原厂限制与 QoS 互斥）")
		}

		res := ManageResult{
			OK:       true,
			Target:   "mac_rate_limit",
			DryRun:   req.DryRun,
			NoChange: len(changes) == 0,
			Changes:  changes,
			Warnings: warnings,
			Before:   existing,
			After:    afterRule,
		}
		if len(changes) == 0 {
			res.Summary = fmt.Sprintf("设备 %s 限速规则已是目标值", mac)
			return res, nil
		}
		if req.DryRun {
			res.Summary = fmt.Sprintf("dry_run: 设备 %s 限速设为下行 %.2f / 上行 %.2f Mbps", mac, afterRule.DownMbps, afterRule.UpMbps)
			return res, nil
		}
		qosToggled := false
		if req.EnableQoS != nil && wantQoS != cur.QoSEnabled {
			if _, err := c.PostVueXML(ctx, "localnet_qosdyn_lua", url.Values{
				"IF_ACTION": {"Apply"},
				"_InstID":   {"IGD"},
				"Enable":    {bool01(wantQoS)},
			}); err != nil {
				return ManageResult{}, err
			}
			qosToggled = true
		}
		if existing == nil || existing.DownKbps != downK || existing.UpKbps != upK {
			form := url.Values{
				"IF_ACTION":           {"Apply"},
				"_InstID":             {afterRule.InstID},
				"MACDev":              {mac},
				"UserName":            {afterRule.UserName},
				"BandwithRateMaxDown": {strconv.FormatInt(downK, 10)},
				"BandwithRateMaxUp":   {strconv.FormatInt(upK, 10)},
			}
			if _, err := c.PostVueXML(ctx, "localnet_qosdyn_bandwithrule_lua", form); err != nil {
				if qosToggled {
					if rollbackQoS(c, cur.QoSEnabled) {
						return ManageResult{}, fmt.Errorf("保存设备限速规则失败（已自动回滚原厂动态 QoS 总开关）: %w", err)
					}
					return ManageResult{
						OK:             false,
						Target:         "mac_rate_limit",
						PartialFailure: true,
						Summary:        "原厂动态 QoS 总开关已修改但限速规则保存失败且自动回滚失败",
					}, fmt.Errorf("原厂动态 QoS 总开关已更新，保存设备限速规则失败且回滚 QoS 总开关失败: %w", err)
				}
				return ManageResult{}, err
			}
		}
		res.Applied = true
		res.Summary = fmt.Sprintf("已设置设备 %s 原厂限速：下行 %.2f / 上行 %.2f Mbps", mac, afterRule.DownMbps, afterRule.UpMbps)
		return res, nil

	case "delete":
		if existing == nil {
			return ManageResult{
				OK:       true,
				Target:   "mac_rate_limit",
				DryRun:   req.DryRun,
				NoChange: true,
				Summary:  fmt.Sprintf("设备 %s 当前没有原厂限速规则", mac),
				Changes:  []Change{},
			}, nil
		}
		changes := []Change{{Field: "rule", Before: existing, After: nil}}
		res := ManageResult{
			OK:      true,
			Target:  "mac_rate_limit",
			DryRun:  req.DryRun,
			Changes: changes,
			Before:  existing,
			After:   nil,
		}
		if req.DryRun {
			res.Summary = fmt.Sprintf("dry_run: 将删除设备 %s 的原厂限速规则", mac)
			return res, nil
		}
		form := url.Values{
			"IF_ACTION": {"Delete"},
			"_InstID":   {existing.InstID},
		}
		if _, err := c.PostVueXML(ctx, "localnet_qosdyn_bandwithrule_lua", form); err != nil {
			return ManageResult{}, err
		}
		res.Applied = true
		res.Summary = fmt.Sprintf("已删除设备 %s 的原厂限速规则", mac)
		return res, nil

	default:
		return ManageResult{}, errors.New("mac_rate_limit 的 action 必须为 set 或 delete")
	}
}

// ---- 7. USB Samba Toggle (vue_samba_lua / OBJ_SAMBACFG_ID, strictly no credential access) ----

func readSamba(ctx context.Context, c *Client) SambaState {
	doc, err := c.GetVueXML(ctx, "vueData", "vue_samba_lua")
	if err != nil {
		return SambaState{Error: err.Error()}
	}
	inst := doc.First("OBJ_SAMBACFG_ID")
	if inst == nil {
		return SambaState{Error: "当前机型未暴露 OBJ_SAMBACFG_ID"}
	}
	// Intentionally ignore PassWord even if masked/present.
	en, hasEn := parseStrictBool01(inst, "EnableSmb")
	autoRun, hasAuto := parseStrictBool01(inst, "AutoRun")
	return SambaState{
		Available:  true,
		Enable:     en,
		AutoRun:    autoRun,
		AuthType:   strings.TrimSpace(inst["AuthType"]),
		UserName:   strings.TrimSpace(inst["UserName"]),
		hasEnable:  hasEn,
		hasAutoRun: hasAuto,
	}
}

func manageSamba(ctx context.Context, c *Client, req ManageRequest) (ManageResult, error) {
	if req.Enable == nil && req.AutoRun == nil {
		return ManageResult{}, errors.New("请提供 enable 或 auto_run 参数（本接口仅开关共享，不修改 Samba 账号密码）")
	}
	cur := readSamba(ctx, c)
	if !cur.Available {
		return ManageResult{}, errors.New("当前路由器不支持原厂 USB Samba 接口: " + cur.Error)
	}
	next := cur
	if req.Enable != nil {
		next.Enable = *req.Enable
	} else if !cur.hasEnable {
		return ManageResult{}, errors.New("原厂 Samba 响应缺少 EnableSmb 字段，为避免误覆盖已拒绝修改")
	}
	if req.AutoRun != nil {
		next.AutoRun = *req.AutoRun
	} else if !cur.hasAutoRun {
		return ManageResult{}, errors.New("原厂 Samba 响应缺少 AutoRun 字段，为避免误覆盖已拒绝修改")
	}
	var changes []Change
	changes = appendBoolChange(changes, "enable", cur.hasEnable, cur.Enable, next.Enable)
	changes = appendBoolChange(changes, "auto_run", cur.hasAutoRun, cur.AutoRun, next.AutoRun)
	res := ManageResult{
		OK:       true,
		Target:   "samba",
		DryRun:   req.DryRun,
		NoChange: len(changes) == 0,
		Changes:  changes,
		Before:   cur,
		After:    next,
	}
	if len(changes) == 0 {
		res.Summary = "USB Samba 共享开关未变化"
		return res, nil
	}
	if req.DryRun {
		res.Summary = fmt.Sprintf("dry_run: USB Samba enable=%v auto_run=%v", next.Enable, next.AutoRun)
		return res, nil
	}
	form := url.Values{
		"IF_ACTION": {"Apply"},
		"_InstID":   {"IGD"},
		"EnableSmb": {bool01(next.Enable)},
		"AutoRun":   {bool01(next.AutoRun)},
	}
	if _, err := c.PostVueXML(ctx, "vue_samba_lua", form); err != nil {
		return ManageResult{}, err
	}
	res.Applied = true
	res.Summary = fmt.Sprintf("已更新 USB Samba 共享（enable=%v auto_run=%v）", next.Enable, next.AutoRun)
	return res, nil
}

func bool01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
