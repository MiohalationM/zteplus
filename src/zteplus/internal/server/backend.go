// Package server implements the LAN console HTTP API, the embedded SPA, and
// the same-origin plugin Web UI reverse proxy.
package server

import (
	"context"
	"errors"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
)

// ErrIPv6RuleNotFound indicates that an IPv6 rule ID does not exist.
var ErrIPv6RuleNotFound = errors.New("未找到该 IPv6 端口放行规则")

// HATokenStatus is the admin-facing Home Assistant token view.  Token is
// populated only once when generating or rotating a token.
type HATokenStatus struct {
	Configured bool   `json:"configured"`
	Masked     string `json:"masked,omitempty"`
	Token      string `json:"token,omitempty"`
}

// MaskToken redacts a bearer token for safe display (4 prefix + ellipsis + 4 suffix).
func MaskToken(tok string) string {
	if tok == "" {
		return ""
	}
	if len(tok) <= 8 {
		return "••••"
	}
	return tok[:4] + "…" + tok[len(tok)-4:]
}

// IPv6RulePatch updates fields of an existing IPv6 suffix allow rule.  Any nil
// field preserves the existing value; Note is accepted as an alias for Name.
type IPv6RulePatch struct {
	Name    *string `json:"name,omitempty"`
	Note    *string `json:"note,omitempty"`
	Suffix  *string `json:"suffix,omitempty"`
	Ports   *[]int  `json:"ports,omitempty"`
	Proto   *string `json:"proto,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}

// DevicePatch is the PATCH body for one device.
type DevicePatch struct {
	Route         *string     `json:"route,omitempty"`
	Alias         *string     `json:"alias,omitempty"`
	Icon          *string     `json:"icon,omitempty"`
	Role          *model.Role `json:"role,omitempty"`
	AdblockBypass *bool       `json:"adblock_bypass,omitempty"`
	Known         *bool       `json:"known,omitempty"`
	UUCoexist     *bool       `json:"uu_coexist,omitempty"`
	SmartHome     *bool       `json:"smart_home,omitempty"`
	Paused        *bool       `json:"internet_paused,omitempty"`
	PauseMinutes  int         `json:"pause_minutes,omitempty"`
}

type DeviceLabels struct {
	MACs      []string `json:"macs"`
	SmartHome *bool    `json:"smart_home,omitempty"`
	Known     *bool    `json:"known,omitempty"`
}

// ChannelMetaPresence records which optional non-secret channel metadata fields
// were explicitly present in a PATCH JSON payload, so an explicit "" clears the
// stored value while omitting the field preserves it.
type ChannelMetaPresence struct {
	HasChatID bool
	HasTopic  bool
	HasGroup  bool
}

// NotificationPatch updates the notification center.  A nil field is unchanged.
type NotificationPatch struct {
	CooldownMinutes *int                            `json:"cooldown_minutes,omitempty"`
	Preferences     map[string]bool                 `json:"preferences,omitempty"`
	Channels        map[string]config.ChannelConfig `json:"channels,omitempty"`
	ChannelMeta     map[string]ChannelMetaPresence  `json:"-"`
}

// NotificationView is the secret-free notification configuration.
type NotificationView struct {
	CooldownMinutes int                      `json:"cooldown_minutes"`
	Preferences     map[string]bool          `json:"preferences"`
	Channels        []stewards.MaskedChannel `json:"channels"`
	History         []stewards.Delivery      `json:"history"`
}

// Backend is everything the HTTP layer needs.  The production implementation
// lives in package app; --dev-mock provides a stateful simulation.
type Backend interface {
	Feed(ctx context.Context, kind string, request FeedRequest) (FeedStatus, error)
	AdFeedMeta() AdFeedMeta
	// Auth
	PasswordHash() string
	SetPasswordHash(hash string) error
	SetInitialPassword(hash string) error
	HAToken() string
	HATokenStatus() HATokenStatus
	RotateHAToken() (HATokenStatus, error)
	DeleteHAToken() error
	SessionSecret() string
	SessionEpoch() int64
	BumpSessionEpoch() (int64, error)

	// Status / telemetry
	Status() model.Status
	Hardware() hwprofile.Profile
	History() []model.TrafficBucket
	Live(n int) []model.TrafficSample
	SubscribeTelemetry() (<-chan model.TrafficSample, func())

	// Devices
	Devices() []model.Device
	UpdateDevice(mac string, patch DevicePatch) (model.Device, error)
	LabelDevices(DeviceLabels) error

	// Adblock
	Adblock() model.AdblockStatus
	SetAdblockEnabled(ctx context.Context, enabled bool) (model.AdblockStatus, error)
	ManualRules() (whitelist, blacklist []string)
	PauseAdblock(minutes int) (time.Time, error)
	ResumeAdblock() error
	AdblockLogs(n int) []dnsguard.LogEntry
	// A multi-domain edit either updates all rules or leaves both lists intact.
	AddWhitelist(domains ...string) error
	RemoveWhitelist(domains ...string) error
	AddBlacklist(domains ...string) error
	RemoveBlacklist(domains ...string) error

	// DNS optimiser
	DNS() DNSStatus
	UpdateDNS(ctx context.Context, patch DNSPatch) error
	ProbeDNS(ctx context.Context, req DNSProbeRequest) (DNSProbeResult, error)
	ClearDNSCache() int

	// Notifications
	Notifications() NotificationView
	UpdateNotifications(p NotificationPatch) error
	TestNotification(ctx context.Context, channel string) error

	// Security / vendors / HA
	Security() stewards.SecurityStatus
	Vendors() stewards.VendorStatus
	HAState() stewards.HAState
	HAAction(ctx context.Context, a stewards.HAAction) error

	// WOL / IPv6 / SideStore
	WOLDevices() []config.WOLDevice
	AddWOL(d config.WOLDevice) (config.WOLDevice, error)
	DeleteWOL(id string) error
	WakeWOL(ctx context.Context, id string) error
	IPv6Rules() []config.IPv6Rule
	AddIPv6Rule(ctx context.Context, r config.IPv6Rule) (config.IPv6Rule, error)
	UpdateIPv6Rule(ctx context.Context, id string, patch IPv6RulePatch) (config.IPv6Rule, error)
	DeleteIPv6Rule(ctx context.Context, id string) error
	SideStore() stewards.SideStoreStatus
	SetSideStore(ctx context.Context, enabled bool) (stewards.SideStoreStatus, error)

	// Recovery
	ExitSafeMode(ctx context.Context) error

	// Self-update / onboarding
	UpdatePending() bool
	UpdateStatus() UpdateStatus
	UpdateSettings(ctx context.Context, patch UpdateSettingsPatch) (UpdateStatus, error)
	CheckUpdate(ctx context.Context, manifestURL string) (UpdateCheck, error)
	PreviewUpdate(ctx context.Context, req UpdatePreviewRequest) (UpdatePreview, error)
	ApplyUpdate(ctx context.Context, confirm string) (UpdateResult, error)
	ConfirmUpdate(ctx context.Context) (UpdateResult, error)
	RollbackUpdate(ctx context.Context, reason string) (UpdateResult, error)
	DeleteUpdateBackup(ctx context.Context) (UpdateResult, error)
	SetOnboarding(action string) (model.OnboardingStatus, error)

	// Clock + network doctor + sanitized diagnostics
	SyncClock(ctx context.Context) (model.ClockStatus, error)
	Doctor(ctx context.Context) (DoctorReport, error)
	ExportDiagnostics(ctx context.Context, includeDoctor bool) (DiagnosticsBundle, error)

	// AI debugging & MCP observability
	AIAuthConfig() AIAuthConfig
	AIStatus() AIStatus
	UpdateAI(patch AIPatch) (AIStatus, error)
	RotateAIToken() (AIStatus, error)
	DeleteAIToken() (AIStatus, error)
	RecordAICall(ev AIAuditEvent)
	NetCapture(ctx context.Context, opts netcap.CaptureOpts) (netcap.CaptureReport, error)
	NetProbe(ctx context.Context, opts netcap.ProbeOpts) (netcap.ProbeReport, error)
	ReadLogs(ctx context.Context, opts netcap.LogTailOpts) (netcap.LogTailReport, error)
	IptablesStats(ctx context.Context, opts netcap.IPTablesOpts) (netcap.IPTablesReport, error)
	ConntrackStats(opts netcap.ConntrackOpts) (netcap.ConntrackReport, error)
	FilterDNSLogs(f dnsguard.LogFilter) []dnsguard.LogEntry

	// Stock system telemetry (Level 1 read-only) & controlled tuning (Level 3)
	StockTuningStatus() stocktune.Status
	InspectStockNetwork(ctx context.Context) (stocktune.NetworkSummary, error)
	InspectStockWiFi(ctx context.Context) (stocktune.WiFiStatusReport, error)
	InspectStockHardwarePerf(ctx context.Context) (stocktune.HardwarePerfReport, error)
	InspectStockCSP(ctx context.Context, table string) (stocktune.CSPInspectReport, error)
	StockRuntimeTune(ctx context.Context, req stocktune.RuntimeTuneRequest) (stocktune.ActionResult, error)
	StockWiFiTune(ctx context.Context, req stocktune.WiFiTuneRequest) (stocktune.ActionResult, error)
	StockDHCPLeases(ctx context.Context, req stocktune.DHCPLeaseRequest) (stocktune.ActionResult, error)
	StockPortForward(ctx context.Context, req stocktune.PortForwardRequest) (stocktune.ActionResult, error)
	StockSystemPrefs(ctx context.Context, req stocktune.SystemPrefsRequest) (stocktune.ActionResult, error)
	StockTuningConfirm(ctx context.Context, txID string) (stocktune.ActionResult, error)
	StockTuningCancel(ctx context.Context, txID string) (stocktune.ActionResult, error)
	StockTuningRollbackAll(ctx context.Context) (stocktune.ActionResult, error)
}
