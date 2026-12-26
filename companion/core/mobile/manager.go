// Package mobile is the gomobile-bindable facade over the companion core.
//
// gomobile only accepts a narrow set of types (basic scalars, strings, []byte
// and exported structs of those), so every method here is JSON-in / JSON-out and
// progress is delivered through a single-method listener interface.
//
// The package deliberately imports nothing platform specific: the same code is
// compiled into an Android .aar and an iOS .xcframework.
package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"zteplus-companion/core/webadapter"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// ProgressListener receives progress events as JSON.
//
// gomobile maps this to a Java/Kotlin interface (Android) and an ObjC protocol
// (iOS). Implementations must be cheap: OnEvent is called from the worker
// goroutine.
type ProgressListener interface {
	OnEvent(eventJSON string)
}

// Manager owns the device configuration and runs workflows.
//
// A Manager is safe for concurrent use, but only one workflow should run at a
// time against one router; the caller is expected to serialise them.
type Manager struct {
	mu     sync.Mutex
	cfg    Config
	deps   workflow.Deps
	cancel context.CancelFunc
}

// Config is the JSON payload accepted by NewManager.
type Config struct {
	// Host is the router address.
	Host string `json:"host"`
	// WebPassword is the stock admin password. Never logged or returned.
	WebPassword string `json:"web_password"`
	// WorkDir is where backups and keys are written.
	WorkDir string `json:"work_dir"`
	// SSHKeyPath is an existing private key.
	SSHKeyPath string `json:"ssh_key_path"`
	// SSHBindAddr is an optional local source address.
	SSHBindAddr string `json:"ssh_bind_addr"`
	// SSHUser pins a username (empty = auto).
	SSHUser string `json:"ssh_user"`
	// SSHHostKey pins the host key fingerprint.
	SSHHostKey string `json:"ssh_host_key"`
	// ProfileID selects a device profile.
	ProfileID string `json:"profile_id"`
	// DropbearPath is a local dropbear tree.
	DropbearPath string `json:"dropbear_path"`
	// ManifestURL is a GitHub Releases manifest.json.
	ManifestURL string `json:"manifest_url"`
	// MirrorMode controls GitHub Releases download acceleration ("auto" | "mirror" | "direct").
	MirrorMode string `json:"mirror_mode"`
	// MirrorPrefix is an optional custom HTTPS GitHub Releases mirror prefix.
	MirrorPrefix string `json:"mirror_prefix"`
}

// NewManager builds a Manager from a JSON Config.
//
// An empty configJSON is accepted and yields the defaults. The returned string
// is always a JSON envelope: {"ok":true} or {"ok":false,"error":"..."}.
func NewManager(configJSON string) (*Manager, error) {
	cfg := Config{}
	if configJSON != "" {
		if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
			return nil, fmt.Errorf("mobile: 配置不是合法 JSON: %w", err)
		}
	}
	m := &Manager{cfg: cfg}
	m.deps = webadapter.DefaultDeps()
	return m, nil
}

// Configure replaces the configuration from JSON.
func (m *Manager) Configure(configJSON string) (string, error) {
	cfg := Config{}
	if configJSON != "" {
		if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
			return "", fmt.Errorf("mobile: 配置不是合法 JSON: %w", err)
		}
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return okEnvelope()
}

// setDeps installs the platform transports.
//
// It is deliberately unexported: workflow.Deps holds func values, which
// gomobile bind cannot express. In-package callers (the tests) inject fake
// transports here; a gomobile client always gets the production defaults.
func (m *Manager) setDeps(deps workflow.Deps) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deps = deps
}

// Cancel aborts the running workflow, if any.
func (m *Manager) Cancel() {
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *Manager) request() workflow.Request {
	return workflow.Request{
		Host:        m.cfg.Host,
		WebPassword: m.cfg.WebPassword,
		WorkDir:     m.cfg.WorkDir,
		SSHKeyPath:  m.cfg.SSHKeyPath,
		SSHBindAddr: m.cfg.SSHBindAddr,
		SSHUser:     m.cfg.SSHUser,
		SSHHostKey:  m.cfg.SSHHostKey,
		ProfileID:   m.cfg.ProfileID,
	}
}

// emitter bridges a ProgressListener to a workflow.ProgressFunc.
func emitter(listener ProgressListener) workflow.ProgressFunc {
	if listener == nil {
		return nil
	}
	return func(e workflow.Event) {
		data, err := json.Marshal(e)
		if err != nil {
			return
		}
		listener.OnEvent(string(data))
	}
}

// begin installs a cancellable context for one workflow run.
func (m *Manager) begin(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()
	return ctx, func() {
		m.mu.Lock()
		m.cancel = nil
		m.mu.Unlock()
		cancel()
	}
}

// envelope is the standard JSON result wrapper.
type envelope struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

func okEnvelope() (string, error) {
	data, err := json.Marshal(envelope{OK: true})
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func wrapError(err error) (string, error) {
	if err == nil {
		return okEnvelope()
	}
	data, marshalErr := json.Marshal(envelope{OK: false, Error: err.Error()})
	if marshalErr != nil {
		return "", marshalErr
	}
	return string(data), err
}

func wrapValue(v any) (string, error) {
	data, err := json.Marshal(envelope{OK: true, Data: mustJSON(v)})
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func mustJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return data
}

// InspectJSON runs the read-only inspection workflow.
func (m *Manager) InspectJSON(listener ProgressListener) (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.Inspect(ctx, req, deps, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// BackupStockJSON takes the mandatory cold backup.
func (m *Manager) BackupStockJSON(listener ProgressListener) (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.BackupStock(ctx, req, deps, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// SetTelnetJSON enables or disables LAN Telnet.
func (m *Manager) SetTelnetJSON(enable bool, listener ProgressListener) (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.SetTelnet(ctx, req, deps, enable, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// SetupSSHJSON runs the one-click SSH persistence flow.
func (m *Manager) SetupSSHJSON(optionsJSON string, listener ProgressListener) (string, error) {
	opts := workflow.SetupSSHOptions{LockUpgrade: true}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return wrapError(fmt.Errorf("mobile: SSH 选项不是合法 JSON: %w", err))
		}
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	dropbearPath := m.cfg.DropbearPath
	m.mu.Unlock()
	if dropbearPath != "" && opts.DropbearPath == "" {
		opts.DropbearPath = dropbearPath
	}
	res, err := workflow.SetupSSH(ctx, req, deps, opts, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// InstallZTEPlusJSON installs the optional plugin.
func (m *Manager) InstallZTEPlusJSON(optionsJSON string, listener ProgressListener) (string, error) {
	opts := workflow.InstallOptions{}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return wrapError(fmt.Errorf("mobile: 安装选项不是合法 JSON: %w", err))
		}
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	cfg := m.cfg
	m.mu.Unlock()
	if cfg.ManifestURL != "" && strings.TrimSpace(opts.ManifestURL) == "" {
		opts.ManifestURL = cfg.ManifestURL
	}
	if strings.TrimSpace(opts.ZteplusXZPath) == "" && strings.TrimSpace(opts.ManifestURL) == "" {
		opts.ManifestURL = workflow.DefaultManifestURL
	}
	if cfg.MirrorMode != "" && strings.TrimSpace(opts.MirrorMode) == "" {
		opts.MirrorMode = cfg.MirrorMode
	}
	if cfg.MirrorPrefix != "" && strings.TrimSpace(opts.MirrorPrefix) == "" {
		opts.MirrorPrefix = cfg.MirrorPrefix
	}
	res, err := workflow.InstallZTEPlus(ctx, req, deps, opts, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// PlanRestoreJSON builds a zero-side-effect restore execution plan matching
// the active device profile tier (full, lite_beta, or tier1_config).
func (m *Manager) PlanRestoreJSON(tier string, restoreConfigBin bool, configBinPath string, allowTelnetFallback bool, rebootAfter bool) (string, error) {
	rt := workflow.RestoreTier(strings.TrimSpace(tier))
	if rt == "" {
		rt = workflow.RestoreStandard
	}
	if rt != workflow.RestoreStandard && rt != workflow.RestoreFull {
		return wrapError(fmt.Errorf("mobile: 未知的恢复档位 %q（standard | full）", tier))
	}
	m.mu.Lock()
	req := m.request()
	m.mu.Unlock()

	pid := strings.TrimSpace(req.ProfileID)
	cfgPath := strings.TrimSpace(configBinPath)
	var profile ztecfg.DeviceProfile
	if pid == "" || strings.EqualFold(pid, "auto") {
		profile = ztecfg.DefaultProfiles()[0]
		if cfgPath != "" {
			if blob, err := os.ReadFile(cfgPath); err == nil && len(blob) > 72 && len(blob) <= 2*1024*1024 {
				if c, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
					if matched, ok, _ := workflow.ResolveContainerProfile("", c); ok {
						profile = matched
					}
				}
			}
		}
	} else {
		p, ok := ztecfg.ProfileByID(pid)
		if !ok {
			return wrapError(fmt.Errorf("mobile: 未知的机型档案 %q", pid))
		}
		profile = p
	}

	ins := &workflow.InspectResult{
		Host:        req.HostOrDefault(),
		ProfileID:   profile.ID,
		SupportTier: profile.SupportTier(),
		Model:       profile.DisplayName,
	}
	opts := workflow.RestoreOptions{
		Tier:                rt,
		RestoreConfigBin:    restoreConfigBin,
		ConfigBinPath:       cfgPath,
		AllowTelnetFallback: allowTelnetFallback,
		RebootAfter:         rebootAfter,
	}
	plan := workflow.PlanRestore(ins, opts, strings.TrimSpace(req.WebPassword) != "")
	return wrapValue(plan)
}

// CheckUpdatesJSON checks release updates for ZTEPlus-Tool and the router
// product ("zteplus" or "zteplus-lite") using the configured mirror settings.
func (m *Manager) CheckUpdatesJSON(routerVersion string, routerProduct string) (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	cfg, deps := m.cfg, m.deps
	m.mu.Unlock()
	product := strings.TrimSpace(routerProduct)
	if product == "" {
		product = "zteplus"
	}
	res, err := workflow.CheckUpdates(ctx, deps, workflow.UpdateCheckOptions{
		ManifestURL:          cfg.ManifestURL,
		MirrorMode:           cfg.MirrorMode,
		MirrorPrefix:         cfg.MirrorPrefix,
		CurrentToolVersion:   Version,
		CurrentRouterVersion: strings.TrimSpace(routerVersion),
		RouterProduct:        product,
	})
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// ListAuthorizedKeysJSON lists SSH public keys authorized on the router.
func (m *Manager) ListAuthorizedKeysJSON() (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.ListAuthorizedKeys(ctx, req, deps)
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// RemoveAuthorizedKeyJSON removes the SSH public key matching fingerprint
// from the router while preserving workflow last-key and active-key guards.
func (m *Manager) RemoveAuthorizedKeyJSON(fingerprint string) (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.RemoveAuthorizedKey(ctx, req, deps, fingerprint)
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// RestoreStockJSON runs the two-tier recovery.
func (m *Manager) RestoreStockJSON(optionsJSON string, listener ProgressListener) (string, error) {
	opts := workflow.RestoreOptions{Tier: workflow.RestoreStandard}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return wrapError(fmt.Errorf("mobile: 恢复选项不是合法 JSON: %w", err))
		}
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.RestoreStock(ctx, req, deps, opts, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// ResetPanelPasswordJSON resets or clears the ZTEPlus web console password.
func (m *Manager) ResetPanelPasswordJSON(optionsJSON string, listener ProgressListener) (string, error) {
	opts := workflow.ResetPanelPasswordOptions{}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return wrapError(fmt.Errorf("mobile: 密码重置选项不是合法 JSON: %w", err))
		}
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.ResetPanelPassword(ctx, req, deps, opts, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// LockUpgradeSwitchesJSON disables the four vendor silent-upgrade switches over SSH.
func (m *Manager) LockUpgradeSwitchesJSON(listener ProgressListener) (string, error) {
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.LockUpgradeSwitches(ctx, req, deps, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// AuthorizeStockTuningJSON verifies a matching factory cold backup and SSH
// channel, then writes the stock-tuning unlock attestation onto the router.
func (m *Manager) AuthorizeStockTuningJSON(optionsJSON string, listener ProgressListener) (string, error) {
	opts := workflow.AuthorizeStockTuningOptions{
		ToolVersion:      "ZTEPlus-Tool " + Version,
		AllowFreshBackup: true,
	}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return wrapError(fmt.Errorf("mobile: 原厂调优授权选项不是合法 JSON: %w", err))
		}
	}
	// This API always runs with mobile backup retention rules.
	if opts.Platform != "ios" && opts.Platform != "android" {
		opts.Platform = "android"
		if runtime.GOOS == "ios" {
			opts.Platform = "ios"
		}
	}
	if opts.ToolVersion == "" {
		opts.ToolVersion = "ZTEPlus-Tool " + Version
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.AuthorizeStockTuning(ctx, req, deps, opts, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// RollbackStockTuningJSON runs SSH rescue rollback for Level-3 stock tuning
// settings back to their pre-tuning baseline.
func (m *Manager) RollbackStockTuningJSON(optionsJSON string, listener ProgressListener) (string, error) {
	opts := workflow.RollbackStockTuningOptions{}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
			return wrapError(fmt.Errorf("mobile: 原厂调优回滚选项不是合法 JSON: %w", err))
		}
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.RollbackStockTuning(ctx, req, deps, opts, emitter(listener))
	if err != nil {
		return wrapError(err)
	}
	return wrapValue(res)
}

// ProfilesJSON lists the supported device profiles.
func (m *Manager) ProfilesJSON() (string, error) {
	type profileView struct {
		workflow.ProfileOption
		Model            string `json:"model,omitempty"`
		NoPluginPlatform bool   `json:"no_plugin_platform,omitempty"`
		LitePlatform     bool   `json:"lite_platform,omitempty"`
	}
	opts := workflow.ProfileOptions()
	out := make([]profileView, 0, len(opts))
	for _, opt := range opts {
		view := profileView{ProfileOption: opt}
		if p, ok := ztecfg.ProfileByID(opt.ID); ok {
			view.Model = p.Model
			view.NoPluginPlatform = p.NoPluginPlatform
			view.LitePlatform = p.LitePlatform
		}
		out = append(out, view)
	}
	return wrapValue(out)
}

// VersionJSON reports the core version string.
func (m *Manager) VersionJSON() (string, error) {
	return wrapValue(map[string]string{"version": Version, "module": "zteplus-companion"})
}

// Version is the companion core version (overridable via -ldflags "-X zteplus-companion/core/mobile.Version=...").
var Version = "2.0.1"
