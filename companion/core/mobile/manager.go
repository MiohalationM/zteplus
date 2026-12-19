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
	"sync"

	"zteplus-companion/core/webadapter"
	"zteplus-companion/core/workflow"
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
	if m.cfg.DropbearPath != "" && opts.DropbearPath == "" {
		opts.DropbearPath = m.cfg.DropbearPath
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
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
	if m.cfg.ManifestURL != "" && opts.ManifestURL == "" {
		opts.ManifestURL = m.cfg.ManifestURL
	}
	ctx, done := m.begin(context.Background())
	defer done()
	m.mu.Lock()
	req, deps := m.request(), m.deps
	m.mu.Unlock()
	res, err := workflow.InstallZTEPlus(ctx, req, deps, opts, emitter(listener))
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
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
		Model       string `json:"model"`
		BoardType   string `json:"board_type,omitempty"`
		FirmwareMin string `json:"firmware_min"`
	}
	profiles := workflow.Profiles()
	out := make([]profileView, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, profileView{
			ID:          p.ID,
			DisplayName: p.DisplayName,
			Model:       p.Model,
			BoardType:   p.BoardType,
			FirmwareMin: p.FirmwareMin,
		})
	}
	return wrapValue(out)
}

// VersionJSON reports the core version string.
func (m *Manager) VersionJSON() (string, error) {
	return wrapValue(map[string]string{"version": Version, "module": "zteplus-companion"})
}

// Version is the companion core version (overridable via -ldflags "-X zteplus-companion/core/mobile.Version=...").
var Version = "1.1.0"
