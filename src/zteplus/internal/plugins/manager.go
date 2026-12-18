package plugins

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/util"
)

// Gate names, used in error messages and the API.
const (
	GateArch      = "arch"
	GateSpace     = "space"
	GateMemory    = "memory"
	GateConflict  = "conflict"
	GateIntegrity = "integrity"
)

// GateError identifies which gate rejected an install.
type GateError struct {
	Gate   string
	Detail string
}

func (e *GateError) Error() string { return fmt.Sprintf("plugins: gate %s: %s", e.Gate, e.Detail) }

// Installed is one installed plugin record (plugins.json).
type Installed struct {
	PreviousVersion  string          `json:"previous_version,omitempty"`
	PreviousSHA      string          `json:"previous_sha,omitempty"`
	FlashBytes       int64           `json:"flash_bytes,omitempty"`
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Version          string          `json:"version"`
	Description      string          `json:"description,omitempty"`
	Author           string          `json:"author,omitempty"`
	License          string          `json:"license,omitempty"`
	Enabled          bool            `json:"enabled"`
	Running          bool            `json:"running"`
	Autostart        bool            `json:"autostart"`
	MemoryMB         int             `json:"memory_mb"`
	Ports            []PortSpec      `json:"ports,omitempty"`
	Entry            string          `json:"entry"`
	Args             []string        `json:"args,omitempty"`
	BinarySHA256     string          `json:"binary_sha256"`
	PackageSHA256    string          `json:"package_sha256"`
	Signed           bool            `json:"signed"`
	InstalledAt      time.Time       `json:"installed_at"`
	Files            []string        `json:"files"`
	UI               json.RawMessage `json:"ui_schema,omitempty"`
	Config           map[string]any  `json:"config,omitempty"`
	PID              int             `json:"pid,omitempty"`
	RSSBytes         uint64          `json:"rss_bytes,omitempty"`
	LastError        string          `json:"last_error,omitempty"`
	LastStart        time.Time       `json:"last_start,omitempty"`
	MemoryLimited    bool            `json:"memory_limited"`
	MemoryLimitError string          `json:"memory_limit_error,omitempty"`
}

type registry struct {
	SchemaVersion int         `json:"schema_version"`
	Plugins       []Installed `json:"plugins"`
}

// Manager owns the plugin directory.
type Manager struct {
	mu sync.Mutex // registry + running map

	lifeMu          sync.Mutex // serialises start/stop/enable/uninstall
	cfg             config.PluginConfig
	runtime         string
	decomp          Decompressor
	now             func() time.Time
	trusted         []string // base64 Ed25519 public keys
	require         bool
	registry        map[string]*Installed
	running         map[string]*procHandle
	order           []string
	cgroup          *core.Cgroup
	strictMemoryCap bool
	hostRAMMB       int
	hostCaps        map[string]bool
	hostCapsKnown   bool
}

type procHandle struct {
	cmd   *exec.Cmd
	done  chan struct{}
	pid   int
	start time.Time
}

// Options wires a Manager.
type Options struct {
	Config           config.PluginConfig
	RuntimeDir       string // tmpfs staging + bounded logs (never /Plugin)
	Decompressor     Decompressor
	Now              func() time.Time
	TrustedKeys      []string
	RequireSignature bool
	Cgroup           *core.Cgroup // optional override; defaults to /sys/fs/cgroup/memory/zteplus-plugins
	StrictMemoryCap  bool         // fail Start when cgroup memory limit cannot be applied
	HostRAMMB        int          // optional physical/detected RAM MiB for min_ram_mb gate
	HostCapabilities []string     // optional detected hardware capabilities for requires_capabilities gate (nil = skip gate)
}

// NewManager loads plugins.json and validates every record.
func NewManager(o Options) (*Manager, error) {
	if o.Decompressor == nil {
		o.Decompressor = BusyboxPayloadDecompressor{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	cg := o.Cgroup
	if cg == nil {
		cg = core.NewCgroup("/sys/fs/cgroup/memory/zteplus-plugins")
	}
	m := &Manager{
		cfg: o.Config, runtime: o.RuntimeDir, decomp: o.Decompressor, now: o.Now,
		trusted: o.TrustedKeys, require: o.RequireSignature,
		registry: map[string]*Installed{}, running: map[string]*procHandle{},
		cgroup:          cg,
		strictMemoryCap: o.StrictMemoryCap,
		hostRAMMB:       o.HostRAMMB,
	}
	if o.HostCapabilities != nil {
		m.hostCapsKnown = true
		m.hostCaps = make(map[string]bool, len(o.HostCapabilities))
		for _, c := range o.HostCapabilities {
			if tok := strings.ToLower(strings.TrimSpace(c)); tok != "" {
				m.hostCaps[tok] = true
			}
		}
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	if err := m.recoverPackage(); err != nil {
		return nil, err
	}
	return m, nil
}

// runtimeDir returns the tmpfs area used for staging.  Tests keep it empty so
// the OS temp directory is used instead of a real /var/run mount.
func (m *Manager) runtimeDir() string {
	if m.runtime != "" {
		return m.runtime
	}
	return os.TempDir()
}

func (m *Manager) registryPath() string       { return filepath.Join(m.cfg.Dir, "plugins.json") }
func (m *Manager) pluginDir(id string) string { return filepath.Join(m.cfg.Dir, id) }
func (m *Manager) configPath(id string) string {
	return filepath.Join(m.cfg.ConfigDir, id+".json")
}

func (m *Manager) load() error {
	b, err := os.ReadFile(m.registryPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var r registry
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("plugins: plugins.json: %w", err)
	}
	for i := range r.Plugins {
		p := r.Plugins[i]
		if !idRE.MatchString(p.ID) {
			continue
		}
		// PID/LastStart/LastError/MemoryLimited are runtime-only; never trust
		// stale values from a previous boot.
		p.PID = 0
		p.RSSBytes = 0
		p.MemoryLimited = false
		p.MemoryLimitError = ""
		m.registry[p.ID] = &p
		m.order = append(m.order, p.ID)
	}
	return nil
}

func (m *Manager) persist() error {
	var r registry
	r.SchemaVersion = 1
	for _, id := range m.order {
		if p, ok := m.registry[id]; ok {
			r.Plugins = append(r.Plugins, *p)
		}
	}
	data, err := util.EncodeJSON(r)
	if err != nil {
		return err
	}
	return util.AtomicWriteFile(m.registryPath(), data, 0o600)
}

// List returns installed plugins in install order.  Every record goes through
// sanitizeInstalled so a broken schema can never leak a stored credential.
func (m *Manager) List() []Installed {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Installed, 0, len(m.order))
	for _, id := range m.order {
		if p, ok := m.registry[id]; ok {
			cp := *p
			cp.Running = m.running[id] != nil
			if h := m.running[id]; h != nil {
				cp.PID = h.pid
			}
			out = append(out, sanitizeInstalled(cp))
		}
	}
	return out
}

// Get returns one plugin (sanitized).
func (m *Manager) Get(id string) (Installed, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.registry[id]
	if !ok {
		return Installed{}, false
	}
	cp := *p
	cp.Running = m.running[id] != nil
	if h := m.running[id]; h != nil {
		cp.PID = h.pid
	}
	return sanitizeInstalled(cp), true
}

// sanitizeInstalled is the single fail-closed masking helper.  When the schema
// is missing or unparsable but values are stored, every value is blanked: a
// broken ui-schema.json must never turn into a plaintext secret leak.
func sanitizeInstalled(rec Installed) Installed {
	if len(rec.Config) == 0 {
		return rec
	}
	if len(rec.UI) == 0 {
		rec.Config = blankConfig(rec.Config)
		return rec
	}
	schema, err := ParseUISchema(rec.UI)
	if err != nil {
		rec.Config = blankConfig(rec.Config)
		return rec
	}
	rec.Config = schema.MaskSecrets(rec.Config)
	return rec
}

func blankConfig(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k := range in {
		out[k] = ""
	}
	return out
}

// Install runs all five gates, then unpacks the payload atomically.  Installs
// are serialised, staged and decompressed in tmpfs, and /Plugin is not touched
// until every gate has passed.
func (m *Manager) Install(ctx context.Context, cpkPath string) (Installed, error) {
	return m.Package(ctx, cpkPath, PackageRequest{})
}

// Package verifies the archive on both requests. The preview never writes flash.
func (m *Manager) Package(ctx context.Context, cpkPath string, req PackageRequest) (Installed, error) {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()

	stage := filepath.Join(m.runtimeDir(), "tmp")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		stage = ""
	}
	var work string
	var err error
	if stage != "" {
		work, err = os.MkdirTemp(stage, "zteplus-cpk-*")
	}
	if stage == "" || err != nil {
		if work, err = os.MkdirTemp("", "zteplus-cpk-*"); err != nil {
			return Installed{}, err
		}
	}
	defer os.RemoveAll(work)

	arch, err := ParseArchive(cpkPath, work)
	if err != nil {
		return Installed{}, err
	}
	defer arch.Close()

	m.mu.Lock()
	old := m.registry[arch.Manifest.ID]
	running := m.running[arch.Manifest.ID] != nil
	m.mu.Unlock()
	if err := req.Check(arch, old); err != nil {
		return Installed{}, err
	}
	if err := m.gateIntegrity(arch); err != nil {
		return Installed{}, err
	}
	if err := m.gateArch(ctx, arch); err != nil {
		return Installed{}, err
	}

	// Decompress into tmpfs (never /Plugin).  The limit writer caps a
	// decompression bomb before it can fill JFFS2 or tmpfs.
	binPath := filepath.Join(work, "bin")
	out, err := os.OpenFile(binPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return Installed{}, err
	}
	lw := &limitWriter{w: out, remaining: maxBinarySize}
	derr := m.decomp.Decompress(ctx, arch.PayloadPath, lw)
	cerr := out.Close()
	if derr != nil {
		return Installed{}, &GateError{Gate: GateIntegrity, Detail: "payload decompression: " + derr.Error()}
	}
	if cerr != nil {
		return Installed{}, cerr
	}
	if lw.exceeded {
		return Installed{}, &GateError{Gate: GateIntegrity, Detail: fmt.Sprintf("decompressed payload exceeds %d bytes", maxBinarySize)}
	}
	binSize, err := fileSize(binPath)
	if err != nil {
		return Installed{}, err
	}
	// Integrity + ELF are checked on the decompressed binary.
	sum, err := util.SHA256File(binPath)
	if err != nil {
		return Installed{}, err
	}
	if !strings.EqualFold(sum, arch.Manifest.BinarySHA256) {
		return Installed{}, &GateError{Gate: GateIntegrity, Detail: "binary sha256 mismatch: got " + sum}
	}
	binFile, err := os.Open(binPath)
	if err != nil {
		return Installed{}, err
	}
	info, err := InspectELF(binFile, binSize)
	_ = binFile.Close()
	if err != nil {
		return Installed{}, &GateError{Gate: GateArch, Detail: err.Error()}
	}
	if err := StaticAArch64(info); err != nil {
		return Installed{}, &GateError{Gate: GateArch, Detail: err.Error()}
	}
	m.mu.Lock()
	var gateErr error
	if old == nil || old.Enabled {
		gateErr = m.gateMemoryLocked(arch.Manifest.MemoryMB, arch.Manifest.ID)
	}
	if gateErr == nil {
		gateErr = m.gateConflictLocked(arch.Manifest)
	}
	m.mu.Unlock()
	if gateErr != nil {
		return Installed{}, gateErr
	}
	// Exact flash cost before touching /Plugin: binary + manifest + schema +
	// 64 KiB for registry/rename overhead.  arch.Size is the compressed size
	// and must never be added on top of the decompressed binary.
	need := binSize + int64(len(arch.ManifestRaw)) + int64(len(arch.UISchema)) + 64*1024
	cfgValues, err := m.packageValues(arch, old)
	if err != nil {
		return Installed{}, err
	}
	cfgData, err := util.EncodeJSON(cfgValues)
	if err != nil {
		return Installed{}, err
	}
	need += int64(2 * len(cfgData))
	if err := m.gateSpace(need); err != nil {
		return Installed{}, err
	}
	rec := Installed{
		ID: arch.Manifest.ID, Name: arch.Manifest.Name, Version: arch.Manifest.Version,
		Description: arch.Manifest.Description, Author: arch.Manifest.Author,
		License: arch.Manifest.License, Enabled: true, Autostart: arch.Manifest.Autostart,
		MemoryMB: arch.Manifest.MemoryMB, Ports: arch.Manifest.Ports,
		Entry: arch.Manifest.Entry, Args: arch.Manifest.Args,
		BinarySHA256: arch.Manifest.BinarySHA256, PackageSHA256: arch.SHA256,
		Signed: len(arch.Signature) > 0, InstalledAt: m.now(),
		Files: []string{"bin", FileUISchema, FileManifest}, UI: json.RawMessage(arch.UISchema),
		Config: cfgValues,
	}
	if old != nil {
		rec.Enabled = old.Enabled
		rec.Autostart = old.Autostart
	}
	if req.Preview {
		rec.Config = nil
		rec.UI = nil
		rec.Args = nil
		rec.Running = running
		rec.FlashBytes = need
		if old != nil {
			rec.PreviousVersion = old.Version
			rec.PreviousSHA = old.PackageSHA256
		}
		return rec, nil
	}
	if err := ctx.Err(); err != nil {
		return Installed{}, err
	}
	return m.commitPackage(ctx, arch, binPath, cfgData, &rec, old, running)
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// gateIntegrity covers signature, package hash and decompression limits.
func (m *Manager) gateIntegrity(a *Archive) error {
	payload, err := os.ReadFile(a.PayloadPath)
	if err != nil {
		return err
	}
	if len(a.Signature) > 0 {
		if err := m.verifySignature(a, payload); err != nil {
			return &GateError{Gate: GateIntegrity, Detail: err.Error()}
		}
	} else if m.require {
		return &GateError{Gate: GateIntegrity, Detail: "signature required in release mode but signature.sig is missing"}
	}
	return nil
}

func (m *Manager) verifySignature(a *Archive, payload []byte) error {
	if len(m.trusted) == 0 {
		return errors.New("signature present but no trusted Ed25519 key is configured")
	}
	msg := CanonicalSigningPayload(a.ManifestRaw, a.UISchema, payload)
	for _, keyB64 := range m.trusted {
		key, err := decodeEd25519Key(keyB64)
		if err != nil {
			continue
		}
		if len(a.Signature) == ed25519.SignatureSize && ed25519.Verify(key, msg, a.Signature) {
			return nil
		}
	}
	return errors.New("signature verification failed")
}

// gateArch enforces firmware_min, optional hardware RAM / capability gates, and
// a static aarch64 payload.  The payload is decompressed here only for ELF
// inspection when the xz is small enough to stream; Install repeats it with the
// hash check.
func (m *Manager) gateArch(ctx context.Context, a *Archive) error {
	if cmp := CompareFirmware(m.cfg.CurrentFirmware, a.Manifest.FirmwareMin); cmp < 0 {
		return &GateError{Gate: GateArch, Detail: fmt.Sprintf("firmware %s is older than required %s", m.cfg.CurrentFirmware, a.Manifest.FirmwareMin)}
	}
	if a.Manifest.MinRAMMB > 0 && m.hostRAMMB > 0 && m.hostRAMMB < a.Manifest.MinRAMMB {
		return &GateError{Gate: GateMemory, Detail: fmt.Sprintf("plugin requires at least %d MiB RAM, device has %d MiB", a.Manifest.MinRAMMB, m.hostRAMMB)}
	}
	if len(a.Manifest.RequiresCapabilities) > 0 && m.hostCapsKnown {
		for _, req := range a.Manifest.RequiresCapabilities {
			tok := strings.ToLower(strings.TrimSpace(req))
			if tok != "" && !m.hostCaps[tok] {
				return &GateError{Gate: GateArch, Detail: fmt.Sprintf("device lacks required capability %q", tok)}
			}
		}
	}
	return nil
}

// gateSpace requires the JFFS2 free space AFTER install to stay >= the floor.
func (m *Manager) gateSpace(need int64) error {
	free, err := util.FreeSpace(m.cfg.Dir)
	if err != nil {
		return &GateError{Gate: GateSpace, Detail: "cannot read free space: " + err.Error()}
	}
	if free-need < m.cfg.InstallFloor() {
		return &GateError{Gate: GateSpace, Detail: fmt.Sprintf("free %d B - install %d B would leave %d B, floor %d B",
			free, need, free-need, m.cfg.InstallFloor())}
	}
	return nil
}

func (m *Manager) gateMemoryLocked(extraMB int, replace string) error {
	cap := m.cfg.MemoryCapMB
	if cap <= 0 {
		cap = 128
	}
	used := 0
	for _, id := range m.order {
		if p, ok := m.registry[id]; ok && p.Enabled && id != replace {
			used += p.MemoryMB
		}
	}
	if used+extraMB > cap {
		return &GateError{Gate: GateMemory, Detail: fmt.Sprintf("enabled plugins would need %d MiB, cap %d MiB", used+extraMB, cap)}
	}
	return nil
}

var reservedPorts = map[string]string{
	"tcp/9099":  "zteplus console",
	"tcp/9090":  "proxy core API",
	"tcp/7890":  "proxy mixed port",
	"tcp/7892":  "proxy REDIRECT port",
	"tcp/1053":  "fake-IP DNS",
	"tcp/1054":  "real-IP adblock DNS",
	"udp/1053":  "fake-IP DNS",
	"udp/1054":  "real-IP adblock DNS",
	"tcp/1055":  "filtered Fake-IP DNS",
	"udp/1055":  "filtered Fake-IP DNS",
	"udp/53":    "stock dnsmasq",
	"tcp/53":    "stock dnsmasq",
	"tcp/14554": "uuplugin",
	"tcp/16363": "uuplugin",
	"udp/14554": "uuplugin",
	"udp/16363": "uuplugin",
	"tcp/8085":  "stock custom_webd",
	"tcp/8086":  "stock custom_webd",
}

func (m *Manager) gateConflictLocked(mf Manifest) error {
	for _, p := range mf.Ports {
		key := fmt.Sprintf("%s/%d", p.Proto, p.Port)
		if owner, ok := reservedPorts[key]; ok {
			return &GateError{Gate: GateConflict, Detail: fmt.Sprintf("%s is reserved by %s", key, owner)}
		}
		for _, id := range m.order {
			if other, ok := m.registry[id]; ok && id != mf.ID {
				for _, op := range other.Ports {
					if op.Port == p.Port && op.Proto == p.Proto {
						return &GateError{Gate: GateConflict, Detail: fmt.Sprintf("%s already used by plugin %s", key, other.ID)}
					}
				}
			}
		}
	}
	for _, c := range mf.Conflicts {
		if _, ok := m.registry[c]; ok {
			return &GateError{Gate: GateConflict, Detail: "conflicts with installed plugin " + c}
		}
	}
	for _, req := range mf.Requires {
		if _, ok := m.registry[req]; !ok {
			return &GateError{Gate: GateConflict, Detail: "missing required plugin " + req}
		}
	}
	return nil
}

// Uninstall stops the plugin and removes every tracked file.
func (m *Manager) Uninstall(ctx context.Context, id string) error {
	if !idRE.MatchString(id) {
		return errors.New("plugins: invalid id")
	}
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	m.mu.Lock()
	p, ok := m.registry[id]
	if !ok {
		m.mu.Unlock()
		return os.ErrNotExist
	}
	delete(m.registry, id)
	kept := m.order[:0]
	for _, x := range m.order {
		if x != id {
			kept = append(kept, x)
		}
	}
	m.order = kept
	m.mu.Unlock()

	if err := m.stopLocked(ctx, id); err != nil {
		return err
	}
	var errs []string
	for _, f := range p.Files {
		if err := os.RemoveAll(filepath.Join(m.pluginDir(id), f)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := os.RemoveAll(m.pluginDir(id)); err != nil {
		errs = append(errs, err.Error())
	}
	if err := os.Remove(m.configPath(id)); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err.Error())
	}
	m.mu.Lock()
	if err := m.persist(); err != nil {
		errs = append(errs, err.Error())
	}
	m.mu.Unlock()
	if len(errs) > 0 {
		return errors.New("plugins: uninstall residue: " + strings.Join(errs, "; "))
	}
	return nil
}

// SetEnabled toggles the plugin and enforces the memory gate on enable.  A
// running plugin is stopped (and fully reaped) before it is disabled.
func (m *Manager) SetEnabled(id string, enabled bool) error {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	m.mu.Lock()
	p, ok := m.registry[id]
	if !ok {
		m.mu.Unlock()
		return os.ErrNotExist
	}
	if enabled && !p.Enabled {
		used := 0
		for _, other := range m.registry {
			if other.Enabled && other.ID != id {
				used += other.MemoryMB
			}
		}
		cap := m.cfg.MemoryCapMB
		if cap <= 0 {
			cap = 128
		}
		if used+p.MemoryMB > cap {
			m.mu.Unlock()
			return &GateError{Gate: GateMemory, Detail: fmt.Sprintf("enabling would need %d MiB, cap %d MiB", used+p.MemoryMB, cap)}
		}
	}
	m.mu.Unlock()
	if !enabled {
		if err := m.stopLocked(context.Background(), id); err != nil {
			return err
		}
	}
	m.mu.Lock()
	p.Enabled = enabled
	err := m.persist()
	m.mu.Unlock()
	return err
}

// UISchema returns the stored schema.
func (m *Manager) UISchema(id string) ([]byte, error) {
	if !idRE.MatchString(id) {
		return nil, errors.New("plugins: invalid id")
	}
	return os.ReadFile(filepath.Join(m.pluginDir(id), FileUISchema))
}

// GetConfig returns stored config values with secret masking applied.  A
// broken ui-schema fails closed.
func (m *Manager) GetConfig(id string) (map[string]any, error) {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	m.mu.Lock()
	rec, ok := m.registry[id]
	var ui json.RawMessage
	if ok {
		ui = rec.UI
	}
	m.mu.Unlock()
	values, err := m.readConfig(id)
	if err != nil {
		return nil, err
	}
	return sanitizeInstalled(Installed{UI: ui, Config: values}).Config, nil
}

// readConfig is the immutable persistence read used to preserve secrets.
func (m *Manager) readConfig(id string) (map[string]any, error) {
	if !idRE.MatchString(id) {
		return nil, errors.New("plugins: invalid id")
	}
	b, err := os.ReadFile(m.configPath(id))
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// PreserveSecrets implements the write-side secret contract: a secret field
// that is absent or an empty string means "keep the stored value".  The GET
// side never returns stored secrets, so a round-trip PUT must not erase them.
func PreserveSecrets(schema *UISchema, values, previous map[string]any) map[string]any {
	if schema == nil {
		return values
	}
	secrets := schema.SecretKeys()
	if len(secrets) == 0 {
		return values
	}
	out := make(map[string]any, len(values)+len(secrets))
	for k, v := range values {
		out[k] = v
	}
	for k := range secrets {
		v, present := out[k]
		if !present {
			if old, had := previous[k]; had {
				out[k] = old
			}
			continue
		}
		if s, isStr := v.(string); isStr && s == "" {
			if old, had := previous[k]; had {
				out[k] = old
			} else {
				delete(out, k)
			}
		}
	}
	return out
}

// PutConfig validates against ui-schema.json and persists atomically.  Secret
// fields follow PreserveSecrets.
func (m *Manager) PutConfig(id string, values map[string]any) (map[string]any, error) {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	raw, err := m.UISchema(id)
	if err != nil {
		return nil, err
	}
	schema, err := ParseUISchema(raw)
	if err != nil {
		return nil, err
	}
	prev, _ := m.readConfig(id)
	values = PreserveSecrets(schema, values, prev)
	merged := MergeDefaults(schema, values)
	if err := schema.ValidateConfig(merged); err != nil {
		return nil, err
	}
	// Normalise numeric types through JSON so the stored and returned shape is
	// identical to what the HTTP layer decodes.
	if norm, err := normaliseValues(merged); err == nil {
		merged = norm
	}
	data, err := util.EncodeJSON(merged)
	if err != nil {
		return nil, err
	}
	if err := util.AtomicWriteFile(m.configPath(id), data, 0o600); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if p, ok := m.registry[id]; ok {
		p.Config = merged
		_ = m.persist()
	}
	m.mu.Unlock()
	// The write response follows the same contract as GET: secrets are never
	// echoed back, and "" on the next PUT means "keep the stored value".
	return sanitizeInstalled(Installed{UI: raw, Config: merged}).Config, nil
}

// Summary returns the plugin budget view.
func (m *Manager) Summary() model.PluginSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := model.PluginSummary{Installed: len(m.order), MemoryCapMB: m.cfg.MemoryCapMB}
	for _, id := range m.order {
		if p, ok := m.registry[id]; ok {
			if p.Enabled {
				sum.MemoryUsedMB += p.MemoryMB
			}
			if m.running[id] != nil {
				sum.Running++
			}
		}
	}
	if free, err := util.FreeSpace(m.cfg.Dir); err == nil {
		sum.FlashFreeBytes = free
	}
	sum.FlashFloorBytes = m.cfg.FlashFloorBytes
	return sum
}

// MaxBinarySize is the decompression ceiling for a plugin payload.
const maxBinarySize = 32 << 20

type limitWriter struct {
	w         io.Writer
	remaining int64
	exceeded  bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.remaining {
		l.exceeded = true
		return 0, errors.New("plugins: payload exceeds size limit")
	}
	n, err := l.w.Write(p)
	l.remaining -= int64(n)
	return n, err
}

func fileSize(path string) (int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// normaliseValues round-trips through JSON so map values always have the same
// concrete types as a freshly decoded HTTP request.
func normaliseValues(in map[string]any) (map[string]any, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// weakEd25519Keys are the canonical low-order / identity points.  A trusted
// key must never be one of them.
var weakEd25519Keys = map[string]bool{
	"0000000000000000000000000000000000000000000000000000000000000000": true,
	"0100000000000000000000000000000000000000000000000000000000000000": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true,
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
}

// DecodeEd25519PublicKey parses a raw base64 32-byte key or an OpenSSH
// "ssh-ed25519 <base64> [comment]" line, rejecting weak points.  It is shared
// with zteplus's own release signature verification.
func DecodeEd25519PublicKey(s string) (ed25519.PublicKey, error) {
	return decodeEd25519Key(s)
}

// decodeEd25519Key accepts a raw base64 32-byte key or an OpenSSH
// "ssh-ed25519 <base64> [comment]" line, and rejects weak points.
func decodeEd25519Key(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "ssh-ed25519 ") {
		fields := strings.Fields(s)
		if len(fields) < 2 {
			return nil, errors.New("invalid OpenSSH Ed25519 key line")
		}
		blob, err := base64Std(fields[1])
		if err != nil {
			return nil, err
		}
		// Wire format: uint32 len("ssh-ed25519") + type + uint32 len(key) + key.
		const wireLen = 4 + 11 + 4 + ed25519.PublicKeySize
		if len(blob) != wireLen || string(blob[4:15]) != "ssh-ed25519" ||
			int(blob[15])<<24|int(blob[16])<<16|int(blob[17])<<8|int(blob[18]) != ed25519.PublicKeySize {
			return nil, errors.New("invalid OpenSSH Ed25519 key blob")
		}
		s = fields[1]
		raw := make([]byte, ed25519.PublicKeySize)
		copy(raw, blob[19:])
		return checkEd25519Key(raw)
	}
	raw, err := base64Std(s)
	if err != nil {
		return nil, err
	}
	return checkEd25519Key(raw)
}

func checkEd25519Key(raw []byte) (ed25519.PublicKey, error) {
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 key length")
	}
	if weakEd25519Keys[hex.EncodeToString(raw)] {
		return nil, errors.New("refusing weak Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// SortedIDs is a helper for deterministic output.
func (m *Manager) SortedIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]string(nil), m.order...)
	sort.Strings(out)
	return out
}

var _ = sha256.New
var _ = regexp.MustCompile
