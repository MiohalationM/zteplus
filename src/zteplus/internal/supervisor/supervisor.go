// Package supervisor implements the Start-Probe-Then-Attach state machine,
// first-crash immediate fallback, 3-crashes-in-120s safe mode and the LKG
// transactional configuration rollback.
package supervisor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// Runtime is the proxy-core lifecycle abstraction.  The real adapter wraps
// core.Driver; tests use an in-memory fake.
type Runtime interface {
	Start(ctx context.Context, cfg []byte) error
	Stop(ctx context.Context) error
	Validate(ctx context.Context, cfg []byte) error
	Probe(ctx context.Context) error
	Alive() bool
}

// Dataplane is the capture attach/detach abstraction.
type Dataplane interface {
	Bypass(ctx context.Context) error
	Attach(ctx context.Context) error
}

// Notifier is a narrow notification sink.
type Notifier interface {
	Notify(model.Event)
}

// Options wires a Supervisor.
type Options struct {
	Runtime        Runtime
	Dataplane      Dataplane
	Notifier       Notifier
	RuntimeDir     string
	ConfigDir      string
	ConfirmWindow  time.Duration // default 90 s
	ProbeInterval  time.Duration // default 5 s
	CrashWindow    time.Duration // default 120 s
	MaxCrashes     int           // default 3
	Now            func() time.Time
	BaseContext    context.Context // daemon-lifetime context for async confirmation & rollback
	OnReady        func(context.Context)
	CoreVersion    string
	SkipInitialLKG bool // tests only: do not run the background 90 s startup promotion
}

// Status is the resilience view exposed by the API.
type Status struct {
	State        string    `json:"state"`
	Crashes      int       `json:"crashes_in_120s"`
	LastCrash    time.Time `json:"last_crash,omitempty"`
	SafeMode     bool      `json:"safe_mode"`
	SafeModeAt   time.Time `json:"safe_mode_since,omitempty"`
	BypassSince  time.Time `json:"bypass_since,omitempty"`
	LastAction   string    `json:"last_action,omitempty"`
	LKG          bool      `json:"lkg_available"`
	LKGAt        time.Time `json:"lkg_updated_at,omitempty"`
	LKGVersion   string    `json:"lkg_version,omitempty"`
	Updating     bool      `json:"updating"`
	LastError    string    `json:"last_error,omitempty"`
	ActiveSHA256 string    `json:"active_config_sha256,omitempty"`
}

// RollbackError reports that a candidate was rolled back to the LKG.
type RollbackError struct {
	Reason string
}

func (e *RollbackError) Error() string {
	return "supervisor: rolled back to last known good: " + e.Reason
}

// ErrSafeMode is returned by mutating operations in safe mode.
var ErrSafeMode = errors.New("supervisor: safe mode is active")

// Supervisor owns the recovery state machine.
type Supervisor struct {
	opMu sync.Mutex

	mu         sync.Mutex
	baseCtx    context.Context
	rt         Runtime
	dp         Dataplane
	notify     Notifier
	runtime    string
	configDir  string
	confirm    time.Duration
	probeInt   time.Duration
	crashWin   time.Duration
	maxCrashes int
	now        func() time.Time
	onReady    func(context.Context)
	version    string
	lkg        *LKGStore

	gen           uint64
	state         string
	active        []byte
	activeSHA     string
	lastErr       string
	lastAction    string
	crashes       []time.Time
	lastCrash     time.Time
	safeMode      bool
	safeSince     time.Time
	bypassSince   time.Time
	updating      bool
	nextRetry     time.Time
	consecutive   int
	lkgInfo       LKGInfo
	lkgErr        string
	skipInitial   bool
	activeMode    string
	confirmGen    uint64
	confirmCancel context.CancelFunc
	confirmDone   chan struct{}
	confirming    bool   // candidate confirmation with auto-rollback is active
	fallback      []byte // pre-confirmation fallback when confirming (if no LKG yet)
}

// New creates a supervisor.  Missing runtime/config dirs default to ".".
func New(o Options) *Supervisor {
	if o.ConfirmWindow <= 0 {
		o.ConfirmWindow = 90 * time.Second
	}
	if o.ProbeInterval <= 0 {
		o.ProbeInterval = 5 * time.Second
	}
	if o.CrashWindow <= 0 {
		o.CrashWindow = 120 * time.Second
	}
	if o.MaxCrashes <= 0 {
		o.MaxCrashes = 3
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.RuntimeDir == "" {
		o.RuntimeDir = "."
	}
	if o.ConfigDir == "" {
		o.ConfigDir = "."
	}
	baseCtx := o.BaseContext
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s := &Supervisor{
		rt: o.Runtime, dp: o.Dataplane, notify: o.Notifier,
		baseCtx: baseCtx,
		runtime: o.RuntimeDir, configDir: o.ConfigDir,
		confirm: o.ConfirmWindow, probeInt: o.ProbeInterval, crashWin: o.CrashWindow,
		maxCrashes: o.MaxCrashes, now: o.Now, onReady: o.OnReady, version: o.CoreVersion,
		state:       "stopped",
		lkg:         &LKGStore{Path: filepath.Join(o.ConfigDir, "lkg.json")},
		skipInitial: o.SkipInitialLKG,
	}
	if cfg, info, err := s.lkg.Load(); err == nil {
		_ = cfg
		s.lkgInfo = info
	} else if !os.IsNotExist(err) {
		s.lkgErr = err.Error()
	}
	// A confirmed, editor-accepted YAML survives a reboot so RestartCore and
	// ExitSafeMode keep working without regenerating (and losing) it.
	if b, err := os.ReadFile(s.activeConfigFile()); err == nil && len(b) > 0 && len(b) <= maxLKGSize {
		s.active = append([]byte(nil), b...)
		s.activeSHA = util.SHA256Hex(b)
	}
	if b, err := os.ReadFile(s.activeModeFile()); err == nil {
		s.activeMode = strings.TrimSpace(string(b))
	}
	if _, err := os.Stat(s.safeModeFile()); err == nil {
		s.safeMode = true
		s.safeSince = o.Now()
		s.state = "safe_mode"
	}
	return s
}

// cleanupContext bounds daemon-owned work (bypass, rollback, teardown) so a
// browser disconnect cannot cancel an iptables revert or a rollback.
func (s *Supervisor) cleanupContext() (context.Context, context.CancelFunc) {
	base := s.baseCtx
	if base == nil {
		base = context.Background()
	}
	return context.WithTimeout(base, 30*time.Second)
}

func (s *Supervisor) activeConfigFile() string {
	return filepath.Join(s.configDir, "active.yaml")
}

func (s *Supervisor) activeModeFile() string {
	return filepath.Join(s.configDir, "active.mode")
}

// SetActiveMode records the mode that the active YAML was accepted for.
func (s *Supervisor) SetActiveMode(mode string) {
	s.mu.Lock()
	s.activeMode = mode
	s.gen++
	s.mu.Unlock()
	_ = util.AtomicWriteFile(s.activeModeFile(), []byte(mode+"\n"), 0o600)
}

func (s *Supervisor) isExplicitModeLocked() bool {
	return s.activeMode == string(model.ModeExplicit)
}

// ActiveMode returns the recorded mode tag.
func (s *Supervisor) ActiveMode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeMode
}

// SetActive seeds the active config when no YAML has been confirmed yet.
func (s *Supervisor) SetActive(cfg []byte) {
	if len(cfg) == 0 || len(cfg) > maxLKGSize {
		return
	}
	s.mu.Lock()
	if len(s.active) == 0 {
		s.active = append([]byte(nil), cfg...)
		s.activeSHA = util.SHA256Hex(cfg)
	}
	s.mu.Unlock()
	_ = util.AtomicWriteFile(s.activeConfigFile(), cfg, 0o600)
}

// SyncActive records an already-hot-reloaded YAML as the active configuration
// without running a full process restart or 90 s confirmation loop.  Any
// in-flight confirmation for an older config is cancelled and serialized
// through opMu so it cannot write stale bytes to LKG after SyncActive returns.
func (s *Supervisor) SyncActive(cfg []byte) {
	if len(cfg) == 0 || len(cfg) > maxLKGSize {
		return
	}
	done1 := s.cancelConfirm()
	s.opMu.Lock()
	done2 := s.cancelConfirm()
	s.mu.Lock()
	s.active = append([]byte(nil), cfg...)
	s.activeSHA = util.SHA256Hex(cfg)
	s.mu.Unlock()
	s.saveActive(cfg)
	s.opMu.Unlock()
	if done1 != nil {
		<-done1
	}
	if done2 != nil && done2 != done1 {
		<-done2
	}
}

// ConfirmActive records an already-hot-reloaded YAML as the active
// configuration and schedules the asynchronous confirmation window (with
// automatic rollback to LKG / previous active config on failure).
func (s *Supervisor) ConfirmActive(candidate []byte) {
	if len(candidate) == 0 || len(candidate) > maxLKGSize {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	if s.safeMode {
		s.mu.Unlock()
		return
	}
	oldActive := append([]byte(nil), s.active...)
	if s.confirming && len(s.fallback) > 0 {
		oldActive = append([]byte(nil), s.fallback...)
	}
	s.active = append([]byte(nil), candidate...)
	s.activeSHA = util.SHA256Hex(candidate)
	s.state = "running"
	s.gen++
	s.consecutive = 0
	s.bypassSince = time.Time{}
	s.lastAction = "config hot-reloaded; confirming LKG in background"
	s.lastErr = ""
	s.startConfirmLocked(true, candidate, oldActive)
	s.mu.Unlock()
	s.saveActive(candidate)
}

// cancelConfirmLocked invalidates any active background confirmation goroutine
// and returns its completion channel (which may be nil).  Caller holds s.mu.
func (s *Supervisor) cancelConfirmLocked() <-chan struct{} {
	s.confirmGen++
	cancel := s.confirmCancel
	done := s.confirmDone
	s.confirmCancel = nil
	s.confirmDone = nil
	s.confirming = false
	s.fallback = nil
	if cancel != nil {
		cancel()
	}
	return done
}

func (s *Supervisor) cancelConfirm() <-chan struct{} {
	s.mu.Lock()
	done := s.cancelConfirmLocked()
	s.mu.Unlock()
	return done
}

// startConfirmLocked supersedes any previous confirmation and starts a new
// background confirmation goroutine on s.baseCtx.  Caller holds s.mu.
func (s *Supervisor) startConfirmLocked(withRollback bool, candidate, oldActive []byte) {
	fb := oldActive
	if withRollback && s.confirming && len(s.fallback) > 0 {
		fb = s.fallback
	}
	s.cancelConfirmLocked()
	gen := s.confirmGen
	base := s.baseCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	done := make(chan struct{})
	s.confirmCancel = cancel
	s.confirmDone = done
	s.confirming = withRollback
	if withRollback && len(fb) > 0 {
		s.fallback = append([]byte(nil), fb...)
	}
	candCopy := append([]byte(nil), candidate...)
	fbCopy := append([]byte(nil), fb...)
	sha := s.activeSHA
	go s.runConfirm(gen, ctx, cancel, done, withRollback, sha, candCopy, fbCopy)
}

// saveActive persists the active YAML so a restart can reuse it.
func (s *Supervisor) saveActive(cfg []byte) {
	if len(cfg) == 0 {
		return
	}
	_ = util.AtomicWriteFile(s.activeConfigFile(), cfg, 0o600)
}

// probeReadyTimeout bounds the startup race between exec and the core's REST
// API listener.  meow-rs needs ~100 ms on 4B8; 5 s is generous without hiding a
// genuinely broken candidate.
const probeReadyTimeout = 5 * time.Second

// waitProbe retries Probe until the core API answers or the timeout expires.
func (s *Supervisor) waitProbe(ctx context.Context, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	var last error
	for {
		if err := s.rt.Probe(ctx); err == nil {
			return nil
		} else {
			last = err
		}
		if time.Now().After(deadline) {
			return last
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Start launches the core, probes it, then attaches capture rules (skipping
// transparent capture attach when activeMode is explicit).
func (s *Supervisor) Start(ctx context.Context, cfg []byte) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.SafeMode() {
		return ErrSafeMode
	}
	s.cancelConfirm()
	s.mu.Lock()
	attach := !s.isExplicitModeLocked()
	s.gen++
	s.mu.Unlock()
	if err := s.rt.Start(ctx, cfg); err != nil {
		s.setError("start failed: " + err.Error())
		_ = s.dp.Bypass(ctx)
		return err
	}
	if err := s.waitProbe(ctx, probeReadyTimeout); err != nil {
		s.setError("start probe failed: " + err.Error())
		_ = s.rt.Stop(ctx)
		_ = s.dp.Bypass(ctx)
		return err
	}
	if s.onReady != nil {
		s.onReady(ctx)
	}
	if attach {
		if err := s.dp.Attach(ctx); err != nil {
			s.setError("attach failed: " + err.Error())
			_ = s.rt.Stop(ctx)
			_ = s.dp.Bypass(ctx)
			return err
		}
	}
	s.mu.Lock()
	s.active = append([]byte(nil), cfg...)
	s.activeSHA = util.SHA256Hex(cfg)
	s.state = "running"
	s.gen++
	s.consecutive = 0
	s.lastErr = ""
	if attach {
		s.lastAction = "started and attached"
	} else {
		s.lastAction = "started (explicit)"
	}
	s.bypassSince = time.Time{}
	// Initial config is promoted to LKG only after the same 90 s confirmation.
	if !s.skipInitial {
		s.startConfirmLocked(false, cfg, nil)
	}
	s.mu.Unlock()
	s.saveActive(cfg)
	return nil
}

func (s *Supervisor) runConfirm(
	gen uint64,
	ctx context.Context,
	cancel context.CancelFunc,
	done chan struct{},
	withRollback bool,
	sha string,
	candidate []byte,
	oldActive []byte,
) {
	defer func() {
		cancel()
		s.mu.Lock()
		if s.confirmGen == gen {
			s.confirmCancel = nil
			s.confirmDone = nil
			s.confirming = false
			s.fallback = nil
		}
		s.mu.Unlock()
		close(done)
	}()

	fails := 0
	timer := time.NewTimer(s.confirm)
	defer timer.Stop()
	probeTicker := time.NewTicker(s.probeInt)
	defer probeTicker.Stop()

	var aliveCh <-chan time.Time
	if withRollback {
		aliveInt := time.Second
		if s.probeInt < aliveInt {
			aliveInt = s.probeInt
		}
		aliveTicker := time.NewTicker(aliveInt)
		defer aliveTicker.Stop()
		aliveCh = aliveTicker.C
	}

	rollbackAsync := func(reason string) {
		if !withRollback {
			return
		}
		s.opMu.Lock()
		defer s.opMu.Unlock()
		s.mu.Lock()
		if s.confirmGen != gen || ctx.Err() != nil || s.safeMode || s.state != "running" || s.activeSHA != sha {
			s.mu.Unlock()
			return
		}
		s.confirming = false
		s.fallback = nil
		s.updating = true
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.updating = false
			s.mu.Unlock()
		}()
		_ = s.rollback(oldActive, reason)
		s.emit(model.Event{Type: model.EventCoreCrash, Title: "配置确认失败已自动回退", Message: reason, Time: s.now()})
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			goto promote
		case <-aliveCh:
			if !s.rt.Alive() {
				rollbackAsync("candidate exited during confirmation")
				return
			}
		case <-probeTicker.C:
			if !s.rt.Alive() {
				if withRollback {
					rollbackAsync("candidate exited during confirmation")
				}
				return
			}
			if err := s.rt.Probe(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				fails++
				if fails >= 3 {
					if withRollback {
						rollbackAsync("candidate failed confirmation probes")
					}
					return
				}
				continue
			}
			fails = 0
			s.mu.Lock()
			stale := s.confirmGen != gen || s.activeSHA != sha || s.safeMode || s.state != "running"
			s.mu.Unlock()
			if stale {
				return
			}
		}
	}

promote:
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	if s.confirmGen != gen || ctx.Err() != nil || s.safeMode || s.state != "running" || s.activeSHA != sha || len(candidate) == 0 {
		s.mu.Unlock()
		return
	}
	if !s.rt.Alive() {
		if withRollback {
			s.confirming = false
			s.fallback = nil
			s.updating = true
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				s.updating = false
				s.mu.Unlock()
			}()
			_ = s.rollback(oldActive, "candidate exited during confirmation")
			s.emit(model.Event{Type: model.EventCoreCrash, Title: "配置确认失败已自动回退", Message: "candidate exited during confirmation", Time: s.now()})
			return
		}
		s.mu.Unlock()
		return
	}
	s.confirming = false
	s.fallback = nil
	s.mu.Unlock()

	if info, err := s.lkg.Save(candidate, s.version); err != nil {
		if withRollback {
			s.mu.Lock()
			s.updating = true
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				s.updating = false
				s.mu.Unlock()
			}()
			_ = s.rollback(oldActive, "cannot promote LKG: "+err.Error())
			s.emit(model.Event{Type: model.EventCoreCrash, Title: "配置确认失败已自动回退", Message: "cannot promote LKG: " + err.Error(), Time: s.now()})
		}
		return
	} else {
		s.mu.Lock()
		s.lkgInfo = info
		if withRollback {
			s.lastAction = "config promoted to LKG"
			s.lastErr = ""
		}
		s.mu.Unlock()
	}
}

// Watch polls process liveness every second and the API every 5 s.
func (s *Supervisor) Watch(ctx context.Context) {
	alive := time.NewTicker(time.Second)
	probe := time.NewTicker(s.probeInt)
	defer alive.Stop()
	defer probe.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-alive.C:
			if gen, ok := s.shouldRetryWithGen(); ok {
				s.handleFailure(ctx, "restart retry", gen)
				continue
			}
			s.mu.Lock()
			confirming := s.confirming
			updating := s.updating
			st := s.state
			gen := s.gen
			s.mu.Unlock()
			if !confirming && !updating && st == "running" && !s.rt.Alive() {
				s.handleFailure(ctx, "core exited", gen)
			}
		case <-probe.C:
			s.mu.Lock()
			confirming := s.confirming
			updating := s.updating
			safe := s.safeMode
			state := s.state
			gen := s.gen
			s.mu.Unlock()
			if confirming || updating || safe || state != "running" {
				continue
			}
			if err := s.rt.Probe(ctx); err != nil {
				s.mu.Lock()
				if s.gen != gen || s.state != "running" {
					s.mu.Unlock()
					continue
				}
				s.consecutive++
				n := s.consecutive
				s.mu.Unlock()
				if n >= 3 {
					s.handleFailure(ctx, "consecutive probe failures", gen)
				}
			} else {
				s.mu.Lock()
				if s.gen == gen {
					s.consecutive = 0
				}
				s.mu.Unlock()
			}
		}
	}
}

func (s *Supervisor) shouldRetry() bool {
	_, ok := s.shouldRetryWithGen()
	return ok
}

func (s *Supervisor) shouldRetryWithGen() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.safeMode || s.updating || s.confirming || s.state != "degraded" {
		return 0, false
	}
	if !s.nextRetry.IsZero() && !s.now().Before(s.nextRetry) {
		return s.gen, true
	}
	return 0, false
}

// handleFailure implements the first-crash immediate fallback guarded by the
// lifecycle generation captured before Watch polled Alive()/Probe().
func (s *Supervisor) handleFailure(ctx context.Context, reason string, expectedGen uint64) {
	s.handleFailureInternal(ctx, reason, expectedGen, false)
}

func (s *Supervisor) handleFailureInternal(ctx context.Context, reason string, expectedGen uint64, allowStopped bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	if s.safeMode || s.updating || s.confirming || s.gen != expectedGen || (!allowStopped && s.state != "running" && s.state != "degraded") {
		s.mu.Unlock()
		return
	}
	active := append([]byte(nil), s.active...)
	attach := !s.isExplicitModeLocked()
	s.mu.Unlock()

	// REDLINE: tear down capture before attempting any restart.  SEC_GUARD is
	// preserved by dataplane.Bypass.
	bypassErr := s.dp.Bypass(ctx)
	s.mu.Lock()
	s.bypassSince = s.now()
	s.lastAction = "bypass before restart: " + reason
	if bypassErr != nil {
		s.lastErr = "bypass failed: " + bypassErr.Error()
	}
	s.mu.Unlock()

	now := s.now()
	s.mu.Lock()
	s.crashes = append(s.crashes, now)
	cutoff := now.Add(-s.crashWin)
	kept := s.crashes[:0]
	for _, t := range s.crashes {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	s.crashes = kept
	s.lastCrash = now
	count := len(s.crashes)
	s.mu.Unlock()
	s.emit(model.Event{Type: model.EventCoreCrash, Title: "代理核心异常", Message: reason, Time: now})

	if count >= s.maxCrashes {
		_ = s.enterSafeMode(reason)
		return
	}

	// One restart attempt; if it fails the state becomes degraded and Watch
	// retries, counting each failure toward the 3-in-120s threshold.
	if err := s.rt.Stop(ctx); err != nil {
		_ = err
	}
	if err := s.rt.Start(ctx, active); err == nil {
		if err := s.waitProbe(ctx, probeReadyTimeout); err == nil {
			if s.onReady != nil {
				s.onReady(ctx)
			}
			if !attach {
				s.mu.Lock()
				s.state = "running"
				s.lastAction = "restarted (explicit)"
				s.bypassSince = time.Time{}
				s.consecutive = 0
				s.mu.Unlock()
				return
			}
			if err := s.dp.Attach(ctx); err == nil {
				s.mu.Lock()
				s.state = "running"
				s.lastAction = "restarted and attached"
				s.bypassSince = time.Time{}
				s.consecutive = 0
				s.mu.Unlock()
				return
			}
		}
	}
	s.mu.Lock()
	s.state = "degraded"
	s.nextRetry = s.now().Add(2 * time.Second)
	s.lastErr = "restart failed; retry scheduled"
	s.mu.Unlock()
}

func (s *Supervisor) enterSafeMode(reason string) error {
	s.mu.Lock()
	s.cancelConfirmLocked()
	s.safeMode = true
	s.safeSince = s.now()
	s.state = "safe_mode"
	s.gen++
	s.lastAction = "safe mode: " + reason
	s.mu.Unlock()
	_ = s.rt.Stop(context.Background())
	if err := s.dp.Bypass(context.Background()); err != nil {
		s.mu.Lock()
		s.lastErr = "safe mode bypass failed: " + err.Error()
		s.mu.Unlock()
	}
	payload := fmt.Sprintf("time=%s\nreason=%s\n", s.now().Format(time.RFC3339), reason)
	if err := util.AtomicWriteFile(s.safeModeFile(), []byte(payload), 0o600); err != nil {
		return err
	}
	s.emit(model.Event{Type: model.EventSafeMode, Title: "已进入安全模式", Message: reason, Time: s.now()})
	return nil
}

// ExitSafeMode is the manual API escape hatch.  It starts from bypass and only
// attaches after the core probes healthy.
func (s *Supervisor) ExitSafeMode(ctx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	if !s.safeMode {
		s.mu.Unlock()
		return nil
	}
	active := append([]byte(nil), s.active...)
	attach := !s.isExplicitModeLocked()
	lkgCfg, _, lkgErr := s.lkg.Load()
	s.mu.Unlock()
	if len(active) == 0 && lkgErr == nil {
		active = lkgCfg
	}
	if len(active) == 0 {
		return errors.New("supervisor: no known config to start")
	}
	s.cancelConfirm()
	// Escape from safe mode must finish even if the browser disconnects.
	opCtx, cancel := s.cleanupContext()
	defer cancel()
	if err := s.rt.Start(opCtx, active); err != nil {
		return err
	}
	if err := s.waitProbe(opCtx, probeReadyTimeout); err != nil {
		_ = s.rt.Stop(opCtx)
		_ = s.dp.Bypass(opCtx)
		return err
	}
	if s.onReady != nil {
		s.onReady(opCtx)
	}
	if attach {
		if err := s.dp.Attach(opCtx); err != nil {
			_ = s.rt.Stop(opCtx)
			_ = s.dp.Bypass(opCtx)
			return err
		}
	}
	_ = os.Remove(s.safeModeFile())
	s.mu.Lock()
	s.safeMode = false
	s.safeSince = time.Time{}
	s.state = "running"
	s.gen++
	s.crashes = nil
	s.lastAction = "left safe mode"
	s.active = active
	s.activeSHA = util.SHA256Hex(active)
	s.mu.Unlock()
	s.saveActive(active)
	return nil
}

// ClearSafeMode exits safe mode without starting the proxy core or attaching
// capture.  Used by bypass and explicit modes where the supervisor does not
// own a transparent proxy capture session.
func (s *Supervisor) ClearSafeMode() error {
	done1 := s.cancelConfirm()
	s.opMu.Lock()
	done2 := s.cancelConfirm()
	waitConfirm := func() {
		if done1 != nil {
			<-done1
		}
		if done2 != nil && done2 != done1 {
			<-done2
		}
	}
	s.mu.Lock()
	if !s.safeMode {
		s.mu.Unlock()
		s.opMu.Unlock()
		waitConfirm()
		return nil
	}
	s.mu.Unlock()
	if err := os.Remove(s.safeModeFile()); err != nil && !os.IsNotExist(err) {
		s.opMu.Unlock()
		waitConfirm()
		return err
	}
	s.mu.Lock()
	s.safeMode = false
	s.safeSince = time.Time{}
	s.crashes = nil
	s.consecutive = 0
	s.nextRetry = time.Time{}
	s.state = "stopped"
	s.gen++
	s.lastAction = "left safe mode"
	s.lastErr = ""
	s.mu.Unlock()
	s.opMu.Unlock()
	waitConfirm()
	return nil
}

// UpdateConfig validates, restarts, probes healthy, attaches capture, and then
// confirms the candidate asynchronously for ConfirmWindow (default 90 s) before
// promoting it to LKG.  Immediate startup/probe/attach failures roll back
// synchronously and return *RollbackError; failures during the background
// confirmation window roll back automatically to LKG (or the previous active
// config).  Quiesce, rollback, confirmation and cleanup run on a daemon-lifetime
// context so a browser disconnect can never leave iptables bypass or a rollback
// half-done.
func (s *Supervisor) UpdateConfig(ctx context.Context, candidate []byte) error {
	if err := s.rt.Validate(ctx, candidate); err != nil {
		return fmt.Errorf("supervisor: candidate rejected: %w", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	if s.safeMode {
		s.mu.Unlock()
		return ErrSafeMode
	}
	oldActive := append([]byte(nil), s.active...)
	if s.confirming && len(s.fallback) > 0 {
		oldActive = append([]byte(nil), s.fallback...)
	}
	prevState := s.state
	attach := !s.isExplicitModeLocked()
	s.cancelConfirmLocked()
	s.updating = true
	s.state = "confirming"
	s.gen++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.updating = false
		s.mu.Unlock()
	}()

	cleanupCtx, cancel := s.cleanupContext()
	defer cancel()
	if err := s.dp.Bypass(cleanupCtx); err != nil {
		s.mu.Lock()
		s.state = prevState
		s.lastErr = "cannot quiesce capture: " + err.Error()
		s.lastAction = s.lastErr
		s.mu.Unlock()
		return fmt.Errorf("supervisor: cannot quiesce capture: %w", err)
	}
	_ = s.rt.Stop(cleanupCtx)
	if err := s.rt.Start(ctx, candidate); err != nil {
		return s.rollback(oldActive, "candidate start failed: "+err.Error())
	}
	if err := s.waitProbe(ctx, probeReadyTimeout); err != nil {
		return s.rollback(oldActive, "candidate probe failed: "+err.Error())
	}
	if s.onReady != nil {
		s.onReady(ctx)
	}
	if attach {
		if err := s.dp.Attach(ctx); err != nil {
			return s.rollback(oldActive, "candidate attach failed: "+err.Error())
		}
	}

	s.mu.Lock()
	s.active = append([]byte(nil), candidate...)
	s.activeSHA = util.SHA256Hex(candidate)
	s.state = "running"
	s.gen++
	s.consecutive = 0
	s.bypassSince = time.Time{}
	s.lastAction = "config applied; confirming LKG in background"
	s.lastErr = ""
	s.startConfirmLocked(true, candidate, oldActive)
	s.mu.Unlock()
	s.saveActive(candidate)
	return nil
}

// setDegraded records a failed rollback and schedules a Watch retry.
func (s *Supervisor) setDegraded(msg string) {
	s.mu.Lock()
	s.state = "degraded"
	s.lastErr = msg
	s.nextRetry = s.now().Add(2 * time.Second)
	s.updating = false
	s.mu.Unlock()
}

func (s *Supervisor) rollback(oldActive []byte, reason string) error {
	s.mu.Lock()
	attach := !s.isExplicitModeLocked()
	s.lastAction = "rollback: " + reason
	s.mu.Unlock()
	ctx, cancel := s.cleanupContext()
	defer cancel()
	// REDLINE: capture is detached before the core is stopped so the stock
	// direct path is restored even if the stop/restart hangs.
	_ = s.dp.Bypass(ctx)
	_ = s.rt.Stop(ctx)
	target := oldActive
	if cfg, info, err := s.lkg.Load(); err == nil && len(cfg) > 0 {
		target = cfg
		s.mu.Lock()
		s.lkgInfo = info
		s.mu.Unlock()
	}
	if len(target) == 0 {
		s.setDegraded(reason)
		return &RollbackError{Reason: reason + " (no fallback config)"}
	}
	if err := s.rt.Start(ctx, target); err != nil {
		s.setDegraded(reason + "; fallback start failed: " + err.Error())
		return &RollbackError{Reason: reason + "; fallback failed"}
	}
	if err := s.waitProbe(ctx, probeReadyTimeout); err != nil {
		s.setDegraded(reason + "; fallback probe failed: " + err.Error())
		return &RollbackError{Reason: reason + "; fallback unhealthy"}
	}
	if s.onReady != nil {
		s.onReady(ctx)
	}
	if attach {
		if err := s.dp.Attach(ctx); err != nil {
			s.setDegraded(reason + "; fallback attach failed: " + err.Error())
			return &RollbackError{Reason: reason + "; fallback attach failed"}
		}
	}
	s.mu.Lock()
	s.active = append([]byte(nil), target...)
	s.activeSHA = util.SHA256Hex(target)
	s.state = "running"
	s.gen++
	s.lastErr = reason
	s.lastAction = "rolled back to last known good"
	s.nextRetry = time.Time{}
	s.updating = false
	s.mu.Unlock()
	s.saveActive(target)
	return &RollbackError{Reason: reason}
}

// Bypass detaches capture without touching the core (mode switch / shutdown).
func (s *Supervisor) Bypass(ctx context.Context) error {
	s.mu.Lock()
	s.gen++
	done1 := s.cancelConfirmLocked()
	s.mu.Unlock()
	s.opMu.Lock()
	done2 := s.cancelConfirm()
	err := s.dp.Bypass(ctx)
	if err == nil {
		s.mu.Lock()
		s.bypassSince = s.now()
		s.state = "bypass"
		s.gen++
		s.lastAction = "capture detached"
		s.mu.Unlock()
	}
	s.opMu.Unlock()
	if done1 != nil {
		<-done1
	}
	if done2 != nil && done2 != done1 {
		<-done2
	}
	return err
}

// Stop stops the core and detaches capture, preserving SEC_GUARD.
func (s *Supervisor) Stop(ctx context.Context) error {
	s.mu.Lock()
	s.gen++
	done1 := s.cancelConfirmLocked()
	s.mu.Unlock()
	s.opMu.Lock()
	done2 := s.cancelConfirm()
	_ = s.dp.Bypass(ctx)
	err := s.rt.Stop(ctx)
	s.mu.Lock()
	s.state = "stopped"
	s.gen++
	s.mu.Unlock()
	s.opMu.Unlock()
	if done1 != nil {
		<-done1
	}
	if done2 != nil && done2 != done1 {
		<-done2
	}
	return err
}

// SimulateFailure is the test/admin entry point for the crash path.
func (s *Supervisor) SimulateFailure(ctx context.Context, reason string) {
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	s.handleFailureInternal(ctx, reason, gen, true)
}

// State returns the coarse state string.
func (s *Supervisor) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// SafeMode reports safe-mode state.
func (s *Supervisor) SafeMode() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.safeMode
}

// Status returns the API view.
func (s *Supervisor) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{
		State:        s.state,
		Crashes:      len(s.crashes),
		LastCrash:    s.lastCrash,
		SafeMode:     s.safeMode,
		SafeModeAt:   s.safeSince,
		BypassSince:  s.bypassSince,
		LastAction:   s.lastAction,
		LKG:          !s.lkgInfo.UpdatedAt.IsZero(),
		LKGAt:        s.lkgInfo.UpdatedAt,
		LKGVersion:   s.lkgInfo.Version,
		Updating:     s.updating,
		LastError:    firstNonEmpty(s.lastErr, s.lkgErr),
		ActiveSHA256: s.activeSHA,
	}
}

// ActiveConfig returns a copy of the currently active config.
func (s *Supervisor) ActiveConfig() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.active...)
}

// LKGStore returns the LKG store (diagnostics/tests).
func (s *Supervisor) LKGStore() *LKGStore { return s.lkg }

// DeleteLKG is used by a factory reset.
func (s *Supervisor) DeleteLKG() error {
	done1 := s.cancelConfirm()
	s.opMu.Lock()
	done2 := s.cancelConfirm()
	s.mu.Lock()
	s.lkgInfo = LKGInfo{}
	s.active = nil
	s.activeSHA = ""
	s.activeMode = ""
	s.mu.Unlock()
	_ = os.Remove(s.activeConfigFile())
	_ = os.Remove(s.activeModeFile())
	err := s.lkg.Delete()
	s.opMu.Unlock()
	if done1 != nil {
		<-done1
	}
	if done2 != nil && done2 != done1 {
		<-done2
	}
	return err
}

func (s *Supervisor) safeModeFile() string {
	return filepath.Join(s.runtime, ".safe-mode")
}

func (s *Supervisor) emit(e model.Event) {
	if s.notify != nil {
		s.notify.Notify(e)
	}
}

func (s *Supervisor) setError(msg string) {
	s.mu.Lock()
	s.lastErr = msg
	s.lastAction = msg
	s.mu.Unlock()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// LKGInfo describes a last-known-good config.
type LKGInfo struct {
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updated_at"`
	Version   string    `json:"core_version,omitempty"`
	Bytes     int       `json:"bytes"`
}

type lkgDisk struct {
	Version     string    `json:"version"`
	ConfigB64   string    `json:"config_b64"`
	SHA256      string    `json:"sha256"`
	UpdatedAt   time.Time `json:"updated_at"`
	CoreVersion string    `json:"core_version,omitempty"`
}

// LKGStore persists the last known good core YAML atomically.
type LKGStore struct {
	Path string
}

const maxLKGSize = 2 << 20

// Save writes the LKG with temp+fsync+rename.
func (l *LKGStore) Save(cfg []byte, coreVersion string) (LKGInfo, error) {
	if len(cfg) == 0 || len(cfg) > maxLKGSize {
		return LKGInfo{}, fmt.Errorf("supervisor: invalid LKG size %d", len(cfg))
	}
	sha := util.SHA256Hex(cfg)
	now := time.Now().UTC()
	d := lkgDisk{
		Version: "1", ConfigB64: base64.StdEncoding.EncodeToString(cfg),
		SHA256: sha, UpdatedAt: now, CoreVersion: coreVersion,
	}
	b, err := util.EncodeJSON(d)
	if err != nil {
		return LKGInfo{}, err
	}
	if err := util.AtomicWriteFile(l.Path, b, 0o600); err != nil {
		return LKGInfo{}, err
	}
	return LKGInfo{SHA256: sha, UpdatedAt: now, Version: coreVersion, Bytes: len(cfg)}, nil
}

// Load reads and verifies the LKG.
func (l *LKGStore) Load() ([]byte, LKGInfo, error) {
	b, err := os.ReadFile(l.Path)
	if err != nil {
		return nil, LKGInfo{}, err
	}
	var d lkgDisk
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, LKGInfo{}, err
	}
	cfg, err := base64.StdEncoding.DecodeString(d.ConfigB64)
	if err != nil {
		return nil, LKGInfo{}, err
	}
	if len(cfg) == 0 || len(cfg) > maxLKGSize {
		return nil, LKGInfo{}, errors.New("supervisor: LKG size invalid")
	}
	if !strings.EqualFold(util.SHA256Hex(cfg), d.SHA256) {
		return nil, LKGInfo{}, errors.New("supervisor: LKG sha256 mismatch")
	}
	return cfg, LKGInfo{SHA256: d.SHA256, UpdatedAt: d.UpdatedAt, Version: d.CoreVersion, Bytes: len(cfg)}, nil
}

// Delete removes the LKG.
func (l *LKGStore) Delete() error {
	err := os.Remove(l.Path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
