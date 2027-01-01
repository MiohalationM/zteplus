// Package localui provides the shared loopback-only HTTP + SSE local UI server,
// encrypted credential profile store, local artifact discovery, and embedded
// responsive Web UI shared by both desktop (Windows / macOS / Linux) and
// Android companion front ends.
package localui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/webadapter"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// DefaultVersion is reported when Options.Version is empty.
const DefaultVersion = "2.0.1"

// tokenCookie is the HttpOnly cookie carrying the per-session token.
const tokenCookie = "zteplus_session"

// maxBodyBytes caps every JSON API request body the local server accepts.
const maxBodyBytes = 1 << 20

// HostHooks connects platform-specific capabilities (desktop native file
// pickers, Explorer/Finder folder open, Android foreground service updates) to
// the platform-neutral local UI server. Every hook is optional (nil-safe).
type HostHooks struct {
	PickFile         func(title, initialDir string, filters [][2]string) (path string, cancelled bool, err error)
	PickDir          func(title string) (path string, cancelled bool, err error)
	OpenDir          func(dir string) error
	OnActivityChange func(busy bool, summary string)
	Relaunch         func(exePath string) error
	InstallAPK       func(apkPath string) error
}

// Options configures a local UI server instance.
type Options struct {
	WorkDir       string
	ProfileDir    string
	LegacyWorkDir string
	ListenAddr    string // default "127.0.0.1:0"
	Version       string
	Platform      string // "windows" | "darwin" | "linux" | "android" | "ios"
	Hooks         HostHooks
	// Deps optionally overrides the production workflow transports (test seam).
	Deps *workflow.Deps
}

// Instance is a running local HTTP/SSE UI server bound to loopback.
type Instance struct {
	srv        *server
	httpServer *http.Server
	listener   net.Listener
	baseURL    string
	url        string

	done     chan struct{}
	serveMu  sync.Mutex
	serveErr error
}

// Start binds a loopback HTTP/SSE UI server, loads any saved encrypted profile,
// and begins serving in the background.
func Start(opts Options) (*Instance, error) {
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	if err := requireLoopback(listenAddr); err != nil {
		return nil, err
	}
	token, err := randomToken(24)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("无法监听 %s: %w", listenAddr, err)
	}

	platform := strings.TrimSpace(opts.Platform)
	if platform == "" {
		platform = runtime.GOOS
	}
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = DefaultVersion
	}

	srv := newServer(token)
	srv.version = version
	srv.platform = platform
	srv.hooks = opts.Hooks
	if opts.Deps != nil {
		srv.deps = *opts.Deps
	} else {
		srv.deps = webadapter.DefaultDepsWithOptions(webadapter.DepsOptions{
			OnSSHHostKey: srv.rememberSSHHostKey,
		})
		srv.gatewayProbe = detectGatewayInfo
		srv.zteHostProbe = probeZTEHostFast
		srv.lanTCPProbe = dialTCPFast
		srv.lanScanSubnets = activePrivateScanSubnets
	}

	workOverride := strings.TrimSpace(opts.WorkDir)
	if workOverride != "" {
		srv.baseWorkDir = filepath.Clean(workOverride)
	} else {
		srv.baseWorkDir = DefaultWorkDir("")
	}

	profDir := strings.TrimSpace(opts.ProfileDir)
	if profDir == "" {
		profDir = DefaultProfileDir()
	}
	legacyDir := strings.TrimSpace(opts.LegacyWorkDir)
	if legacyDir == "" && strings.TrimSpace(opts.ProfileDir) == "" && !isMobilePlatform(platform) {
		legacyDir = LegacyWorkDir()
	}
	srv.legacyWorkDir = legacyDir
	srv.enableProfileStoreWithLegacy(profDir, legacyDir)

	// If the caller explicitly pinned WorkDir (e.g. Android sandbox or --work-dir),
	// keep the active WorkDir override unset so effectiveWorkDir resolves to opts.WorkDir.
	if workOverride != "" {
		srv.mu.Lock()
		srv.cfg.WorkDir = ""
		srv.mu.Unlock()
	}

	httpServer := &http.Server{
		Handler:           srv.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // SSE streams stay open
		IdleTimeout:       120 * time.Second,
	}

	baseURL := "http://" + ln.Addr().String()
	fullURL := baseURL + "/?token=" + url.QueryEscape(token)
	inst := &Instance{
		srv:        srv,
		httpServer: httpServer,
		listener:   ln,
		baseURL:    baseURL,
		url:        fullURL,
		done:       make(chan struct{}),
	}
	go func() {
		defer close(inst.done)
		serveErr := httpServer.Serve(ln)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			inst.serveMu.Lock()
			inst.serveErr = serveErr
			inst.serveMu.Unlock()
		}
	}()
	return inst, nil
}

// URL returns the authenticated bootstrap URL ("http://127.0.0.1:<port>/?token=<token>").
func (s *Instance) URL() string { return s.url }

// BaseURL returns the origin without token ("http://127.0.0.1:<port>").
func (s *Instance) BaseURL() string { return s.baseURL }

// Token returns the session authentication token.
func (s *Instance) Token() string { return s.srv.token }

// WorkDir returns the currently effective working directory for backups and keys.
func (s *Instance) WorkDir() string {
	return s.srv.effectiveWorkDir(s.srv.config().WorkDir)
}

// Done is closed when the underlying HTTP server has stopped serving.
func (s *Instance) Done() <-chan struct{} { return s.done }

// Err returns any unexpected server error after Done is closed.
func (s *Instance) Err() error {
	s.serveMu.Lock()
	defer s.serveMu.Unlock()
	return s.serveErr
}

// Close gracefully terminates SSE streams and shuts down the HTTP server.
func (s *Instance) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.srv.signalShutdown()
	err := s.httpServer.Shutdown(ctx)
	<-s.done
	return err
}

// capabilitiesView describes host platform UI capabilities returned by
// GET /api/capabilities and embedded in GET /api/status.
type capabilitiesView struct {
	Platform          string `json:"platform"`
	StorageMode       string `json:"storage_mode"`
	NativePicker      bool   `json:"native_picker"`
	NativeDirPicker   bool   `json:"native_dir_picker"`
	CanOpenDir        bool   `json:"can_open_dir"`
	CanInstallAPK     bool   `json:"can_install_apk"`
	UploadSupported   bool   `json:"upload_supported"`
	DownloadSupported bool   `json:"download_supported"`
}

// server is the internal HTTP/SSE UI state.
type server struct {
	token         string
	version       string
	platform      string
	hooks         HostHooks
	deps          workflow.Deps
	cfg           serverConfig
	baseWorkDir   string
	profileDir    string
	legacyWorkDir string
	profile       savedProfile

	shutdownOnce sync.Once
	shutdownCh   chan struct{}

	mu     sync.Mutex
	events []workflow.Event
	// lastInspect caches the latest InspectResult for diagnostics & update checks.
	lastInspect *workflow.InspectResult
	// lastOp and lastFailure keep strictly redacted in-memory workflow summaries
	// for GET /api/diagnostics. lastFailure survives subsequent inspect probes so
	// users who re-check status before copying the report never lose the failure.
	lastOp      *DiagnosticOperationSummary
	lastFailure *DiagnosticOperationSummary
	// In-memory only when no profile directory exists (embedded tests).
	volatileChange []byte
	// gatewayProbe optionally detects the local router gateway (nil in offline unit tests).
	gatewayProbe func() GatewayInfo
	// zteHostProbe / lanTCPProbe / lanScanSubnets power ZTE fingerprint verification
	// and user-initiated LAN scanning (nil in offline unit tests).
	zteHostProbe   zteHostProbeFunc
	lanTCPProbe    func(ctx context.Context, host string, port int, timeout time.Duration) bool
	lanScanSubnets func(preferredGateway string) []lanScanSubnet
	scanMu         sync.Mutex
	scanningLAN    bool
	// selfUpdateExePath optionally overrides os.Executable in unit tests.
	selfUpdateExePath func() (string, error)
	// releasePublicKeys optionally overrides BuiltinReleasePublicKey in unit tests.
	releasePublicKeys []string
	// running guards against concurrent workflows.
	running bool
	// subscribers are the SSE listeners.
	subscribers map[chan workflow.Event]struct{}
}

type serverConfig struct {
	Host          string
	WebPassword   string
	WorkDir       string
	SSHKeyPath    string
	SSHHostKey    string
	SSHBindAddr   string
	SSHUser       string
	ProfileID     string
	ProfilePinned bool
	Dropbear      string
	ManifestURL   string
	MirrorMode    string
	MirrorPrefix  string
}

// requireLoopback rejects any non-loopback listen address.
//
// Red line 6: the local UI must never be reachable from the LAN.
func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("监听地址格式错误（需要 host:port）: %w", err)
	}
	if host == "" {
		return fmt.Errorf("拒绝监听所有网卡；请使用 127.0.0.1:<port>")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if strings.EqualFold(host, "localhost") {
			return nil
		}
		return fmt.Errorf("拒绝监听 %q；只允许回环地址", host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("拒绝监听 %q；只允许回环地址（127.0.0.1 或 ::1）", host)
	}
	return nil
}

func newServer(token string) *server {
	return &server{
		token:       token,
		version:     DefaultVersion,
		platform:    runtime.GOOS,
		shutdownCh:  make(chan struct{}),
		subscribers: map[chan workflow.Event]struct{}{},
		profile:     defaultProfile(),
		cfg: serverConfig{
			Host: "192.168.5.1",
		},
	}
}

func (s *server) signalShutdown() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
}

func (s *server) effectiveWorkDir(override string) string {
	if isMobilePlatform(s.platform) && strings.TrimSpace(s.baseWorkDir) != "" {
		return filepath.Clean(s.baseWorkDir)
	}
	if strings.TrimSpace(override) != "" {
		return filepath.Clean(override)
	}
	if strings.TrimSpace(s.baseWorkDir) != "" {
		return filepath.Clean(s.baseWorkDir)
	}
	return DefaultWorkDir("")
}

// resolveSSHKeyPath resolves a stored or caller-supplied SSH key path. On
// sandboxed mobile platforms (especially iOS where re-signing can change the
// container UUID directory), relative paths and stale container absolute paths
// referencing ".../ZTEPlus/<rel>" are re-anchored inside the live workDir.
func (s *server) resolveSSHKeyPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !isMobilePlatform(s.platform) {
		return raw
	}
	wd := s.effectiveWorkDir("")
	if wd == "" {
		return raw
	}
	if !filepath.IsAbs(raw) {
		cleaned := filepath.Clean(raw)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return ""
		}
		return filepath.Join(wd, cleaned)
	}
	if _, err := os.Stat(raw); err == nil {
		return raw
	}
	// Migrate stale iOS/Android sandbox path after container UUID change.
	slash := filepath.ToSlash(raw)
	for _, marker := range []string{"/ZTEPlus/", "/zteplus/"} {
		if idx := strings.LastIndex(slash, marker); idx >= 0 {
			rel := filepath.Clean(filepath.FromSlash(slash[idx+len(marker):]))
			if rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				cand := filepath.Join(wd, rel)
				if _, err := os.Stat(cand); err == nil {
					return cand
				}
			}
		}
	}
	// Drop non-existent stale absolute sandbox paths so auto-discovery finds the live key.
	return ""
}

// persistSSHKeyPath converts an SSH key path inside the mobile sandbox workDir
// to a container-independent relative path (e.g. "keys/zteplus_ed25519") before
// writing profile.json.
func (s *server) persistSSHKeyPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !isMobilePlatform(s.platform) {
		return raw
	}
	wd := s.effectiveWorkDir("")
	if wd == "" {
		return raw
	}
	if !filepath.IsAbs(raw) {
		cleaned := filepath.Clean(raw)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return ""
		}
		return filepath.ToSlash(cleaned)
	}
	rel, err := filepath.Rel(wd, raw)
	if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	return raw
}

func (s *server) storageMode() string {
	return StorageMode(s.platform)
}

func (s *server) capabilities() capabilitiesView {
	return capabilitiesView{
		Platform:          s.platform,
		StorageMode:       s.storageMode(),
		NativePicker:      s.hooks.PickFile != nil,
		NativeDirPicker:   s.hooks.PickDir != nil,
		CanOpenDir:        s.hooks.OpenDir != nil,
		CanInstallAPK:     s.hooks.InstallAPK != nil,
		UploadSupported:   true,
		DownloadSupported: true,
	}
}

func (s *server) notifyActivity(busy bool, summary string) {
	cb := s.hooks.OnActivityChange
	if cb == nil {
		return
	}
	if summary != "" {
		summary = workflow.Redact(summary)
	}
	cb(busy, summary)
}

// enableProfileStore binds the server to dir/profile.json and restores any
// previously saved host, paths and encrypted router password into memory.
func (s *server) enableProfileStore(dir string) {
	s.enableProfileStoreWithLegacy(dir, "")
}

// enableProfileStoreWithLegacy binds the server to dir/profile.json and, when
// no profile exists there yet, seamlessly imports from legacyDir without
// removing legacy files.
func (s *server) enableProfileStoreWithLegacy(dir, legacyDir string) {
	p, pw, migrated := loadSavedProfileWithLegacy(dir, legacyDir)
	s.mu.Lock()
	s.profileDir = dir
	s.legacyWorkDir = legacyDir
	s.profile = p
	s.cfg.Host = firstNonEmpty(p.Host, "192.168.5.1")
	if profID := strings.TrimSpace(p.ProfileID); profID != "" && !strings.EqualFold(profID, "auto") {
		if prof, ok := ztecfg.ProfileByID(profID); ok {
			s.cfg.ProfileID = prof.ID
			s.cfg.ProfilePinned = true
		} else {
			s.cfg.ProfileID = ""
			s.cfg.ProfilePinned = false
		}
	} else {
		s.cfg.ProfileID = ""
		s.cfg.ProfilePinned = false
	}
	if isMobilePlatform(s.platform) {
		s.cfg.WorkDir = ""
		resolvedKey := s.resolveSSHKeyPath(p.SSHKeyPath)
		s.cfg.SSHKeyPath = resolvedKey
		migratedKey := s.persistSSHKeyPath(resolvedKey)
		if migratedKey != p.SSHKeyPath || p.WorkDir != "" {
			p.WorkDir = ""
			p.SSHKeyPath = migratedKey
			migrated = true
		}
	} else {
		s.cfg.WorkDir = p.WorkDir
		s.cfg.SSHKeyPath = p.SSHKeyPath
	}
	s.cfg.SSHHostKey = p.hostKeyFor(s.cfg.Host)
	s.cfg.Dropbear = p.Dropbear
	s.cfg.MirrorMode = p.MirrorMode
	s.cfg.MirrorPrefix = p.MirrorPrefix
	s.cfg.WebPassword = pw
	s.mu.Unlock()
	if migrated && dir != "" {
		if err := saveProfileToDisk(dir, p, pw); err == nil {
			loaded, _ := loadSavedProfile(dir)
			s.mu.Lock()
			s.profile = loaded
			s.mu.Unlock()
		}
	}
}

func (s *server) profileSnapshot() profileView {
	s.mu.Lock()
	defer s.mu.Unlock()
	effectiveWD := s.effectiveWorkDir(s.cfg.WorkDir)
	activeProfileID := strings.TrimSpace(s.cfg.ProfileID)
	savedProfileID := "auto"
	if s.cfg.ProfilePinned && activeProfileID != "" {
		savedProfileID = activeProfileID
	}
	firmware := ""
	if ins := s.lastInspect; ins != nil && strings.EqualFold(ins.Host, s.cfg.Host) && (ins.WebOK || ins.SSH.Authenticated) {
		firmware = strings.TrimSpace(ins.Firmware)
	}
	backup, _ := verifiedBackup(effectiveWD, s.cfg.Host, activeProfileID, firmware, s.lastInspect)
	lastDir := s.profile.LastBackupDir
	lastAt := s.profile.LastBackupAt
	if backup != nil {
		lastDir = filepath.Dir(backup.ConfigBinPath)
		if backup.CreatedAt != "" {
			lastAt = backup.CreatedAt
		}
	} else if activeProfileID != "" {
		lastDir = ""
		lastAt = ""
	}
	legacy := s.legacyWorkDir
	legacyOut := ""
	if legacy != "" && !strings.EqualFold(filepath.Clean(legacy), filepath.Clean(effectiveWD)) && dirHasArtifacts(legacy) {
		legacyOut = legacy
	}
	profDir := s.profileDir
	if profDir == "" {
		profDir = DefaultProfileDir()
	}
	activeHost := firstNonEmpty(s.cfg.Host, "192.168.5.1")
	return profileView{
		Host:             activeHost,
		ProfileID:        savedProfileID,
		ActiveProfileID:  activeProfileID,
		ProfilePinned:    s.cfg.ProfilePinned,
		WorkDir:          s.cfg.WorkDir,
		EffectiveWorkDir: effectiveWD,
		ProfileDir:       profDir,
		LegacyWorkDir:    legacyOut,
		Platform:         s.platform,
		StorageMode:      s.storageMode(),
		SSHKeyPath:       s.cfg.SSHKeyPath,
		SSHHostKey:       firstNonEmpty(s.profile.hostKeyFor(activeHost), s.cfg.SSHHostKey),
		Dropbear:         s.cfg.Dropbear,
		MirrorMode:       firstNonEmpty(s.cfg.MirrorMode, s.profile.MirrorMode, "auto"),
		MirrorPrefix:     firstNonEmpty(s.cfg.MirrorPrefix, s.profile.MirrorPrefix),
		HasSavedProfile:  s.profile.UpdatedAt != "" || s.profile.ProtectedPassword != "" || s.profile.LastBackupDir != "",
		RememberPassword: s.profile.RememberPassword,
		HasSavedPassword: s.profile.ProtectedPassword != "" && s.cfg.WebPassword != "",
		AutoBackup:       s.profile.AutoBackup,
		AutoCheckUpdate:  s.profile.autoCheckUpdateEnabled(),
		LastBackupDir:    lastDir,
		LastBackupAt:     lastAt,
	}
}

// randomToken returns a hex token of n bytes (2n characters).
func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("无法生成会话令牌: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// emit publishes an event to the ring buffer and every SSE subscriber.
func (s *server) emit(e workflow.Event) {
	e.Title = workflow.Redact(e.Title)
	e.Detail = workflow.Redact(e.Detail)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	if len(s.events) > 500 {
		s.events = s.events[len(s.events)-500:]
	}
	for ch := range s.subscribers {
		select {
		case ch <- e:
		default:
		}
	}
}

func (s *server) subscribe() chan workflow.Event {
	ch := make(chan workflow.Event, 64)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

func (s *server) unsubscribe(ch chan workflow.Event) {
	s.mu.Lock()
	if _, ok := s.subscribers[ch]; ok {
		delete(s.subscribers, ch)
		close(ch)
	}
	s.mu.Unlock()
}

func (s *server) setRunning(v bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v && s.running {
		return false
	}
	s.running = v
	return true
}

func (s *server) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

func (s *server) snapshotEvents() []workflow.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]workflow.Event(nil), s.events...)
}

func (s *server) setConfig(cfg serverConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
}

func (s *server) config() serverConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// routes builds the mux with the security middleware.
func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/icon.svg", s.handleStatic("icon.svg", "image/svg+xml"))
	mux.HandleFunc("/favicon.ico", s.handleStatic("icon.svg", "image/svg+xml"))
	mux.HandleFunc("/app.css", s.handleStatic("app.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/app.js", s.handleStatic("app.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/gateway/probe", s.handleGatewayProbe)
	mux.HandleFunc("/api/gateway/scan", s.handleGatewayScan)
	mux.HandleFunc("/api/capabilities", s.handleCapabilities)
	mux.HandleFunc("/api/profile", s.handleProfile)
	mux.HandleFunc("/api/profile/forget", s.handleForgetProfile)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/inspect", s.handleInspect)
	mux.HandleFunc("/api/reconnect/close", s.handleCloseChange)
	mux.HandleFunc("/api/backup", s.handleBackup)
	mux.HandleFunc("/api/backups", s.handleBackups)
	mux.HandleFunc("/api/backups/download", s.handleBackupDownload)
	mux.HandleFunc("/api/keys/download", s.handleKeyDownload)
	mux.HandleFunc("/api/upload", s.handleUpload)
	mux.HandleFunc("/api/telnet", s.handleTelnet)
	mux.HandleFunc("/api/ssh", s.handleSSH)
	mux.HandleFunc("/api/ssh/reset-host-key", s.handleResetSSHHostKey)
	mux.HandleFunc("/api/ssh/keys", s.handleSSHKeys)
	mux.HandleFunc("/api/ssh/keys/remove", s.handleSSHKeyRemove)
	mux.HandleFunc("/api/ssh/write-config", s.handleSSHWriteConfig)
	mux.HandleFunc("/api/lock-upgrade", s.handleLockUpgrade)
	mux.HandleFunc("/api/plugins/rescue", s.handlePluginRescue)
	mux.HandleFunc("/api/install", s.handleInstall)
	mux.HandleFunc("/api/install/preview", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Path    string `json:"path"`
			Lite    bool   `json:"lite"`
			Product string `json:"product"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		var (
			info workflow.LocalPackageInfo
			err  error
		)
		if prod := strings.TrimSpace(body.Product); prod != "" {
			info, err = workflow.PreviewLocalPackageForProduct(body.Path, prod)
		} else {
			info, err = workflow.PreviewLocalPackage(body.Path, body.Lite)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": info})
	})
	mux.HandleFunc("/api/restore", s.handleRestore)
	mux.HandleFunc("/api/restore/plan", s.handleRestorePlan)
	mux.HandleFunc("/api/panel-password", s.handlePanelPassword)
	mux.HandleFunc("/api/stock-tuning/authorize", s.handleStockTuningAuthorize)
	mux.HandleFunc("/api/stock-tuning/rollback", s.handleStockTuningRollback)
	mux.HandleFunc("/api/migration/export", s.handleMigrationExport)
	mux.HandleFunc("/api/migration/import", s.handleMigrationImport)
	mux.HandleFunc("/api/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("/api/updates/check", s.handleUpdatesCheck)
	mux.HandleFunc("/api/updates/self-update", s.handleToolSelfUpdate)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/artifacts", s.handleArtifacts)
	mux.HandleFunc("/api/discover", s.handleDiscover)
	mux.HandleFunc("/api/pick", s.handlePick)
	mux.HandleFunc("/api/open-dir", s.handleOpenDir)
	return s.security(mux)
}

func isReadOnlyAPIPath(p string) bool {
	switch p {
	case "/api/status",
		"/api/gateway/probe",
		"/api/gateway/scan",
		"/api/capabilities",
		"/api/profile",
		"/api/events",
		"/api/artifacts",
		"/api/discover",
		"/api/backups/download",
		"/api/keys/download",
		"/api/ssh/keys",
		"/api/migration/export",
		"/api/diagnostics",
		"/api/updates/check":
		return true
	default:
		return false
	}
}

// security enforces the loopback Host/Origin check plus the session token.
func (s *server) security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1) Host header must be a loopback host.
		if !isLoopbackHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		// 2) Origin, when present, must be the same loopback origin.
		if origin := r.Header.Get("Origin"); origin != "" {
			if !isLoopbackOrigin(origin) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		// 3) The root document bootstraps the cookie from ?token=.
		if r.URL.Path == "/" {
			if q := r.URL.Query().Get("token"); q != "" {
				if !s.validToken(q) {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ZTEPlus 工具箱 — 令牌已失效</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:12vh auto;padding:0 20px;line-height:1.6;color:#1f2937}h1{font-size:18px;margin-bottom:8px}p{color:#4b5563;font-size:14px}code{background:#f3f4f6;padding:2px 6px;border-radius:4px}</style></head><body><h1>页面令牌已失效（invalid token）</h1><p>常见于从浏览器收藏夹、历史记录打开了旧地址，或刚刚重启了工具箱进程。</p><p>请关闭此标签页后，<strong>重新双击打开 ZTEPlus 工具箱</strong>，使用它自动弹出的新页面即可。</p></body></html>`)
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name:     tokenCookie,
					Value:    s.token,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteStrictMode,
				})
				if portCookie := portCookieName(r.Host); portCookie != "" {
					http.SetCookie(w, &http.Cookie{
						Name:     portCookie,
						Value:    s.token,
						Path:     "/",
						HttpOnly: true,
						SameSite: http.SameSiteStrictMode,
					})
				}
				next.ServeHTTP(w, r)
				return
			}
		}
		// 4) Every API call needs a valid session token (Header, Bearer, Query, or Cookie).
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !s.authorized(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"ok":    false,
					"code":  "session_unauthorized",
					"error": "本机工具箱会话已失效或浏览器拦截了本地 Cookie：请关闭当前页面和残留的工具箱进程后重新双击打开；若仍提示此错误，请检查浏览器是否禁用了 127.0.0.1 的 Cookie，或更换浏览器重试。",
				})
				return
			}
		}
		// 5) State-changing calls must use POST (or DELETE on /api/backups).
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.URL.Path == "/api/backups" {
				if r.Method != http.MethodGet && r.Method != http.MethodDelete {
					http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
					return
				}
			} else if !isReadOnlyAPIPath(r.URL.Path) && r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// validToken compares the supplied token in constant time.
func (s *server) validToken(candidate string) bool {
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.token)) == 1
}

// portCookieName derives a port-scoped session cookie name (e.g.
// "zteplus_session_54321") so concurrent ZTEPlus-Tool instances on different
// 127.0.0.1 ports do not overwrite each other's session cookie (RFC 6265
// scopes cookies by host, not port).
func portCookieName(hostport string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(hostport))
	if err != nil || port == "" || len(port) > 5 || port[0] == '0' {
		return ""
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return ""
		}
		n = n*10 + int(port[i]-'0')
	}
	if n < 1 || n > 65535 {
		return ""
	}
	return tokenCookie + "_" + port
}

func (s *server) cookieAuthorized(r *http.Request) bool {
	if name := portCookieName(r.Host); name != "" {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			if s.validToken(c.Value) {
				return true
			}
		}
	}
	if c, err := r.Cookie(tokenCookie); err == nil && c.Value != "" {
		return s.validToken(c.Value)
	}
	return false
}

// authorized accepts X-ZTEPlus-Token, Authorization: Bearer <token>,
// ?token=<token>, or the HttpOnly session cookie (port-scoped or legacy).
func (s *server) authorized(r *http.Request) bool {
	if h := r.Header.Get("X-ZTEPlus-Token"); h != "" {
		return s.validToken(h)
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		const prefix = "Bearer "
		if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
			return s.validToken(strings.TrimSpace(auth[len(prefix):]))
		}
		return false
	}
	if q := r.URL.Query().Get("token"); q != "" {
		return s.validToken(q)
	}
	return s.cookieAuthorized(r)
}

func isLoopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return isLoopbackHost(u.Host)
}

// decodeJSON reads a bounded JSON body.
func decodeJSON(r *http.Request, v any) error {
	body := io.LimitReader(r.Body, maxBodyBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("请求体不是合法 JSON: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// apiError is the JSON error shape.
type apiError struct {
	OK    bool   `json:"ok"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, apiError{
		OK:    false,
		Code:  classifyDiagnosticError(err),
		Error: workflow.Redact(err.Error()),
	})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// --- handlers --------------------------------------------------------------

func (s *server) toolPlatformLabel() string {
	p := strings.ToLower(strings.TrimSpace(s.platform))
	if p == "android" || p == "ios" {
		return p + "/" + runtime.GOARCH
	}
	return runtime.GOOS + "/" + runtime.GOARCH
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "ui missing", http.StatusInternalServerError)
		return
	}
	ver := strings.TrimSpace(s.version)
	if ver == "" {
		ver = DefaultVersion
	}
	verLabel := ver
	if !strings.HasPrefix(strings.ToLower(verLabel), "v") {
		verLabel = "v" + verLabel
	}
	plat := s.toolPlatformLabel()
	stamp := fmt.Sprintf("ZTEPlus 工具箱 %s · %s", verLabel, plat)
	rendered := strings.NewReplacer(
		"{{TOOL_VERSION}}", html.EscapeString(ver),
		"{{TOOL_VERSION_LABEL}}", html.EscapeString(verLabel),
		"{{TOOL_PLATFORM}}", html.EscapeString(plat),
		"{{TOOL_ENV_STAMP}}", html.EscapeString(stamp),
	).Replace(string(data))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// A strict CSP: no external origins, no inline script beyond our own file.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'")
	_, _ = io.WriteString(w, rendered)
}

func (s *server) handleStatic(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := uiFiles.ReadFile("ui/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

func (s *server) aboutInfo() map[string]any {
	return map[string]any{
		"app_name":     "ZTEPlus 工具箱",
		"package_name": "ZTEPlus-Tool",
		"version":      s.version,
		"os":           runtime.GOOS,
		"arch":         runtime.GOARCH,
		"platform":     s.platform,
		"license":      "GNU GPL v3.0",
		"author":       "MiohalationM",
		"author_url":   "https://github.com/MiohalationM",
		"github_url":   "https://github.com/MiohalationM/zteplus",
		"project_url":  "https://github.com/MiohalationM/zteplus#readme",
		"releases_url": "https://github.com/MiohalationM/zteplus/releases",
		"issues_url":   "https://github.com/MiohalationM/zteplus/issues",
		"verification": "Ed25519 数字签名 + SHA-256（支持国内镜像自动回退）",
	}
}

func workflowErrorStatus(err error) int {
	if errors.Is(err, workflow.ErrPluginPlatformUnsupported) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func isCloudDownloadErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	return strings.Contains(msg, "下载发布清单失败") ||
		strings.Contains(msg, "下载 zteplus") ||
		strings.Contains(msg, "发布清单") ||
		strings.Contains(low, "manifest") ||
		strings.Contains(msg, "webadapter: 下载")
}

func isLocalPreflightErr(err error) bool {
	return errors.Is(err, workflow.ErrLocalPackageValidation)
}

func webLoginErrorDetail(res *workflow.InspectResult) string {
	if res == nil {
		return ""
	}
	const prefix = "原厂 Web 登录失败："
	for _, w := range res.Warnings {
		if strings.HasPrefix(w, prefix) {
			if d := strings.TrimSpace(workflow.Redact(strings.TrimPrefix(w, prefix))); d != "" {
				return d
			}
		}
	}
	if d := strings.TrimSpace(workflow.Redact(res.WebDetail)); d != "" && d != "登录失败" {
		return d
	}
	return ""
}

func inspectModelHint(res *workflow.InspectResult) string {
	if res == nil {
		return ""
	}
	model := strings.TrimSpace(res.Model)
	if model == "" || model == ztecfg.DefaultProfiles()[0].DisplayName {
		return ""
	}
	return model
}

func boardTypeFromInspect(res *workflow.InspectResult) string {
	if res == nil {
		return ""
	}
	for _, f := range res.Facts {
		if f.Name == "机型" && strings.TrimSpace(f.Value) != "" {
			return strings.TrimSpace(f.Value)
		}
	}
	return ""
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"version":         s.version,
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"platform":        s.platform,
		"storage_mode":    s.storageMode(),
		"capabilities":    s.capabilities(),
		"gateway":         s.gatewayInfo(),
		"profiles":        workflow.ProfileOptions(),
		"mirror_defaults": workflow.DefaultGitHubMirrorPrefixes,
		"running":         s.isRunning(),
		"about":           s.aboutInfo(),
		"cookie_auth":     s.cookieAuthorized(r),
	})
}

func (s *server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caps := s.capabilities()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"platform":           caps.Platform,
		"storage_mode":       caps.StorageMode,
		"native_picker":      caps.NativePicker,
		"native_dir_picker":  caps.NativeDirPicker,
		"can_open_dir":       caps.CanOpenDir,
		"can_install_apk":    caps.CanInstallAPK,
		"upload_supported":   caps.UploadSupported,
		"download_supported": caps.DownloadSupported,
	})
}

func (s *server) handleProfile(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": s.profileSnapshot(),
	})
}

func (s *server) handleForgetProfile(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.cfg.WebPassword = ""
	s.profile.ProtectedPassword = ""
	s.profile.RememberPassword = false
	dir := s.profileDir
	p := s.profile
	s.mu.Unlock()
	if dir != "" {
		if err := saveProfileToDisk(dir, p, ""); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": s.profileSnapshot(),
	})
}

func (s *server) handleConnect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host             string `json:"host"`
		ProfileID        string `json:"profile_id"`
		WebPassword      string `json:"web_password"`
		UseSavedPassword bool   `json:"use_saved_password"`
		RememberPassword *bool  `json:"remember_password"`
		AutoBackup       *bool  `json:"auto_backup"`
		WorkDir          string `json:"work_dir"`
		SSHKeyPath       string `json:"ssh_key_path"`
		Dropbear         string `json:"dropbear"`
		ResetHostKey     bool   `json:"reset_host_key"`
		TrustNewHostKey  bool   `json:"trust_new_host_key"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	host := firstNonEmpty(strings.TrimSpace(body.Host), s.config().Host, "192.168.5.1")
	if !isHostLike(host) {
		writeError(w, http.StatusBadRequest, errors.New("路由器地址格式不正确"))
		return
	}

	curCfg := s.config()
	pinned := curCfg.ProfilePinned
	inspectProfileID := ""
	if pinned {
		inspectProfileID = curCfg.ProfileID
	}
	if reqProf := strings.TrimSpace(body.ProfileID); reqProf != "" {
		if strings.EqualFold(reqProf, "auto") {
			pinned = false
			inspectProfileID = ""
		} else {
			prof, ok := ztecfg.ProfileByID(reqProf)
			if !ok {
				writeError(w, http.StatusBadRequest, fmt.Errorf("未知机型档案 %q", body.ProfileID))
				return
			}
			pinned = true
			inspectProfileID = prof.ID
		}
	}
	password := body.WebPassword
	usedSaved := false
	if password == "" && body.UseSavedPassword {
		savedHost := strings.TrimSpace(curCfg.Host)
		if curCfg.WebPassword != "" && savedHost != "" && !strings.EqualFold(savedHost, host) {
			writeError(w, http.StatusUnauthorized, errors.New("路由器地址已变更，请重新输入该路由器的原厂管理员密码"))
			return
		}
		password = curCfg.WebPassword
		usedSaved = password != ""
	}
	if password == "" {
		writeError(w, http.StatusBadRequest, errors.New("请输入原厂管理员密码"))
		return
	}

	s.mu.Lock()
	remember := s.profile.RememberPassword
	autoBackup := s.profile.AutoBackup
	s.mu.Unlock()
	if body.RememberPassword != nil {
		remember = *body.RememberPassword
	}
	if body.AutoBackup != nil {
		autoBackup = *body.AutoBackup
	}

	var opErr error
	emit, done, ok := s.startWorkflow(w, "connect", "正在连接并检测路由器")
	if !ok {
		return
	}
	defer func() { done(opErr) }()

	if body.ResetHostKey || body.TrustNewHostKey {
		s.resetSSHHostKey(host)
	}
	pinnedHostKey := s.hostKeyFor(host)

	if isMobilePlatform(s.platform) {
		body.WorkDir = ""
		body.SSHKeyPath = s.resolveSSHKeyPath(body.SSHKeyPath)
	}
	effectiveWD := s.effectiveWorkDir(body.WorkDir)
	req := workflow.Request{
		Host:        host,
		WebPassword: password,
		WorkDir:     effectiveWD,
		SSHKeyPath:  body.SSHKeyPath,
		SSHHostKey:  pinnedHostKey,
		SSHBindAddr: curCfg.SSHBindAddr,
		SSHUser:     curCfg.SSHUser,
		ProfileID:   inspectProfileID,
	}
	res, err := workflow.Inspect(r.Context(), req, s.deps, emit)
	if err != nil {
		opErr = err
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// A shared backup format (e.g. SR7410/SR7420) cannot validate a manual
	// selection. Reject a known mismatch even when auto-backup is disabled.
	if res.WebOK && pinned {
		if live, ok := ztecfg.ProfileByBoardOrModel(res.Model, boardTypeFromInspect(res)); ok && live.ID != inspectProfileID {
			opErr = fmt.Errorf("选择的机型档案 %s 与检测到的 %s（%s）不符，请改用自动识别", inspectProfileID, live.DisplayName, live.ID)
			writeError(w, http.StatusConflict, opErr)
			return
		}
	}
	s.setLastInspect(res)
	if !res.WebOK {
		msg := "原厂管理员密码错误或无法连接路由器原厂后台"
		if usedSaved {
			msg = "已保存的原厂密码验证失败或路由器暂不可达，请重新输入原厂管理员密码"
		}
		if noManagementContact(res) {
			msg = "设备暂未连通。请检查原路由器的 Wi-Fi 和管理地址，等待设备上线后再连接。"
		} else if detail := webLoginErrorDetail(res); detail != "" && !strings.Contains(msg, detail) {
			msg = msg + "：" + detail
		}
		opErr = errors.New(msg)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":            false,
			"error":         msg,
			"network_hints": res.NetworkHints,
		})
		return
	}
	if res.SSH.HostKeyFingerprint != "" {
		s.rememberSSHHostKey(host, res.SSH.HostKeyFingerprint)
		pinnedHostKey = res.SSH.HostKeyFingerprint
	}
	req.SSHHostKey = firstNonEmpty(s.hostKeyFor(host), pinnedHostKey)

	// Track whether Inspect positively identified the device model so we don't
	// prematurely lock BackupStock / PopulateInspectFromConfigBin to BE5100 when
	// Web DeviceInfo lacked a model string and config.bin's key can reveal SR7410.
	detectedProfileID := inspectProfileID
	if !pinned {
		if matched, ok := ztecfg.ProfileByBoardOrModel(inspectModelHint(res), boardTypeFromInspect(res)); ok {
			detectedProfileID = matched.ID
		}
	}
	backupReq := req
	backupReq.ProfileID = detectedProfileID

	var (
		autoBackupRes     *workflow.BackupResult
		existingBackupDir string
		existingBackupAt  string
		hasBackup         bool
	)
	// Only reuse an existing local backup when the live device model is already
	// known; otherwise take a fresh backup so a previous router's config.bin at
	// the same IP cannot skip auto-backup or poison model detection.
	current, previous := backupForInspection(req, detectedProfileID, res.Firmware, res)
	s.autoClearCompletedChange(res)
	review := s.reviewChange(res, current, previous)
	if current != nil && review == nil {
		existingBackupDir, existingBackupAt, hasBackup = filepath.Dir(current.ConfigBinPath), current.CreatedAt, true
	}
	skipUnregisteredAutoBackup := !pinned && res.Unregistered && ztecfg.HasExplicitBoardCode(res.Model)
	if autoBackup && !hasBackup && review == nil && !skipUnregisteredAutoBackup {
		EnsureDataDirNotice(effectiveWD)
		autoTitle := "首次连接自动备份路由器配置"
		if res.ZTEPlus.Installed || res.ZTEPlus.ConsoleOpen || res.SSH.Open {
			autoTitle = "首次连接自动保存当前配置快照"
		}
		workflow.Emit(emit, workflow.StepBackup, workflow.TotalSteps, autoTitle, host, workflow.LevelInfo, 92)
		bk, bkErr := workflow.BackupStock(r.Context(), backupReq, s.deps, emit)
		if bkErr != nil {
			var unregErr *workflow.UnregisteredDeviceError
			if errors.As(bkErr, &unregErr) && !pinned && res != nil {
				detectedProfileID = ""
				res.ProfileID = ""
				res.SupportTier = ""
				if res.Model == "" && unregErr.Model != "" {
					res.Model = unregErr.Model
				}
				if !res.Unregistered {
					res.Unregistered = true
					if observed := firstNonEmpty(unregErr.Model, res.Model); observed != "" {
						res.Warnings = append(res.Warnings,
							fmt.Sprintf("当前设备型号「%s」暂未登记适配，自动识别未套用其他机型档案；可导出脱敏排障报告提交适配，或由熟悉硬件的玩家在高级选项手动指定同平台档案并自行承担风险尝试", observed))
					}
				}
			}
			workflow.Emit(emit, workflow.StepBackup, workflow.TotalSteps, "自动备份未完成（可稍后手动备份）", workflow.Redact(bkErr.Error()), workflow.LevelWarn, 98)
		} else if bk != nil {
			autoBackupRes = bk
			existingBackupDir = bk.Dir
			existingBackupAt = time.Now().UTC().Format(time.RFC3339)
			if !pinned && bk.ProfileID != "" {
				detectedProfileID = bk.ProfileID
			}
			if !bk.CleanStock {
				workflow.Emit(emit, workflow.StepBackup, workflow.TotalSteps,
					"已保存当前配置快照（非出厂纯净版）",
					"路由器已安装插件，仅作本机配置留底，不影响其他设备使用", workflow.LevelInfo, 98)
			}
		}
	}
	if res != nil && !res.SSH.Authenticated && autoBackupRes != nil && autoBackupRes.ConfigPath != "" {
		// Only populate live facts from a config.bin freshly downloaded in this
		// request. Historical backups on disk may predate a restore or install
		// and must never stamp stale ZTEPlus/switch/Telnet states onto live status.
		popProfileID := ""
		if pinned {
			popProfileID = inspectProfileID
		}
		workflow.PopulateInspectFromConfigBin(res, autoBackupRes.ConfigPath, popProfileID)
		if !pinned && res.ProfileID != "" {
			detectedProfileID = res.ProfileID
		}
		s.setLastInspect(res)
	}
	activeProfileID := firstNonEmpty(detectedProfileID, res.ProfileID)
	if !pinned && activeProfileID != "" && res != nil {
		res.ProfileID = activeProfileID
	}
	s.enrichLANIPReachability(r.Context(), res)
	s.setLastInspect(res)

	// Password verified against the router: save active config & encrypted profile.
	nextCfg := curCfg
	nextCfg.Host = host
	nextCfg.WebPassword = password
	nextCfg.WorkDir = body.WorkDir
	nextCfg.SSHKeyPath = body.SSHKeyPath
	nextCfg.SSHHostKey = req.SSHHostKey
	nextCfg.ProfileID = activeProfileID
	nextCfg.ProfilePinned = pinned
	nextCfg.Dropbear = body.Dropbear
	s.setConfig(nextCfg)

	s.mu.Lock()
	if curCfg.Host != "" && !strings.EqualFold(curCfg.Host, host) {
		s.lastFailure = nil
	}
	nextProfile := s.profile
	nextProfile.Host = host
	if pinned {
		nextProfile.ProfileID = activeProfileID
	} else {
		nextProfile.ProfileID = ""
	}
	nextProfile.WorkDir = body.WorkDir
	nextProfile.SSHKeyPath = s.persistSSHKeyPath(body.SSHKeyPath)
	nextProfile.Dropbear = body.Dropbear
	nextProfile.RememberPassword = remember
	nextProfile.AutoBackup = autoBackup
	if req.SSHHostKey != "" {
		nextProfile.setHostKey(host, req.SSHHostKey)
	}
	if existingBackupDir != "" {
		nextProfile.LastBackupDir = existingBackupDir
	}
	if existingBackupAt != "" {
		nextProfile.LastBackupAt = existingBackupAt
	}
	dir := s.profileDir
	s.mu.Unlock()

	if dir != "" {
		if err := saveProfileToDisk(dir, nextProfile, password); err != nil {
			workflow.Emit(emit, workflow.StepDone, workflow.TotalSteps, "连接成功（本机密码保存失败）", workflow.Redact(err.Error()), workflow.LevelWarn, 100)
		} else {
			loaded, _ := loadSavedProfile(dir)
			s.mu.Lock()
			s.profile = loaded
			s.mu.Unlock()
		}
	} else {
		s.mu.Lock()
		s.profile = nextProfile
		s.mu.Unlock()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"data":            res,
		"profile":         s.profileSnapshot(),
		"backup":          autoBackupRes,
		"existing_backup": existingBackupDir,
		"reconnect":       review,
	})
}

func (s *server) handlePluginRescue(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action     workflow.PluginAction `json:"action"`
		Host       string                `json:"host"`
		ID         string                `json:"id"`
		ETag       string                `json:"etag"`
		Profile    string                `json:"profile_id"`
		SSHKeyPath string                `json:"ssh_key_path"`
		Confirm    bool                  `json:"confirm"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	switch body.Action {
	case workflow.PluginStatus:
	case workflow.PluginDisableAll, workflow.PluginRecover, workflow.PluginDirect, workflow.PluginRestart,
		workflow.PluginStop, workflow.PluginRevoke, workflow.PluginDelete, workflow.PluginRollback:
		if !body.Confirm {
			writeError(w, http.StatusBadRequest, errors.New("请先确认插件维护操作"))
			return
		}
	default:
		writeError(w, http.StatusBadRequest, errors.New("未知的插件维护操作"))
		return
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, "plugin-rescue", "正在检查插件和维护通道")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	// Project only SSH settings. No Web authentication or backup lookup.
	s.mu.Lock()
	req := workflow.Request{
		Host: firstNonEmpty(s.cfg.Host, "192.168.5.1"), ProfileID: s.cfg.ProfileID,
		WorkDir: s.effectiveWorkDir(s.cfg.WorkDir), SSHKeyPath: s.cfg.SSHKeyPath,
		SSHHostKey: s.cfg.SSHHostKey, SSHBindAddr: s.cfg.SSHBindAddr, SSHUser: s.cfg.SSHUser,
	}
	pinned := s.cfg.ProfilePinned
	s.mu.Unlock()
	targetHost := strings.TrimSpace(body.Host)
	if targetHost == "" {
		opErr = errors.New("目标路由器已改变，请核对后重试")
		writeError(w, http.StatusConflict, opErr)
		return
	}
	if !isHostLike(targetHost) {
		opErr = errors.New("路由器地址格式不正确")
		writeError(w, http.StatusBadRequest, opErr)
		return
	}
	if targetHost != req.Host {
		last := s.getLastInspect()
		ip := net.ParseIP(targetHost)
		allowConnectGateOverride := (last == nil || (!last.WebOK && !last.SSH.Authenticated)) &&
			ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast())
		if !allowConnectGateOverride {
			opErr = errors.New("目标路由器已改变，请核对后重试")
			writeError(w, http.StatusConflict, opErr)
			return
		}
		req.Host = targetHost
		req.SSHHostKey = s.hostKeyFor(targetHost)
	} else if req.SSHHostKey == "" {
		req.SSHHostKey = s.hostKeyFor(req.Host)
	}
	if keyPath := strings.TrimSpace(body.SSHKeyPath); keyPath != "" {
		req.SSHKeyPath = keyPath
	}
	if body.Profile != "" && body.Profile != "auto" {
		if pinned && req.ProfileID != "" && body.Profile != req.ProfileID {
			opErr = errors.New("机型已改变，请核对后重试")
			writeError(w, http.StatusConflict, opErr)
			return
		}
		req.ProfileID = body.Profile
	}
	if body.Action != workflow.PluginStatus {
		if err := s.unregisteredWriteError(r, req); err != nil {
			opErr = err
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	res, err := workflow.RescueSelection(r.Context(), req, s.deps, body.Action, body.ID, body.ETag, emit)
	if err != nil {
		opErr = err
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) handlePanelPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NewPassword string `json:"new_password"`
		Clear       bool   `json:"clear"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !body.Clear && len(body.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, errors.New("面板新密码至少需要 8 个字符"))
		return
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, "panel-password", "正在重置面板密码")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	if err := s.unregisteredWriteError(r, req); err != nil {
		opErr = err
		writeError(w, http.StatusBadRequest, err)
		return
	}
	res, err := workflow.ResetPanelPassword(r.Context(), req, s.deps, workflow.ResetPanelPasswordOptions{
		NewPassword: body.NewPassword,
		Clear:       body.Clear,
	}, emit)
	if err != nil {
		opErr = err
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) handleConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host             *string `json:"host"`
		WebPassword      *string `json:"web_password"`
		WorkDir          *string `json:"work_dir"`
		SSHKeyPath       *string `json:"ssh_key_path"`
		SSHHostKey       *string `json:"ssh_host_key"`
		ResetHostKey     bool    `json:"reset_host_key"`
		TrustNewHostKey  bool    `json:"trust_new_host_key"`
		SSHBindAddr      *string `json:"ssh_bind_addr"`
		SSHUser          *string `json:"ssh_user"`
		ProfileID        *string `json:"profile_id"`
		Dropbear         *string `json:"dropbear"`
		ManifestURL      *string `json:"manifest_url"`
		MirrorMode       *string `json:"mirror_mode"`
		MirrorPrefix     *string `json:"mirror_prefix"`
		RememberPassword *bool   `json:"remember_password"`
		AutoBackup       *bool   `json:"auto_backup"`
		AutoCheckUpdate  *bool   `json:"auto_check_update"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if body.Host != nil && *body.Host != "" && !isHostLike(*body.Host) {
		writeError(w, http.StatusBadRequest, errors.New("路由器地址格式不正确"))
		return
	}
	prev := s.config()
	mirrorMode := firstNonEmpty(prev.MirrorMode, "auto")
	if body.MirrorMode != nil {
		if mm := strings.ToLower(strings.TrimSpace(*body.MirrorMode)); mm != "" {
			mirrorMode = mm
		}
	}
	switch mirrorMode {
	case "auto", "mirror", "direct":
	default:
		writeError(w, http.StatusBadRequest, fmt.Errorf("未知的镜像模式 %q（仅支持 auto | mirror | direct）", mirrorMode))
		return
	}
	mirrorPrefix := prev.MirrorPrefix
	if body.MirrorPrefix != nil {
		mirrorPrefix = strings.TrimSpace(*body.MirrorPrefix)
	}
	if mirrorPrefix != "" {
		if _, err := workflow.MirrorCandidates(workflow.DefaultManifestURL, mirrorMode, mirrorPrefix); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	nextHost := firstNonEmpty(prev.Host, "192.168.5.1")
	if body.Host != nil {
		nextHost = firstNonEmpty(strings.TrimSpace(*body.Host), prev.Host, "192.168.5.1")
	}
	hostChanged := strings.TrimSpace(prev.Host) != "" && !strings.EqualFold(strings.TrimSpace(prev.Host), nextHost)
	pw := prev.WebPassword
	hasNewPassword := body.WebPassword != nil && *body.WebPassword != ""
	if hasNewPassword {
		pw = *body.WebPassword
	} else if hostChanged {
		pw = ""
	}
	hostKey := s.hostKeyFor(nextHost)
	if body.ResetHostKey || body.TrustNewHostKey {
		hostKey = ""
	} else if body.SSHHostKey != nil && strings.TrimSpace(*body.SSHHostKey) != "" {
		hostKey = strings.TrimSpace(*body.SSHHostKey)
	}
	nextProfileID := prev.ProfileID
	nextPinned := prev.ProfilePinned
	if !nextPinned && !strings.EqualFold(nextHost, prev.Host) {
		nextProfileID = ""
	}
	if body.ProfileID != nil {
		if reqProf := strings.TrimSpace(*body.ProfileID); reqProf != "" {
			if strings.EqualFold(reqProf, "auto") {
				nextPinned = false
				nextProfileID = ""
			} else {
				prof, ok := ztecfg.ProfileByID(reqProf)
				if !ok {
					writeError(w, http.StatusBadRequest, fmt.Errorf("未知机型档案 %q", *body.ProfileID))
					return
				}
				nextPinned = true
				nextProfileID = prof.ID
			}
		}
	}
	workDir := prev.WorkDir
	if body.WorkDir != nil && !isMobilePlatform(s.platform) {
		workDir = *body.WorkDir
	}
	sshKeyPath := prev.SSHKeyPath
	if body.SSHKeyPath != nil {
		sshKeyPath = s.resolveSSHKeyPath(*body.SSHKeyPath)
	}
	sshBindAddr := prev.SSHBindAddr
	if body.SSHBindAddr != nil {
		sshBindAddr = *body.SSHBindAddr
	}
	sshUser := prev.SSHUser
	if body.SSHUser != nil {
		sshUser = *body.SSHUser
	}
	dropbear := prev.Dropbear
	if body.Dropbear != nil {
		dropbear = *body.Dropbear
	}
	manifestURL := prev.ManifestURL
	if body.ManifestURL != nil {
		manifestURL = *body.ManifestURL
	}
	next := serverConfig{
		Host:          nextHost,
		WebPassword:   pw,
		WorkDir:       workDir,
		SSHKeyPath:    sshKeyPath,
		SSHHostKey:    hostKey,
		SSHBindAddr:   sshBindAddr,
		SSHUser:       sshUser,
		ProfileID:     nextProfileID,
		ProfilePinned: nextPinned,
		Dropbear:      dropbear,
		ManifestURL:   manifestURL,
		MirrorMode:    mirrorMode,
		MirrorPrefix:  mirrorPrefix,
	}
	persistedSSHKeyPath := s.persistSSHKeyPath(next.SSHKeyPath)

	s.mu.Lock()
	p := s.profile
	if p.SSHHostKeys != nil {
		cp := make(map[string]string, len(p.SSHHostKeys))
		for k, v := range p.SSHHostKeys {
			cp[k] = v
		}
		p.SSHHostKeys = cp
	}
	p.Host = next.Host
	if hostChanged && !hasNewPassword {
		p.ProtectedPassword = ""
	}
	if next.ProfilePinned {
		p.ProfileID = next.ProfileID
	} else {
		p.ProfileID = ""
	}
	p.WorkDir = next.WorkDir
	p.SSHKeyPath = persistedSSHKeyPath
	p.Dropbear = next.Dropbear
	p.MirrorMode = next.MirrorMode
	p.MirrorPrefix = next.MirrorPrefix
	if body.ResetHostKey || body.TrustNewHostKey {
		p.clearHostKey(next.Host)
	} else if hostKey != "" {
		p.setHostKey(next.Host, hostKey)
	} else {
		p.SSHHostKey = p.hostKeyFor(next.Host)
	}
	if body.RememberPassword != nil {
		p.RememberPassword = *body.RememberPassword
	}
	if body.AutoBackup != nil {
		p.AutoBackup = *body.AutoBackup
	}
	if body.AutoCheckUpdate != nil {
		v := *body.AutoCheckUpdate
		p.AutoCheckUpdate = &v
	}
	dir := s.profileDir
	if dir != "" {
		if err := saveProfileToDisk(dir, p, next.WebPassword); err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusInternalServerError, fmt.Errorf("保存本机配置失败: %w", err))
			return
		}
	}
	s.cfg = next
	s.profile = p
	s.mu.Unlock()

	// Never echo the password back.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": s.profileSnapshot()})
}

// isHostLike rejects obviously invalid router addresses without being strict
// about IPv6 forms.
func isHostLike(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 255 {
		return false
	}
	for _, r := range host {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r == '.', r == ':', r == '-', r == '[', r == ']':
		default:
			return false
		}
	}
	return true
}

// requestFromConfig builds a workflow.Request from the stored config.
// When the user has not pinned a profile (ProfilePinned=false), ProfileID is
// intentionally left empty so every workflow re-detects the live router model
// instead of locking onto an earlier device at the same IP.
func (s *server) requestFromConfig() workflow.Request {
	cfg := s.config()
	host := firstNonEmpty(cfg.Host, "192.168.5.1")
	hostKey := firstNonEmpty(cfg.SSHHostKey, s.hostKeyFor(host))
	reqProfileID := ""
	if cfg.ProfilePinned {
		reqProfileID = cfg.ProfileID
	}
	return workflow.Request{
		Host:        host,
		WebPassword: cfg.WebPassword,
		WorkDir:     s.effectiveWorkDir(cfg.WorkDir),
		SSHKeyPath:  cfg.SSHKeyPath,
		SSHHostKey:  hostKey,
		SSHBindAddr: cfg.SSHBindAddr,
		SSHUser:     cfg.SSHUser,
		ProfileID:   reqProfileID,
	}
}

func (s *server) hostKeyFor(host string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := firstNonEmpty(strings.TrimSpace(host), s.cfg.Host, "192.168.5.1")
	if fp := s.profile.hostKeyFor(h); fp != "" {
		return fp
	}
	if strings.EqualFold(firstNonEmpty(s.cfg.Host, "192.168.5.1"), h) {
		return strings.TrimSpace(s.cfg.SSHHostKey)
	}
	return ""
}

// rememberSSHHostKey pins the verified/TOFU-captured SSH host key fingerprint
// per router host in memory and in profile.json.
func (s *server) rememberSSHHostKey(host, fingerprint string) {
	fp := strings.TrimSpace(fingerprint)
	if fp == "" {
		return
	}
	s.mu.Lock()
	h := firstNonEmpty(strings.TrimSpace(host), s.cfg.Host, "192.168.5.1")
	activeHost := firstNonEmpty(s.cfg.Host, "192.168.5.1")
	changed := s.profile.hostKeyFor(h) != fp
	s.profile.setHostKey(h, fp)
	if strings.EqualFold(h, activeHost) {
		if s.cfg.SSHHostKey != fp {
			changed = true
		}
		s.cfg.SSHHostKey = fp
	}
	dir := s.profileDir
	p := s.profile
	pw := s.cfg.WebPassword
	s.mu.Unlock()
	if changed && dir != "" {
		_ = saveProfileToDisk(dir, p, pw)
	}
}

// resetSSHHostKey clears a pinned host key for host so the next verified SSH
// connection can re-pair via TOFU.
func (s *server) resetSSHHostKey(host string) {
	s.mu.Lock()
	h := firstNonEmpty(strings.TrimSpace(host), s.cfg.Host, "192.168.5.1")
	activeHost := firstNonEmpty(s.cfg.Host, "192.168.5.1")
	s.profile.clearHostKey(h)
	if strings.EqualFold(h, activeHost) {
		s.cfg.SSHHostKey = ""
	}
	dir := s.profileDir
	p := s.profile
	pw := s.cfg.WebPassword
	s.mu.Unlock()
	if dir != "" {
		_ = saveProfileToDisk(dir, p, pw)
	}
}

func (s *server) handleResetSSHHostKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	host := firstNonEmpty(strings.TrimSpace(body.Host), s.config().Host, "192.168.5.1")
	if !isHostLike(host) {
		writeError(w, http.StatusBadRequest, errors.New("路由器地址格式不正确"))
		return
	}
	s.resetSSHHostKey(host)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"host":    host,
		"profile": s.profileSnapshot(),
	})
}

// rememberSSHKey updates the active in-memory and saved SSH key path after a
// successful SSH bootstrap so subsequent actions immediately use it.
func (s *server) rememberSSHKey(keyPath string) {
	keyPath = s.resolveSSHKeyPath(keyPath)
	if keyPath == "" {
		return
	}
	s.mu.Lock()
	s.cfg.SSHKeyPath = keyPath
	s.profile.SSHKeyPath = s.persistSSHKeyPath(keyPath)
	dir := s.profileDir
	p := s.profile
	pw := s.cfg.WebPassword
	s.mu.Unlock()
	if dir != "" {
		_ = saveProfileToDisk(dir, p, pw)
	}
}

// startWorkflow guards concurrency, records a strictly redacted operational
// summary for diagnostics, notifies HostHooks.OnActivityChange on
// start/stage/completion, and returns the emit and teardown functions.
func (s *server) startWorkflow(w http.ResponseWriter, action, initialSummary string) (workflow.ProgressFunc, func(error), bool) {
	if !s.setRunning(true) {
		writeError(w, http.StatusConflict, errors.New("已有任务在运行，请等待完成"))
		return nil, nil, false
	}
	started := time.Now().UTC()
	op := &DiagnosticOperationSummary{
		Action:    normalizeDiagnosticAction(action),
		Outcome:   "running",
		StartedAt: started.Format(time.RFC3339),
		LastStep:  truncateRunes(sanitizeDiagnosticText(initialSummary), maxDiagnosticTrailRunes),
	}
	s.mu.Lock()
	s.lastOp = cloneDiagnosticOp(op)
	s.mu.Unlock()

	s.notifyActivity(true, initialSummary)
	var opMu sync.Mutex
	ipMap := &diagIPRedactor{}
	lastStepNum := workflow.Step(-1)
	lastTitle := ""
	lastLevel := workflow.Level("")
	collapsedTicks := 0
	emit := func(e workflow.Event) {
		s.emit(e)
		opMu.Lock()
		cleanTitle := sanitizeDiagnosticTextWithIPs(e.Title, ipMap)
		if cleanTitle != "" {
			stepLine := cleanTitle
			if e.Step > 0 && e.Total > 0 {
				stepLine = fmt.Sprintf("[%d/%d] %s", e.Step, e.Total, cleanTitle)
			}
			if e.Percent > 0 && e.Percent <= 100 {
				stepLine = fmt.Sprintf("%s (%d%%)", stepLine, e.Percent)
			}
			trailLine := stepLine
			if e.Level == workflow.LevelWarn || e.Level == workflow.LevelError {
				tag := "WARN"
				if e.Level == workflow.LevelError {
					tag = "ERROR"
				}
				if detail := truncateRunes(sanitizeDiagnosticTextWithIPs(e.Detail, ipMap), 220); detail != "" {
					trailLine = fmt.Sprintf("%s [%s] %s", stepLine, tag, detail)
				} else {
					trailLine = fmt.Sprintf("%s [%s]", stepLine, tag)
				}
			} else if detail := truncateRunes(sanitizeDiagnosticTextWithIPs(e.Detail, ipMap), 90); detail != "" {
				trailLine = fmt.Sprintf("%s — %s", stepLine, detail)
			}

			op.LastStep = truncateRunes(stepLine, maxDiagnosticTrailRunes)
			sameInfoProgress := e.Level == workflow.LevelInfo &&
				lastLevel == workflow.LevelInfo &&
				e.Step == lastStepNum &&
				cleanTitle == lastTitle &&
				len(op.Trail) > 0
			if sameInfoProgress {
				collapsedTicks++
				collapsed := fmt.Sprintf("%s（已折叠 %d 条进度）", trailLine, collapsedTicks)
				op.Trail[len(op.Trail)-1] = truncateRunes(collapsed, maxDiagnosticTrailRunes)
			} else {
				collapsedTicks = 0
				trimmed := truncateRunes(trailLine, maxDiagnosticTrailRunes)
				if len(op.Trail) == 0 || op.Trail[len(op.Trail)-1] != trimmed {
					op.Trail = append(op.Trail, trimmed)
					if len(op.Trail) > maxDiagnosticTrailItems {
						op.Trail = append([]string(nil), op.Trail[len(op.Trail)-maxDiagnosticTrailItems:]...)
					}
				}
			}
			lastStepNum = e.Step
			lastTitle = cleanTitle
			lastLevel = e.Level
			snap := cloneDiagnosticOp(op)
			opMu.Unlock()

			s.mu.Lock()
			s.lastOp = snap
			s.mu.Unlock()
		} else {
			opMu.Unlock()
		}
		if title := strings.TrimSpace(e.Title); title != "" {
			summary := title
			if e.Percent > 0 && e.Percent <= 100 {
				summary = fmt.Sprintf("%s (%d%%)", title, e.Percent)
			}
			s.notifyActivity(true, summary)
		}
	}
	done := func(err error) {
		finished := time.Now().UTC()
		opMu.Lock()
		op.FinishedAt = finished.Format(time.RFC3339)
		op.DurationMS = max(0, finished.Sub(started).Milliseconds())
		if err != nil {
			op.Outcome = "error"
			op.ErrorCode = classifyDiagnosticError(err)
			op.ErrorSummary = sanitizeDiagnosticTextWithIPs(err.Error(), ipMap)
		} else {
			op.Outcome = "ok"
		}
		snap := cloneDiagnosticOp(op)
		opMu.Unlock()

		s.mu.Lock()
		s.lastOp = snap
		if err != nil {
			s.lastFailure = cloneDiagnosticOp(snap)
		} else if s.lastFailure != nil && s.lastFailure.Action == snap.Action {
			s.lastFailure = nil
		}
		s.mu.Unlock()

		s.setRunning(false)
		s.notifyActivity(false, "")
	}
	return emit, done, true
}

// startQuietInspect guards concurrency for background status refreshes
// without broadcasting SSE progress events that would overwrite an active or
// failed workflow's progress bar and timeline on the UI, and without clobbering
// s.lastOp / s.lastFailure or flashing Android foreground activity.
func (s *server) startQuietInspect(w http.ResponseWriter) (workflow.ProgressFunc, func(error), bool) {
	if !s.setRunning(true) {
		writeError(w, http.StatusConflict, errors.New("已有任务在运行，请等待完成"))
		return nil, nil, false
	}
	done := func(error) {
		s.setRunning(false)
	}
	return nil, done, true
}

func (s *server) handleInspect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Quiet bool `json:"quiet"`
	}
	if r.Body != nil {
		// /api/inspect accepts an empty body or optional {"quiet":true}.
		_ = decodeJSON(r, &body)
	}
	var (
		opErr error
		emit  workflow.ProgressFunc
		done  func(error)
		ok    bool
	)
	if body.Quiet {
		emit, done, ok = s.startQuietInspect(w)
	} else {
		emit, done, ok = s.startWorkflow(w, "inspect", "正在检测路由器状态")
	}
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	cfg := s.config()
	req := s.requestFromConfig()
	if !cfg.ProfilePinned {
		req.ProfileID = ""
	}
	res, err := workflow.Inspect(r.Context(), req, s.deps, emit)
	if err != nil {
		opErr = err
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if res != nil && res.SSH.HostKeyFingerprint != "" {
		s.rememberSSHHostKey(firstNonEmpty(res.Host, req.Host), res.SSH.HostKeyFingerprint)
	}
	var review *reconnectView
	if noManagementContact(res) {
		// In auto mode Inspect starts with the default profile even when no
		// device replied. Never claim that model or load its stored facts.
		if !cfg.ProfilePinned {
			res.ProfileID, res.SupportTier, res.Model = "", "", ""
		}
		review = s.reviewChange(res, nil, false)
	} else if res != nil {
		matchedProfile := ""
		if cfg.ProfilePinned {
			matchedProfile = cfg.ProfileID
		} else if matched, ok := ztecfg.ProfileByBoardOrModel(inspectModelHint(res), boardTypeFromInspect(res)); ok {
			matchedProfile = matched.ID
		} else if cfg.ProfileID != "" && res.Unregistered && res.ProfileID == "" && !ztecfg.HasExplicitBoardCode(res.Model) {
			prev := s.getLastInspect()
			if prof, ok := ztecfg.ProfileByID(cfg.ProfileID); ok && prev != nil && !prev.Unregistered && !res.SSH.HostKeyChanged &&
				strings.EqualFold(prev.Host, res.Host) &&
				strings.EqualFold(prev.ProfileID, prof.ID) &&
				strings.TrimSpace(prev.Serial) == strings.TrimSpace(res.Serial) &&
				strings.EqualFold(strings.TrimSpace(prev.Firmware), strings.TrimSpace(res.Firmware)) &&
				(strings.EqualFold(strings.TrimSpace(prev.Model), strings.TrimSpace(res.Model)) || (strings.TrimSpace(res.Model) == "" && strings.EqualFold(strings.TrimSpace(prev.Model), strings.TrimSpace(prof.DisplayName)))) {
				var prevBackup *BackupEntry
				if strings.TrimSpace(res.Serial) != "" || res.SSH.Authenticated {
					prevBackup, _ = backupForInspection(req, cfg.ProfileID, res.Firmware, res)
				} else {
					prevBackup, _ = verifiedBackup(req.WorkDir, req.HostOrDefault(), cfg.ProfileID, strings.TrimSpace(res.Firmware))
				}
				if prevBackup != nil {
					matchedProfile = prof.ID
					workflow.ReconcileInspectProfile(res, prof)
				}
			}
		}
		current, previous := backupForInspection(req, matchedProfile, res.Firmware, res)
		s.autoClearCompletedChange(res)
		review = s.reviewChange(res, current, previous)
		// Never populate live ZTEPlus/switch/Telnet states from a historical
		// local backup on disk: it can predate a full restore or reinstall and
		// contradict the live router probe.
	}
	if res != nil && !cfg.ProfilePinned && (res.ProfileID != "" || res.Unregistered) {
		s.mu.Lock()
		if !s.cfg.ProfilePinned {
			s.cfg.ProfileID = res.ProfileID
		}
		s.mu.Unlock()
	}
	s.enrichLANIPReachability(r.Context(), res)
	s.setLastInspect(res)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect": review})
}

func (s *server) handleBackup(w http.ResponseWriter, r *http.Request) {
	var opErr error
	emit, done, ok := s.startWorkflow(w, "backup", "正在备份原厂配置")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	if err := s.unregisteredAutoError(req); err != nil {
		opErr = err
		writeError(w, http.StatusBadRequest, err)
		return
	}
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.BackupStock(r.Context(), req, s.deps, emit)
	if err != nil {
		opErr = err
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if res != nil && res.Dir != "" {
		s.mu.Lock()
		s.profile.LastBackupDir = res.Dir
		s.profile.LastBackupAt = time.Now().UTC().Format(time.RFC3339)
		dir := s.profileDir
		p := s.profile
		pw := s.cfg.WebPassword
		s.mu.Unlock()
		if dir != "" {
			_ = saveProfileToDisk(dir, p, pw)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) unregisteredAutoError(req workflow.Request) error {
	if strings.TrimSpace(req.ProfileID) != "" {
		return nil
	}
	ins := s.getLastInspect()
	if ins == nil || !ins.Unregistered || ins.ProfileID != "" {
		return nil
	}
	if !strings.EqualFold(ins.Host, req.HostOrDefault()) {
		return nil
	}
	if label := strings.TrimSpace(ins.Model); label != "" {
		return fmt.Errorf("当前设备型号「%s」暂未登记适配，自动识别模式已拦截操作；如确认同平台并愿自担风险尝试，请在「高级选项 → 路由器机型档案」手动指定固定机型", label)
	}
	return errors.New("当前设备暂未登记适配，自动识别模式已拦截操作；如确认同平台并愿自担风险尝试，请在「高级选项 → 路由器机型档案」手动指定固定机型")
}

func (s *server) unregisteredWriteError(r *http.Request, req workflow.Request) error {
	if err := s.unregisteredAutoError(req); err != nil {
		return err
	}
	if strings.TrimSpace(req.ProfileID) == "" {
		return nil
	}
	ins := s.getLastInspect()
	if ins == nil || !ins.Unregistered || !strings.EqualFold(ins.Host, req.HostOrDefault()) {
		return nil
	}
	if r == nil || strings.TrimSpace(r.Header.Get("X-ZTEPlus-Force-Try")) != "1" {
		return errors.New("当前为未登记机型强行套用模式，执行写入前请先勾选并确认风险免责声明")
	}
	return nil
}

func (s *server) beginChangeError(r *http.Request, req workflow.Request, action string) error {
	if err := s.unregisteredWriteError(r, req); err != nil {
		return err
	}
	return beginChangeError(req, action)
}

func beginChangeError(req workflow.Request, action string) error {
	if p, ok := ztecfg.ProfileByID(req.ProfileID); ok && req.ProfileID != "" {
		c := p.Capabilities()
		if (action == "ssh" && !c.CanSSH) || (action == "install" && !c.CanInstall) ||
			(action == "restore-standard" && !c.CanRestoreStandard) || (action == "upgrade-lock" && !c.CanLockUpgrade) ||
			((action == "authorize" || action == "rollback") && !c.CanStockTuning) {
			return workflow.ErrPluginPlatformUnsupported
		}
	}
	return errors.New("无法保存本机任务记录，未开始操作")
}

func (s *server) handleTelnet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enable bool `json:"enable"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	summary := "正在关闭 Telnet"
	action := "telnet-off"
	if body.Enable {
		summary = "正在开启 LAN Telnet"
		action = "telnet-on"
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, action, summary)
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	receipt, ok := s.beginChangeForRequest(w, r, req, action)
	if !ok {
		opErr = s.beginChangeError(r, req, action)
		return
	}
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.SetTelnet(r.Context(), req, s.deps, body.Enable, emit)
	if err != nil {
		opErr = err
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect_receipt": receipt})
}

func (s *server) handleSSH(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LockUpgrade     *bool  `json:"lock_upgrade"`
		KeepTelnet      bool   `json:"keep_telnet"`
		ForceKey        bool   `json:"force_key"`
		ForceReinstall  bool   `json:"force_reinstall"`
		ReplaceAllKeys  bool   `json:"replace_all_keys"`
		ChainStockUU    bool   `json:"chain_stock_uu"`
		ResetHostKey    bool   `json:"reset_host_key"`
		TrustNewHostKey bool   `json:"trust_new_host_key"`
		DropbearPath    string `json:"dropbear_path"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	opts := workflow.SetupSSHOptions{
		LockUpgrade:    true,
		KeepTelnet:     body.KeepTelnet,
		ForceKey:       body.ForceKey,
		ForceReinstall: body.ForceReinstall,
		ReplaceAllKeys: body.ReplaceAllKeys,
		ChainStockUU:   body.ChainStockUU,
	}
	if body.LockUpgrade != nil {
		opts.LockUpgrade = *body.LockUpgrade
	}
	opts.DropbearPath = firstNonEmpty(body.DropbearPath, s.config().Dropbear)
	var opErr error
	emit, done, ok := s.startWorkflow(w, "ssh", "正在固化 SSH 服务")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	receipt, ok := s.beginChangeForRequest(w, r, req, "ssh")
	if !ok {
		opErr = s.beginChangeError(r, req, "ssh")
		return
	}
	if body.ResetHostKey || body.TrustNewHostKey {
		s.resetSSHHostKey(req.Host)
		req.SSHHostKey = ""
	}
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.SetupSSH(r.Context(), req, s.deps, opts, emit)
	if err != nil {
		opErr = err
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			_ = s.clearChange(receipt)
			writeJSON(w, workflowErrorStatus(err), map[string]any{
				"ok":         false,
				"error":      workflow.Redact(err.Error()),
				"error_code": "host_key_changed",
			})
			return
		}
		if errors.Is(err, workflow.ErrStockUUConflict) {
			telnetLeftOpen := workflow.IsStockUUConflictTelnetLeftOpen(err)
			if !telnetLeftOpen {
				_ = s.clearChange(receipt)
			}
			resp := map[string]any{
				"ok":         false,
				"error":      workflow.Redact(err.Error()),
				"error_code": "stock_uu_conflict",
			}
			if telnetLeftOpen {
				resp["telnet_left_open"] = true
			}
			writeJSON(w, workflowErrorStatus(err), resp)
			return
		}
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	s.rememberSSHKey(res.KeyPath)
	if res.HostKeyFingerprint != "" {
		s.rememberSSHHostKey(req.Host, res.HostKeyFingerprint)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"data":              res,
		"ssh_command":       BuildSSHCommand(req.Host, res.User, res.KeyPath),
		"reconnect_receipt": receipt,
	})
}

func (s *server) handleLockUpgrade(w http.ResponseWriter, r *http.Request) {
	var opErr error
	emit, done, ok := s.startWorkflow(w, "upgrade-lock", "正在关闭原厂自动升级")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	receipt, ok := s.beginChangeForRequest(w, r, req, "upgrade-lock")
	if !ok {
		opErr = s.beginChangeError(r, req, "upgrade-lock")
		return
	}
	res, err := workflow.LockUpgradeSwitches(r.Context(), req, s.deps, emit)
	if err != nil {
		opErr = err
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect_receipt": receipt})
}

func (s *server) handleStockTuningAuthorize(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExternalExported *bool `json:"external_exported"`
		AllowFreshBackup *bool `json:"allow_fresh_backup"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, "stock-authorize", "正在检查原厂备份并授权 AI 原厂设置")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	extExported := !isMobilePlatform(s.platform)
	if body.ExternalExported != nil {
		extExported = *body.ExternalExported
	}
	if isMobilePlatform(s.platform) && !extExported {
		opErr = errors.New("请先将原厂冷备导出到应用外部并确认，再核验原厂设置授权")
		writeError(w, http.StatusInternalServerError, opErr)
		return
	}
	allowFresh := true
	if body.AllowFreshBackup != nil {
		allowFresh = *body.AllowFreshBackup
	}
	req := s.requestFromConfig()
	receipt, ok := s.beginChangeForRequest(w, r, req, "authorize")
	if !ok {
		opErr = s.beginChangeError(r, req, "authorize")
		return
	}
	res, err := workflow.AuthorizeStockTuning(r.Context(), req, s.deps, workflow.AuthorizeStockTuningOptions{
		ToolVersion:      "ZTEPlus-Tool " + s.version,
		Platform:         s.platform,
		ExternalExported: extExported,
		AllowFreshBackup: allowFresh,
	}, emit)
	if err != nil {
		opErr = err
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect_receipt": receipt})
}

func (s *server) handleStockTuningRollback(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DryRun *bool `json:"dry_run"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	// Fail-safe default: an empty body previews (dry_run=true) rather than
	// executing a live rollback; callers must pass {"dry_run":false} explicitly.
	dryRun := true
	if body.DryRun != nil {
		dryRun = *body.DryRun
	}
	summary := "正在检查 AI 修改过的原厂设置"
	if !dryRun {
		summary = "正在通过 SSH 撤销 AI 做过的原厂修改"
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, "stock-rollback", summary)
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	var receipt string
	if !dryRun {
		receipt, ok = s.beginChangeForRequest(w, r, req, "rollback")
		if !ok {
			opErr = s.beginChangeError(r, req, "rollback")
			return
		}
	}
	res, err := workflow.RollbackStockTuning(r.Context(), req, s.deps, workflow.RollbackStockTuningOptions{
		DryRun: dryRun,
	}, emit)
	if err != nil {
		opErr = err
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect_receipt": receipt})
}

func (s *server) handleInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ReviewedSHA256      string `json:"reviewed_sha256"`
		AcceptCustomPackage bool   `json:"accept_custom_package"`
		ZteplusXZ           string `json:"zteplus_xz"`
		ConfigMode          string `json:"config_mode"`
		ManifestURL         string `json:"manifest_url"`
		MirrorMode          string `json:"mirror_mode"`
		MirrorPrefix        string `json:"mirror_prefix"`
		AutoSSH             *bool  `json:"auto_ssh"`
		LockUpgrade         *bool  `json:"lock_upgrade"`
		KeepTelnet          bool   `json:"keep_telnet"`
		ForceKey            bool   `json:"force_key"`
		ChainStockUU        bool   `json:"chain_stock_uu"`
		ResetHostKey        bool   `json:"reset_host_key"`
		TrustNewHostKey     bool   `json:"trust_new_host_key"`
		DropbearPath        string `json:"dropbear_path"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	configMode := strings.ToLower(strings.TrimSpace(body.ConfigMode))
	switch configMode {
	case "", "auto", "preserve", "reset":
	default:
		writeError(w, http.StatusBadRequest, fmt.Errorf("未知的配置模式 %q（仅支持 auto | preserve | reset）", body.ConfigMode))
		return
	}
	lockUpgrade := true
	if body.LockUpgrade != nil {
		lockUpgrade = *body.LockUpgrade
	}
	manifestURL := firstNonEmpty(body.ManifestURL, s.config().ManifestURL)
	if strings.TrimSpace(body.ZteplusXZ) == "" && manifestURL == "" {
		manifestURL = workflow.DefaultManifestURL
	}
	mirrorMode := firstNonEmpty(strings.TrimSpace(body.MirrorMode), s.config().MirrorMode, "auto")
	mirrorPrefix := firstNonEmpty(strings.TrimSpace(body.MirrorPrefix), s.config().MirrorPrefix)
	opts := workflow.InstallOptions{
		ZteplusXZPath: body.ZteplusXZ, RequireLocalReview: true, ReviewedSHA256: body.ReviewedSHA256, AcceptCustomPackage: body.AcceptCustomPackage,
		ConfigMode:       configMode,
		ManifestURL:      manifestURL,
		MirrorMode:       mirrorMode,
		MirrorPrefix:     mirrorPrefix,
		SetupSSHIfNeeded: true,
		ChainStockUU:     body.ChainStockUU,
		SSHOptions: workflow.SetupSSHOptions{
			LockUpgrade:  lockUpgrade,
			KeepTelnet:   body.KeepTelnet,
			ForceKey:     body.ForceKey,
			ChainStockUU: body.ChainStockUU,
			DropbearPath: firstNonEmpty(body.DropbearPath, s.config().Dropbear),
		},
	}
	if body.AutoSSH != nil {
		opts.SetupSSHIfNeeded = *body.AutoSSH
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, "install", "正在安装 ZTEPlus")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	receipt, ok := s.beginChangeForRequest(w, r, req, "install")
	if !ok {
		opErr = s.beginChangeError(r, req, "install")
		return
	}
	if body.ResetHostKey || body.TrustNewHostKey {
		s.resetSSHHostKey(req.Host)
		req.SSHHostKey = ""
	}
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.InstallZTEPlus(r.Context(), req, s.deps, opts, emit)
	if err != nil {
		opErr = err
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			_ = s.clearChange(receipt)
			writeJSON(w, workflowErrorStatus(err), map[string]any{
				"ok":         false,
				"error":      workflow.Redact(err.Error()),
				"error_code": "host_key_changed",
			})
			return
		}
		if errors.Is(err, workflow.ErrStockUUConflict) {
			telnetLeftOpen := workflow.IsStockUUConflictTelnetLeftOpen(err)
			if !telnetLeftOpen {
				_ = s.clearChange(receipt)
			}
			resp := map[string]any{
				"ok":         false,
				"error":      workflow.Redact(err.Error()),
				"error_code": "stock_uu_conflict",
			}
			if telnetLeftOpen {
				resp["telnet_left_open"] = true
			}
			writeJSON(w, workflowErrorStatus(err), resp)
			return
		}
		if strings.TrimSpace(opts.ZteplusXZPath) == "" && isCloudDownloadErr(err) {
			_ = s.clearChange(receipt)
			writeJSON(w, workflowErrorStatus(err), map[string]any{
				"ok":         false,
				"error":      workflow.Redact(err.Error()),
				"error_code": "cloud_download_failed",
			})
			return
		}
		if isLocalPreflightErr(err) {
			_ = s.clearChange(receipt)
			writeError(w, workflowErrorStatus(err), err)
			return
		}
		writeError(w, workflowErrorStatus(err), err)
		return
	}
	s.rememberSSHKey(res.KeyPath)
	if res.SSHHostKeyFingerprint != "" {
		s.rememberSSHHostKey(req.Host, res.SSHHostKeyFingerprint)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect_receipt": receipt})
}

func (s *server) handleRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tier                 string `json:"tier"`
		ConfirmFull          bool   `json:"confirm_full"`
		RestoreConfig        bool   `json:"restore_config"`
		ConfigBinPath        string `json:"config_bin_path"`
		DeletePreExistingSSH bool   `json:"delete_pre_existing_ssh"`
		AllowTelnetFallback  *bool  `json:"allow_telnet_fallback"`
		RebootAfter          bool   `json:"reboot_after"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	allowTelnetFallback := true
	if body.AllowTelnetFallback != nil {
		allowTelnetFallback = *body.AllowTelnetFallback
	}
	opts := workflow.RestoreOptions{
		Tier:                 workflow.RestoreTier(firstNonEmpty(body.Tier, string(workflow.RestoreStandard))),
		ConfirmFull:          body.ConfirmFull,
		RestoreConfigBin:     body.RestoreConfig,
		ConfigBinPath:        body.ConfigBinPath,
		DeletePreExistingSSH: body.DeletePreExistingSSH,
		AllowTelnetFallback:  allowTelnetFallback,
		RebootAfter:          body.RebootAfter,
	}
	var opErr error
	emit, done, ok := s.startWorkflow(w, "restore-"+string(opts.Tier), "正在恢复原厂配置")
	if !ok {
		return
	}
	defer func() { done(opErr) }()
	req := s.requestFromConfig()
	if (opts.Tier != workflow.RestoreStandard && opts.Tier != workflow.RestoreFull) || (opts.Tier == workflow.RestoreFull && !opts.ConfirmFull) {
		opErr = errors.New("请重新核对恢复级别并确认操作")
		writeError(w, http.StatusBadRequest, opErr)
		return
	}
	receipt, ok := s.beginChangeForRequest(w, r, req, "restore-"+string(opts.Tier))
	if !ok {
		opErr = s.beginChangeError(r, req, "restore-"+string(opts.Tier))
		return
	}
	res, err := workflow.RestoreStock(r.Context(), req, s.deps, opts, emit)
	if err != nil {
		opErr = err
		status := workflowErrorStatus(err)
		if res != nil {
			if opts.Tier == workflow.RestoreFull && !res.SSHKept {
				s.resetSSHHostKey(req.Host)
			}
			writeJSON(w, status, map[string]any{
				"ok":    false,
				"error": workflow.Redact(err.Error()),
				"data":  res,
			})
			return
		}
		writeError(w, status, err)
		return
	}
	if res != nil && opts.Tier == workflow.RestoreFull && !res.SSHKept {
		s.resetSSHHostKey(req.Host)
	}
	if res != nil && res.Partial {
		receipt = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res, "reconnect_receipt": receipt})
}

// handleEvents streams progress as Server-Sent Events.
func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, errors.New("流式响应不受支持"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Replay the buffered history so a late subscriber sees the whole run.
	for _, e := range s.snapshotEvents() {
		writeSSE(w, e)
	}
	flusher.Flush()

	ch := s.subscribe()
	defer s.unsubscribe(ch)
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdownCh:
			return
		case e, open := <-ch:
			if !open {
				return
			}
			writeSSE(w, e)
			flusher.Flush()
		case <-ping.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func writeSSE(w io.Writer, e workflow.Event) {
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
}

// handleArtifacts lists the local backups and keys so the UI can show them.
func (s *server) handleArtifacts(w http.ResponseWriter, r *http.Request) {
	cfg := s.config()
	workDir := s.effectiveWorkDir(cfg.WorkDir)
	s.mu.Lock()
	profDir := s.profileDir
	legacyDir := s.legacyWorkDir
	s.mu.Unlock()
	if profDir == "" {
		profDir = DefaultProfileDir()
	}
	hasLegacy := strings.TrimSpace(cfg.WorkDir) == "" && legacyDir != "" &&
		!strings.EqualFold(filepath.Clean(legacyDir), filepath.Clean(workDir)) &&
		dirHasArtifacts(legacyDir)

	type artifact struct {
		Name         string `json:"name"`
		Path         string `json:"path"`
		Kind         string `json:"kind"`
		Legacy       bool   `json:"legacy,omitempty"`
		DownloadPath string `json:"download_path,omitempty"`
		DownloadURL  string `json:"download_url,omitempty"`
	}
	out := []artifact{}
	scanDir := func(root string, isLegacy bool) {
		if root == "" {
			return
		}
		for _, entry := range []struct{ dir, kind string }{
			{"backups", "backup"},
			{"keys", "key"},
		} {
			base := filepath.Join(root, entry.dir)
			items, err := os.ReadDir(base)
			if err != nil {
				continue
			}
			type sortableArtifact struct {
				art     artifact
				modTime time.Time
			}
			collected := make([]sortableArtifact, 0, len(items))
			for _, item := range items {
				if entry.kind == "key" && strings.HasSuffix(item.Name(), ".pub") {
					continue
				}
				full := filepath.Join(base, item.Name())
				art := artifact{
					Name:   item.Name(),
					Path:   full,
					Kind:   entry.kind,
					Legacy: isLegacy,
				}
				var modTime time.Time
				if entry.kind == "backup" {
					if item.IsDir() {
						if fi, statErr := os.Stat(filepath.Join(full, "config.bin")); statErr == nil && fi.Mode().IsRegular() {
							modTime = fi.ModTime()
							if !isLegacy {
								art.DownloadPath = item.Name()
							}
						} else if fi, infoErr := item.Info(); infoErr == nil {
							modTime = fi.ModTime()
						}
					} else if fi, statErr := os.Stat(full); statErr == nil && fi.Mode().IsRegular() {
						modTime = fi.ModTime()
						if !isLegacy {
							art.DownloadPath = item.Name()
						}
					}
				} else if entry.kind == "key" && !isLegacy && isSafeSingleSegment(item.Name()) {
					if lfi, lerr := os.Lstat(full); lerr == nil && lfi.Mode().IsRegular() && lfi.Size() > 0 && lfi.Size() <= maxPrivateKeyUploadBytes {
						art.DownloadURL = "/api/keys/download?source=keys&name=" + url.QueryEscape(item.Name())
					}
				}
				collected = append(collected, sortableArtifact{art: art, modTime: modTime})
			}
			if entry.kind == "backup" {
				sort.Slice(collected, func(i, j int) bool {
					if !collected[i].modTime.Equal(collected[j].modTime) {
						return collected[i].modTime.After(collected[j].modTime)
					}
					return collected[i].art.Name > collected[j].art.Name
				})
			}
			for _, c := range collected {
				out = append(out, c.art)
			}
		}
	}
	scanDir(workDir, false)
	if hasLegacy {
		scanDir(legacyDir, true)
	}
	resp := map[string]any{
		"ok":           true,
		"data":         out,
		"platform":     s.platform,
		"storage_mode": s.storageMode(),
		"work_dir":     workDir,
		"profile_dir":  profDir,
	}
	if hasLegacy {
		resp["legacy_work_dir"] = legacyDir
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleDiscover(w http.ResponseWriter, r *http.Request) {
	workDir := ""
	if !isMobilePlatform(s.platform) {
		workDir = strings.TrimSpace(r.URL.Query().Get("work_dir"))
		if workDir == "" {
			workDir = s.config().WorkDir
		}
	}
	s.mu.Lock()
	profDir := s.profileDir
	legacyDir := s.legacyWorkDir
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": discoverLocalResources(s.baseWorkDir, workDir, profDir, legacyDir, s.platform),
	})
}

func (s *server) handlePick(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind    string `json:"kind"`    // "file" | "dir"
		Purpose string `json:"purpose"` // "ssh_key" | "work_dir" | "dropbear" | "zteplus_xz" | "zteplus_lite_xz" | "config_bin"
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cfg := s.config()
	wd := s.effectiveWorkDir(cfg.WorkDir)
	title := "选择文件"
	initialDir := wd
	var filters [][2]string
	switch body.Purpose {
	case "ssh_key":
		title = "选择 SSH 私钥文件（如 zteplus_ed25519 / be5100_ed25519）"
		initialDir = filepath.Join(wd, "keys")
		filters = [][2]string{{"所有文件 (*.*)", "*.*"}, {"私钥文件 (*.pem;*.key)", "*.pem;*.key"}}
	case "work_dir":
		title = "选择工作目录（用于保存备份与密钥）"
		body.Kind = "dir"
	case "dropbear":
		title = "选择 dropbear 所在目录（如 deploy/ssh32）"
		body.Kind = "dir"
	case "zteplus_xz":
		title = "选择本地 zteplus.xz 安装包"
		filters = [][2]string{{"XZ 压缩包 (*.xz)", "*.xz"}, {"所有文件 (*.*)", "*.*"}}
	case "zteplus_lite_xz":
		title = "选择本地 zteplus-lite-arm5.xz 安装包"
		filters = [][2]string{{"XZ 压缩包 (*.xz)", "*.xz"}, {"所有文件 (*.*)", "*.*"}}
	case "zteplus_lite_arm64_xz":
		title = "选择本地 zteplus-lite-arm64.xz 安装包"
		filters = [][2]string{{"XZ 压缩包 (*.xz)", "*.xz"}, {"所有文件 (*.*)", "*.*"}}
	case "config_bin":
		title = "选择原厂冷备 config.bin 文件"
		initialDir = filepath.Join(wd, "backups")
		filters = [][2]string{{"中兴配置备份 (*.bin)", "*.bin"}, {"所有文件 (*.*)", "*.*"}}
	}
	var (
		picked    string
		cancelled bool
		err       error
	)
	if body.Kind == "dir" {
		if s.hooks.PickDir == nil {
			writeError(w, http.StatusNotImplemented, errors.New("当前平台不支持原生目录选择器"))
			return
		}
		picked, cancelled, err = s.hooks.PickDir(title)
	} else {
		if s.hooks.PickFile == nil {
			writeError(w, http.StatusNotImplemented, errors.New("当前平台不支持原生文件选择器，请使用上传选择"))
			return
		}
		picked, cancelled, err = s.hooks.PickFile(title, initialDir, filters)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"path":      picked,
		"cancelled": cancelled,
	})
}

func (s *server) handleOpenDir(w http.ResponseWriter, r *http.Request) {
	if s.hooks.OpenDir == nil {
		writeError(w, http.StatusNotImplemented, errors.New("当前平台不支持打开本地目录"))
		return
	}
	var body struct {
		Target string `json:"target"` // "work" | "backups" | "keys" | "profile" | "legacy"
		Path   string `json:"path"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	wd := s.effectiveWorkDir(s.config().WorkDir)
	s.mu.Lock()
	profDir := s.profileDir
	legacyDir := s.legacyWorkDir
	s.mu.Unlock()
	if profDir == "" {
		profDir = DefaultProfileDir()
	}
	dir := ""
	switch body.Target {
	case "backups":
		EnsureDataDirNotice(wd)
		dir = filepath.Join(wd, "backups")
		_ = os.MkdirAll(dir, 0o700)
	case "keys":
		EnsureDataDirNotice(wd)
		dir = filepath.Join(wd, "keys")
		_ = os.MkdirAll(dir, 0o700)
	case "profile":
		dir = profDir
		_ = os.MkdirAll(dir, 0o700)
	case "legacy":
		dir = legacyDir
		if dir == "" {
			writeError(w, http.StatusBadRequest, errors.New("未找到旧版数据目录"))
			return
		}
	case "work", "":
		if body.Path != "" {
			dir = body.Path
		} else {
			EnsureDataDirNotice(wd)
			dir = wd
			_ = os.MkdirAll(dir, 0o700)
		}
	default:
		writeError(w, http.StatusBadRequest, errors.New("不支持的目录类型"))
		return
	}
	if err := s.hooks.OpenDir(dir); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": dir})
}
