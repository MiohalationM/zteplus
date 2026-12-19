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
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"zteplus-companion/core/webadapter"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// DefaultVersion is reported when Options.Version is empty.
const DefaultVersion = "1.1.0"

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
	Platform      string // "windows" | "darwin" | "linux" | "android"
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
	if legacyDir == "" && strings.TrimSpace(opts.ProfileDir) == "" && platform != "android" {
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
	// lastResult holds the most recent workflow result JSON.
	lastResult string
	// lastInspect caches the latest InspectResult for diagnostics & update checks.
	lastInspect *workflow.InspectResult
	// gatewayProbe optionally detects the local router gateway (nil in offline unit tests).
	gatewayProbe func() GatewayInfo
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
	if strings.TrimSpace(override) != "" {
		return filepath.Clean(override)
	}
	if strings.TrimSpace(s.baseWorkDir) != "" {
		return filepath.Clean(s.baseWorkDir)
	}
	return DefaultWorkDir("")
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
	s.cfg.WorkDir = p.WorkDir
	s.cfg.SSHKeyPath = p.SSHKeyPath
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
	dir, ts, ok := findExistingVerifiedBackupForProfile(effectiveWD, s.cfg.Host, activeProfileID)
	lastDir := s.profile.LastBackupDir
	lastAt := s.profile.LastBackupAt
	if ok {
		lastDir = dir
		if ts != "" {
			lastAt = ts
		}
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

func (s *server) setResult(data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastResult = data
}

func (s *server) result() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastResult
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
	mux.HandleFunc("/api/capabilities", s.handleCapabilities)
	mux.HandleFunc("/api/profile", s.handleProfile)
	mux.HandleFunc("/api/profile/forget", s.handleForgetProfile)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/inspect", s.handleInspect)
	mux.HandleFunc("/api/backup", s.handleBackup)
	mux.HandleFunc("/api/backups", s.handleBackups)
	mux.HandleFunc("/api/backups/download", s.handleBackupDownload)
	mux.HandleFunc("/api/upload", s.handleUpload)
	mux.HandleFunc("/api/telnet", s.handleTelnet)
	mux.HandleFunc("/api/ssh", s.handleSSH)
	mux.HandleFunc("/api/ssh/reset-host-key", s.handleResetSSHHostKey)
	mux.HandleFunc("/api/ssh/keys", s.handleSSHKeys)
	mux.HandleFunc("/api/ssh/keys/remove", s.handleSSHKeyRemove)
	mux.HandleFunc("/api/ssh/write-config", s.handleSSHWriteConfig)
	mux.HandleFunc("/api/lock-upgrade", s.handleLockUpgrade)
	mux.HandleFunc("/api/install", s.handleInstall)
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
	mux.HandleFunc("/api/result", s.handleResult)
	mux.HandleFunc("/api/artifacts", s.handleArtifacts)
	mux.HandleFunc("/api/discover", s.handleDiscover)
	mux.HandleFunc("/api/pick", s.handlePick)
	mux.HandleFunc("/api/open-dir", s.handleOpenDir)
	return s.security(mux)
}

func isReadOnlyAPIPath(p string) bool {
	switch p {
	case "/api/status",
		"/api/capabilities",
		"/api/profile",
		"/api/events",
		"/api/result",
		"/api/artifacts",
		"/api/discover",
		"/api/backups/download",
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
					http.Error(w, "invalid token", http.StatusForbidden)
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name:     tokenCookie,
					Value:    s.token,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteStrictMode,
				})
				next.ServeHTTP(w, r)
				return
			}
		}
		// 4) Every API call needs a valid session token (Header, Bearer, Query, or Cookie).
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !s.authorized(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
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

// authorized accepts X-ZTEPlus-Token, Authorization: Bearer <token>,
// ?token=<token>, or the HttpOnly session cookie.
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
	if c, err := r.Cookie(tokenCookie); err == nil && c.Value != "" {
		return s.validToken(c.Value)
	}
	return false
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
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, apiError{OK: false, Error: workflow.Redact(err.Error())})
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// A strict CSP: no external origins, no inline script beyond our own file.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'")
	_, _ = w.Write(data)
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

type deviceProfileOption struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Model       string `json:"model"`
	BoardType   string `json:"board_type,omitempty"`
	FirmwareMin string `json:"firmware_min,omitempty"`
}

func deviceProfilesView() []deviceProfileOption {
	profiles := workflow.Profiles()
	out := make([]deviceProfileOption, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, deviceProfileOption{
			ID:          p.ID,
			DisplayName: p.DisplayName,
			Model:       p.Model,
			BoardType:   p.BoardType,
			FirmwareMin: p.FirmwareMin,
		})
	}
	return out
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
		"profiles":        deviceProfilesView(),
		"mirror_defaults": workflow.DefaultGitHubMirrorPrefixes,
		"running":         s.isRunning(),
		"about":           s.aboutInfo(),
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

	emit, done, ok := s.startWorkflow(w, "正在连接并检测路由器")
	if !ok {
		return
	}
	defer done()

	if body.ResetHostKey || body.TrustNewHostKey {
		s.resetSSHHostKey(host)
	}
	pinnedHostKey := s.hostKeyFor(host)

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
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.setLastInspect(res)
	if !res.WebOK {
		msg := "原厂管理员密码错误或无法连接路由器原厂后台"
		if usedSaved {
			msg = "已保存的原厂密码验证失败或路由器暂不可达，请重新输入原厂管理员密码"
		}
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
		if matched, ok := ztecfg.ProfileByBoardOrModel(res.Model, boardTypeFromInspect(res)); ok {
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
	if detectedProfileID != "" {
		existingBackupDir, existingBackupAt, hasBackup = findExistingVerifiedBackupForProfile(effectiveWD, host, detectedProfileID)
	}
	if autoBackup && !hasBackup {
		EnsureDataDirNotice(effectiveWD)
		autoTitle := "首次连接自动备份路由器配置"
		if res.ZTEPlus.Installed || res.ZTEPlus.ConsoleOpen || res.SSH.Open {
			autoTitle = "首次连接自动保存当前配置快照"
		}
		workflow.Emit(emit, workflow.StepBackup, workflow.TotalSteps, autoTitle, host, workflow.LevelInfo, 92)
		bk, bkErr := workflow.BackupStock(r.Context(), backupReq, s.deps, emit)
		if bkErr != nil {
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
	if res != nil && !res.SSH.Authenticated {
		cfgPath := ""
		if autoBackupRes != nil && autoBackupRes.ConfigPath != "" {
			cfgPath = autoBackupRes.ConfigPath
		} else if existingBackupDir != "" {
			cfgPath = filepath.Join(existingBackupDir, "config.bin")
		}
		if cfgPath != "" {
			popProfileID := ""
			if pinned {
				popProfileID = inspectProfileID
			}
			workflow.PopulateInspectFromConfigBin(res, cfgPath, popProfileID)
			if !pinned && res.ProfileID != "" {
				detectedProfileID = res.ProfileID
			}
		}
		s.setLastInspect(res)
	}
	activeProfileID := firstNonEmpty(detectedProfileID, res.ProfileID)
	if !pinned && activeProfileID != "" && res != nil {
		res.ProfileID = activeProfileID
		s.setLastInspect(res)
	}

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
	nextProfile := s.profile
	nextProfile.Host = host
	if pinned {
		nextProfile.ProfileID = activeProfileID
	} else {
		nextProfile.ProfileID = ""
	}
	nextProfile.WorkDir = body.WorkDir
	nextProfile.SSHKeyPath = body.SSHKeyPath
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
	})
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
	emit, done, ok := s.startWorkflow(w, "正在重置面板密码")
	if !ok {
		return
	}
	defer done()
	res, err := workflow.ResetPanelPassword(r.Context(), s.requestFromConfig(), s.deps, workflow.ResetPanelPasswordOptions{
		NewPassword: body.NewPassword,
		Clear:       body.Clear,
	}, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) handleConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host             string `json:"host"`
		WebPassword      string `json:"web_password"`
		WorkDir          string `json:"work_dir"`
		SSHKeyPath       string `json:"ssh_key_path"`
		SSHHostKey       string `json:"ssh_host_key"`
		ResetHostKey     bool   `json:"reset_host_key"`
		TrustNewHostKey  bool   `json:"trust_new_host_key"`
		SSHBindAddr      string `json:"ssh_bind_addr"`
		SSHUser          string `json:"ssh_user"`
		ProfileID        string `json:"profile_id"`
		Dropbear         string `json:"dropbear"`
		ManifestURL      string `json:"manifest_url"`
		MirrorMode       string `json:"mirror_mode"`
		MirrorPrefix     string `json:"mirror_prefix"`
		RememberPassword *bool  `json:"remember_password"`
		AutoBackup       *bool  `json:"auto_backup"`
		AutoCheckUpdate  *bool  `json:"auto_check_update"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if body.Host != "" && !isHostLike(body.Host) {
		writeError(w, http.StatusBadRequest, errors.New("路由器地址格式不正确"))
		return
	}
	prev := s.config()
	mirrorMode := strings.ToLower(strings.TrimSpace(body.MirrorMode))
	if mirrorMode == "" {
		mirrorMode = firstNonEmpty(prev.MirrorMode, "auto")
	}
	switch mirrorMode {
	case "auto", "mirror", "direct":
	default:
		writeError(w, http.StatusBadRequest, fmt.Errorf("未知的镜像模式 %q（仅支持 auto | mirror | direct）", body.MirrorMode))
		return
	}
	mirrorPrefix := strings.TrimSpace(body.MirrorPrefix)
	if mirrorPrefix != "" {
		if _, err := workflow.MirrorCandidates(workflow.DefaultManifestURL, mirrorMode, mirrorPrefix); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	pw := body.WebPassword
	if pw == "" {
		pw = prev.WebPassword
	}
	nextHost := firstNonEmpty(body.Host, prev.Host, "192.168.5.1")
	hostKey := s.hostKeyFor(nextHost)
	if body.ResetHostKey || body.TrustNewHostKey {
		hostKey = ""
	} else if strings.TrimSpace(body.SSHHostKey) != "" {
		hostKey = strings.TrimSpace(body.SSHHostKey)
	}
	nextProfileID := prev.ProfileID
	nextPinned := prev.ProfilePinned
	if !nextPinned && !strings.EqualFold(nextHost, prev.Host) {
		nextProfileID = ""
	}
	if reqProf := strings.TrimSpace(body.ProfileID); reqProf != "" {
		if strings.EqualFold(reqProf, "auto") {
			nextPinned = false
			nextProfileID = ""
		} else {
			prof, ok := ztecfg.ProfileByID(reqProf)
			if !ok {
				writeError(w, http.StatusBadRequest, fmt.Errorf("未知机型档案 %q", body.ProfileID))
				return
			}
			nextPinned = true
			nextProfileID = prof.ID
		}
	}
	next := serverConfig{
		Host:          nextHost,
		WebPassword:   pw,
		WorkDir:       body.WorkDir,
		SSHKeyPath:    body.SSHKeyPath,
		SSHHostKey:    hostKey,
		SSHBindAddr:   body.SSHBindAddr,
		SSHUser:       body.SSHUser,
		ProfileID:     nextProfileID,
		ProfilePinned: nextPinned,
		Dropbear:      body.Dropbear,
		ManifestURL:   body.ManifestURL,
		MirrorMode:    mirrorMode,
		MirrorPrefix:  mirrorPrefix,
	}
	s.setConfig(next)

	s.mu.Lock()
	p := s.profile
	p.Host = next.Host
	if next.ProfilePinned {
		p.ProfileID = next.ProfileID
	} else {
		p.ProfileID = ""
	}
	p.WorkDir = next.WorkDir
	p.SSHKeyPath = next.SSHKeyPath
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
	s.profile = p
	s.mu.Unlock()

	if dir != "" {
		_ = saveProfileToDisk(dir, p, next.WebPassword)
	}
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
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return
	}
	s.mu.Lock()
	s.cfg.SSHKeyPath = keyPath
	s.profile.SSHKeyPath = keyPath
	dir := s.profileDir
	p := s.profile
	pw := s.cfg.WebPassword
	s.mu.Unlock()
	if dir != "" {
		_ = saveProfileToDisk(dir, p, pw)
	}
}

// startWorkflow guards concurrency, notifies HostHooks.OnActivityChange on
// start/stage/completion, and returns the emit and teardown functions.
func (s *server) startWorkflow(w http.ResponseWriter, initialSummary string) (workflow.ProgressFunc, func(), bool) {
	if !s.setRunning(true) {
		writeError(w, http.StatusConflict, errors.New("已有任务在运行，请等待完成"))
		return nil, nil, false
	}
	s.notifyActivity(true, initialSummary)
	emit := func(e workflow.Event) {
		s.emit(e)
		if title := strings.TrimSpace(e.Title); title != "" {
			summary := title
			if e.Percent > 0 && e.Percent <= 100 {
				summary = fmt.Sprintf("%s (%d%%)", title, e.Percent)
			}
			s.notifyActivity(true, summary)
		}
	}
	done := func() {
		s.setRunning(false)
		s.notifyActivity(false, "")
	}
	return emit, done, true
}

func (s *server) handleInspect(w http.ResponseWriter, r *http.Request) {
	emit, done, ok := s.startWorkflow(w, "正在检测路由器状态")
	if !ok {
		return
	}
	defer done()
	cfg := s.config()
	req := s.requestFromConfig()
	if !cfg.ProfilePinned {
		req.ProfileID = ""
	}
	res, err := workflow.Inspect(r.Context(), req, s.deps, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if res != nil && res.SSH.HostKeyFingerprint != "" {
		s.rememberSSHHostKey(firstNonEmpty(res.Host, req.Host), res.SSH.HostKeyFingerprint)
	}
	if res != nil && !res.SSH.Authenticated {
		matchedProfile := ""
		if cfg.ProfilePinned {
			matchedProfile = cfg.ProfileID
		} else if matched, ok := ztecfg.ProfileByBoardOrModel(res.Model, boardTypeFromInspect(res)); ok {
			matchedProfile = matched.ID
		}
		if matchedProfile != "" {
			if bks, bErr := ListBackups(req.WorkDir); bErr == nil && len(bks) > 0 {
				for _, b := range bks {
					if b.ConfigBinPath == "" || (b.Host != "" && !strings.EqualFold(b.Host, req.Host)) {
						continue
					}
					if b.ProfileID != "" && !strings.EqualFold(b.ProfileID, matchedProfile) {
						continue
					}
					popProfileID := ""
					if cfg.ProfilePinned {
						popProfileID = cfg.ProfileID
					}
					workflow.PopulateInspectFromConfigBin(res, b.ConfigBinPath, popProfileID)
					break
				}
			}
		}
	}
	if res != nil && !cfg.ProfilePinned && res.ProfileID != "" {
		s.mu.Lock()
		if !s.cfg.ProfilePinned {
			s.cfg.ProfileID = res.ProfileID
		}
		s.mu.Unlock()
	}
	s.setLastInspect(res)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) handleBackup(w http.ResponseWriter, r *http.Request) {
	emit, done, ok := s.startWorkflow(w, "正在备份原厂配置")
	if !ok {
		return
	}
	defer done()
	req := s.requestFromConfig()
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.BackupStock(r.Context(), req, s.deps, emit)
	if err != nil {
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

func (s *server) handleTelnet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enable bool `json:"enable"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	summary := "正在关闭 Telnet"
	if body.Enable {
		summary = "正在开启 LAN Telnet"
	}
	emit, done, ok := s.startWorkflow(w, summary)
	if !ok {
		return
	}
	defer done()
	req := s.requestFromConfig()
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.SetTelnet(r.Context(), req, s.deps, body.Enable, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) handleSSH(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LockUpgrade     *bool  `json:"lock_upgrade"`
		KeepTelnet      bool   `json:"keep_telnet"`
		ForceKey        bool   `json:"force_key"`
		ForceReinstall  bool   `json:"force_reinstall"`
		ReplaceAllKeys  bool   `json:"replace_all_keys"`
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
	}
	if body.LockUpgrade != nil {
		opts.LockUpgrade = *body.LockUpgrade
	}
	opts.DropbearPath = firstNonEmpty(body.DropbearPath, s.config().Dropbear)
	emit, done, ok := s.startWorkflow(w, "正在固化 SSH 服务")
	if !ok {
		return
	}
	defer done()
	req := s.requestFromConfig()
	if body.ResetHostKey || body.TrustNewHostKey {
		s.resetSSHHostKey(req.Host)
		req.SSHHostKey = ""
	}
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.SetupSSH(r.Context(), req, s.deps, opts, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.rememberSSHKey(res.KeyPath)
	if res.HostKeyFingerprint != "" {
		s.rememberSSHHostKey(req.Host, res.HostKeyFingerprint)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"data":        res,
		"ssh_command": BuildSSHCommand(req.Host, res.User, res.KeyPath),
	})
}

func (s *server) handleLockUpgrade(w http.ResponseWriter, r *http.Request) {
	emit, done, ok := s.startWorkflow(w, "正在关闭原厂自动升级")
	if !ok {
		return
	}
	defer done()
	res, err := workflow.LockUpgradeSwitches(r.Context(), s.requestFromConfig(), s.deps, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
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
	emit, done, ok := s.startWorkflow(w, "正在检查原厂备份并授权 AI 原厂设置")
	if !ok {
		return
	}
	defer done()
	extExported := s.platform != "android"
	if body.ExternalExported != nil {
		extExported = *body.ExternalExported
	}
	allowFresh := true
	if body.AllowFreshBackup != nil {
		allowFresh = *body.AllowFreshBackup
	}
	res, err := workflow.AuthorizeStockTuning(r.Context(), s.requestFromConfig(), s.deps, workflow.AuthorizeStockTuningOptions{
		ToolVersion:      "ZTEPlus-Tool " + s.version,
		Platform:         s.platform,
		ExternalExported: extExported,
		AllowFreshBackup: allowFresh,
	}, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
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
	emit, done, ok := s.startWorkflow(w, summary)
	if !ok {
		return
	}
	defer done()
	res, err := workflow.RollbackStockTuning(r.Context(), s.requestFromConfig(), s.deps, workflow.RollbackStockTuningOptions{
		DryRun: dryRun,
	}, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *server) handleInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ZteplusXZ       string `json:"zteplus_xz"`
		CoreXZ          string `json:"core_xz"`
		CoreName        string `json:"core_name"`
		ConfigMode      string `json:"config_mode"`
		ManifestURL     string `json:"manifest_url"`
		MirrorMode      string `json:"mirror_mode"`
		MirrorPrefix    string `json:"mirror_prefix"`
		AutoSSH         *bool  `json:"auto_ssh"`
		LockUpgrade     *bool  `json:"lock_upgrade"`
		KeepTelnet      bool   `json:"keep_telnet"`
		ForceKey        bool   `json:"force_key"`
		ResetHostKey    bool   `json:"reset_host_key"`
		TrustNewHostKey bool   `json:"trust_new_host_key"`
		DropbearPath    string `json:"dropbear_path"`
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
	if (strings.TrimSpace(body.ZteplusXZ) == "" || strings.TrimSpace(body.CoreXZ) == "") && manifestURL == "" {
		manifestURL = workflow.DefaultManifestURL
	}
	mirrorMode := firstNonEmpty(strings.TrimSpace(body.MirrorMode), s.config().MirrorMode, "auto")
	mirrorPrefix := firstNonEmpty(strings.TrimSpace(body.MirrorPrefix), s.config().MirrorPrefix)
	opts := workflow.InstallOptions{
		ZteplusXZPath:    body.ZteplusXZ,
		CoreXZPath:       body.CoreXZ,
		CoreName:         firstNonEmpty(body.CoreName, "meow-rs"),
		ConfigMode:       configMode,
		ManifestURL:      manifestURL,
		MirrorMode:       mirrorMode,
		MirrorPrefix:     mirrorPrefix,
		SetupSSHIfNeeded: true,
		SSHOptions: workflow.SetupSSHOptions{
			LockUpgrade:  lockUpgrade,
			KeepTelnet:   body.KeepTelnet,
			ForceKey:     body.ForceKey,
			DropbearPath: firstNonEmpty(body.DropbearPath, s.config().Dropbear),
		},
	}
	if body.AutoSSH != nil {
		opts.SetupSSHIfNeeded = *body.AutoSSH
	}
	emit, done, ok := s.startWorkflow(w, "正在安装 ZTEPlus")
	if !ok {
		return
	}
	defer done()
	req := s.requestFromConfig()
	if body.ResetHostKey || body.TrustNewHostKey {
		s.resetSSHHostKey(req.Host)
		req.SSHHostKey = ""
	}
	EnsureDataDirNotice(req.WorkDir)
	res, err := workflow.InstallZTEPlus(r.Context(), req, s.deps, opts, emit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.rememberSSHKey(res.KeyPath)
	if res.SSHHostKeyFingerprint != "" {
		s.rememberSSHHostKey(req.Host, res.SSHHostKeyFingerprint)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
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
	emit, done, ok := s.startWorkflow(w, "正在恢复原厂配置")
	if !ok {
		return
	}
	defer done()
	req := s.requestFromConfig()
	res, err := workflow.RestoreStock(r.Context(), req, s.deps, opts, emit)
	if err != nil {
		if res != nil {
			if opts.Tier == workflow.RestoreFull && !res.SSHKept {
				s.resetSSHHostKey(req.Host)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":    false,
				"error": workflow.Redact(err.Error()),
				"data":  res,
			})
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if res != nil && opts.Tier == workflow.RestoreFull && !res.SSHKept {
		s.resetSSHHostKey(req.Host)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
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

func (s *server) handleResult(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": json.RawMessage(s.result())})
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
				if entry.kind == "backup" && !isLegacy {
					if item.IsDir() {
						if fi, statErr := os.Stat(filepath.Join(full, "config.bin")); statErr == nil && fi.Mode().IsRegular() {
							art.DownloadPath = item.Name()
						}
					} else if fi, statErr := os.Stat(full); statErr == nil && fi.Mode().IsRegular() {
						art.DownloadPath = item.Name()
					}
				}
				out = append(out, art)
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
	workDir := strings.TrimSpace(r.URL.Query().Get("work_dir"))
	if workDir == "" {
		workDir = s.config().WorkDir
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
		Purpose string `json:"purpose"` // "ssh_key" | "work_dir" | "dropbear" | "zteplus_xz" | "core_xz" | "config_bin"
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
	case "core_xz":
		title = "选择本地代理核心包（如 meow-rs.xz）"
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
