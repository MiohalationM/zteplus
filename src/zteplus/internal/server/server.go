package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/mcp"
	"zteplus/internal/model"
	"zteplus/internal/stewards"
	"zteplus/internal/util"
)

// Config wires the HTTP layer.
type Config struct {
	Restart        func()
	Listen         string
	PanelDir       string
	SessionTTL     time.Duration
	MaxFailures    int
	Window         time.Duration
	Lockout        time.Duration
	TrustedOrigins []string
	DevMock        bool
	Logger         *log.Logger
}

// Server is the LAN console.
type Server struct {
	marketReadLimit   marketReadLimiter
	marketSearchSlot  marketReadSlot
	marketReleaseSlot marketReadSlot
	marketCache       marketCache
	marketDlMu        sync.Mutex
	marketDlSeq       uint64
	marketDlOp        *marketDownloadOp
	marketPreCanceled map[string]marketPreCancelEntry
	marketDlRecent    map[string]marketRecentOpEntry
	marketProgMu      sync.RWMutex
	marketProg        marketProgress
	marketProgSession string
	marketLastByteAt  time.Time
	updateDlMu        sync.Mutex
	updateDlSeq       uint64
	updateDlOp        *updateDownloadOp
	updatePreCanceled map[string]marketPreCancelEntry
	updateDlRecent    map[string]marketRecentOpEntry
	updateProgMu      sync.RWMutex
	updateProg        UpdateProgress
	updateProgSession string
	updateLastByteAt  time.Time
	backupGate        sync.Mutex
	feedGate          sync.Mutex
	rpkgGate          sync.Mutex
	addrMu            sync.RWMutex
	be                Backend
	cfg               Config
	boundAddr         string
	sessions          *auth.SessionManager
	limiter           *auth.Limiter
	log               *log.Logger
	srv               *http.Server
	mcpSrv            *mcp.Server
	started           time.Time
}

// New creates the HTTP server.  It does not bind a socket.
func New(be Backend, cfg Config) *Server {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = 5
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.Lockout <= 0 {
		cfg.Lockout = 5 * time.Minute
	}
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:9099"
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(log.Writer(), "zteplus ", log.LstdFlags)
	}
	s := &Server{
		be: be, cfg: cfg,
		sessions: auth.NewSessionManager(cfg.SessionTTL),
		limiter:  auth.NewLimiter(cfg.MaxFailures, cfg.Window, cfg.Lockout),
		log:      cfg.Logger,
		started:  time.Now(),
	}
	if be != nil {
		s.sessions.ConfigureSigning(be.SessionSecret(), be.SessionEpoch)
	}
	s.mcpSrv = s.buildMCPServer()
	return s
}

// InvalidateAllSessions drops all live sessions and clears login lockouts
// (used when the password is reset out-of-band over the local control socket).
func (s *Server) InvalidateAllSessions() {
	s.sessions.DeleteAll()
	s.limiter.Reset()
}

// Sessions exposes the session manager (tests).
func (s *Server) Sessions() *auth.SessionManager { return s.sessions }

// Limiter exposes the login limiter (tests).
func (s *Server) Limiter() *auth.Limiter { return s.limiter }

// Handler returns the fully routed handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerTimeline(mux)
	mux.HandleFunc("GET /api/v1/system/automation", s.authRead(s.handleAutomation))
	mux.HandleFunc("PUT /api/v1/system/automation", s.authMutate(s.handleAutomation))

	// Auth (no session required for setup/login/state).
	mux.HandleFunc("GET /api/v1/auth/state", s.handleAuthState)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.authMutate(s.handleLogout))
	mux.HandleFunc("POST /api/v1/auth/logout-all", s.authMutate(s.handleLogoutAll))
	mux.HandleFunc("POST /api/v1/auth/password", s.authMutate(s.handlePasswordChange))
	mux.HandleFunc("GET /api/v1/auth/session", s.authRead(s.handleSession))

	// Status and telemetry.
	mux.HandleFunc("GET /api/v1/status", s.authRead(s.handleStatus))
	mux.HandleFunc("GET /api/v1/telemetry/stream", s.authRead(s.handleTelemetryStream))
	mux.HandleFunc("GET /api/v1/telemetry/history", s.authRead(s.handleHistory))
	mux.HandleFunc("GET /api/v1/telemetry/live", s.authRead(s.handleLive))

	mux.HandleFunc("POST /api/v1/system/backup", s.authMutate(s.handleBackup))
	mux.HandleFunc("GET /api/v1/system/backup/usb", s.authRead(s.handleUSBBackupList))
	mux.HandleFunc("POST /api/v1/system/backup/usb", s.authMutate(s.handleUSBBackupSync))
	mux.HandleFunc("GET /api/v1/system/backup/usb/{name}", s.authRead(s.handleUSBBackupDownload))
	mux.HandleFunc("DELETE /api/v1/system/backup/usb/{name}", s.authMutate(s.handleUSBBackupDelete))
	mux.HandleFunc("GET /api/v1/system/backup/plugin-recipes", s.authRead(s.handleBackupPluginRecipesGet))
	mux.HandleFunc("POST /api/v1/system/backup/plugin-recipes/{id}/apply", s.authMutate(s.handleBackupPluginRecipeApply))
	mux.HandleFunc("DELETE /api/v1/system/backup/plugin-recipes", s.authMutate(s.handleBackupPluginRecipesClear))
	mux.HandleFunc("GET /api/v1/system/snapshots", s.authRead(s.handleSnapshotsList))
	mux.HandleFunc("POST /api/v1/system/snapshots", s.authMutate(s.handleSnapshotCreate))
	mux.HandleFunc("POST /api/v1/system/snapshots/{id}/preview", s.authMutate(s.handleSnapshotPreview))
	mux.HandleFunc("POST /api/v1/system/snapshots/{id}/restore", s.authMutate(s.handleSnapshotRestore))
	mux.HandleFunc("POST /api/v1/system/snapshots/{id}/pin", s.authMutate(s.handleSnapshotPin))
	mux.HandleFunc("GET /api/v1/system/snapshots/{id}/download", s.authRead(s.handleSnapshotDownload))
	mux.HandleFunc("DELETE /api/v1/system/snapshots/{id}", s.authMutate(s.handleSnapshotDelete))
	// Devices.
	mux.HandleFunc("GET /api/v1/devices", s.authRead(s.handleDevices))
	mux.HandleFunc("PATCH /api/v1/devices/{mac}", s.authMutate(s.handleDevicePatch))
	mux.HandleFunc("PATCH /api/v1/devices", s.authMutate(s.handleDeviceLabels))

	// Adblock feeds.
	mux.HandleFunc("GET /api/v1/feeds/{kind}", s.authRead(s.handleFeed))
	mux.HandleFunc("POST /api/v1/feeds/{kind}", s.authMutate(s.handleFeed))

	// Adblock.
	mux.HandleFunc("GET /api/v1/adblock", s.authRead(s.handleAdblock))
	mux.HandleFunc("PATCH /api/v1/adblock", s.authMutate(s.handleAdblockPatch))
	mux.HandleFunc("POST /api/v1/adblock/enable", s.authMutate(s.handleAdblockEnable))
	mux.HandleFunc("POST /api/v1/adblock/disable", s.authMutate(s.handleAdblockDisable))
	mux.HandleFunc("GET /api/v1/adblock/manual", s.authRead(s.handleManualRules))
	mux.HandleFunc("POST /api/v1/adblock/pause", s.authMutate(s.handleAdblockPause))
	mux.HandleFunc("POST /api/v1/adblock/resume", s.authMutate(s.handleAdblockResume))
	mux.HandleFunc("GET /api/v1/adblock/logs", s.authRead(s.handleAdblockLogs))
	mux.HandleFunc("DELETE /api/v1/adblock/logs", s.authMutate(s.handleAdblockLogsClear))
	mux.HandleFunc("POST /api/v1/adblock/whitelist", s.authMutate(s.handleWhitelistAdd))
	mux.HandleFunc("DELETE /api/v1/adblock/whitelist/{domain}", s.authMutate(s.handleWhitelistDelete))
	mux.HandleFunc("POST /api/v1/adblock/blacklist", s.authMutate(s.handleBlacklistAdd))
	mux.HandleFunc("DELETE /api/v1/adblock/blacklist/{domain}", s.authMutate(s.handleBlacklistDelete))

	// Plugins (.rpkg v1).
	mux.HandleFunc("GET /api/v1/rpkg", s.authRead(s.handleRPKGList))
	mux.HandleFunc("GET /api/v1/rpkg/placements", s.authRead(s.handlePlacements))
	mux.HandleFunc("GET /api/v1/rpkg/usb", s.authRead(s.handleRPKGUSBStatus))
	mux.HandleFunc("PUT /api/v1/rpkg/usb/logs", s.authMutate(s.handleUSBLogs))
	mux.HandleFunc("PUT /api/v1/rpkg/{id}/storage", s.authMutate(s.handleMoveStorage))
	mux.HandleFunc("POST /api/v1/rpkg/usb/bind", s.authMutate(s.handleRPKGUSBBind))
	mux.HandleFunc("POST /api/v1/rpkg/usb/eject", s.authMutate(s.handleRPKGUSBEject))
	mux.HandleFunc("POST /api/v1/rpkg/usb/unbind", s.authMutate(s.handleRPKGUSBUnbind))
	mux.HandleFunc("POST /api/v1/plugins/inspect", s.authMutate(s.handleRPKGInspect))
	mux.HandleFunc("POST /api/v1/rpkg/inspect", s.authMutate(s.handleRPKGInspect))
	mux.HandleFunc("POST /api/v1/rpkg/install", s.authMutate(s.handleRPKGInstall))
	mux.HandleFunc("POST /api/v1/rpkg/script", s.authMutate(s.handleRPKGInstallScript))
	mux.HandleFunc("POST /api/v1/rpkg/market", s.authMutate(s.handleMarket))
	mux.HandleFunc("POST /api/v1/rpkg/market/cancel", s.authMutate(s.handleMarketCancel))
	mux.HandleFunc("GET /api/v1/rpkg/market/progress", s.authRead(s.handleMarketProgress))
	mux.HandleFunc("GET /api/v1/rpkg/{id}/config", s.authRead(s.handleRPKGConfigFiles))
	mux.HandleFunc("PUT /api/v1/rpkg/{id}/config", s.authMutate(s.handleRPKGConfigure))
	mux.HandleFunc("GET /api/v1/rpkg/{id}/icon", s.authRead(s.handleRPKGIconGet))
	mux.HandleFunc("PUT /api/v1/rpkg/{id}/icon", s.authMutate(s.handleRPKGIconSet))
	mux.HandleFunc("DELETE /api/v1/rpkg/{id}/icon", s.authMutate(s.handleRPKGIconDelete))
	mux.HandleFunc("DELETE /api/v1/rpkg/{id}/rollback", s.authMutate(s.handleRPKGRollbackClear))
	mux.HandleFunc("GET /api/v1/rpkg/{id}/logs", s.authRead(s.handleRPKGLogs))
	mux.HandleFunc("POST /api/v1/rpkg/{id}/action/{action}", s.authMutate(s.handleRPKGRunCustomAction))
	mux.HandleFunc("POST /api/v1/rpkg/{id}/{action}", s.authMutate(s.handleRPKGAction))
	mux.HandleFunc("/api/v1/rpkg-ui/{id}", s.authRead(s.handleRPKGUI))
	mux.HandleFunc("/api/v1/rpkg-ui/{id}/{rest...}", s.authRead(s.handleRPKGUI))
	mux.HandleFunc("GET /api/v1/rpkg-sdk/theme.css", s.authRead(s.handleRPKGSDKTheme))
	mux.HandleFunc("GET /api/v1/rpkg-sdk/bridge.js", s.authRead(s.handleRPKGSDKBridge))
	mux.HandleFunc("GET /api/v1/rpkg-sdk/context", s.authRead(s.handleRPKGSDKContext))

	// Notifications.
	mux.HandleFunc("GET /api/v1/notifications", s.authRead(s.handleNotifications))
	mux.HandleFunc("PATCH /api/v1/notifications", s.authMutate(s.handleNotificationsPatch))
	mux.HandleFunc("POST /api/v1/notifications/test", s.authMutate(s.handleNotificationTest))

	// Security, vendors, storage.
	mux.HandleFunc("GET /api/v1/security", s.authRead(s.handleSecurity))
	mux.HandleFunc("GET /api/v1/vendors", s.authRead(s.handleVendors))
	mux.HandleFunc("GET /api/v1/storage", s.authRead(s.handleStorage))

	// Home Assistant (bearer token, not session).
	mux.HandleFunc("GET /api/v1/ha/state", s.haAuth(s.handleHAState))
	mux.HandleFunc("POST /api/v1/ha/action", s.haAuth(s.handleHAAction))

	// Home Assistant token management (admin session + CSRF, never bearer auth).
	mux.HandleFunc("GET /api/v1/system/ha-token", s.authRead(s.handleHATokenGet))
	mux.HandleFunc("POST /api/v1/system/ha-token", s.authMutate(s.handleHATokenRotate))
	mux.HandleFunc("DELETE /api/v1/system/ha-token", s.authMutate(s.handleHATokenDelete))
	mux.HandleFunc("GET /api/v1/ha/token", s.authRead(s.handleHATokenGet))
	mux.HandleFunc("POST /api/v1/ha/token", s.authMutate(s.handleHATokenRotate))
	mux.HandleFunc("DELETE /api/v1/ha/token", s.authMutate(s.handleHATokenDelete))

	// WOL.
	mux.HandleFunc("GET /api/v1/wol", s.authRead(s.handleWOLList))
	mux.HandleFunc("POST /api/v1/wol", s.authMutate(s.handleWOLAdd))
	mux.HandleFunc("DELETE /api/v1/wol/{id}", s.authMutate(s.handleWOLDelete))
	mux.HandleFunc("POST /api/v1/wol/{id}/wake", s.authMutate(s.handleWOLWake))

	// IPv6 suffix allow rules.
	mux.HandleFunc("GET /api/v1/ipv6", s.authRead(s.handleIPv6List))
	mux.HandleFunc("POST /api/v1/ipv6", s.authMutate(s.handleIPv6Add))
	mux.HandleFunc("PATCH /api/v1/ipv6/{id}", s.authMutate(s.handleIPv6Patch))
	mux.HandleFunc("PATCH /api/v1/network/ipv6/{id}", s.authMutate(s.handleIPv6Patch))
	mux.HandleFunc("DELETE /api/v1/ipv6/{id}", s.authMutate(s.handleIPv6Delete))

	// SideStore 10.7.0.1 LAN loopback reflector.
	mux.HandleFunc("GET /api/v1/sidestore", s.authRead(s.handleSideStoreGet))
	mux.HandleFunc("PATCH /api/v1/sidestore", s.authMutate(s.handleSideStorePatch))

	// Recovery.
	mux.HandleFunc("GET /api/v1/recovery", s.authRead(s.handleRecovery))
	mux.HandleFunc("POST /api/v1/recovery/exit-safe-mode", s.authMutate(s.handleExitSafeMode))
	mux.HandleFunc("POST /api/v1/recovery/simulate-crash", s.authMutate(s.handleSimulateCrash))

	// System.
	mux.HandleFunc("GET /api/v1/system/info", s.authRead(s.handleSystemInfo))
	mux.HandleFunc("GET /api/v1/system/health", s.authRead(s.handleHealth))
	mux.HandleFunc("GET /api/v1/system/update", s.authRead(s.handleUpdateStatus))
	mux.HandleFunc("PATCH /api/v1/system/update", s.authMutate(s.handleUpdateSettings))
	mux.HandleFunc("POST /api/v1/system/update/check", s.authMutate(s.handleUpdateCheck))
	mux.HandleFunc("POST /api/v1/system/update/preview", s.authMutate(s.handleUpdatePreview))
	mux.HandleFunc("GET /api/v1/system/update/progress", s.authRead(s.handleUpdateProgress))
	mux.HandleFunc("POST /api/v1/system/update/cancel", s.authMutate(s.handleUpdateCancel))
	mux.HandleFunc("POST /api/v1/system/update/apply", s.authMutate(s.handleUpdateApply))
	mux.HandleFunc("POST /api/v1/system/update/confirm", s.authMutate(s.handleUpdateConfirm))
	mux.HandleFunc("POST /api/v1/system/update/rollback", s.authMutate(s.handleUpdateRollback))
	mux.HandleFunc("DELETE /api/v1/system/update/backup", s.authMutate(s.handleUpdateDeleteBackup))
	mux.HandleFunc("POST /api/v1/system/onboarding", s.authMutate(s.handleOnboarding))
	mux.HandleFunc("POST /api/v1/system/clock/sync", s.authMutate(s.handleClockSync))
	mux.HandleFunc("GET /api/v1/system/network-summary", s.authRead(s.handleNetworkSummary))
	mux.HandleFunc("POST /api/v1/system/doctor", s.authMutate(s.handleDoctor))
	mux.HandleFunc("POST /api/v1/system/diagnostics/export", s.authMutate(s.handleDiagnostics))

	// Lightweight DNS optimiser.
	mux.HandleFunc("GET /api/v1/dns", s.authRead(s.handleDNS))
	mux.HandleFunc("PATCH /api/v1/dns", s.authMutate(s.handleDNSPatch))
	mux.HandleFunc("POST /api/v1/dns/probe", s.authMutate(s.handleDNSProbe))
	mux.HandleFunc("POST /api/v1/dns/cache/clear", s.authMutate(s.handleDNSCacheClear))

	// AI debugging & MCP administration (session + CSRF ONLY — never AI Bearer).
	mux.HandleFunc("GET /api/v1/ai", s.authRead(s.handleAIGet))
	mux.HandleFunc("GET /api/v1/ai/skill", s.authRead(s.handleAISkillGet))
	mux.HandleFunc("PATCH /api/v1/ai", s.authMutate(s.handleAIPatch))
	mux.HandleFunc("POST /api/v1/ai/token", s.authMutate(s.handleAITokenRotate))
	mux.HandleFunc("DELETE /api/v1/ai/token", s.authMutate(s.handleAITokenDelete))
	mux.HandleFunc("GET /api/v1/ai/stock-tuning", s.authRead(s.handleStockTuningGet))
	mux.HandleFunc("POST /api/v1/ai/stock-tuning/confirm", s.authMutate(s.handleStockTuningConfirm))
	mux.HandleFunc("POST /api/v1/ai/stock-tuning/cancel", s.authMutate(s.handleStockTuningCancel))
	mux.HandleFunc("POST /api/v1/ai/stock-tuning/rollback-all", s.authMutate(s.handleStockTuningRollbackAll))
	mux.HandleFunc("POST /api/v1/ai/stock-web/verify", s.authMutate(s.handleStockWebVerify))
	mux.HandleFunc("DELETE /api/v1/ai/stock-web/credential", s.authMutate(s.handleStockWebCredDelete))

	// AI Streamable HTTP MCP endpoint (AI Bearer token auth, LAN-only).
	mux.HandleFunc("/api/v1/mcp", s.aiAuth(s.handleMCP))

	// Embedded SPA with history fallback.
	mux.HandleFunc("/", s.handleSPA)

	return s.securityHeaders(s.updateReadOnlyGuard(mux))
}

// Start binds and serves until ctx is canceled.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	// Remember the concrete bound address so ListenAddr() can report the real
	// port when the configured address used port 0.
	s.addrMu.Lock()
	s.boundAddr = ln.Addr().String()
	s.addrMu.Unlock()
	s.srv = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutdown)
	}()
	updates, stopUpdates := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() { defer close(finished); s.checkUpdates(updates) }()
	err = s.srv.Serve(ln)
	stopUpdates()
	<-finished
	// Synchronously wait for Shutdown to drain all in-flight HTTP handlers
	// before Start returns so App.Close() never races active write handlers.
	if ctx.Err() != nil {
		<-shutdownDone
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ListenAddr reports the bound address (useful when Listen used port 0).
func (s *Server) ListenAddr() string {
	s.addrMu.RLock()
	bound := s.boundAddr
	s.addrMu.RUnlock()
	if bound != "" {
		return bound
	}
	return s.cfg.Listen
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		frame, ancestors := "DENY", "'none'"
		if strings.HasPrefix(r.URL.Path, "/api/v1/rpkg-ui/") {
			frame, ancestors = "SAMEORIGIN", "'self'"
		}
		h.Set("X-Frame-Options", frame)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors "+ancestors+"; base-uri 'none'; form-action 'self'")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// updateReadOnlyGuard is retained as a non-blocking pass-through so normal
// admin and Home Assistant mutations remain available immediately after an
// upgrade while Status.UpdatePending continues to surface the confirm/rollback
// banner.
func (s *Server) updateReadOnlyGuard(next http.Handler) http.Handler {
	return next
}

// ---- auth plumbing ----

type ctxKey int

const sessionKey ctxKey = 1

// sessionFrom resolves the cookie and returns the raw token alongside the
// session (the session value intentionally hides the token).
func (s *Server) sessionFrom(r *http.Request) (auth.Session, string, bool) {
	c, err := r.Cookie(auth.CookieName)
	if err != nil {
		return auth.Session{}, "", false
	}
	sess, ok := s.sessions.Get(c.Value)
	if !ok {
		return auth.Session{}, "", false
	}
	return sess, c.Value, true
}

// Share each wrapper across routes. Inlining these registration helpers
// duplicates their entire handler closures at every mux.HandleFunc call.
//
//go:noinline
func (s *Server) authRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, token, ok := s.sessionFrom(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "session required")
			return
		}
		sess = s.refreshSession(w, r, sess, token)
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	}
}

//go:noinline
func (s *Server) authMutate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, token, ok := s.sessionFrom(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "session required")
			return
		}
		csrf := r.Header.Get(auth.CSRFHeader)
		if !s.sessions.ValidateCSRF(token, csrf) {
			writeError(w, http.StatusForbidden, "csrf_invalid", "missing or invalid "+auth.CSRFHeader)
			return
		}
		if !s.originAllowed(r) {
			writeError(w, http.StatusForbidden, "origin_invalid", "cross-origin request rejected")
			return
		}
		sess = s.refreshSession(w, r, sess, token)
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	}
}

// refreshSession re-issues the sliding cookie when the session has been alive
// for more than an hour, keeping the browser's cookie expiry in step.
func (s *Server) refreshSession(w http.ResponseWriter, r *http.Request, sess auth.Session, token string) auth.Session {
	now := time.Now()
	if now.Before(sess.Created) || now.Sub(sess.Created) < time.Hour {
		return sess
	}
	if refreshed, nextToken, ok := s.sessions.SlideToken(token); ok {
		s.setSessionCookie(w, r, nextToken, refreshed)
		return refreshed
	}
	return sess
}

// sameOrigin reports whether origin is a strict same-host http(s) origin.
func (s *Server) sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, host) && (u.Scheme == "http" || u.Scheme == "https")
}

// originAllowed enforces same-origin for mutating calls.  A missing Origin
// header (curl, Home Assistant) is allowed only with a valid session+CSRF.
func (s *Server) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	for _, t := range s.cfg.TrustedOrigins {
		if strings.EqualFold(t, origin) {
			return true
		}
	}
	return s.sameOrigin(origin, r.Host)
}

func (s *Server) haAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := s.be.HAToken()
		h := r.Header.Get("Authorization")
		got := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		if token == "" || !strings.HasPrefix(h, "Bearer ") || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid HA bearer token")
			return
		}
		next(w, r)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, sess auth.Session) {
	cookie := &http.Cookie{
		Name:     auth.CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	}
	if sess.Persistent {
		cookie.Expires = sess.Expires
		if maxAge := int(time.Until(sess.Expires).Seconds()); maxAge > 0 {
			cookie.MaxAge = maxAge
		}
	}
	http.SetCookie(w, cookie)
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---- helpers ----

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Error: code, Message: message})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		safeLog("write json: %v", err)
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) bool {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return false
	}
	return true
}

func safeLog(format string, args ...any) {
	log.Printf(format, args...)
}

func intQuery(r *http.Request, key string, def, min, max int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || n > max {
		return def
	}
	return n
}

// ---- auth handlers ----

type authState struct {
	SetupRequired bool   `json:"setup_required"`
	Authenticated bool   `json:"authenticated"`
	CSRFToken     string `json:"csrf_token,omitempty"`
	Remember      string `json:"remember,omitempty"`
	Persistent    bool   `json:"persistent,omitempty"`
	Version       string `json:"version"`
	Model         string `json:"model"`
}

func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	state := authState{
		SetupRequired: s.be.PasswordHash() == "",
		Version:       model.Version,
		Model:         firstNonEmptyStr(s.be.Status().Model, model.FirmwareBaseline),
	}
	if sess, token, ok := s.sessionFrom(r); ok {
		sess = s.refreshSession(w, r, sess, token)
		state.Authenticated = true
		state.CSRFToken = sess.CSRF
		state.Remember = string(sess.Remember)
		state.Persistent = sess.Persistent
	}
	writeJSON(w, http.StatusOK, state)
}

type passwordRequest struct {
	Password string `json:"password"`
	Remember string `json:"remember,omitempty"`
}

type sessionResponse struct {
	Authenticated bool   `json:"authenticated"`
	CSRFToken     string `json:"csrf_token"`
	Username      string `json:"username"`
	Remember      string `json:"remember"`
	Persistent    bool   `json:"persistent"`
	ExpiresAt     string `json:"expires_at"`
	Version       string `json:"version"`
}

func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, username string, mode auth.RememberMode) (auth.Session, error) {
	sess, err := s.sessions.CreateWithMode(username, mode)
	if err != nil {
		return auth.Session{}, err
	}
	s.setSessionCookie(w, r, sess.Token, sess)
	return sess, nil
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.be.PasswordHash() != "" {
		writeError(w, http.StatusConflict, "already_initialised", "console password is already set")
		return
	}
	if ok, retry := s.limiter.Allow("setup:" + clientIP(r)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	var req passwordRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	mode, err := auth.ParseRememberMode(req.Remember)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_remember", err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		s.limiter.Failure("setup:" + clientIP(r))
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.be.SetInitialPassword(hash); err != nil {
		if errors.Is(err, config.ErrAlreadySetup) {
			writeError(w, http.StatusConflict, "already_initialised", "console password is already set")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	s.limiter.Success("setup:" + clientIP(r))
	sess, err := s.issueSession(w, r, "admin", mode)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, sessionResponse{
		Authenticated: true, CSRFToken: sess.CSRF, Username: "admin",
		Remember: string(sess.Remember), Persistent: sess.Persistent,
		ExpiresAt: sess.Expires.Format(time.RFC3339), Version: model.Version,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, retry := s.limiter.Allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("try again in %d s", int(retry.Seconds())+1))
		return
	}
	var req passwordRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	mode, err := auth.ParseRememberMode(req.Remember)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_remember", err.Error())
		return
	}
	hash := s.be.PasswordHash()
	if hash == "" {
		writeError(w, http.StatusConflict, "setup_required", "console password is not configured")
		return
	}
	if !auth.VerifyPassword(hash, req.Password) {
		s.limiter.Failure(ip)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "wrong password")
		return
	}
	s.limiter.Success(ip)
	sess, err := s.issueSession(w, r, "admin", mode)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated: true, CSRFToken: sess.CSRF, Username: "admin",
		Remember: string(sess.Remember), Persistent: sess.Persistent,
		ExpiresAt: sess.Expires.Format(time.RFC3339), Version: model.Version,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.CookieName); err == nil {
		s.sessions.Delete(c.Value)
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	if _, err := s.be.BumpSessionEpoch(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	s.sessions.DeleteAll()
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	sess := r.Context().Value(sessionKey).(auth.Session)
	writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated: true, CSRFToken: sess.CSRF, Username: sess.Username,
		Remember: string(sess.Remember), Persistent: sess.Persistent,
		ExpiresAt: sess.Expires.Format(time.RFC3339), Version: model.Version,
	})
}

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	sess := r.Context().Value(sessionKey).(auth.Session)
	var req passwordChangeRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	if !auth.VerifyPassword(s.be.PasswordHash(), req.CurrentPassword) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "current password is wrong")
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.be.SetPasswordHash(hash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if c, err := r.Cookie(auth.CookieName); err == nil {
		if refreshed, nextToken, ok := s.sessions.ReissueForCurrentEpoch(c.Value); ok {
			s.setSessionCookie(w, r, nextToken, refreshed)
		} else {
			s.sessions.DeleteOthers(c.Value)
		}
	}
	_ = sess
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- status / telemetry ----

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.be.Status()
	st.UptimeS = int64(time.Since(s.started).Seconds())
	st.UpdatePending = s.be.UpdatePending()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	rangeParam := r.URL.Query().Get("range")
	buckets := s.be.History()
	cutoff := time.Time{}
	switch rangeParam {
	case "", "24h":
		cutoff = time.Now().Add(-24 * time.Hour)
	case "6h":
		cutoff = time.Now().Add(-6 * time.Hour)
	case "1h":
		cutoff = time.Now().Add(-time.Hour)
	case "all":
	default:
		writeError(w, http.StatusBadRequest, "invalid_range", "range must be 1h, 6h, 24h or all")
		return
	}
	out := make([]model.TrafficBucket, 0, len(buckets))
	for _, b := range buckets {
		if cutoff.IsZero() || !b.Time.Before(cutoff) {
			out = append(out, b)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range": rangeParam, "bucket_seconds": 60, "points": out,
	})
}

func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	n := intQuery(r, "limit", 60, 1, 120)
	writeJSON(w, http.StatusOK, map[string]any{"samples": s.be.Live(n)})
}

func (s *Server) handleTelemetryStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "stream_unsupported", "streaming unsupported")
		return
	}
	ch, cancel := s.be.SubscribeTelemetry()
	defer cancel()
	token := ""
	if c, err := r.Cookie(auth.CookieName); err == nil {
		token = c.Value
	}
	sessionAlive := func() bool {
		_, ok := s.sessions.Get(token)
		return ok
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": zteplus telemetry\n\n")
	flusher.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			// A revoked/logged-out/password-changed session must not keep
			// streaming telemetry.
			if !sessionAlive() {
				return
			}
			fmt.Fprint(w, "event: ping\ndata: {}\n\n")
			flusher.Flush()
		case sample, ok := <-ch:
			if !ok {
				return
			}
			if !sessionAlive() {
				return
			}
			b, err := json.Marshal(sample)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: sample\ndata: %s\n\n", b)
			flusher.Flush()
		}
	}
}

// ---- devices ----

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"devices": s.be.Devices()})
}

func (s *Server) handleDeviceLabels(w http.ResponseWriter, r *http.Request) {
	var req DeviceLabels
	if !decodeJSON(w, r, &req, 16<<10) {
		return
	}
	if len(req.MACs) == 0 || len(req.MACs) > 512 || (req.SmartHome == nil && req.Known == nil) {
		writeError(w, 400, "invalid_device", "请选择要标记的设备")
		return
	}
	if err := s.be.LabelDevices(req); err != nil {
		writeError(w, 400, "invalid_device", err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleDevicePatch(w http.ResponseWriter, r *http.Request) {
	mac := r.PathValue("mac")
	var patch DevicePatch
	if !decodeJSON(w, r, &patch, 4096) {
		return
	}
	if patch.Paused != nil && *patch.Paused {
		norm, _ := util.NormalizeMAC(mac)
		ip := net.ParseIP(clientIP(r))
		for _, device := range s.be.Devices() {
			if device.MAC == norm && ip != nil && ip.Equal(net.ParseIP(device.IP)) {
				writeError(w, 400, "invalid_device", "请使用另一台设备管理当前终端的上网权限")
				return
			}
		}
	}
	dev, err := s.be.UpdateDevice(mac, patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_device", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// ---- adblock ----

func (s *Server) handleAdblock(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

type adblockPatchRequest struct {
	Enabled *bool `json:"enabled"`
}

func (s *Server) handleAdblockEnable(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.SetAdblockEnabled(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusConflict, "adblock_enable_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAdblockDisable(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.SetAdblockEnabled(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusConflict, "adblock_disable_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAdblockPatch(w http.ResponseWriter, r *http.Request) {
	var req adblockPatchRequest
	if !decodeJSON(w, r, &req, 1024) {
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "invalid_adblock_patch", "缺少 enabled 开关参数")
		return
	}
	st, err := s.be.SetAdblockEnabled(r.Context(), *req.Enabled)
	if err != nil {
		writeError(w, http.StatusConflict, "adblock_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleManualRules(w http.ResponseWriter, r *http.Request) {
	white, black := s.be.ManualRules()
	writeJSON(w, http.StatusOK, map[string][]string{"whitelist": white, "blacklist": black})
}

type pauseRequest struct {
	Minutes int `json:"minutes"`
}

func (s *Server) handleAdblockPause(w http.ResponseWriter, r *http.Request) {
	var req pauseRequest
	// An absent body means "default 5 minutes"; a present body must decode.
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &req, 1024) {
			return
		}
	}
	if req.Minutes == 0 {
		req.Minutes = 5
	}
	if req.Minutes < 1 || req.Minutes > 1440 {
		writeError(w, http.StatusBadRequest, "invalid_minutes", "暂停时长需在 1 至 1440 分钟之间")
		return
	}
	until, err := s.be.PauseAdblock(req.Minutes)
	if err != nil {
		writeError(w, http.StatusConflict, "pause_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"paused": true, "paused_until": until.UTC().Format(time.RFC3339),
		"remaining_seconds": req.Minutes * 60, "adblock": s.be.Adblock(),
	})
}

func (s *Server) handleAdblockResume(w http.ResponseWriter, r *http.Request) {
	if err := s.be.ResumeAdblock(); err != nil {
		writeError(w, http.StatusConflict, "resume_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"paused": false, "adblock": s.be.Adblock()})
}

func (s *Server) handleAdblockLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	n := intQuery(r, "limit", 100, 1, 500)
	// URL.Query quietly drops malformed fields. Never turn a malformed
	// device selection into an unfiltered response.
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_log_filter", "查询条件无效")
		return
	}
	action := query.Get("action")
	var device string
	if query.Has("device") {
		device, err = util.NormalizeMAC(query.Get("device"))
		if err != nil || len(query["device"]) != 1 {
			writeError(w, http.StatusBadRequest, "invalid_device", "设备地址无效")
			return
		}
	}
	limit := n
	if action != "" || device != "" {
		limit = 500
	}
	// Keep device identity and policy out of generic log serialization (MCP,
	// diagnostics). Only the authenticated console joins verified observations.
	type row struct {
		*dnsguard.LogEntry
		DeviceMAC string                `json:"device_mac,omitempty"`
		Policy    *dnsguard.QueryPolicy `json:"policy,omitempty"`
	}
	all := s.be.AdblockLogs(limit)
	entries := make([]row, 0, min(len(all), n))
	for i := len(all) - 1; i >= 0 && len(entries) < n; i-- {
		e := &all[i]
		mac := e.DeviceMAC()
		if action != "" && e.Action != action || device != "" && mac != device {
			continue
		}
		item := row{LogEntry: e, DeviceMAC: mac}
		if device != "" {
			policy := e.Policy()
			item.Policy = &policy
		}
		entries = append(entries, item)
	}
	slices.Reverse(entries)
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleAdblockLogsClear(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "filtered_clear_unsupported", "清空操作会删除全部记录，不支持筛选条件")
		return
	}
	if clearer, ok := s.be.(interface{ ClearAdblockLogs() }); ok {
		clearer.ClearAdblockLogs()
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": []dnsguard.LogEntry{}})
}

type domainRequest struct {
	Domain  *string  `json:"domain"`
	Domains []string `json:"domains"`
}

func (req domainRequest) names() []string {
	// A present but empty single field fails validation with the entire batch.
	if req.Domain != nil {
		return append([]string{*req.Domain}, req.Domains...)
	}
	return req.Domains
}

func (s *Server) handleRuleAdd(w http.ResponseWriter, r *http.Request, add func(...string) error) {
	var req domainRequest
	if !decodeJSON(w, r, &req, 64<<10) {
		return
	}
	if err := add(req.names()...); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

func (s *Server) handleWhitelistAdd(w http.ResponseWriter, r *http.Request) {
	s.handleRuleAdd(w, r, s.be.AddWhitelist)
}

func (s *Server) handleWhitelistDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.RemoveWhitelist(r.PathValue("domain")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

func (s *Server) handleBlacklistAdd(w http.ResponseWriter, r *http.Request) {
	s.handleRuleAdd(w, r, s.be.AddBlacklist)
}

func (s *Server) handleBlacklistDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.RemoveBlacklist(r.PathValue("domain")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

// ---- plugins ----

// ---- notifications ----

func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.Notifications())
}

type channelPatchWire struct {
	Enabled bool    `json:"enabled"`
	Token   string  `json:"token,omitempty"`
	URL     string  `json:"url,omitempty"`
	ChatID  *string `json:"chat_id,omitempty"`
	Topic   *string `json:"topic,omitempty"`
	Group   *string `json:"group,omitempty"`
}

type notificationPatchWire struct {
	CooldownMinutes *int                        `json:"cooldown_minutes,omitempty"`
	Preferences     map[string]bool             `json:"preferences,omitempty"`
	Channels        map[string]channelPatchWire `json:"channels,omitempty"`
}

func (s *Server) handleNotificationsPatch(w http.ResponseWriter, r *http.Request) {
	var wire notificationPatchWire
	if !decodeJSON(w, r, &wire, 64*1024) {
		return
	}
	patch := NotificationPatch{
		CooldownMinutes: wire.CooldownMinutes,
		Preferences:     wire.Preferences,
	}
	if len(wire.Channels) > 0 {
		patch.Channels = make(map[string]config.ChannelConfig, len(wire.Channels))
		patch.ChannelMeta = make(map[string]ChannelMetaPresence, len(wire.Channels))
		for name, wch := range wire.Channels {
			ch := config.ChannelConfig{
				Enabled: wch.Enabled,
				Token:   wch.Token,
				URL:     wch.URL,
			}
			var meta ChannelMetaPresence
			if wch.ChatID != nil {
				ch.ChatID = strings.TrimSpace(*wch.ChatID)
				meta.HasChatID = true
			}
			if wch.Topic != nil {
				ch.Topic = strings.TrimSpace(*wch.Topic)
				meta.HasTopic = true
			}
			if wch.Group != nil {
				ch.Group = strings.TrimSpace(*wch.Group)
				meta.HasGroup = true
			}
			patch.Channels[name] = ch
			patch.ChannelMeta[name] = meta
		}
	}
	if err := s.be.UpdateNotifications(patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_notifications", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Notifications())
}

type testNotificationRequest struct {
	Channel string `json:"channel"`
}

func (s *Server) handleNotificationTest(w http.ResponseWriter, r *http.Request) {
	var req testNotificationRequest
	if !decodeJSON(w, r, &req, 1024) {
		return
	}
	if err := s.be.TestNotification(r.Context(), req.Channel); err != nil {
		writeError(w, http.StatusBadGateway, "delivery_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- security / vendors / storage ----

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.Security())
}

func (s *Server) handleVendors(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.Vendors())
}

func (s *Server) handleStorage(w http.ResponseWriter, r *http.Request) {
	st := s.be.Status()
	writeJSON(w, http.StatusOK, st.Storage)
}

// ---- HA ----

func (s *Server) handleHAState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.HAState())
}

// haActionRequest is the wire form of POST /api/v1/ha/action.
type haActionRequest struct {
	Action  string `json:"action"`
	MAC     string `json:"mac,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
}

func (a haActionRequest) toSteward() stewards.HAAction {
	return stewards.HAAction{Action: a.Action, MAC: a.MAC, Mode: a.Mode, Minutes: a.Minutes}
}

func (s *Server) handleHAAction(w http.ResponseWriter, r *http.Request) {
	var action haActionRequest
	if !decodeJSON(w, r, &action, 4096) {
		return
	}
	if err := s.be.HAAction(r.Context(), action.toSteward()); err != nil {
		writeError(w, http.StatusBadRequest, "action_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": s.be.HAState()})
}

func (s *Server) handleHATokenGet(w http.ResponseWriter, r *http.Request) {
	st := s.be.HATokenStatus()
	st.Token = "" // never expose plaintext token on GET
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleHATokenRotate(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.RotateHAToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ha_token_rotate_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleHATokenDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.DeleteHAToken(); err != nil {
		writeError(w, http.StatusInternalServerError, "ha_token_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, HATokenStatus{Configured: false})
}

// ---- WOL / IPv6 ----

func (s *Server) handleWOLList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"devices": s.be.WOLDevices()})
}

func (s *Server) handleWOLAdd(w http.ResponseWriter, r *http.Request) {
	var d config.WOLDevice
	if !decodeJSON(w, r, &d, 4096) {
		return
	}
	got, err := s.be.AddWOL(d)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_wol", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, got)
}

func (s *Server) handleWOLDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.DeleteWOL(r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleWOLWake(w http.ResponseWriter, r *http.Request) {
	if err := s.be.WakeWOL(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusBadGateway, "wake_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleIPv6List(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"rules": s.be.IPv6Rules()})
}

func (s *Server) handleIPv6Add(w http.ResponseWriter, r *http.Request) {
	var rule config.IPv6Rule
	if !decodeJSON(w, r, &rule, 4096) {
		return
	}
	got, err := s.be.AddIPv6Rule(r.Context(), rule)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ipv6_rule", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, got)
}

func (s *Server) handleIPv6Patch(w http.ResponseWriter, r *http.Request) {
	var patch IPv6RulePatch
	if !decodeJSON(w, r, &patch, 4096) {
		return
	}
	got, err := s.be.UpdateIPv6Rule(r.Context(), r.PathValue("id"), patch)
	if err != nil {
		if errors.Is(err, ErrIPv6RuleNotFound) {
			writeError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_ipv6_rule", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, got)
}

func (s *Server) handleIPv6Delete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.DeleteIPv6Rule(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- recovery ----

func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.Status().Recovery)
}

func (s *Server) handleExitSafeMode(w http.ResponseWriter, r *http.Request) {
	if err := s.be.ExitSafeMode(r.Context()); err != nil {
		writeError(w, http.StatusConflict, "exit_safe_mode_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Status().Recovery)
}

func (s *Server) handleSideStoreGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.SideStore())
}

func (s *Server) handleSideStorePatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &body, 4<<10) {
		return
	}
	if body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "invalid_sidestore", "缺少 enabled 字段")
		return
	}
	st, err := s.be.SetSideStore(r.Context(), *body.Enabled)
	if err != nil {
		writeError(w, http.StatusConflict, "sidestore_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSimulateCrash(w http.ResponseWriter, r *http.Request) {
	// Only --dev-mock exposes a crash simulation; production returns 404 so a
	// compromised session cannot force an outage.
	if !s.cfg.DevMock {
		writeError(w, http.StatusNotFound, "not_found", "crash simulation is only available in --dev-mock")
		return
	}
	crasher, ok := s.be.(interface{ SimulateCrash(context.Context) })
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "backend has no crash simulation")
		return
	}
	crasher.SimulateCrash(r.Context())
	writeJSON(w, http.StatusOK, s.be.Status().Recovery)
}

// ---- system ----

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	st := s.be.Status()
	_, signed := s.be.(rpkgBackend)
	_, events := s.be.(timelineBackend)
	hw := s.be.Hardware()
	lim := hw.EffectiveLimits()
	curFW := ""
	if stockSt := s.be.StockTuningStatus(); stockSt.Attestation.CurrentFirmware != "" {
		curFW = stockSt.Attestation.CurrentFirmware
	}
	fwBaseline := model.FirmwareBaselineFor(hw.BoardType, st.Model, curFW)
	stockTuningSupported := true
	if capBe, ok := s.be.(interface{ StockTuningSupported() bool }); ok {
		stockTuningSupported = capBe.StockTuningSupported()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": model.Version, "api_version": model.APIVersion,
		"firmware": curFW, "firmware_baseline": fwBaseline, "model": st.Model,
		"kernel": st.Kernel, "dev_mock": s.cfg.DevMock,
		"uptime_seconds": int64(time.Since(s.started).Seconds()),
		"hardware":       hw,
		"features": map[string]bool{
			"real_ip_adblock_dns": true,
			"cpk_plugins":         false, "rpkg_plugins": signed, "timeline": events,
			"ipv6_guard": true, "wol": true,
			"ha_bridge": true, "telemetry_sse": true, "ai_mcp": true, "stock_tuning": stockTuningSupported,
		},
		"limits": map[string]any{
			"resource_tier":              hw.Tier,
			"plugin_flash_floor_bytes":   config.DefaultFlashFloorBytes,
			"plugin_install_floor_bytes": max(int64(5<<20), st.Plugins.FlashFloorBytes),
			"core_memory_limit_mb":       lim.CoreMemoryLimitMB,
			"go_memory_limit_mb":         lim.GoMemoryLimitMB,
			"plugin_memory_cap_mb":       lim.PluginMemoryCapMB,
			"dns_cache_ceiling":          lim.DNSCacheCeiling,
			"max_snapshots":              lim.MaxSnapshots,
			"max_snapshots_bytes":        lim.MaxSnapshotsBytes,
			"adblock_max_rules":          lim.AdblockMaxRules,
			"adblock_flash_budget_bytes": lim.AdblockFlashBudget,
			"conntrack_max":              hw.ConntrackMax,
			"ffe_max_flows":              hw.FFEMaxFlows,
			"telemetry_history_points":   1440,
			"telemetry_live_points":      120,
			"adblock_log_ring":           500,
		},
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	st := s.be.Status()
	status := "ok"
	if st.SafeMode {
		status = "safe_mode"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": status, "time": time.Now().UTC(), "mode": st.Mode,
		"safe_mode": st.SafeMode,
		"sec_guard": s.be.Security().SecGuard,
	})
}
