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
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/mcp"
	"zteplus/internal/model"
	"zteplus/internal/plugins"
	"zteplus/internal/util"
)

// Config wires the HTTP layer.
type Config struct {
	Restart        func()
	Listen         string
	PanelDir       string
	CoreAPIBase    string // e.g. http://127.0.0.1:9090
	CoreAPISecret  string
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
	backupGate    sync.Mutex
	feedGate      sync.Mutex
	addrMu        sync.RWMutex
	be            Backend
	cfg           Config
	boundAddr     string
	sessions      *auth.SessionManager
	limiter       *auth.Limiter
	log           *log.Logger
	srv           *http.Server
	coreTransport *http.Transport
	mcpSrv        *mcp.Server
	started       time.Time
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
		coreTransport: &http.Transport{
			MaxIdleConns:          8,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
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

	// Proxy.
	mux.HandleFunc("GET /api/v1/proxy/speedtest", s.authRead(s.handleOutlet))
	mux.HandleFunc("POST /api/v1/proxy/speedtest", s.authMutate(s.handleOutlet))
	mux.HandleFunc("GET /api/v1/proxy/chains", s.authRead(s.handleOutlet))
	mux.HandleFunc("POST /api/v1/proxy/chains", s.authMutate(s.handleOutlet))
	mux.HandleFunc("GET /api/v1/proxy/nodes", s.authRead(s.handleOutlet))
	mux.HandleFunc("POST /api/v1/proxy/nodes", s.authMutate(s.handleOutlet))
	mux.HandleFunc("GET /api/v1/proxy/outlet", s.authRead(s.handleOutlet))
	mux.HandleFunc("POST /api/v1/proxy/outlet", s.authMutate(s.handleOutlet))
	mux.HandleFunc("GET /api/v1/proxy", s.authRead(s.handleProxy))
	mux.HandleFunc("GET /api/v1/feeds/{kind}", s.authRead(s.handleFeed))
	mux.HandleFunc("POST /api/v1/feeds/{kind}", s.authMutate(s.handleFeed))
	mux.HandleFunc("POST /api/v1/proxy/mode", s.authMutate(s.handleMode))
	mux.HandleFunc("GET /api/v1/proxy/core", s.authRead(s.handleCore))
	mux.HandleFunc("POST /api/v1/proxy/core/restart", s.authMutate(s.handleCoreRestart))
	mux.HandleFunc("GET /api/v1/proxy/core/config", s.authRead(s.handleCoreConfigGet))
	mux.HandleFunc("PUT /api/v1/proxy/core/config", s.authMutate(s.handleCoreConfigPut))
	mux.HandleFunc("POST /api/v1/proxy/config/reset", s.authMutate(s.handleCoreConfigReset))
	mux.HandleFunc("POST /api/v1/proxy/core/config/reset", s.authMutate(s.handleCoreConfigReset))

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

	// Plugins.
	mux.HandleFunc("GET /api/v1/plugins", s.authRead(s.handlePlugins))
	mux.HandleFunc("POST /api/v1/plugins/preview", s.authMutate(s.handlePluginInstall))
	mux.HandleFunc("POST /api/v1/plugins/{id}/update", s.authMutate(s.handlePluginInstall))
	mux.HandleFunc("POST /api/v1/plugins/install", s.authMutate(s.handlePluginInstall))
	mux.HandleFunc("DELETE /api/v1/plugins/{id}", s.authMutate(s.handlePluginUninstall))
	mux.HandleFunc("POST /api/v1/plugins/{id}/start", s.authMutate(s.handlePluginStart))
	mux.HandleFunc("POST /api/v1/plugins/{id}/stop", s.authMutate(s.handlePluginStop))
	mux.HandleFunc("POST /api/v1/plugins/{id}/enable", s.authMutate(s.handlePluginEnable))
	mux.HandleFunc("POST /api/v1/plugins/{id}/disable", s.authMutate(s.handlePluginDisable))
	mux.HandleFunc("GET /api/v1/plugins/{id}/ui-schema", s.authRead(s.handlePluginSchema))
	mux.HandleFunc("GET /api/v1/plugins/{id}/config", s.authRead(s.handlePluginConfigGet))
	mux.HandleFunc("PUT /api/v1/plugins/{id}/config", s.authMutate(s.handlePluginConfigPut))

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
	mux.HandleFunc("POST /api/v1/system/update/apply", s.authMutate(s.handleUpdateApply))
	mux.HandleFunc("POST /api/v1/system/update/confirm", s.authMutate(s.handleUpdateConfirm))
	mux.HandleFunc("POST /api/v1/system/update/rollback", s.authMutate(s.handleUpdateRollback))
	mux.HandleFunc("DELETE /api/v1/system/update/backup", s.authMutate(s.handleUpdateDeleteBackup))
	mux.HandleFunc("POST /api/v1/system/onboarding", s.authMutate(s.handleOnboarding))
	mux.HandleFunc("POST /api/v1/system/clock/sync", s.authMutate(s.handleClockSync))
	mux.HandleFunc("POST /api/v1/system/doctor", s.authMutate(s.handleDoctor))
	mux.HandleFunc("POST /api/v1/system/diagnostics/export", s.authMutate(s.handleDiagnostics))

	// Mainland IP, domain, GFW & scene/custom rule libraries.
	mux.HandleFunc("GET /api/v1/rules/china-ip", s.authRead(s.handleChinaIPStatus))
	mux.HandleFunc("POST /api/v1/rules/china-ip", s.authMutate(s.handleChinaIPAction))
	mux.HandleFunc("GET /api/v1/rules/china-domain", s.authRead(s.handleChinaDomainStatus))
	mux.HandleFunc("POST /api/v1/rules/china-domain", s.authMutate(s.handleChinaDomainAction))
	mux.HandleFunc("GET /api/v1/rules/gfw", s.authRead(s.handleGFWStatus))
	mux.HandleFunc("POST /api/v1/rules/gfw", s.authMutate(s.handleGFWAction))
	mux.HandleFunc("GET /api/v1/rules/custom", s.authRead(s.handleCustomRuleSets))
	mux.HandleFunc("POST /api/v1/rules/custom", s.authMutate(s.handleCustomRuleSetAdd))
	mux.HandleFunc("PATCH /api/v1/rules/custom/{id}", s.authMutate(s.handleCustomRuleSetPatch))
	mux.HandleFunc("DELETE /api/v1/rules/custom/{id}", s.authMutate(s.handleCustomRuleSetDelete))

	// Lightweight DNS optimiser.
	mux.HandleFunc("GET /api/v1/dns", s.authRead(s.handleDNS))
	mux.HandleFunc("PATCH /api/v1/dns", s.authMutate(s.handleDNSPatch))
	mux.HandleFunc("POST /api/v1/dns/probe", s.authMutate(s.handleDNSProbe))
	mux.HandleFunc("POST /api/v1/dns/cache/clear", s.authMutate(s.handleDNSCacheClear))

	// AI debugging & MCP administration (session + CSRF ONLY — never AI Bearer).
	mux.HandleFunc("GET /api/v1/ai", s.authRead(s.handleAIGet))
	mux.HandleFunc("PATCH /api/v1/ai", s.authMutate(s.handleAIPatch))
	mux.HandleFunc("POST /api/v1/ai/token", s.authMutate(s.handleAITokenRotate))
	mux.HandleFunc("DELETE /api/v1/ai/token", s.authMutate(s.handleAITokenDelete))
	mux.HandleFunc("GET /api/v1/ai/stock-tuning", s.authRead(s.handleStockTuningGet))
	mux.HandleFunc("POST /api/v1/ai/stock-tuning/confirm", s.authMutate(s.handleStockTuningConfirm))
	mux.HandleFunc("POST /api/v1/ai/stock-tuning/cancel", s.authMutate(s.handleStockTuningCancel))
	mux.HandleFunc("POST /api/v1/ai/stock-tuning/rollback-all", s.authMutate(s.handleStockTuningRollbackAll))

	// AI Streamable HTTP MCP endpoint (AI Bearer token auth, LAN-only).
	mux.HandleFunc("/api/v1/mcp", s.aiAuth(s.handleMCP))

	// Core API reverse proxy (HTTP + WebSocket), same-origin authenticated.
	mux.HandleFunc("/api/core/", s.coreProxyAuth(s.handleCoreProxy))

	// zashboard assets.
	mux.HandleFunc("/panel/", s.handlePanel)
	mux.HandleFunc("/panel", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/panel/", http.StatusMovedPermanently)
	})

	// Embedded SPA with history fallback.
	mux.HandleFunc("/", s.handleSPA)

	return s.securityHeaders(s.updateReadOnlyGuard(mux))
}

// Start binds and serves until ctx is canceled.
func (s *Server) Start(ctx context.Context) error {
	defer s.coreTransport.CloseIdleConnections()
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
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutdown)
	}()
	err = s.srv.Serve(ln)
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
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

const (
	updatePendingReadOnlyCode    = "update_pending_readonly"
	updatePendingReadOnlyMessage = "新版本待确认中，当前为只读浏览模式：请先确认保留新版本、等待自动确认，或立即回退旧版"
)

type updatePendingError struct {
	Error   string `json:"error"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func isAllowedDuringUpdatePending(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	case http.MethodPost:
		switch r.URL.Path {
		case "/api/v1/auth/login",
			"/api/v1/auth/logout",
			"/api/v1/system/update/confirm",
			"/api/v1/system/update/rollback",
			"/api/v1/mcp":
			return true
		}
	case http.MethodDelete:
		if r.URL.Path == "/api/v1/mcp" {
			return true
		}
	}
	return false
}

// updateReadOnlyGuard enforces a centralized read-only trial window while a
// newly applied release is pending confirmation. Only read-only methods plus
// login/logout and update confirm/rollback may proceed until confirmation or
// rollback completes.
func (s *Server) updateReadOnlyGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.be != nil && s.be.UpdatePending() && !isAllowedDuringUpdatePending(r) {
			cleanPath := path.Clean("/" + r.URL.Path)
			if strings.HasPrefix(cleanPath, "/api/") {
				writeJSON(w, http.StatusLocked, updatePendingError{
					Error:   updatePendingReadOnlyCode,
					Code:    updatePendingReadOnlyCode,
					Message: updatePendingReadOnlyMessage,
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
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

// coreProxyAuth protects /api/core/: reads need a session, mutations need a
// session plus either a valid CSRF token with an allowed origin, or a strict
// same-origin Origin header (so /panel/ zashboard mutations keep working).
func (s *Server) coreProxyAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, token, ok := s.sessionFrom(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "session required")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			// WebSocket upgrades are GET; wsOriginAllowed still guards them.
			break
		default:
			csrf := r.Header.Get(auth.CSRFHeader)
			csrfOK := s.sessions.ValidateCSRF(token, csrf)
			if csrf != "" && !csrfOK {
				writeError(w, http.StatusForbidden, "csrf_invalid", "invalid "+auth.CSRFHeader)
				return
			}
			origin := r.Header.Get("Origin")
			strictSameOrigin := origin != "" && s.sameOrigin(origin, r.Host)
			if !(csrfOK && s.originAllowed(r)) && !strictSameOrigin {
				writeError(w, http.StatusForbidden, "origin_invalid", "cross-origin or CSRF-less mutation rejected")
				return
			}
		}
		sess = s.refreshSession(w, r, sess, token)
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	}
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

// ---- proxy ----

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	st := s.be.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": st.Mode, "preferred_mode": st.PreferredMode,
		"core": st.Core, "recovery": st.Recovery,
		"explicit_port": st.Explicit, "ipv4_transparent_proxy": st.IPv4Proxy,
		"dns_capture_active": st.DNSCapture, "ipv6_stock_direct": st.IPv6Direct,
	})
}

type modeRequest struct {
	Mode model.Mode `json:"mode"`
}

func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	var req modeRequest
	if !decodeJSON(w, r, &req, 1024) {
		return
	}
	if !req.Mode.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_mode", "代理模式无效，仅支持原厂直连、手动端口代理、智能代理或全流量代理")
		return
	}
	if err := s.be.SetMode(r.Context(), req.Mode); err != nil {
		writeError(w, http.StatusConflict, "mode_switch_failed", err.Error())
		return
	}
	st := s.be.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": st.Mode, "preferred_mode": st.PreferredMode,
		"dns_capture_active": st.DNSCapture,
		"core":               st.Core, "recovery": st.Recovery,
	})
}

func (s *Server) handleCore(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.CoreStatus())
}

func (s *Server) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.be.RestartCore(r.Context()); err != nil {
		writeError(w, http.StatusConflict, "restart_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.CoreStatus())
}

func (s *Server) handleCoreConfigGet(w http.ResponseWriter, r *http.Request) {
	yamlText, err := s.be.CoreConfig()
	if err != nil {
		writeError(w, http.StatusNotFound, "no_config", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"yaml": yamlText, "core": s.be.CoreStatus()})
}

type coreConfigRequest struct {
	YAML string `json:"yaml"`
}

func (s *Server) handleCoreConfigPut(w http.ResponseWriter, r *http.Request) {
	var req coreConfigRequest
	if !decodeJSON(w, r, &req, 512*1024) {
		return
	}
	if strings.TrimSpace(req.YAML) == "" {
		writeError(w, http.StatusBadRequest, "empty_config", "核心配置内容不能为空")
		return
	}
	if err := s.be.UpdateCoreConfig(r.Context(), req.YAML); err != nil {
		writeError(w, http.StatusConflict, "config_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.CoreStatus())
}

func (s *Server) handleCoreConfigReset(w http.ResponseWriter, r *http.Request) {
	if err := s.be.ResetCoreConfig(r.Context()); err != nil {
		writeError(w, http.StatusConflict, "config_reset_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.CoreStatus())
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
	n := intQuery(r, "limit", 100, 1, 500)
	action := r.URL.Query().Get("action")
	limit := n
	if action != "" {
		limit = 500
	}
	entries := s.be.AdblockLogs(limit)
	if action != "" {
		filtered := entries[:0]
		for _, e := range entries {
			if e.Action == action {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	if len(entries) > n {
		entries = entries[len(entries)-n:]
	}
	if entries == nil {
		entries = []dnsguard.LogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleAdblockLogsClear(w http.ResponseWriter, r *http.Request) {
	if clearer, ok := s.be.(interface{ ClearAdblockLogs() }); ok {
		clearer.ClearAdblockLogs()
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": []dnsguard.LogEntry{}})
}

type domainRequest struct {
	Domain string `json:"domain"`
}

func (s *Server) handleWhitelistAdd(w http.ResponseWriter, r *http.Request) {
	var req domainRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	if err := s.be.AddWhitelist(req.Domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

func (s *Server) handleWhitelistDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.RemoveWhitelist(r.PathValue("domain")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

func (s *Server) handleBlacklistAdd(w http.ResponseWriter, r *http.Request) {
	var req domainRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	if err := s.be.AddBlacklist(req.Domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

func (s *Server) handleBlacklistDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.be.RemoveBlacklist(r.PathValue("domain")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.Adblock())
}

// ---- plugins ----

func (s *Server) handlePlugins(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"plugins": s.be.Plugins()})
}

func (s *Server) handlePluginInstall(w http.ResponseWriter, r *http.Request) {
	// Bound the whole multipart envelope before parsing (16 MiB payload +
	// 128 KiB of headers/boundaries).
	r.Body = http.MaxBytesReader(w, r.Body, (16<<20)+(128<<10))
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
		return
	}
	file, hdr, err := r.FormFile("package")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing_package", "请选择要上传的插件包文件")
		return
	}
	defer file.Close()
	if !strings.HasSuffix(strings.ToLower(hdr.Filename), ".cpk") {
		writeError(w, http.StatusBadRequest, "invalid_package", "插件包文件必须以 .cpk 结尾")
		return
	}
	tmp, err := s.tempFile(file, 16<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_package", err.Error())
		return
	}
	defer cleanupTemp(tmp)
	req := plugins.PackageRequest{Preview: r.URL.Path == "/api/v1/plugins/preview", ID: r.PathValue("id"), Expected: r.PostFormValue("sha256"), Previous: r.PostFormValue("previous")}
	var rec plugins.Installed
	if req == (plugins.PackageRequest{}) {
		rec, err = s.be.InstallPlugin(r.Context(), tmp)
	} else {
		rec, err = s.be.PluginPackage(r.Context(), tmp, req)
	}
	if err != nil {
		writeError(w, http.StatusConflict, "install_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handlePluginUninstall(w http.ResponseWriter, r *http.Request) {
	if err := s.be.UninstallPlugin(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "uninstall_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePluginStart(w http.ResponseWriter, r *http.Request) {
	if err := s.be.StartPlugin(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusConflict, "start_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePluginStop(w http.ResponseWriter, r *http.Request) {
	if err := s.be.StopPlugin(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusConflict, "stop_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePluginEnable(w http.ResponseWriter, r *http.Request) {
	if err := s.be.SetPluginEnabled(r.PathValue("id"), true); err != nil {
		writeError(w, http.StatusConflict, "enable_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePluginDisable(w http.ResponseWriter, r *http.Request) {
	if err := s.be.SetPluginEnabled(r.PathValue("id"), false); err != nil {
		writeError(w, http.StatusConflict, "disable_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePluginSchema(w http.ResponseWriter, r *http.Request) {
	raw, err := s.be.PluginSchema(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handlePluginConfigGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, err := s.be.PluginConfig(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	schema, _ := s.be.PluginSchema(id)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "config": cfg, "ui_schema": json.RawMessage(schema)})
}

func (s *Server) handlePluginConfigPut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Config map[string]any `json:"config"`
	}
	if !decodeJSON(w, r, &body, 128*1024) {
		return
	}
	got, err := s.be.PutPluginConfig(r.PathValue("id"), body.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": got})
}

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
	hw := s.be.Hardware()
	lim := hw.EffectiveLimits()
	curFW := ""
	if stockSt := s.be.StockTuningStatus(); stockSt.Attestation.CurrentFirmware != "" {
		curFW = stockSt.Attestation.CurrentFirmware
	}
	fwBaseline := model.FirmwareBaseline
	ident := strings.ToUpper(hw.BoardType + " " + st.Model)
	if curFW != "" && !strings.Contains(ident, "SR7100") && !strings.Contains(ident, "BE5100") {
		fwBaseline = curFW
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": model.Version, "api_version": model.APIVersion,
		"firmware": curFW, "firmware_baseline": fwBaseline, "model": st.Model,
		"kernel": st.Kernel, "dev_mock": s.cfg.DevMock,
		"uptime_seconds": int64(time.Since(s.started).Seconds()),
		"hardware":       hw,
		"features": map[string]bool{
			"hybrid_redirect": true, "tun_only": true, "real_ip_adblock_dns": true,
			"cpk_plugins": true, "ipv6_guard": true, "wol": true,
			"ha_bridge": true, "telemetry_sse": true, "ai_mcp": true, "stock_tuning": true,
		},
		"limits": map[string]any{
			"resource_tier":              hw.Tier,
			"plugin_flash_floor_bytes":   config.DefaultFlashFloorBytes,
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
	if !st.Core.Running && st.Mode != model.ModeBypass {
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": status, "time": time.Now().UTC(), "mode": st.Mode,
		"core_running": st.Core.Running, "safe_mode": st.SafeMode,
		"sec_guard": s.be.Security().SecGuard,
	})
}
