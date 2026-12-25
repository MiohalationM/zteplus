package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"zteplus/internal/rpkg"
)

//go:embed assets/rpkg-theme.css
var devSDKThemeCSS []byte

//go:embed assets/rpkg-bridge.js
var devSDKBridgeJS []byte

const (
	devMockHostVersion  = "2.1.0-dev"
	devMockLANIP        = "192.168.5.1"
	devMockLANBridge    = "br-lan"
	devMockLANCIDR      = "192.168.5.0/24"
	devMockWANIface     = "eth0.2"
	devMockHostVendor   = "zte"
	devMockHWTier       = "standard"
	devMockStorageTier  = "flash"
	devLogBufferBytes   = 64 << 10
	devMaxBodyBytes     = 4096
	devMaxNotifications = 20
	devMaxEventQueue    = 16
	devMaxSubscribers   = 16
	devPluginUICSP      = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
)

type devConfig struct {
	Dir    string
	Listen string
	Theme  string
	Stdout io.Writer
}

type devSummary struct {
	Text      string            `json:"text,omitempty"`
	Metrics   map[string]string `json:"metrics,omitempty"`
	UpdatedAt string            `json:"updated_at,omitempty"`
}

type devNotification struct {
	Time    string `json:"time"`
	Title   string `json:"title"`
	Message string `json:"message"`
	Level   string `json:"level"`
	Key     string `json:"key,omitempty"`
}

type devHostEvent struct {
	Type    string         `json:"type"`
	Time    string         `json:"time"`
	Payload map[string]any `json:"payload,omitempty"`
}

type devLogRing struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func newDevLogRing(max int) *devLogRing {
	return &devLogRing{max: max}
}

func (l *devLogRing) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(p)
	if n >= l.max {
		l.buf = append(l.buf[:0], p[n-l.max:]...)
		return n, nil
	}
	if len(l.buf)+n > l.max {
		drop := len(l.buf) + n - l.max
		l.buf = append(l.buf[:0], l.buf[drop:]...)
	}
	l.buf = append(l.buf, p...)
	return n, nil
}

func (l *devLogRing) AppendLine(line string) {
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, _ = l.Write([]byte(line))
}

func (l *devLogRing) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.buf)
}

type devRunningProc struct {
	cmd     *exec.Cmd
	pid     int
	started time.Time
	done    chan error

	mu      sync.Mutex
	exited  bool
	exitErr error
}

func (p *devRunningProc) alive() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.exited
}

func (p *devRunningProc) status() (running bool, pid int, exitStatus string) {
	if p == nil {
		return false, 0, ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.exited {
		return true, p.pid, ""
	}
	if p.exitErr == nil {
		return false, p.pid, "exited (0)"
	}
	return false, p.pid, p.exitErr.Error()
}

func (p *devRunningProc) stop() error {
	if p == nil {
		return nil
	}
	if !p.alive() {
		return nil
	}
	_ = signalDevTerminate(p.cmd)
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-timer.C:
	}
	_ = signalDevKill(p.cmd)
	killTimer := time.NewTimer(2 * time.Second)
	defer killTimer.Stop()
	select {
	case <-p.done:
		return nil
	case <-killTimer.C:
		return errors.New("plugin process exit timeout")
	}
}

type devHostAPI struct {
	ln       net.Listener
	srv      *http.Server
	baseURL  string
	token    string
	scopes   map[string]bool
	logs     *devLogRing
	baseCtx  context.Context
	baseStop context.CancelFunc
	serveWG  sync.WaitGroup

	mu            sync.RWMutex
	subs          map[chan devHostEvent]struct{}
	summary       *devSummary
	notifications []devNotification
	eventsSent    int
	closed        bool
}

func newDevHostAPI(scopes []string, logs *devLogRing) (*devHostAPI, error) {
	tokBytes := make([]byte, 32)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	scopeSet := map[string]bool{rpkg.ScopeNotify: true}
	for _, sc := range scopes {
		if sc != "" {
			scopeSet[sc] = true
		}
	}
	baseCtx, baseStop := context.WithCancel(context.Background())
	h := &devHostAPI{
		ln:       ln,
		baseURL:  "http://" + ln.Addr().String(),
		token:    hex.EncodeToString(tokBytes),
		scopes:   scopeSet,
		logs:     logs,
		baseCtx:  baseCtx,
		baseStop: baseStop,
		subs:     map[chan devHostEvent]struct{}{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/notify", h.handleNotify)
	mux.HandleFunc("/v1/devices", h.handleDevices)
	mux.HandleFunc("/v1/network", h.handleNetwork)
	mux.HandleFunc("/v1/plugins", h.handlePlugins)
	mux.HandleFunc("/v1/events", h.handleEvents)
	mux.HandleFunc("/v1/summary", h.handleSummary)
	h.srv = &http.Server{
		Handler:           mux,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	h.serveWG.Add(1)
	go func() {
		defer h.serveWG.Done()
		_ = h.srv.Serve(ln)
	}()
	return h, nil
}

func (h *devHostAPI) cancelStreams() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.baseStop()
}

func (h *devHostAPI) Close() error {
	if h == nil {
		return nil
	}
	h.cancelStreams()
	h.srv.SetKeepAlivesEnabled(false)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err := h.srv.Shutdown(ctx)
	if err != nil {
		_ = h.srv.Close()
	}
	h.serveWG.Wait()
	return err
}

func (h *devHostAPI) requireScope(w http.ResponseWriter, r *http.Request, method, scope string) bool {
	if r.Method != method {
		writeDevJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return false
	}
	tok := extractDevBearerToken(r)
	if len(tok) != len(h.token) || subtle.ConstantTimeCompare([]byte(tok), []byte(h.token)) != 1 {
		writeDevJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return false
	}
	if scope != "" && !h.scopes[scope] {
		writeDevJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "missing host_api scope: " + scope})
		return false
	}
	return true
}

func (h *devHostAPI) handleNotify(w http.ResponseWriter, r *http.Request) {
	if !h.requireScope(w, r, http.MethodPost, rpkg.ScopeNotify) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, devMaxBodyBytes+1))
	if err != nil {
		writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid body"})
		return
	}
	if len(body) > devMaxBodyBytes {
		writeDevJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload too large"})
		return
	}
	var req struct {
		Title   string `json:"title"`
		Message string `json:"message"`
		Level   string `json:"level"`
		Key     string `json:"key"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	msg := truncateDevRunes(req.Message, 1000)
	if msg == "" {
		writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "message is required"})
		return
	}
	title := truncateDevRunes(req.Title, 120)
	if title == "" {
		title = "Plugin Notice"
	}
	level := "info"
	switch strings.ToLower(strings.TrimSpace(req.Level)) {
	case "warn", "warning":
		level = "warn"
	case "error", "err", "critical":
		level = "error"
	}
	note := devNotification{
		Time:    time.Now().UTC().Format(time.RFC3339),
		Title:   title,
		Message: msg,
		Level:   level,
		Key:     strings.TrimSpace(req.Key),
	}
	h.mu.Lock()
	h.notifications = append(h.notifications, note)
	if len(h.notifications) > devMaxNotifications {
		h.notifications = append([]devNotification(nil), h.notifications[len(h.notifications)-devMaxNotifications:]...)
	}
	h.mu.Unlock()
	if h.logs != nil {
		h.logs.AppendLine(fmt.Sprintf("[host:notify] [%s] %s: %s", note.Level, note.Title, note.Message))
	}
	writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "delivered": true, "mock": true})
}

func (h *devHostAPI) handleDevices(w http.ResponseWriter, r *http.Request) {
	if !h.requireScope(w, r, http.MethodGet, rpkg.ScopeDevicesRead) {
		return
	}
	now := time.Now().UTC()
	devices := []map[string]any{
		{
			"mac":             "02:11:22:33:44:01",
			"ip":              "192.168.5.10",
			"hostname":        "desktop-lab",
			"alias":           "Workstation",
			"role":            "smart",
			"adblock_bypass":  false,
			"known":           true,
			"online":          true,
			"last_seen":       now.Format(time.RFC3339),
			"vendor":          "MockPC",
			"interface":       "lan1",
			"internet_paused": false,
			"conn_count":      42,
			"rx_bps":          1240000,
			"tx_bps":          310000,
		},
		{
			"mac":             "02:11:22:33:44:02",
			"ip":              "192.168.5.24",
			"hostname":        "phone-demo",
			"alias":           "Demo Phone",
			"role":            "global",
			"adblock_bypass":  false,
			"known":           true,
			"online":          true,
			"last_seen":       now.Add(-8 * time.Second).Format(time.RFC3339),
			"vendor":          "MockPhone",
			"interface":       "wlan0",
			"internet_paused": false,
			"conn_count":      18,
			"rx_bps":          480000,
			"tx_bps":          92000,
			"signal_dbm":      -52,
			"link_mbps":       1201,
		},
		{
			"mac":             "02:11:22:33:44:03",
			"ip":              "192.168.5.38",
			"hostname":        "iot-sensor",
			"alias":           "Living Sensor",
			"role":            "bypass",
			"adblock_bypass":  true,
			"known":           true,
			"online":          true,
			"last_seen":       now.Add(-15 * time.Second).Format(time.RFC3339),
			"vendor":          "MockIoT",
			"interface":       "wlan1",
			"smart_home":      true,
			"internet_paused": false,
			"conn_count":      3,
			"rx_bps":          1200,
			"tx_bps":          800,
			"signal_dbm":      -61,
			"link_mbps":       144,
		},
	}
	writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "devices": devices})
}

func (h *devHostAPI) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if !h.requireScope(w, r, http.MethodGet, rpkg.ScopeNetworkRead) {
		return
	}
	writeDevJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"network": map[string]any{
			"lan_ip":        devMockLANIP,
			"lan_bridge":    devMockLANBridge,
			"lan_cidr":      devMockLANCIDR,
			"wan_iface":     devMockWANIface,
			"dns_port":      53,
			"host_vendor":   devMockHostVendor,
			"hw_tier":       devMockHWTier,
			"usb_present":   false,
			"usb_connected": 0,
		},
	})
}

func (h *devHostAPI) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if !h.requireScope(w, r, http.MethodGet, rpkg.ScopePluginsRead) {
		return
	}
	plugins := []map[string]any{
		{
			"id":                "demo-service",
			"name":              "Demo Service",
			"kind":              rpkg.KindService,
			"running":           true,
			"state":             "running",
			"web_ui_path":       "/api/v1/rpkg-ui/demo-service/",
			"direct_ui_url":     "http://" + devMockLANIP + ":18080/",
			"active_admin_port": 18080,
			"lan_ports":         []string{"18080/tcp"},
		},
		{
			"id":      "demo-task",
			"name":    "Demo Task",
			"kind":    rpkg.KindTask,
			"running": false,
			"state":   "stopped",
		},
	}
	writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "plugins": plugins})
}

func (h *devHostAPI) handleSummary(w http.ResponseWriter, r *http.Request) {
	if !h.requireScope(w, r, http.MethodPost, rpkg.ScopeSummaryWrite) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, devMaxBodyBytes+1))
	if err != nil {
		writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid body"})
		return
	}
	if len(body) > devMaxBodyBytes {
		writeDevJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload too large"})
		return
	}
	var req struct {
		Text    string            `json:"text"`
		Metrics map[string]string `json:"metrics"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	sum := &devSummary{
		Text:      truncateDevRunes(req.Text, 256),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if len(req.Metrics) > 0 {
		clean := make(map[string]string, min(len(req.Metrics), 6))
		for k, v := range req.Metrics {
			if len(clean) >= 6 {
				break
			}
			ck := truncateDevRunes(k, 32)
			cv := truncateDevRunes(v, 64)
			if ck != "" && cv != "" {
				clean[ck] = cv
			}
		}
		if len(clean) > 0 {
			sum.Metrics = clean
		}
	}
	h.mu.Lock()
	h.summary = sum
	h.mu.Unlock()
	if h.logs != nil && sum.Text != "" {
		h.logs.AppendLine("[host:summary] " + sum.Text)
	}
	writeDevJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *devHostAPI) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !h.requireScope(w, r, http.MethodGet, rpkg.ScopeEventsSub) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeDevJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "streaming unsupported"})
		return
	}
	ch := make(chan devHostEvent, devMaxEventQueue)
	h.mu.Lock()
	if h.closed || len(h.subs) >= devMaxSubscribers {
		h.mu.Unlock()
		writeDevJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "event stream unavailable"})
		return
	}
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}()

	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	heartbeat := time.NewTicker(30 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-h.baseCtx.Done():
			return
		case ev := <-ch:
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, raw); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			if _, err := fmt.Fprintf(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (h *devHostAPI) PublishEvent(kind string, payload map[string]any) devHostEvent {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = "dev_ping"
	}
	ev := devHostEvent{
		Type:    kind,
		Time:    time.Now().UTC().Format(time.RFC3339),
		Payload: payload,
	}
	h.mu.Lock()
	h.eventsSent++
	if h.closed || len(h.subs) == 0 {
		h.mu.Unlock()
		return ev
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	h.mu.Unlock()
	if h.logs != nil {
		h.logs.AppendLine("[host:event] " + ev.Type)
	}
	return ev
}

func (h *devHostAPI) Snapshot() (sum *devSummary, notes []devNotification, eventsSent int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.summary != nil {
		cp := *h.summary
		if len(h.summary.Metrics) > 0 {
			cp.Metrics = make(map[string]string, len(h.summary.Metrics))
			for k, v := range h.summary.Metrics {
				cp.Metrics[k] = v
			}
		}
		sum = &cp
	}
	if len(h.notifications) > 0 {
		notes = append([]devNotification(nil), h.notifications...)
	}
	return sum, notes, h.eventsSent
}

type devServer struct {
	absDir   string
	theme    string
	manifest rpkg.Manifest
	schema   *rpkg.UISchema

	workDir    string
	configDir  string
	dataDir    string
	runtimeDir string
	sockDir    string

	adminPort   int
	adminSocket string

	logs    *devLogRing
	hostAPI *devHostAPI

	ln             net.Listener
	httpSrv        *http.Server
	proxy          *httputil.ReverseProxy
	proxyTransport *http.Transport

	lifecycleMu sync.Mutex
	stopProc    func(*devRunningProc) error

	mu        sync.Mutex
	proc      *devRunningProc
	lastExit  string
	closed    bool
	serveWG   sync.WaitGroup
	closeOnce sync.Once
	closingCh chan struct{}
	closedCh  chan struct{}
}

func cmdDev(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	dir := fs.String("dir", "", "plugin source directory containing manifest.json")
	listen := fs.String("listen", "127.0.0.1:9098", "mock console listen address")
	theme := fs.String("theme", "light", "initial console theme: light | dark")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("dev requires -dir <plugin-dir>")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ds, err := startDevServer(ctx, devConfig{
		Dir:    *dir,
		Listen: *listen,
		Theme:  *theme,
		Stdout: stdout,
	})
	if err != nil {
		return err
	}
	defer ds.Close()

	fmt.Fprintf(stdout, "rpkg dev listening on %s\n", ds.URL())
	fmt.Fprintf(stdout, "  plugin:   %s (%s, kind=%s)\n", ds.manifest.Name, ds.manifest.ID, ds.manifest.Kind)
	fmt.Fprintf(stdout, "  host api: %s\n", ds.HostAPIURL())
	if ds.adminPort > 0 {
		fmt.Fprintf(stdout, "  ui port:  127.0.0.1:%d\n", ds.adminPort)
	}
	if ds.adminSocket != "" {
		fmt.Fprintf(stdout, "  ui sock:  %s\n", ds.adminSocket)
	}
	fmt.Fprintf(stdout, "  theme:    %s\n", ds.theme)
	fmt.Fprintf(stdout, "Press Ctrl+C to stop.\n")

	<-ds.closedCh
	return nil
}

func startDevServer(ctx context.Context, cfg devConfig) (*devServer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	theme := strings.ToLower(strings.TrimSpace(cfg.Theme))
	if theme == "" {
		theme = "light"
	}
	if theme != "light" && theme != "dark" {
		return nil, fmt.Errorf("invalid -theme %q (expected light or dark)", cfg.Theme)
	}
	listen := strings.TrimSpace(cfg.Listen)
	if listen == "" {
		listen = "127.0.0.1:9098"
	}
	absDir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	manifestRaw, err := os.ReadFile(filepath.Join(absDir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}
	manifest, err := rpkg.ParseManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	var schema *rpkg.UISchema
	schemaPath := filepath.Join(absDir, "ui-schema.json")
	if rawSchema, err := os.ReadFile(schemaPath); err == nil {
		schema, err = rpkg.ParseUISchema(rawSchema)
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ui-schema.json: %w", err)
	}

	workDir, err := os.MkdirTemp("", "rpkg-dev-*")
	if err != nil {
		return nil, err
	}
	cleanup := func(sockDir string) {
		_ = os.RemoveAll(workDir)
		if sockDir != "" {
			_ = os.RemoveAll(sockDir)
		}
	}
	configDir := filepath.Join(workDir, "config")
	dataDir := filepath.Join(workDir, "data")
	runtimeDir := filepath.Join(workDir, "run")
	for _, p := range []string{configDir, dataDir, runtimeDir} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			cleanup("")
			return nil, err
		}
	}
	for _, cf := range manifest.ConfigFiles {
		dest := filepath.Join(configDir, filepath.FromSlash(cf.Name))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			cleanup("")
			return nil, err
		}
		if err := os.WriteFile(dest, []byte(cf.Default), 0o644); err != nil {
			cleanup("")
			return nil, err
		}
	}

	var (
		adminPort   int
		adminSocket string
		sockDir     string
	)
	if manifest.Kind != rpkg.KindPage && manifest.Kind != rpkg.KindRuntime && manifest.WebUI != nil {
		switch {
		case manifest.WebUI.AutoPort:
			p, err := allocateLoopbackPort()
			if err != nil {
				cleanup("")
				return nil, err
			}
			adminPort = p
		case manifest.WebUI.UnixSocket:
			sd, err := os.MkdirTemp("/tmp", "zrd-*")
			if err != nil {
				sd, err = os.MkdirTemp("", "zrd-*")
				if err != nil {
					cleanup("")
					return nil, err
				}
			}
			sockDir = sd
			adminSocket = filepath.Join(sockDir, "ui.sock")
		case manifest.WebUI.Port > 0:
			adminPort = manifest.WebUI.Port
		}
	}

	logs := newDevLogRing(devLogBufferBytes)
	hostAPI, err := newDevHostAPI(manifest.HostAPI, logs)
	if err != nil {
		cleanup(sockDir)
		return nil, err
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		_ = hostAPI.Close()
		cleanup(sockDir)
		return nil, fmt.Errorf("listen %s: %w", listen, err)
	}

	ds := &devServer{
		absDir:      absDir,
		theme:       theme,
		manifest:    manifest,
		schema:      schema,
		workDir:     workDir,
		configDir:   configDir,
		dataDir:     dataDir,
		runtimeDir:  runtimeDir,
		sockDir:     sockDir,
		adminPort:   adminPort,
		adminSocket: adminSocket,
		logs:        logs,
		hostAPI:     hostAPI,
		ln:          ln,
		closingCh:   make(chan struct{}),
		closedCh:    make(chan struct{}),
	}
	if err := ds.initProxy(); err != nil {
		_ = ln.Close()
		_ = hostAPI.Close()
		cleanup(sockDir)
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", ds.handleShell)
	mux.HandleFunc("GET /api/v1/rpkg-sdk/theme.css", ds.handleSDKTheme)
	mux.HandleFunc("GET /api/v1/rpkg-sdk/bridge.js", ds.handleSDKBridge)
	mux.HandleFunc("GET /api/v1/rpkg-sdk/context", ds.handleSDKContext)
	mux.HandleFunc("/api/v1/rpkg-ui/{id}", ds.handlePluginUIRoot)
	mux.HandleFunc("/api/v1/rpkg-ui/{id}/{rest...}", ds.handlePluginUI)
	mux.HandleFunc("GET /_dev/status", ds.handleDevStatus)
	mux.HandleFunc("POST /_dev/event", ds.handleDevEvent)
	mux.HandleFunc("POST /_dev/reload", ds.handleDevReload)

	ds.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if ds.shouldRunProcess() {
		ds.lifecycleMu.Lock()
		_, err := ds.startPluginProcessLocked()
		ds.lifecycleMu.Unlock()
		if err != nil {
			_ = ln.Close()
			_ = hostAPI.Close()
			if ds.proxyTransport != nil {
				ds.proxyTransport.CloseIdleConnections()
			}
			cleanup(sockDir)
			return nil, err
		}
	}

	ds.serveWG.Add(1)
	go func() {
		defer ds.serveWG.Done()
		_ = ds.httpSrv.Serve(ln)
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = ds.Close()
		case <-ds.closingCh:
		}
	}()

	return ds, nil
}

func (d *devServer) Addr() string       { return d.ln.Addr().String() }
func (d *devServer) URL() string        { return "http://" + d.ln.Addr().String() }
func (d *devServer) HostAPIURL() string { return d.hostAPI.baseURL }
func (d *devServer) HostToken() string  { return d.hostAPI.token }

func (d *devServer) shouldRunProcess() bool {
	return d.manifest.Kind != rpkg.KindPage && d.manifest.Kind != rpkg.KindRuntime
}

func (d *devServer) initProxy() error {
	ui := d.manifest.WebUI
	if ui == nil || !d.shouldRunProcess() {
		return nil
	}
	var (
		target    *url.URL
		transport *http.Transport
		err       error
	)
	switch {
	case ui.UnixSocket && d.adminSocket != "":
		target, err = url.Parse("http://unix")
		transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", d.adminSocket)
			},
		}
	case d.adminPort > 0:
		target, err = url.Parse(fmt.Sprintf("http://127.0.0.1:%d", d.adminPort))
		transport = &http.Transport{}
	default:
		return nil
	}
	if err != nil {
		return err
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	proxy.Transport = transport
	origDirector := proxy.Director
	basePrefix := "/api/v1/rpkg-ui/" + d.manifest.ID
	uiPath := ui.Path
	if uiPath == "" {
		uiPath = "/"
	}
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Header.Del("Cookie")
		req.Header.Del("X-CSRF-Token")
		sub := strings.TrimPrefix(req.URL.Path, basePrefix)
		if sub == "" {
			sub = "/"
		}
		req.URL.Path = singleJoiningSlash(uiPath, sub)
		req.Host = target.Host
		req.Header.Set("Origin", target.String())
	}
	proxy.ModifyResponse = func(res *http.Response) error {
		res.Header.Del("Set-Cookie")
		res.Header.Set("X-Content-Type-Options", "nosniff")
		res.Header.Set("Content-Security-Policy", devPluginUICSP)
		if loc := res.Header.Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
			if prefix := strings.TrimSuffix(uiPath, "/"); prefix != "" && strings.HasPrefix(loc, prefix+"/") {
				loc = strings.TrimPrefix(loc, prefix)
			}
			res.Header.Set("Location", basePrefix+loc)
		}
		return nil
	}
	proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(rw, "plugin backend unreachable", http.StatusBadGateway)
	}
	d.proxy = proxy
	d.proxyTransport = transport
	return nil
}

func (d *devServer) pluginEnvVars() map[string]string {
	vars := map[string]string{
		"RPKG_ID":           d.manifest.ID,
		"RPKG_INSTANCE":     d.manifest.ID + "-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"RPKG_VERSION":      d.manifest.Version,
		"RPKG_PKG_DIR":      d.absDir,
		"RPKG_CONFIG_DIR":   d.configDir,
		"RPKG_DATA_DIR":     d.dataDir,
		"RPKG_RUNTIME_DIR":  d.runtimeDir,
		"RPKG_LAN_IP":       devMockLANIP,
		"RPKG_LAN_BRIDGE":   devMockLANBridge,
		"RPKG_HOST_API":     d.hostAPI.baseURL,
		"RPKG_HOST_TOKEN":   d.hostAPI.token,
		"RPKG_NOTIFY_URL":   d.hostAPI.baseURL + "/notify",
		"RPKG_NOTIFY_TOKEN": d.hostAPI.token,
		"RPKG_HOST_VENDOR":  devMockHostVendor,
		"RPKG_HW_TIER":      devMockHWTier,
		"RPKG_STORAGE_TIER": devMockStorageTier,
	}
	if d.adminPort > 0 {
		vars["RPKG_ADMIN_PORT"] = strconv.Itoa(d.adminPort)
	}
	if d.adminSocket != "" {
		vars["RPKG_ADMIN_SOCKET"] = d.adminSocket
	}
	return vars
}

func (d *devServer) stopPluginProc(p *devRunningProc) error {
	if d.stopProc != nil {
		return d.stopProc(p)
	}
	return p.stop()
}

// startPluginProcessLocked spawns the plugin process. Callers MUST hold d.lifecycleMu.
func (d *devServer) startPluginProcessLocked() (int, error) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return 0, errors.New("dev server closing")
	}
	entryPath := filepath.Join(d.absDir, filepath.FromSlash(d.manifest.Entry))
	if _, err := os.Stat(entryPath); err != nil {
		return 0, fmt.Errorf("plugin entry not found (%s): %w", entryPath, err)
	}
	if d.adminSocket != "" {
		_ = os.Remove(d.adminSocket)
	}
	vars := d.pluginEnvVars()
	args := expandDevArgs(d.manifest.Args, vars)
	cmd := exec.Command(entryPath, args...)
	cmd.Dir = d.dataDir
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + d.dataDir,
		"TMPDIR=" + d.runtimeDir,
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	cmd.Stdout = d.logs
	cmd.Stderr = d.logs
	cmd.WaitDelay = 3 * time.Second
	configureDevCmdSys(cmd)

	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start plugin %s: %w", entryPath, err)
	}
	pid := cmd.Process.Pid
	rp := &devRunningProc{
		cmd:     cmd,
		pid:     pid,
		started: time.Now(),
		done:    make(chan error, 1),
	}
	d.mu.Lock()
	d.proc = rp
	d.lastExit = ""
	d.mu.Unlock()
	d.logs.AppendLine(fmt.Sprintf("[dev] started %s (pid=%d)", d.manifest.Entry, pid))

	go func() {
		err := cmd.Wait()
		_ = killDevProcessGroup(pid, syscall.SIGKILL)
		rp.mu.Lock()
		rp.exited = true
		rp.exitErr = err
		rp.mu.Unlock()
		msg := fmt.Sprintf("[dev] process exited (pid=%d, code=0)", pid)
		exitStatus := "exited (0)"
		if err != nil {
			msg = fmt.Sprintf("[dev] process exited (pid=%d): %v", pid, err)
			exitStatus = err.Error()
		}
		d.mu.Lock()
		if d.proc == rp {
			d.lastExit = exitStatus
		}
		d.mu.Unlock()
		d.logs.AppendLine(msg)
		rp.done <- err
		close(rp.done)
	}()
	return pid, nil
}

func (d *devServer) Close() error {
	var retErr error
	d.closeOnce.Do(func() {
		close(d.closingCh)

		d.lifecycleMu.Lock()
		d.mu.Lock()
		d.closed = true
		proc := d.proc
		d.mu.Unlock()
		stopErr := d.stopPluginProc(proc)
		d.lifecycleMu.Unlock()

		d.hostAPI.cancelStreams()
		if stopErr != nil {
			retErr = errors.Join(retErr, stopErr)
		}
		if err := d.hostAPI.Close(); err != nil {
			retErr = errors.Join(retErr, err)
		}
		d.httpSrv.SetKeepAlivesEnabled(false)
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		if err := d.httpSrv.Shutdown(shutCtx); err != nil {
			_ = d.httpSrv.Close()
		}
		cancel()
		d.serveWG.Wait()
		if d.proxyTransport != nil {
			d.proxyTransport.CloseIdleConnections()
		}
		_ = os.RemoveAll(d.workDir)
		if d.sockDir != "" {
			_ = os.RemoveAll(d.sockDir)
		}
		close(d.closedCh)
	})
	return retErr
}

func (d *devServer) handleSDKTheme(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_, _ = w.Write(devSDKThemeCSS)
}

func (d *devServer) handleSDKBridge(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_, _ = w.Write(devSDKBridgeJS)
}

func (d *devServer) handleSDKContext(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeDevJSON(w, http.StatusOK, map[string]any{
		"version":       devMockHostVersion,
		"lan_bridge":    devMockLANBridge,
		"lan_ip":        devMockLANIP,
		"lan_cidr":      devMockLANCIDR,
		"wan_iface":     devMockWANIface,
		"hw_tier":       devMockHWTier,
		"vendor":        devMockHostVendor,
		"usb_present":   false,
		"usb_connected": 0,
	})
}

func (d *devServer) handlePluginUIRoot(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != d.manifest.ID || d.manifest.WebUI == nil {
		http.NotFound(w, r)
		return
	}
	target := "/api/v1/rpkg-ui/" + d.manifest.ID + "/"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusTemporaryRedirect)
}

func (d *devServer) handlePluginUI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id != d.manifest.ID || d.manifest.WebUI == nil {
		http.NotFound(w, r)
		return
	}
	ui := d.manifest.WebUI
	if d.proxy != nil {
		d.mu.Lock()
		running := d.proc != nil && d.proc.alive()
		d.mu.Unlock()
		if !running {
			http.Error(w, "plugin process is not running", http.StatusServiceUnavailable)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		d.proxy.ServeHTTP(w, r)
		return
	}
	if ui.StaticDir == "" {
		http.Error(w, "plugin web ui unavailable", http.StatusNotFound)
		return
	}
	rootDir := filepath.Join(d.absDir, filepath.FromSlash(ui.StaticDir))
	cleanRest := path.Clean("/" + r.PathValue("rest"))
	if cleanRest == "/" {
		cleanRest = "/index.html"
	}
	rel := strings.TrimPrefix(cleanRest, "/")
	full := filepath.Join(rootDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, rootDir+string(filepath.Separator)) && full != rootDir {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", devPluginUICSP)
	if strings.HasSuffix(strings.ToLower(full), ".js") {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	}
	http.ServeFile(w, r, full)
}

func (d *devServer) handleDevStatus(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	proc := d.proc
	lastExit := d.lastExit
	d.mu.Unlock()

	running := d.manifest.Kind == rpkg.KindPage
	pid := 0
	exitStatus := lastExit
	if proc != nil {
		rAlive, rPID, rExit := proc.status()
		running = rAlive
		pid = rPID
		if rExit != "" {
			exitStatus = rExit
		}
	}
	sum, notes, eventsSent := d.hostAPI.Snapshot()
	hasUI := d.manifest.WebUI != nil
	uiURL := ""
	if hasUI {
		uiURL = "/api/v1/rpkg-ui/" + d.manifest.ID + "/"
	}
	reloadMode := "restart"
	if !d.shouldRunProcess() {
		reloadMode = "static"
	} else if d.manifest.Reload == "sighup" {
		reloadMode = "sighup"
	}
	writeDevJSON(w, http.StatusOK, map[string]any{
		"id":              d.manifest.ID,
		"name":            d.manifest.Name,
		"version":         d.manifest.Version,
		"kind":            d.manifest.Kind,
		"theme":           d.theme,
		"has_ui":          hasUI,
		"ui_url":          uiURL,
		"running":         running,
		"pid":             pid,
		"exit_status":     exitStatus,
		"admin_port":      d.adminPort,
		"admin_socket":    d.adminSocket,
		"host_api_url":    d.hostAPI.baseURL,
		"host_api_scopes": d.manifest.HostAPI,
		"reload_mode":     reloadMode,
		"runtime_summary": sum,
		"notifications":   notes,
		"events_sent":     eventsSent,
		"ui_schema":       d.schema,
		"logs":            d.logs.String(),
	})
}

func (d *devServer) handleDevEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type    string         `json:"type"`
		Payload map[string]any `json:"payload"`
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, devMaxBodyBytes+1))
		if err != nil {
			writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid body"})
			return
		}
		if len(body) > devMaxBodyBytes {
			writeDevJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload too large"})
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeDevJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
				return
			}
		}
	}
	ev := d.hostAPI.PublishEvent(req.Type, req.Payload)
	writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "event": ev})
}

func (d *devServer) handleDevReload(w http.ResponseWriter, _ *http.Request) {
	if !d.shouldRunProcess() {
		writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "static"})
		return
	}
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()

	d.mu.Lock()
	closed := d.closed
	proc := d.proc
	d.mu.Unlock()
	if closed {
		writeDevJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "dev server closing"})
		return
	}
	if d.manifest.Reload == "sighup" && proc != nil && proc.alive() {
		sent, err := signalDevReload(proc.cmd)
		if err != nil {
			writeDevJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if sent {
			d.logs.AppendLine(fmt.Sprintf("[dev] sent SIGHUP to pid=%d", proc.pid))
			writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "sighup", "pid": proc.pid})
			return
		}
	}
	if proc != nil {
		if err := d.stopPluginProc(proc); err != nil {
			writeDevJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("stop previous process failed: %v", err)})
			return
		}
	}
	pid, err := d.startPluginProcessLocked()
	if err != nil {
		writeDevJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeDevJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "restart", "pid": pid})
}

func (d *devServer) handleShell(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, renderDevShellHTML(d.manifest, d.theme))
}

func renderDevShellHTML(m rpkg.Manifest, theme string) string {
	escName := html.EscapeString(m.Name)
	escID := html.EscapeString(m.ID)
	escVer := html.EscapeString(m.Version)
	escKind := html.EscapeString(m.Kind)
	escTheme := html.EscapeString(theme)
	uiBlock := `<div class="empty">This plugin (kind: ` + escKind + `) does not declare a web_ui. Use Reload to re-run and inspect logs &amp; summary below.</div>`
	if m.WebUI != nil {
		uiURL := "/api/v1/rpkg-ui/" + html.EscapeString(m.ID) + "/"
		uiBlock = `<iframe id="plugin-frame" title="` + escName + `" src="` + uiURL + `" style="width:100%;min-height:260px;height:360px;border:0;border-radius:12px;background:transparent"></iframe>`
	}
	return `<!doctype html>
<html lang="en" data-theme="` + escTheme + `">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>rpkg dev · ` + escName + `</title>
  <link rel="stylesheet" href="/api/v1/rpkg-sdk/theme.css">
  <style>
    .dev-shell-log {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      line-height: 1.5;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 280px;
      overflow: auto;
      background: var(--inset);
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 12px;
      margin: 0;
    }
    .dev-toast {
      position: fixed;
      right: 20px;
      bottom: 20px;
      z-index: 20;
      padding: 10px 14px;
      border-radius: 12px;
      font-size: 13px;
      font-weight: 550;
      box-shadow: var(--shadow-card);
      background: var(--panel);
      border: 1px solid var(--border-strong);
      color: var(--text);
      display: none;
    }
    .dev-toast.show { display: block; }
    .dev-toast.err { background: var(--red-soft); color: var(--red); border-color: transparent; }
    .dev-toast.ok { background: var(--green-soft); color: var(--green); border-color: transparent; }
  </style>
</head>
<body>
  <div class="stack">
    <div class="card">
      <div class="row wrap between">
        <div>
          <div class="row wrap">
            <h1>` + escName + `</h1>
            <span class="badge blue">` + escKind + `</span>
            <span class="badge muted">` + escID + ` · v` + escVer + `</span>
            <span class="badge green" id="proc-badge">Checking</span>
          </div>
          <div class="muted" id="host-meta">Mock Router Host (ZTEPlus v2.1 dev)</div>
        </div>
        <div class="row wrap">
          <select id="event-type" aria-label="Event type" style="width:auto">
            <option value="wan_ip_changed">wan_ip_changed</option>
            <option value="device_joined">device_joined</option>
            <option value="usb_mounted">usb_mounted</option>
            <option value="dev_ping">dev_ping</option>
          </select>
          <button class="btn" id="btn-event" type="button">Send Event</button>
          <button class="btn" id="btn-reload" type="button">Reload</button>
          <button class="btn primary" id="btn-theme" type="button">Toggle Theme</button>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>Plugin Preview</h2>
        <span class="muted" id="ui-meta"></span>
      </div>
      ` + uiBlock + `
    </div>

    <div class="grid">
      <div class="card">
        <div class="card-head">
          <h2>Runtime Summary</h2>
          <span class="muted" id="sum-updated">No summary yet</span>
        </div>
        <div class="inset">
          <div id="sum-text" class="muted">Waiting for POST $RPKG_HOST_API/v1/summary...</div>
          <div class="row wrap" id="sum-metrics" style="margin-top:8px"></div>
        </div>
        <div class="muted" id="event-count" style="margin-top:10px">Events published: 0</div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2>Mock Notifications</h2>
          <span class="muted" id="note-count">0</span>
        </div>
        <div class="stack" id="note-list" style="gap:8px">
          <div class="muted">No notifications received yet.</div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>Logs</h2>
        <button class="btn ghost" id="btn-refresh" type="button">Refresh</button>
      </div>
      <pre class="dev-shell-log" id="log-box">(no output yet)</pre>
    </div>
  </div>
  <div class="dev-toast" id="dev-toast" role="status" aria-live="polite"></div>
  <script>
    (function () {
      var root = document.documentElement;
      var toastTimer = 0;
      function showToast(msg, tone) {
        var el = document.getElementById('dev-toast');
        el.textContent = String(msg || '');
        el.className = 'dev-toast show ' + (tone === 'err' ? 'err' : 'ok');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { el.className = 'dev-toast'; }, 3200);
      }
      window.addEventListener('message', function (ev) {
        if (ev.origin !== window.location.origin || !ev.data || typeof ev.data !== 'object') return;
        if (ev.data.type === 'zteplus-rpkg-height') {
          var frame = document.getElementById('plugin-frame');
          var h = Number(ev.data.height);
          if (frame && isFinite(h) && h > 0) {
            frame.style.height = Math.max(160, Math.min(4000, Math.ceil(h))) + 'px';
          }
        } else if (ev.data.type === 'zteplus-rpkg-toast') {
          showToast(ev.data.message, ev.data.tone);
        }
      });
      document.getElementById('btn-theme').addEventListener('click', function () {
        root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      });
      document.getElementById('btn-event').addEventListener('click', function () {
        var kind = document.getElementById('event-type').value;
        fetch('/_dev/event', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ type: kind, payload: { source: 'rpkg-dev' } })
        }).then(function (r) { return r.json(); }).then(function () {
          showToast('Event sent: ' + kind, 'ok');
          refresh();
        }).catch(function (err) {
          showToast('Event failed: ' + err.message, 'err');
        });
      });
      document.getElementById('btn-reload').addEventListener('click', function () {
        fetch('/_dev/reload', { method: 'POST' }).then(function (r) { return r.json(); }).then(function (res) {
          if (!res.ok) throw new Error(res.error || 'reload failed');
          showToast('Reload: ' + res.mode, 'ok');
          refresh();
        }).catch(function (err) {
          showToast('Reload failed: ' + err.message, 'err');
        });
      });
      document.getElementById('btn-refresh').addEventListener('click', refresh);
      function refresh() {
        fetch('/_dev/status', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (st) {
          var badge = document.getElementById('proc-badge');
          if (st.running) {
            badge.className = 'badge green';
            badge.textContent = st.pid ? 'Running (PID ' + st.pid + ')' : 'Ready';
          } else {
            badge.className = 'badge muted';
            badge.textContent = st.exit_status || 'Stopped';
          }
          var meta = 'Host API: ' + (st.host_api_url || '-');
          if (st.admin_port) meta += ' · UI port: ' + st.admin_port;
          if (st.admin_socket) meta += ' · UI socket: ' + st.admin_socket;
          document.getElementById('host-meta').textContent = meta;
          document.getElementById('ui-meta').textContent = st.ui_url || '';
          document.getElementById('event-count').textContent = 'Events published: ' + (st.events_sent || 0);

          var sum = st.runtime_summary;
          var sumText = document.getElementById('sum-text');
          var sumMetrics = document.getElementById('sum-metrics');
          var sumUpdated = document.getElementById('sum-updated');
          sumMetrics.textContent = '';
          if (sum && (sum.text || sum.metrics)) {
            sumText.className = '';
            sumText.textContent = sum.text || '';
            sumUpdated.textContent = sum.updated_at || '';
            if (sum.metrics) {
              Object.keys(sum.metrics).sort().forEach(function (k) {
                var b = document.createElement('span');
                b.className = 'badge';
                b.textContent = k + ': ' + sum.metrics[k];
                sumMetrics.appendChild(b);
              });
            }
          }

          var notes = st.notifications || [];
          document.getElementById('note-count').textContent = String(notes.length);
          var noteList = document.getElementById('note-list');
          noteList.textContent = '';
          if (!notes.length) {
            var empty = document.createElement('div');
            empty.className = 'muted';
            empty.textContent = 'No notifications received yet.';
            noteList.appendChild(empty);
          } else {
            notes.slice().reverse().forEach(function (n) {
              var item = document.createElement('div');
              item.className = 'inset';
              var title = document.createElement('div');
              title.style.fontWeight = '600';
              title.textContent = '[' + (n.level || 'info') + '] ' + (n.title || '');
              var body = document.createElement('div');
              body.className = 'muted';
              body.textContent = n.message || '';
              item.appendChild(title);
              item.appendChild(body);
              noteList.appendChild(item);
            });
          }

          var logBox = document.getElementById('log-box');
          logBox.textContent = st.logs || '(no output yet)';
        }).catch(function () {});
      }
      refresh();
      setInterval(refresh, 2000);
    })();
  </script>
</body>
</html>
`
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func expandDevArgs(args []string, vars map[string]string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		for k, v := range vars {
			a = strings.ReplaceAll(a, "${"+k+"}", v)
		}
		out[i] = a
	}
	return out
}

func extractDevBearerToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.Header.Get("X-RPKG-Notify-Token"))
}

func truncateDevRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}

func writeDevJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
