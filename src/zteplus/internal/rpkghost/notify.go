package rpkghost

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"zteplus/internal/rpkg"
)

const (
	maxPluginNotifyBodyBytes = 4096
	maxPluginNotifyTitleRune = 120
	maxPluginNotifyMsgRune   = 1000
	maxPluginNotifyKeyLen    = 64

	maxSummaryTextRune  = 256
	maxSummaryMetrics   = 6
	maxSummaryMetricKey = 32
	maxSummaryMetricVal = 64
	maxEventQueuePerSub = 16
	maxEventSubscribers = 32
)

type notifyPrincipal struct {
	pluginID   string
	pluginName string
	token      string
	scopes     map[string]bool
	cancel     context.CancelFunc
	ctx        context.Context
}

type hostEvent struct {
	Type    string         `json:"type"`
	Time    string         `json:"time"`
	Payload map[string]any `json:"payload,omitempty"`
}

type hostBridgeConfig struct {
	deliver         func(ctx context.Context, msg PluginNotifyMessage) error
	devicesSnapshot func() any
	networkSnapshot func() any
	pluginsSnapshot func() any
	onSummary       func(pluginID, token string, sum RuntimeSummary)
	now             func() time.Time
}

type notifyBridge struct {
	ln       net.Listener
	srv      *http.Server
	baseURL  string
	url      string
	cfg      hostBridgeConfig
	baseCtx  context.Context
	baseStop context.CancelFunc

	mu     sync.RWMutex
	tokens map[string]notifyPrincipal
	subs   map[chan hostEvent]struct{}
	closed bool
}

func newNotifyBridge(cfg hostBridgeConfig) (*notifyBridge, error) {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	baseCtx, baseStop := context.WithCancel(context.Background())
	baseURL := "http://" + ln.Addr().String()
	b := &notifyBridge{
		ln:       ln,
		baseURL:  baseURL,
		url:      baseURL + "/notify",
		cfg:      cfg,
		baseCtx:  baseCtx,
		baseStop: baseStop,
		tokens:   map[string]notifyPrincipal{},
		subs:     map[chan hostEvent]struct{}{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/notify", b.handleNotify)
	mux.HandleFunc("/v1/devices", b.handleDevices)
	mux.HandleFunc("/v1/network", b.handleNetwork)
	mux.HandleFunc("/v1/plugins", b.handlePlugins)
	mux.HandleFunc("/v1/events", b.handleEvents)
	mux.HandleFunc("/v1/summary", b.handleSummary)
	b.srv = &http.Server{
		Handler:           mux,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		_ = b.srv.Serve(ln)
	}()
	return b, nil
}

func (b *notifyBridge) BaseURL() string {
	if b == nil {
		return ""
	}
	return b.baseURL
}

func (b *notifyBridge) URL() string {
	if b == nil {
		return ""
	}
	return b.url
}

func (b *notifyBridge) issue(pluginID, pluginName string, scopes []string) string {
	if b == nil || pluginID == "" {
		return ""
	}
	tok := newNonce()
	scopeSet := map[string]bool{rpkg.ScopeNotify: true}
	for _, sc := range scopes {
		if sc != "" {
			scopeSet[sc] = true
		}
	}
	b.mu.Lock()
	if !b.closed {
		ctx, cancel := context.WithCancel(b.baseCtx)
		b.tokens[tok] = notifyPrincipal{
			pluginID:   pluginID,
			pluginName: pluginName,
			token:      tok,
			scopes:     scopeSet,
			ctx:        ctx,
			cancel:     cancel,
		}
	}
	b.mu.Unlock()
	return tok
}

func (b *notifyBridge) revoke(token string) {
	if b == nil || token == "" {
		return
	}
	b.mu.Lock()
	if p, ok := b.tokens[token]; ok {
		delete(b.tokens, token)
		if p.cancel != nil {
			p.cancel()
		}
	}
	b.mu.Unlock()
}

func (b *notifyBridge) authenticate(token string) (notifyPrincipal, bool) {
	if b == nil || token == "" {
		return notifyPrincipal{}, false
	}
	tb := []byte(token)
	b.mu.RLock()
	defer b.mu.RUnlock()
	for k, p := range b.tokens {
		if len(k) == len(tb) && subtle.ConstantTimeCompare([]byte(k), tb) == 1 {
			return p, true
		}
	}
	return notifyPrincipal{}, false
}

func (b *notifyBridge) PublishEvent(kind string, payload map[string]any) {
	if b == nil || strings.TrimSpace(kind) == "" {
		return
	}
	ev := hostEvent{
		Type:    strings.TrimSpace(kind),
		Time:    b.cfg.now().UTC().Format(time.RFC3339),
		Payload: payload,
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed || len(b.subs) == 0 {
		return
	}
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Drop oldest or skip on slow consumer so host never blocks.
		}
	}
}

func (b *notifyBridge) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	for _, p := range b.tokens {
		if p.cancel != nil {
			p.cancel()
		}
	}
	clear(b.tokens)
	b.mu.Unlock()
	b.baseStop()
	b.srv.SetKeepAlivesEnabled(false)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := b.srv.Shutdown(ctx); err != nil {
		return b.srv.Close()
	}
	return nil
}

func extractNotifyToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.Header.Get("X-RPKG-Notify-Token"))
}

func truncateRunes(s string, maxRunes int) string {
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

func sanitizeNotifyKey(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxPluginNotifyKeyLen {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeNotifyLevel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "warn", "warning":
		return "warn"
	case "error", "err", "critical":
		return "error"
	default:
		return "info"
	}
}

func writeNotifyJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (b *notifyBridge) requireScope(w http.ResponseWriter, r *http.Request, method, scope string) (notifyPrincipal, bool) {
	if r.Method != method {
		writeNotifyJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return notifyPrincipal{}, false
	}
	principal, ok := b.authenticate(extractNotifyToken(r))
	if !ok {
		writeNotifyJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return notifyPrincipal{}, false
	}
	if scope != "" && !principal.scopes[scope] {
		writeNotifyJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "missing host_api scope: " + scope})
		return notifyPrincipal{}, false
	}
	return principal, true
}

func (b *notifyBridge) handleNotify(w http.ResponseWriter, r *http.Request) {
	principal, ok := b.requireScope(w, r, http.MethodPost, rpkg.ScopeNotify)
	if !ok {
		return
	}
	if b.cfg.deliver == nil {
		writeNotifyJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"delivered": false,
			"reason":    "no channel enabled",
		})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPluginNotifyBodyBytes+1))
	if err != nil {
		writeNotifyJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid body"})
		return
	}
	if len(body) > maxPluginNotifyBodyBytes {
		writeNotifyJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload too large"})
		return
	}
	var req struct {
		Title   string `json:"title"`
		Message string `json:"message"`
		Level   string `json:"level"`
		Key     string `json:"key"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeNotifyJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	msg := truncateRunes(req.Message, maxPluginNotifyMsgRune)
	if msg == "" {
		writeNotifyJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "message is required"})
		return
	}
	title := truncateRunes(req.Title, maxPluginNotifyTitleRune)
	if title == "" {
		title = "插件通知"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err = b.cfg.deliver(ctx, PluginNotifyMessage{
		PluginID:   principal.pluginID,
		PluginName: principal.pluginName,
		Title:      title,
		Message:    msg,
		Level:      normalizeNotifyLevel(req.Level),
		EventKey:   sanitizeNotifyKey(req.Key),
	})
	if err != nil {
		if errors.Is(err, ErrNotifyDisabled) {
			writeNotifyJSON(w, http.StatusOK, map[string]any{
				"ok":        true,
				"delivered": false,
				"reason":    "no channel enabled",
			})
			return
		}
		writeNotifyJSON(w, http.StatusBadGateway, map[string]any{
			"ok":        false,
			"delivered": false,
			"error":     err.Error(),
		})
		return
	}
	writeNotifyJSON(w, http.StatusOK, map[string]any{"ok": true, "delivered": true})
}

func (b *notifyBridge) handleDevices(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.requireScope(w, r, http.MethodGet, rpkg.ScopeDevicesRead); !ok {
		return
	}
	var devices any = []any{}
	if b.cfg.devicesSnapshot != nil {
		if snap := b.cfg.devicesSnapshot(); snap != nil {
			devices = snap
		}
	}
	writeNotifyJSON(w, http.StatusOK, map[string]any{"ok": true, "devices": devices})
}

func (b *notifyBridge) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.requireScope(w, r, http.MethodGet, rpkg.ScopeNetworkRead); !ok {
		return
	}
	var netInfo any = map[string]any{}
	if b.cfg.networkSnapshot != nil {
		if snap := b.cfg.networkSnapshot(); snap != nil {
			netInfo = snap
		}
	}
	writeNotifyJSON(w, http.StatusOK, map[string]any{"ok": true, "network": netInfo})
}

func (b *notifyBridge) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.requireScope(w, r, http.MethodGet, rpkg.ScopePluginsRead); !ok {
		return
	}
	var plugins any = []HostPluginSummary{}
	if b.cfg.pluginsSnapshot != nil {
		if snap := b.cfg.pluginsSnapshot(); snap != nil {
			plugins = snap
		}
	}
	writeNotifyJSON(w, http.StatusOK, map[string]any{"ok": true, "plugins": plugins})
}

func (b *notifyBridge) handleSummary(w http.ResponseWriter, r *http.Request) {
	principal, ok := b.requireScope(w, r, http.MethodPost, rpkg.ScopeSummaryWrite)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPluginNotifyBodyBytes+1))
	if err != nil {
		writeNotifyJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid body"})
		return
	}
	if len(body) > maxPluginNotifyBodyBytes {
		writeNotifyJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload too large"})
		return
	}
	var req struct {
		Text    string            `json:"text"`
		Metrics map[string]string `json:"metrics"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeNotifyJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	sum := RuntimeSummary{
		Text:      truncateRunes(req.Text, maxSummaryTextRune),
		UpdatedAt: b.cfg.now().UTC().Format(time.RFC3339),
	}
	if len(req.Metrics) > 0 {
		clean := make(map[string]string, min(len(req.Metrics), maxSummaryMetrics))
		for k, v := range req.Metrics {
			if len(clean) >= maxSummaryMetrics {
				break
			}
			ck := truncateRunes(k, maxSummaryMetricKey)
			cv := truncateRunes(v, maxSummaryMetricVal)
			if ck != "" && cv != "" {
				clean[ck] = cv
			}
		}
		if len(clean) > 0 {
			sum.Metrics = clean
		}
	}
	if b.cfg.onSummary != nil {
		b.cfg.onSummary(principal.pluginID, principal.token, sum)
	}
	writeNotifyJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (b *notifyBridge) handleEvents(w http.ResponseWriter, r *http.Request) {
	principal, ok := b.requireScope(w, r, http.MethodGet, rpkg.ScopeEventsSub)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeNotifyJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "streaming unsupported"})
		return
	}
	ch := make(chan hostEvent, maxEventQueuePerSub)
	b.mu.Lock()
	if b.closed || len(b.subs) >= maxEventSubscribers {
		b.mu.Unlock()
		writeNotifyJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "event stream unavailable"})
		return
	}
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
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
		case <-principal.ctx.Done():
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
