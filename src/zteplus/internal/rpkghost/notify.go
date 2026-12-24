package rpkghost

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxPluginNotifyBodyBytes = 4096
	maxPluginNotifyTitleRune = 120
	maxPluginNotifyMsgRune   = 1000
	maxPluginNotifyKeyLen    = 64
)

type notifyPrincipal struct {
	pluginID   string
	pluginName string
}

type notifyBridge struct {
	ln      net.Listener
	srv     *http.Server
	url     string
	deliver func(ctx context.Context, msg PluginNotifyMessage) error
	mu      sync.RWMutex
	tokens  map[string]notifyPrincipal
	closed  bool
}

func newNotifyBridge(deliver func(ctx context.Context, msg PluginNotifyMessage) error) (*notifyBridge, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &notifyBridge{
		ln:      ln,
		url:     "http://" + ln.Addr().String() + "/notify",
		deliver: deliver,
		tokens:  map[string]notifyPrincipal{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/notify", b.handleNotify)
	b.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		_ = b.srv.Serve(ln)
	}()
	return b, nil
}

func (b *notifyBridge) URL() string {
	if b == nil {
		return ""
	}
	return b.url
}

func (b *notifyBridge) issue(pluginID, pluginName string) string {
	if b == nil || pluginID == "" {
		return ""
	}
	tok := newNonce()
	b.mu.Lock()
	if !b.closed {
		b.tokens[tok] = notifyPrincipal{pluginID: pluginID, pluginName: pluginName}
	}
	b.mu.Unlock()
	return tok
}

func (b *notifyBridge) revoke(token string) {
	if b == nil || token == "" {
		return
	}
	b.mu.Lock()
	delete(b.tokens, token)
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
	clear(b.tokens)
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return b.srv.Shutdown(ctx)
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

func writeNotifyJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (b *notifyBridge) handleNotify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNotifyJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	principal, ok := b.authenticate(extractNotifyToken(r))
	if !ok {
		writeNotifyJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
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
	err = b.deliver(ctx, PluginNotifyMessage{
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
