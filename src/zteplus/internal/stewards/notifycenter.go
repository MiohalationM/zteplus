package stewards

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/util"
)

// Endpoints lets tests point every provider at a local httptest server.
type Endpoints struct {
	PushPlus   string
	ServerChan string
	Bark       string
	Telegram   string
}

// DefaultEndpoints returns the real provider bases.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		PushPlus:   "https://www.pushplus.plus/send",
		ServerChan: "https://sctapi.ftqq.com/",
		Bark:       "https://api.day.app/",
		Telegram:   "https://api.telegram.org/",
	}
}

// Delivery is one channel attempt retained for the UI.
type Delivery struct {
	Time    time.Time `json:"time"`
	Event   string    `json:"event"`
	Channel string    `json:"channel"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
}

// MaskedChannel is what the API returns (never the raw secret).  Non-secret
// routing metadata (ChatID, Topic, Group) is included so edit forms pre-fill
// cleanly and users can clear optional Topic/Group values.
type MaskedChannel struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Target  string `json:"target,omitempty"`
	ChatID  string `json:"chat_id,omitempty"`
	Topic   string `json:"topic,omitempty"`
	Group   string `json:"group,omitempty"`
}

type failRetryState struct {
	count      int
	retryAfter time.Time
}

const (
	notifyBaseRetryBackoff = 30 * time.Second
	notifyMaxRetryBackoff  = 5 * time.Minute
	notifyMaxFailRetries   = 3
)

// Center delivers notifications with per-channel success cooldown and bounded
// failure backoff so transient delivery errors retry without spamming.
type Center struct {
	mu        sync.Mutex
	cfg       config.NotificationConfig
	client    *http.Client
	ep        Endpoints
	now       func() time.Time
	history   *util.Ring[Delivery]
	lastSent  map[string]time.Time
	failState map[string]failRetryState
	inFlight  map[string]bool
}

func rejectRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewCenter creates the notification center.
func NewCenter(cfg config.NotificationConfig, client *http.Client, ep Endpoints, now func() time.Time) *Center {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: rejectRedirects}
	}
	if ep.PushPlus == "" {
		ep.PushPlus = DefaultEndpoints().PushPlus
	}
	if ep.ServerChan == "" {
		ep.ServerChan = DefaultEndpoints().ServerChan
	}
	if ep.Bark == "" {
		ep.Bark = DefaultEndpoints().Bark
	}
	if ep.Telegram == "" {
		ep.Telegram = DefaultEndpoints().Telegram
	}
	if now == nil {
		now = time.Now
	}
	if cfg.CooldownMinutes <= 0 {
		cfg.CooldownMinutes = 10
	}
	return &Center{
		cfg: cfg, client: client, ep: ep, now: now,
		history:   util.NewRing[Delivery](200),
		lastSent:  map[string]time.Time{},
		failState: map[string]failRetryState{},
		inFlight:  map[string]bool{},
	}
}

// Update replaces channel configuration.
func (c *Center) Update(cfg config.NotificationConfig) {
	c.mu.Lock()
	if cfg.CooldownMinutes <= 0 {
		cfg.CooldownMinutes = 10
	}
	c.cfg = cfg
	c.mu.Unlock()
}

// Config returns a copy (contains secrets; only for persistence).
func (c *Center) Config() config.NotificationConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

// Notify delivers an event to every enabled channel. Successful channels enter
// the configured cooldown; failed channels use bounded backoff retries instead
// of entering the full success cooldown immediately.
func (c *Center) Notify(ctx context.Context, e model.Event) error {
	c.mu.Lock()
	if e.Time.IsZero() {
		e.Time = c.now()
	}
	if c.cfg.Preferences != nil {
		if enabled, ok := c.cfg.Preferences[e.Type]; ok && !enabled {
			c.mu.Unlock()
			return nil
		}
	}
	baseKey := e.Type + "|" + eventKey(e)
	cooldown := time.Duration(c.cfg.CooldownMinutes) * time.Minute
	now := c.now()
	// Drop expired entries so maps cannot grow without bound over long uptimes.
	for k, ts := range c.lastSent {
		if now.Sub(ts) >= cooldown {
			delete(c.lastSent, k)
		}
	}
	for k, fs := range c.failState {
		if !now.Before(fs.retryAfter.Add(cooldown)) {
			delete(c.failState, k)
		}
	}
	allChannels := c.enabledChannelsLocked()
	if len(allChannels) == 0 {
		c.mu.Unlock()
		return errors.New("notify: no channel enabled")
	}
	var toSend []channel
	for _, ch := range allChannels {
		ck := baseKey + "|" + ch.name
		if c.inFlight[ck] {
			continue
		}
		if last, ok := c.lastSent[ck]; ok && now.Sub(last) < cooldown {
			continue
		}
		if fs, ok := c.failState[ck]; ok && now.Before(fs.retryAfter) {
			continue
		}
		c.inFlight[ck] = true
		toSend = append(toSend, ch)
	}
	c.mu.Unlock()
	if len(toSend) == 0 {
		return nil
	}
	var errs []string
	for _, ch := range toSend {
		ck := baseKey + "|" + ch.name
		del := c.send(ctx, ch.name, e)
		c.record(del)
		finished := c.now()
		c.mu.Lock()
		delete(c.inFlight, ck)
		if del.OK {
			c.lastSent[ck] = finished
			delete(c.failState, ck)
		} else {
			fs := c.failState[ck]
			fs.count++
			backoff := notifyBaseRetryBackoff << min(fs.count-1, 4)
			if backoff > notifyMaxRetryBackoff {
				backoff = notifyMaxRetryBackoff
			}
			if fs.count >= notifyMaxFailRetries || backoff > cooldown {
				backoff = cooldown
			}
			fs.retryAfter = finished.Add(backoff)
			c.failState[ck] = fs
			errs = append(errs, ch.name+": "+del.Error)
		}
		c.mu.Unlock()
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// SendDirect delivers an event immediately to every enabled channel without
// entering the alert dedup cooldown (used for plugin-initiated notifications).
func (c *Center) SendDirect(ctx context.Context, e model.Event) error {
	c.mu.Lock()
	if e.Time.IsZero() {
		e.Time = c.now()
	}
	if c.cfg.Preferences != nil {
		if enabled, ok := c.cfg.Preferences[e.Type]; ok && !enabled {
			c.mu.Unlock()
			return nil
		}
		if strings.HasPrefix(e.Type, "plugin:") {
			if enabled, ok := c.cfg.Preferences["plugin"]; ok && !enabled {
				c.mu.Unlock()
				return nil
			}
		}
	}
	channels := c.enabledChannelsLocked()
	c.mu.Unlock()
	if len(channels) == 0 {
		return errors.New("notify: no channel enabled")
	}
	var errs []string
	for _, ch := range channels {
		del := c.send(ctx, ch.name, e)
		c.record(del)
		if !del.OK {
			errs = append(errs, ch.name+": "+del.Error)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// SendTest sends a synthetic event to exactly one channel, bypassing dedup.
func (c *Center) SendTest(ctx context.Context, channel string) error {
	c.mu.Lock()
	ch, ok := c.channelLocked(channel)
	c.mu.Unlock()
	if !ok || !ch.cfg.Enabled {
		return fmt.Errorf("notify: channel %q is not enabled", channel)
	}
	e := model.Event{Type: model.EventTest, Title: "ZTEPlus 测试通知", Message: "这是一条测试消息，说明通知渠道配置正常。", Time: c.now()}
	del := c.send(ctx, ch.name, e)
	c.record(del)
	if !del.OK {
		return errors.New(del.Error)
	}
	return nil
}

// History returns recent delivery attempts.
func (c *Center) History(n int) []Delivery {
	if n <= 0 {
		n = 100
	}
	return c.history.Tail(n)
}

// Channels returns masked channel status.
func (c *Center) Channels() []MaskedChannel {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []MaskedChannel{}
	for _, name := range []string{"pushplus", "serverchan", "wecom", "bark", "telegram", "webhook"} {
		ch, _ := c.channelLocked(name)
		target := ""
		switch name {
		case "wecom", "webhook":
			target = redactURL(ch.cfg.URL)
		case "bark":
			if ch.cfg.URL != "" {
				target = redactURL(ch.cfg.URL)
			} else if ch.cfg.Token != "" {
				target = "key:" + mask(ch.cfg.Token)
			}
		default:
			if ch.cfg.Token != "" {
				target = "token:" + mask(ch.cfg.Token)
			}
		}
		out = append(out, MaskedChannel{
			ID: name, Enabled: ch.cfg.Enabled, Target: target,
			ChatID: ch.cfg.ChatID, Topic: ch.cfg.Topic, Group: ch.cfg.Group,
		})
	}
	return out
}

type channel struct {
	name string
	cfg  config.ChannelConfig
}

func (c *Center) enabledChannelsLocked() []channel {
	var out []channel
	for _, name := range []string{"pushplus", "serverchan", "wecom", "bark", "telegram", "webhook"} {
		ch, _ := c.channelLocked(name)
		if ch.cfg.Enabled {
			out = append(out, ch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func (c *Center) channelLocked(name string) (channel, bool) {
	switch name {
	case "pushplus":
		return channel{"pushplus", c.cfg.PushPlus}, true
	case "serverchan":
		return channel{"serverchan", c.cfg.ServerChan}, true
	case "wecom":
		return channel{"wecom", c.cfg.WeCom}, true
	case "bark":
		return channel{"bark", c.cfg.Bark}, true
	case "telegram":
		return channel{"telegram", c.cfg.Telegram}, true
	case "webhook":
		return channel{"webhook", c.cfg.Webhook}, true
	}
	return channel{}, false
}

func (c *Center) record(d Delivery) {
	c.history.Add(d)
}

func (c *Center) send(ctx context.Context, name string, e model.Event) Delivery {
	d := Delivery{Time: c.now(), Event: e.Type, Channel: name}
	var err error
	switch name {
	case "pushplus":
		err = c.sendPushPlus(ctx, e)
	case "serverchan":
		err = c.sendServerChan(ctx, e)
	case "wecom":
		err = c.sendWeCom(ctx, e)
	case "bark":
		err = c.sendBark(ctx, e)
	case "telegram":
		err = c.sendTelegram(ctx, e)
	case "webhook":
		err = c.sendWebhook(ctx, e)
	default:
		err = errors.New("unknown channel")
	}
	if err != nil {
		d.Error = err.Error()
		return d
	}
	d.OK = true
	return d
}

func (c *Center) ch(name string) config.ChannelConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, _ := c.channelLocked(name)
	return ch.cfg
}

func (c *Center) sendPushPlus(ctx context.Context, e model.Event) error {
	ch := c.ch("pushplus")
	if ch.Token == "" {
		return errors.New("missing token")
	}
	body := map[string]any{"token": ch.Token, "title": e.Title, "content": e.Message, "template": "txt"}
	if topic := strings.TrimSpace(ch.Topic); topic != "" {
		body["topic"] = topic
	}
	return c.postJSON(ctx, c.ep.PushPlus, body)
}

func (c *Center) sendServerChan(ctx context.Context, e model.Event) error {
	ch := c.ch("serverchan")
	if ch.Token == "" {
		return errors.New("missing token")
	}
	u := c.ep.ServerChan + url.PathEscape(ch.Token) + ".send"
	form := url.Values{"title": {e.Title}, "desp": {e.Message}}
	return c.postForm(ctx, u, form)
}

func (c *Center) sendWeCom(ctx context.Context, e model.Event) error {
	ch := c.ch("wecom")
	if ch.URL == "" {
		return errors.New("missing webhook url")
	}
	body := map[string]any{"msgtype": "text", "text": map[string]string{"content": e.Title + "\n" + e.Message}}
	return c.postJSON(ctx, ch.URL, body)
}

func (c *Center) sendBark(ctx context.Context, e model.Event) error {
	ch := c.ch("bark")
	if ch.Token == "" && ch.URL == "" {
		return errors.New("missing bark key/url")
	}
	u := ch.URL
	if u == "" {
		u = c.ep.Bark + url.PathEscape(ch.Token)
	}
	body := map[string]any{"title": e.Title, "body": e.Message, "group": "ZTEPlus"}
	if ch.Group != "" {
		body["group"] = ch.Group
	}
	return c.postJSON(ctx, u, body)
}

func (c *Center) sendTelegram(ctx context.Context, e model.Event) error {
	ch := c.ch("telegram")
	if ch.Token == "" || ch.ChatID == "" {
		return errors.New("missing token/chat_id")
	}
	u := c.ep.Telegram + "bot" + url.PathEscape(ch.Token) + "/sendMessage"
	body := map[string]any{"chat_id": ch.ChatID, "text": e.Title + "\n" + e.Message, "disable_web_page_preview": true}
	return c.postJSON(ctx, u, body)
}

func (c *Center) sendWebhook(ctx context.Context, e model.Event) error {
	ch := c.ch("webhook")
	if ch.URL == "" {
		return errors.New("missing webhook url")
	}
	body := map[string]any{
		"event": e.Type, "title": e.Title, "message": e.Message,
		"timestamp": e.Time.Format(time.RFC3339), "data": e.Data,
	}
	return c.postJSON(ctx, ch.URL, body)
}

func (c *Center) postJSON(ctx context.Context, u string, body any) error {
	err, _ := c.postJSONWith(ctx, c.client, u, body)
	return err
}

func (c *Center) postJSONWith(ctx context.Context, cl *http.Client, u string, body any) (error, bool) {
	b, err := json.Marshal(body)
	if err != nil {
		return err, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err, false
	}
	req.Header.Set("Content-Type", "application/json")
	return c.doWith(cl, req)
}

func (c *Center) postForm(ctx context.Context, u string, form url.Values) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(req)
}

func (c *Center) do(req *http.Request) error {
	err, _ := c.doWith(c.client, req)
	return err
}

func (c *Center) doWith(cl *http.Client, req *http.Request) (error, bool) {
	client := *cl
	if client.CheckRedirect == nil {
		client.CheckRedirect = rejectRedirects
	}
	resp, err := client.Do(req)
	if err != nil {
		// The transport error embeds the request URL, which contains provider
		// secrets (Telegram bot token, ServerChan key, Bark key, webhook
		// query).  Only return a sanitized category.
		return fmt.Errorf("request failed: %s", transportErrorCategory(err)), true
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http %d", resp.StatusCode), false
	}
	return nil, false
}

// transportErrorCategory classifies a delivery failure without ever exposing
// the provider URL or its credentials.
func transportErrorCategory(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	var (
		unknownAuthority x509.UnknownAuthorityError
		invalidCert      x509.CertificateInvalidError
		hostnameErr      x509.HostnameError
		systemRoots      x509.SystemRootsError
	)
	if errors.As(err, &unknownAuthority) || errors.As(err, &invalidCert) ||
		errors.As(err, &hostnameErr) || errors.As(err, &systemRoots) {
		return "tls certificate error"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "connection failed"
}

func eventKey(e model.Event) string {
	if e.Data != nil {
		for _, k := range []string{"mac", "domain", "device"} {
			if v := e.Data[k]; v != "" {
				return v
			}
		}
	}
	return "global"
}

func mask(s string) string {
	if len(s) <= 6 {
		return "••••"
	}
	return s[:3] + "…" + s[len(s)-3:]
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "configured"
	}
	return u.Scheme + "://" + u.Host + "/…"
}
