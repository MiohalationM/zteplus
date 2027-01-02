// Package webclient implements the stock ZTE ZXSLC web admin protocol used by
// the BE5100 / SR7100 4B8 firmware: salted SHA-256 login, device info reads,
// config.bin export and restore, and reboot waiting.
//
// Every request mirrors tools/probe.py and tools/restore_apply.py byte for byte
// where it matters (form field names, multipart part names, headers).
package webclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultPort is the stock HTTP admin port.
const DefaultPort = 80

// MaxBody caps every response body the client will read.
const MaxBody = 32 * 1024 * 1024

// UserAgent mirrors the browser string used by the reference tooling.
const UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

var (
	// ErrLoginRejected reports a rejected credential exchange.
	ErrLoginRejected = errors.New("webclient: login rejected by the router")
	// ErrNotAuthenticated reports a request attempted before Login.
	ErrNotAuthenticated = errors.New("webclient: not authenticated")
	// ErrUnexpectedPayload reports a download that is not a Type-4 container.
	ErrUnexpectedPayload = errors.New("webclient: unexpected download payload")
	// ErrRestoreRejected reports a restore the router refused.
	ErrRestoreRejected = errors.New("webclient: restore rejected by the router")
)

// Config configures a Client.
type Config struct {
	// Host is the router address (default 192.168.5.1).
	Host string
	// Port is the admin HTTP port (default 80).
	Port int
	// Timeout bounds a single HTTP round trip (default 20s).
	Timeout time.Duration
	// HTTPClient overrides the transport (used by tests and for TLS).
	HTTPClient *http.Client
	// Scheme is "http" (default) or "https".
	Scheme string
	// RebootDownWindow bounds how long we wait for the port to drop (default 120s).
	RebootDownWindow time.Duration
	// RebootUpWindow bounds how long we wait for the port to return (default 420s).
	RebootUpWindow time.Duration
	// RebootPollInterval is the delay between probes (default 2s).
	RebootPollInterval time.Duration
}

// DeviceInfo is the subset of stock identity fields the companion displays.
type DeviceInfo struct {
	Model             string            `json:"model"`
	Firmware          string            `json:"firmware"`
	Hardware          string            `json:"hardware"`
	Serial            string            `json:"-"`
	LANIP             string            `json:"lan_ip,omitempty"`
	DHCPServerEnabled *bool             `json:"dhcp_server_enabled,omitempty"`
	Fields            map[string]string `json:"-"`
}

// Client is a stock web admin session.
type Client struct {
	cfg     Config
	http    *http.Client
	base    *url.URL
	origin  string
	cookies map[string]string
	token   string
	user    string
	logged  bool
	venus   bool
}

// New builds a client. It performs no I/O.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = "192.168.5.1"
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.Scheme == "" {
		cfg.Scheme = "http"
	}
	if cfg.RebootDownWindow <= 0 {
		cfg.RebootDownWindow = 120 * time.Second
	}
	if cfg.RebootUpWindow <= 0 {
		cfg.RebootUpWindow = 420 * time.Second
	}
	if cfg.RebootPollInterval <= 0 {
		cfg.RebootPollInterval = 2 * time.Second
	}
	host := strings.TrimSpace(cfg.Host)
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		// An explicit host:port pair wins over cfg.Port.
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if n, err := strconv.Atoi(p); err == nil && n > 0 {
				cfg.Port = n
			}
		}
	}
	cfg.Host = host

	hostPort := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	base := &url.URL{Scheme: cfg.Scheme, Host: hostPort}
	originHost := hostPort
	if (cfg.Scheme == "http" && cfg.Port == 80) || (cfg.Scheme == "https" && cfg.Port == 443) {
		if strings.Contains(host, ":") {
			originHost = "[" + host + "]"
		} else {
			originHost = host
		}
	}
	origin := cfg.Scheme + "://" + originHost

	hc := cfg.HTTPClient
	if hc == nil {
		transport := &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   cfg.Timeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          8,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   cfg.Timeout,
			ExpectContinueTimeout: 2 * time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		}
		hc = &http.Client{Transport: transport, Timeout: cfg.Timeout}
	}
	return &Client{
		cfg:     cfg,
		http:    hc,
		base:    base,
		origin:  origin,
		cookies: map[string]string{},
		user:    "admin",
	}, nil
}

// Host returns the configured router address.
func (c *Client) Host() string { return c.cfg.Host }

// Origin returns the Origin header value used for every request.
func (c *Client) Origin() string { return c.origin }

// Authenticated reports whether Login succeeded.
func (c *Client) Authenticated() bool { return c.logged }

// CloseIdleConnections releases pooled sockets.
func (c *Client) CloseIdleConnections() {
	if t, ok := c.http.Transport.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

type response struct {
	status  int
	headers http.Header
	body    []byte
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, contentType string, extra map[string]string) (*response, error) {
	return c.doInternal(ctx, method, path, body, contentType, extra, true)
}

func (c *Client) doNoRedirect(ctx context.Context, method, path string, body io.Reader, contentType string, extra map[string]string) (*response, error) {
	return c.doInternal(ctx, method, path, body, contentType, extra, false)
}

func (c *Client) absorbHeaders(h http.Header) {
	for _, raw := range h.Values("Set-Cookie") {
		for _, pair := range strings.Split(raw, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) != 2 {
				continue
			}
			name := strings.TrimSpace(kv[0])
			value := strings.TrimSpace(kv[1])
			if strings.EqualFold(name, "path") || strings.EqualFold(name, "expires") ||
				strings.EqualFold(name, "domain") || strings.EqualFold(name, "max-age") ||
				strings.EqualFold(name, "secure") || strings.EqualFold(name, "httponly") ||
				strings.EqualFold(name, "samesite") {
				continue
			}
			c.cookies[name] = value
		}
	}
	if v := h.Get("x_xsrf_token"); v != "" {
		c.token = v
	}
	if v := h.Get("x-xsrf-token"); v != "" {
		c.token = v
	}
}

func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var uErr *url.Error
	if errors.As(err, &uErr) && uErr.URL != "" {
		if idx := strings.IndexAny(uErr.URL, "?#"); idx >= 0 {
			clone := *uErr
			clone.URL = uErr.URL[:idx]
			return &clone
		}
	}
	return err
}

func (c *Client) doInternal(ctx context.Context, method, path string, body io.Reader, contentType string, extra map[string]string, followRedirects bool) (*response, error) {
	full := strings.TrimRight(c.origin, "/") + path
	parsed, err := url.Parse(full)
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), body)
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Origin", c.origin)
	req.Header.Set("Referer", c.origin+"/")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Connection", "keep-alive")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if len(c.cookies) > 0 {
		names := make([]string, 0, len(c.cookies))
		for k := range c.cookies {
			names = append(names, k)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, k := range names {
			parts = append(parts, k+"="+c.cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}

	httpClient := c.http
	if !followRedirects {
		cloned := *c.http
		cloned.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		httpClient = &cloned
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil {
		return nil, err
	}
	// Collect Set-Cookie and XSRF tokens across any redirect chain (oldest -> newest).
	var hops []*http.Response
	for cur := resp; cur != nil; {
		hops = append(hops, cur)
		if cur.Request == nil {
			break
		}
		cur = cur.Request.Response
	}
	for i := len(hops) - 1; i >= 0; i-- {
		c.absorbHeaders(hops[i].Header)
	}
	return &response{status: resp.StatusCode, headers: resp.Header, body: data}, nil
}

// Login performs the stock salted SHA-256 login.
//
// Flow (mirrors probe.py):
//  1. GET / to seed cookies.
//  2. GET /?_type=loginsceneData&_tag=login_token_json to obtain logintoken.
//  3. POST /?_type=loginData&_tag=login_entry with
//     Password=sha256hex(password+logintoken).
func (c *Client) Login(ctx context.Context, password string) error {
	c.logged = false
	c.venus = false
	if strings.TrimSpace(password) == "" {
		return errors.New("webclient: admin password must not be empty")
	}
	rootResp, err := c.do(ctx, http.MethodGet, "/", nil, "", nil)
	if err != nil {
		return fmt.Errorf("webclient: cannot reach %s: %w", c.origin, err)
	}
	resp, err := c.do(ctx, http.MethodGet, "/?_type=loginsceneData&_tag=login_token_json", nil, "", nil)
	if err != nil {
		return fmt.Errorf("webclient: login token request failed: %w", err)
	}
	var loginToken string
	loginUser := c.user
	if resp.status == http.StatusNotFound {
		switch {
		case thinkluaTrueRE.Match(rootResp.body):
			tok, user, ltErr := c.fetchLegacyThinkLuaToken(ctx, rootResp.body)
			if ltErr != nil {
				return ltErr
			}
			loginToken = tok
			if user != "" {
				loginUser = user
			}
		case isVenusLandingPage(rootResp.body):
			return c.loginVenus(ctx, rootResp.body, password)
		default:
			if tok, user, ltErr := c.fetchLegacyThinkLuaToken(ctx, rootResp.body); ltErr == nil {
				loginToken = tok
				if user != "" {
					loginUser = user
				}
			} else {
				return fmt.Errorf("webclient: login token request returned HTTP %d", resp.status)
			}
		}
	} else if resp.status != http.StatusOK {
		return fmt.Errorf("webclient: login token request returned HTTP %d", resp.status)
	} else {
		var info struct {
			SessionToken string `json:"_sessionToken"`
			LoginToken   string `json:"logintoken"`
		}
		trimmed := bytes.TrimSpace(resp.body)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			if err := json.Unmarshal(trimmed, &info); err != nil {
				return fmt.Errorf("webclient: malformed login token reply: %w", err)
			}
		}
		if info.SessionToken != "" {
			c.token = info.SessionToken
		}
		loginToken = info.LoginToken
	}
	digest := sha256.Sum256([]byte(password + loginToken))

	form := url.Values{}
	form.Set("Username", loginUser)
	form.Set("Password", hex.EncodeToString(digest[:]))
	form.Set("action", "login")
	form.Set("Frm_Logintoken", "")
	form.Set("captchaCode", "")
	if c.token != "" {
		form.Set("_sessionTOKEN", c.token)
		form.Set("sessToken", c.token)
	}
	prevToken := c.token
	loginResp, err := c.do(ctx, http.MethodPost, "/?_type=loginData&_tag=login_entry",
		strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", nil)
	if err != nil {
		return fmt.Errorf("webclient: login request failed: %w", err)
	}
	if loginResp.status != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrLoginRejected, loginResp.status)
	}
	var reply map[string]any
	body := bytes.TrimSpace(loginResp.body)
	if len(body) == 0 || body[0] != '{' {
		return fmt.Errorf("%w: unexpected login reply: %s", ErrLoginRejected, snippet(body))
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return fmt.Errorf("webclient: malformed login reply: %w", err)
	}
	// Success is judged on the login reply alone. The pre-login session token
	// from login_token_json is not evidence of authentication.
	issued, _ := reply["sess_token"].(string)
	needRefresh, _ := reply["login_need_refresh"].(bool)
	errType, _ := reply["loginErrType"].(string)
	errMsg, _ := reply["loginErrMsg"].(string)
	if issued != "" && c.token == prevToken {
		c.token = issued
	}
	if strings.EqualFold(strings.TrimSpace(errType), "e_exceed_max_user_preempt") {
		if err := c.preemptLogin(ctx); err != nil {
			return err
		}
		c.logged = true
		return nil
	}
	// Error fields always win even if the firmware also sets login_need_refresh=true
	// (e.g., wrong password, account lockout, captcha, or session conflict).
	if reason := loginReplyError(reply, errMsg, errType); reason != "" {
		return fmt.Errorf("%w: %s", ErrLoginRejected, reason)
	}
	if issued == "" && !needRefresh {
		if prompt, _ := reply["promptMsg"].(string); strings.TrimSpace(prompt) != "" {
			return fmt.Errorf("%w: %s", ErrLoginRejected, strings.TrimSpace(prompt))
		}
		return fmt.Errorf("%w: no session token issued", ErrLoginRejected)
	}
	if needRefresh {
		// ZTE 4B8 rotates x_xsrf_token after login_need_refresh; mirror the
		// stock UI's post-login vue_userif_data GET so immediate POSTs never
		// hit stale token rejections or HTML login redirects.
		_, _ = c.do(ctx, http.MethodGet, "/?_type=hiddenData&_tag=vue_userif_data", nil, "", nil)
	}
	c.logged = true
	return nil
}

// fetchLegacyThinkLuaToken handles older ThinkLua firmware (g_isThinklua="1")
// where login_token_json returns HTTP 404 and the challenge token is served at
// /?_type=loginData&_tag=login_token alongside g_sessionTmpToken on GET /.
func (c *Client) fetchLegacyThinkLuaToken(ctx context.Context, landingBody []byte) (string, string, error) {
	ltResp, err := c.do(ctx, http.MethodGet, "/?_type=loginData&_tag=login_token", nil, "", nil)
	if err != nil {
		return "", "", fmt.Errorf("webclient: legacy ThinkLua login token request failed: %w", err)
	}
	if ltResp.status != http.StatusOK {
		return "", "", fmt.Errorf("webclient: 原厂登录协议不匹配（ThinkLua login_token 返回 HTTP %d）", ltResp.status)
	}
	tok := extractLegacyThinkLuaLoginToken(ltResp.body)
	if tok == "" {
		return "", "", fmt.Errorf("%w: 原厂登录协议不匹配（ThinkLua 挑战令牌格式不受支持）", ErrLoginRejected)
	}
	if tokMatch := venusSessionTokenRE.FindSubmatch(landingBody); tokMatch != nil {
		if sess := strings.TrimSpace(decodeJSHexEscapes(string(tokMatch[1]))); sess != "" {
			c.token = sess
		}
	}
	user := ""
	if um := venusDefaultUserRE.FindSubmatch(landingBody); um != nil {
		if u := strings.TrimSpace(decodeJSHexEscapes(string(um[1]))); u != "" {
			user = u
		}
	}
	return tok, user, nil
}

func loginReplyError(reply map[string]any, errMsg, errType string) string {
	msg := strings.TrimSpace(errMsg)
	typ := strings.TrimSpace(errType)
	lockSec := positiveIntField(reply, "lockingTime", "lockTime")
	errCode := nonZeroCodeField(reply, "loginErrCode", "errCode")
	var parts []string
	if msg != "" {
		parts = append(parts, msg)
	}
	if typ != "" && !strings.EqualFold(typ, msg) {
		parts = append(parts, typ)
	}
	if errCode != "" {
		parts = append(parts, "code="+errCode)
	}
	if lockSec > 0 {
		parts = append(parts, fmt.Sprintf("登录尝试过多已锁定 %d 秒", lockSec))
	}
	return strings.Join(parts, " / ")
}

func nonZeroCodeField(reply map[string]any, keys ...string) string {
	for _, key := range keys {
		raw, ok := reply[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if v != 0 {
				return strconv.FormatInt(int64(v), 10)
			}
		case string:
			s := strings.TrimSpace(v)
			if s != "" && s != "0" {
				return s
			}
		default:
			return fmt.Sprint(v)
		}
	}
	return ""
}

func positiveIntField(reply map[string]any, keys ...string) int {
	for _, key := range keys {
		raw, ok := reply[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if int(v) > 0 {
				return int(v)
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// preemptLogin completes ZTE's two-step session preemption handshake when
// another admin session (for example, an open browser tab) is still logged in
// and login_entry replies with loginErrType="e_exceed_max_user_preempt".
func (c *Client) preemptLogin(ctx context.Context) error {
	uifResp, err := c.do(ctx, http.MethodGet, "/?_type=hiddenData&_tag=vue_userif_data", nil, "", nil)
	if err != nil {
		return fmt.Errorf("webclient: login preempt session lookup failed: %w", err)
	}
	if uifResp.status != http.StatusOK {
		return fmt.Errorf("%w: login preempt lookup returned HTTP %d", ErrLoginRejected, uifResp.status)
	}
	pairs, err := projectPairs(uifResp.body, func(k string) bool { return k == "preempt_sessid" })
	if err != nil {
		return fmt.Errorf("%w: malformed preempt session xml: %v", ErrLoginRejected, err)
	}
	preemptSessID := strings.TrimSpace(pairs["preempt_sessid"])
	if preemptSessID == "" {
		return fmt.Errorf("%w: router requested session preemption without preempt_sessid", ErrLoginRejected)
	}
	form := url.Values{}
	form.Set("preempt_sessid", preemptSessID)
	form.Set("action", "preempt")
	if c.token != "" {
		form.Set("_sessionTOKEN", c.token)
	}
	resp, err := c.do(ctx, http.MethodPost, "/?_type=loginData&_tag=login_preempt",
		strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", nil)
	if err != nil {
		return fmt.Errorf("webclient: login preempt request failed: %w", err)
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("%w: login preempt returned HTTP %d", ErrLoginRejected, resp.status)
	}
	var reply map[string]any
	body := bytes.TrimSpace(resp.body)
	if len(body) == 0 || body[0] != '{' {
		return fmt.Errorf("%w: unexpected login preempt reply: %s", ErrLoginRejected, snippet(body))
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return fmt.Errorf("webclient: malformed login preempt reply: %w", err)
	}
	issued, _ := reply["sess_token"].(string)
	if issued != "" {
		c.token = issued
	}
	if errMsg, _ := reply["loginErrMsg"].(string); strings.TrimSpace(errMsg) != "" {
		return fmt.Errorf("%w: preempt failed: %s", ErrLoginRejected, errMsg)
	}
	if errType, _ := reply["loginErrType"].(string); strings.TrimSpace(errType) != "" {
		return fmt.Errorf("%w: preempt failed: %s", ErrLoginRejected, errType)
	}
	needRefresh, _ := reply["login_need_refresh"].(bool)
	if !needRefresh && issued == "" {
		return fmt.Errorf("%w: preempt not confirmed by router", ErrLoginRejected)
	}
	return nil
}

// get performs an authenticated GET of a vueData/hiddenData tag.
func (c *Client) get(ctx context.Context, kind, tag string) (*response, error) {
	if !c.logged {
		return nil, ErrNotAuthenticated
	}
	return c.do(ctx, http.MethodGet, "/?_type="+url.QueryEscape(kind)+"&_tag="+url.QueryEscape(tag), nil, "", nil)
}

// DeviceInfo reads model/firmware/hardware identity tags.
func (c *Client) DeviceInfo(ctx context.Context) (DeviceInfo, error) {
	if !c.logged {
		return DeviceInfo{}, ErrNotAuthenticated
	}
	if c.venus {
		return c.deviceInfoVenus(ctx)
	}
	info := DeviceInfo{Fields: map[string]string{}}
	tags := []struct{ kind, tag string }{
		{"vueData", "vue_nowversion_lua"},
		{"hiddenData", "vueinfo_data"},
		{"hiddenData", "vue_dev_info_data"},
	}
	var lastErr error
	ok := 0
	for _, t := range tags {
		resp, err := c.get(ctx, t.kind, t.tag)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.status != http.StatusOK {
			continue
		}
		pairs, err := projectPairs(resp.body, identityField)
		if err != nil {
			lastErr = err
			continue
		}
		ok++
		for k, v := range pairs {
			if v == "" {
				continue
			}
			info.Fields[k] = v
		}
	}
	if ok == 0 {
		if lastErr == nil {
			lastErr = errors.New("no identity tags returned usable XML")
		}
		return DeviceInfo{}, fmt.Errorf("webclient: device info unavailable: %w", lastErr)
	}
	info.Model = firstField(info.Fields, "ModelName", "DevModel", "ProductName", "Model", "DevType", "BoardType")
	info.Firmware = exactField(info.Fields, "SoftwareVer", "SoftwareVersion", "SoftVersion", "SoftVer", "SWVersion", "SWVer", "Version", "CfgVersion")
	info.Hardware = firstField(info.Fields, "HardwareVer", "HardVersion", "HWVersion", "HwVersion")
	info.Serial = firstField(info.Fields, "SerialNumber", "SN", "SerialNo")

	// Best-effort read of the router's own LAN (br0) IPv4 and DHCP server state.
	// Never fails DeviceInfo on firmware or mocks that omit addr_manager_data.
	if lanResp, lanErr := c.get(ctx, "vueData", "addr_manager_data"); lanErr == nil && lanResp.status == http.StatusOK {
		if lanIP, dhcpOn, parseErr := extractLANManagerInfo(lanResp.body); parseErr == nil {
			info.LANIP = lanIP
			info.DHCPServerEnabled = dhcpOn
		}
	}
	return info, nil
}

func exactField(fields map[string]string, names ...string) string {
	for _, n := range names {
		for k, v := range fields {
			if strings.EqualFold(k, n) && v != "" {
				return v
			}
		}
	}
	return ""
}

func firstField(fields map[string]string, names ...string) string {
	if s := exactField(fields, names...); s != "" {
		return s
	}
	// Fall back to a substring scan so firmware/model renames still resolve.
	for _, n := range names {
		lower := strings.ToLower(n)
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k), lower) && fields[k] != "" {
				return fields[k]
			}
		}
	}
	return ""
}

// DownloadConfig exports the stock config.bin.
//
// It first prepares the export with the documented tags, then POSTs a multipart
// body whose only part is named "config" to do_download_usercfg, and finally
// requires the payload to start with the Type-4 magic.
func (c *Client) DownloadConfig(ctx context.Context) ([]byte, error) {
	if !c.logged {
		return nil, ErrNotAuthenticated
	}
	if c.venus {
		return c.downloadConfigVenus(ctx)
	}
	for _, tag := range []string{"vue_loadprevent_data", "vue_cloudupload_data", "vue_dereset_data"} {
		form := url.Values{}
		if c.token != "" {
			form.Set("sessToken", c.token)
		}
		// Preparation is best effort: a firmware that does not implement a tag
		// must not block the export.
		_, _ = c.do(ctx, http.MethodPost, "/?_type=vueData&_tag="+url.QueryEscape(tag),
			strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", nil)
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if _, err := writer.CreateFormField("config"); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/?_type=vueData&_tag=do_download_usercfg",
		bytes.NewReader(body.Bytes()), writer.FormDataContentType(), nil)
	if err != nil {
		return nil, fmt.Errorf("webclient: config download failed: %w", err)
	}
	if resp.status != http.StatusOK {
		return nil, fmt.Errorf("webclient: config download returned HTTP %d", resp.status)
	}
	if len(resp.body) < 8 || !bytes.Equal(resp.body[0:4], []byte{0x01, 0x02, 0x03, 0x04}) {
		trimmed := bytes.TrimSpace(resp.body)
		lower := strings.ToLower(string(trimmed[:min(len(trimmed), 64)]))
		if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") ||
			strings.HasPrefix(lower, "<head") || strings.HasPrefix(lower, "<body") || strings.HasPrefix(lower, "<script") {
			return nil, fmt.Errorf("%w: 路由器返回了 HTML 网页而非配置备份（请关闭浏览器/中兴 App 中的后台页面、确认非 Mesh 子路由且已完成首次配网、关闭代理/VPN 并核对路由器 IP）", ErrUnexpectedPayload)
		}
		head := resp.body
		if len(head) > 16 {
			head = head[:16]
		}
		return nil, fmt.Errorf("%w: head=%x", ErrUnexpectedPayload, head)
	}
	return resp.body, nil
}

// UploadConfig restores a config.bin through the stock web UI.
//
// It prepares the restore with vue_loadprevent_data, then POSTs a multipart body
// with a single part named "ConfigUpload" (filename config.bin) to
// do_restore_usrcfg and requires IF_ERRORID == 0 in the reply.
func (c *Client) UploadConfig(ctx context.Context, blob []byte) error {
	if !c.logged {
		return ErrNotAuthenticated
	}
	if len(blob) < 8 || !bytes.Equal(blob[0:4], []byte{0x01, 0x02, 0x03, 0x04}) {
		return fmt.Errorf("%w: refusing to upload a payload that is not a Type-4 container", ErrUnexpectedPayload)
	}
	if c.venus {
		return c.uploadConfigVenus(ctx, blob)
	}
	form := url.Values{}
	if c.token != "" {
		form.Set("sessToken", c.token)
	}
	if _, err := c.do(ctx, http.MethodPost, "/?_type=vueData&_tag=vue_loadprevent_data",
		strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", nil); err != nil {
		return fmt.Errorf("webclient: restore preparation failed: %w", err)
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("ConfigUpload", "config.bin")
	if err != nil {
		return err
	}
	if _, err := part.Write(blob); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, "/?_type=vueData&_tag=do_restore_usrcfg",
		bytes.NewReader(body.Bytes()), writer.FormDataContentType(), nil)
	if err != nil {
		return fmt.Errorf("webclient: config upload failed: %w", err)
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrRestoreRejected, resp.status)
	}
	code, ok := parseErrorID(resp.body)
	if !ok {
		return fmt.Errorf("%w: reply carried no IF_ERRORID: %s", ErrRestoreRejected, snippet(resp.body))
	}
	if code != 0 {
		return fmt.Errorf("%w: IF_ERRORID=%d", ErrRestoreRejected, code)
	}
	return nil
}

// parseErrorID extracts IF_ERRORID from either JSON or XML replies.
func parseErrorID(body []byte) (int, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return 0, false
	}
	if trimmed[0] == '{' {
		var payload map[string]any
		if err := json.Unmarshal(trimmed, &payload); err == nil {
			if v, ok := payload["IF_ERRORID"]; ok {
				switch t := v.(type) {
				case float64:
					return int(t), true
				case string:
					if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
						return n, true
					}
				}
			}
		}
	}
	text := string(trimmed)
	for _, open := range []string{`"IF_ERRORID"\s*:\s*`, `<IF_ERRORID>`} {
		_ = open
	}
	if idx := strings.Index(text, `"IF_ERRORID"`); idx >= 0 {
		rest := text[idx+len(`"IF_ERRORID"`):]
		rest = strings.TrimLeft(rest, " \t\r\n:")
		n, err := leadingInt(rest)
		if err == nil {
			return n, true
		}
	}
	if idx := strings.Index(text, "<IF_ERRORID>"); idx >= 0 {
		rest := text[idx+len("<IF_ERRORID>"):]
		if end := strings.Index(rest, "<"); end >= 0 {
			rest = rest[:end]
		}
		if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil {
			return n, true
		}
	}
	return 0, false
}

func leadingInt(s string) (int, error) {
	end := 0
	for end < len(s) {
		c := s[end]
		if (c >= '0' && c <= '9') || (c == '-' && end == 0) {
			end++
			continue
		}
		break
	}
	if end == 0 {
		return 0, errors.New("no integer")
	}
	return strconv.Atoi(s[:end])
}

func snippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return strconv.Quote(s)
}

// WaitForReboot blocks until the router has rebooted and checkPort accepts a
// TCP connection again.
//
// It first waits for the port to drop (or a short grace period to pass, for
// firmware that keeps the socket open during the reset), then waits for it to
// come back. progress, when non-nil, receives human-readable Chinese updates.
func (c *Client) WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error {
	if checkPort == 0 {
		checkPort = c.cfg.Port
	}
	report := func(msg string) {
		if progress != nil {
			progress(msg)
		}
	}
	dial := func() bool {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.cfg.Host, strconv.Itoa(checkPort)))
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}

	needUpConsecutive := 1
	if c.cfg.RebootPollInterval >= time.Second {
		needUpConsecutive = 2
	}

	report("正在等待路由器进入重启（通常 10–20 秒开始断网，请勿断电）…")
	startAt := time.Now()
	lastReport := startAt
	downDeadline := time.Now().Add(c.cfg.RebootDownWindow)
	wentDown := false
	for time.Now().Before(downDeadline) {
		if !dial() {
			wentDown = true
			break
		}
		if c.cfg.RebootPollInterval >= time.Second && time.Since(lastReport) >= 5*time.Second {
			elapsed := int(time.Since(startAt).Seconds())
			report(fmt.Sprintf("正在等待路由器断开重启（已等待 %d 秒，请勿断电）…", elapsed))
			lastReport = time.Now()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.cfg.RebootPollInterval):
		}
	}
	if wentDown {
		report("路由器已断网重启中，Wi-Fi 会短暂中断属正常现象，请耐心等待（通常 1–2 分钟，切勿断电；如用纯 Wi-Fi 操作请确保重启后已连回该路由器 Wi-Fi）…")
	} else {
		report("路由器重启中，正在等待原厂后台重新上线（请勿断电）…")
	}
	lastReport = time.Now()

	upDeadline := time.Now().Add(c.cfg.RebootUpWindow)
	upStreak := 0
	for time.Now().Before(upDeadline) {
		if dial() {
			upStreak++
			if upStreak >= needUpConsecutive {
				c.logged = false
				if c.cfg.RebootPollInterval >= time.Second {
					report("检测到路由器重新上线，正在等待系统服务就绪…")
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(3 * time.Second):
					}
				}
				report("路由器已恢复在线")
				return nil
			}
		} else {
			upStreak = 0
			if c.cfg.RebootPollInterval >= time.Second && time.Since(lastReport) >= 5*time.Second {
				elapsed := int(time.Since(startAt).Seconds())
				report(fmt.Sprintf("路由器正在启动系统与 Wi-Fi，请勿断电（已等待 %d 秒，通常需 1–2 分钟；如用纯 Wi-Fi 操作请确认已连回该路由器 Wi-Fi）…", elapsed))
				lastReport = time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.cfg.RebootPollInterval):
		}
	}
	return fmt.Errorf("webclient: router did not come back on %s:%d within the reboot window", c.cfg.Host, checkPort)
}
