package stockweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL targets the local router's stock HTTP admin interface on loopback only.
	DefaultBaseURL = "http://127.0.0.1:80"
	// MaxResponseBytes caps any single response read from stock :80 httpd.
	MaxResponseBytes = 2 << 20
	// UserAgent matches the browser header expected by stock ZTE webmodules.
	UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
)

var (
	// ErrLoginRejected indicates wrong stock admin credentials or rejected session preempt.
	ErrLoginRejected = errors.New("原厂管理员密码验证失败，请核对原厂后台密码")
	// ErrUnreachable indicates local stock :80 httpd could not be contacted.
	ErrUnreachable = errors.New("无法连接本机原厂管理页面（127.0.0.1:80）")
	// ErrSessionExpired indicates the stock httpd returned SessionTimeout.
	ErrSessionExpired = errors.New("原厂后台会话已过期，请重试")
	// ErrNotAuthenticated indicates an operation was called before Login succeeded.
	ErrNotAuthenticated = errors.New("stockweb: not authenticated")
)

// RouterError carries a structured error returned by ZTE stock web XML.
type RouterError struct {
	Code    string
	Message string
}

func (e *RouterError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("原厂接口拒绝请求：%s", e.Message)
	}
	return fmt.Sprintf("原厂接口返回错误码 %s", e.Code)
}

// DeviceIdentity holds non-sensitive identity metadata read during verification.
type DeviceIdentity struct {
	Model    string `json:"model,omitempty"`
	Firmware string `json:"firmware,omitempty"`
}

// ClientConfig configures a single stock :80 HTTP session.
type ClientConfig struct {
	// BaseURL defaults to http://127.0.0.1:80. Only loopback URLs are allowed in production.
	BaseURL    string
	Timeout    time.Duration
	HTTPClient *http.Client
	User       string
}

// Client manages one short-lived authenticated session against local ZTE stock :80 httpd.
type Client struct {
	origin  string
	http    *http.Client
	cookies map[string]string
	token   string
	user    string
	logged  bool
}

// NewClient constructs a loopback-only stock :80 client with Proxy explicitly disabled
// so HTTP_PROXY/HTTPS_PROXY environment variables can never hijack local router traffic.
func NewClient(cfg ClientConfig) (*Client, error) {
	rawBase := strings.TrimSpace(cfg.BaseURL)
	if rawBase == "" {
		rawBase = DefaultBaseURL
	}
	parsed, err := url.Parse(rawBase)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("stockweb: invalid base URL %q", rawBase)
	}
	host := parsed.Hostname()
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		if !strings.EqualFold(host, "localhost") {
			return nil, fmt.Errorf("stockweb: refusing non-loopback stock admin host %q", host)
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	user := strings.TrimSpace(cfg.User)
	if user == "" {
		user = "admin"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		tr := &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: (&net.Dialer{
				Timeout: 4 * time.Second,
			}).DialContext,
			ResponseHeaderTimeout: timeout,
		}
		hc = &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	origin := parsed.Scheme + "://" + parsed.Host
	return &Client{
		origin:  strings.TrimRight(origin, "/"),
		http:    hc,
		cookies: map[string]string{},
		user:    user,
	}, nil
}

type rawResp struct {
	status int
	body   []byte
}

// sanitizeTransportError maps raw net/http errors (including malformed redirect
// locations or protocol parse errors that may echo response bytes) onto fixed
// public errors so router response contents can never leak into status or audits.
func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w（请求已取消）", ErrUnreachable)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w（请求超时）", ErrUnreachable)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w（请求超时）", ErrUnreachable)
	}
	return fmt.Errorf("%w（网络或协议异常）", ErrUnreachable)
}

func (c *Client) do(ctx context.Context, method, reqPath string, body io.Reader, contentType string) (*rawResp, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.origin+reqPath, body)
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Origin", c.origin)
	req.Header.Set("Referer", c.origin+"/")
	req.Header.Set("Accept", "*/*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if len(c.cookies) > 0 {
		keys := make([]string, 0, len(c.cookies))
		for k := range c.cookies {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+c.cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("%w（读取响应中断）", ErrUnreachable)
	}
	for _, raw := range resp.Header.Values("Set-Cookie") {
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
			val := strings.TrimSpace(kv[1])
			switch strings.ToLower(name) {
			case "path", "expires", "domain", "max-age", "secure", "httponly", "samesite":
				continue
			}
			c.cookies[name] = val
		}
	}
	if v := strings.TrimSpace(resp.Header.Get("x_xsrf_token")); v != "" {
		c.token = v
	}
	if v := strings.TrimSpace(resp.Header.Get("x-xsrf-token")); v != "" {
		c.token = v
	}
	return &rawResp{status: resp.StatusCode, body: data}, nil
}

// Login authenticates against ZTE's salted SHA-256 login flow, handling
// e_exceed_max_user_preempt when an idle stock browser session lingers.
func (c *Client) Login(ctx context.Context, password string) error {
	c.logged = false
	if password == "" {
		return ErrLoginRejected
	}
	if _, err := c.do(ctx, http.MethodGet, "/", nil, ""); err != nil {
		return err
	}
	tokResp, err := c.do(ctx, http.MethodGet, "/?_type=loginsceneData&_tag=login_token_json", nil, "")
	if err != nil {
		return err
	}
	if tokResp.status != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrUnreachable, tokResp.status)
	}
	var info struct {
		SessionToken string `json:"_sessionToken"`
		LoginToken   string `json:"logintoken"`
	}
	trimmed := bytes.TrimSpace(tokResp.body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &info); err != nil {
			return fmt.Errorf("%w: invalid login token JSON", ErrLoginRejected)
		}
	}
	if info.SessionToken != "" {
		c.token = info.SessionToken
	}

	digest := sha256.Sum256([]byte(password + info.LoginToken))
	form := url.Values{}
	form.Set("Username", c.user)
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
		strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return err
	}
	if loginResp.status != http.StatusOK {
		return fmt.Errorf("%w (HTTP %d)", ErrLoginRejected, loginResp.status)
	}
	var reply map[string]any
	body := bytes.TrimSpace(loginResp.body)
	if len(body) == 0 || body[0] != '{' {
		return ErrLoginRejected
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return ErrLoginRejected
	}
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
	// Error fields always win even if the firmware also sets login_need_refresh=true.
	if strings.TrimSpace(errMsg) != "" || strings.TrimSpace(errType) != "" || hasNonZeroLoginErrCode(reply) {
		return ErrLoginRejected
	}
	if issued == "" && !needRefresh {
		return ErrLoginRejected
	}
	if needRefresh {
		// ZTE 4B8 rotates x_xsrf_token after login_need_refresh; mirror the
		// stock UI's post-login vue_userif_data GET so immediate POSTs never
		// hit cmret_1452 (stale _sessionTOKEN).
		_, _ = c.do(ctx, http.MethodGet, "/?_type=hiddenData&_tag=vue_userif_data", nil, "")
	}
	c.logged = true
	return nil
}

func hasNonZeroLoginErrCode(reply map[string]any) bool {
	for _, key := range []string{"loginErrCode", "errCode"} {
		raw, ok := reply[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if v != 0 {
				return true
			}
		case string:
			s := strings.TrimSpace(v)
			if s != "" && s != "0" {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func (c *Client) preemptLogin(ctx context.Context) error {
	uifResp, err := c.do(ctx, http.MethodGet, "/?_type=hiddenData&_tag=vue_userif_data", nil, "")
	if err != nil {
		return err
	}
	if uifResp.status != http.StatusOK {
		return ErrLoginRejected
	}
	xmlDoc, err := ParseVueXML(uifResp.body)
	if err != nil {
		return ErrLoginRejected
	}
	preemptID := ""
	for _, list := range xmlDoc.Objects {
		for _, inst := range list {
			if v := strings.TrimSpace(inst["preempt_sessid"]); v != "" {
				preemptID = v
				break
			}
		}
		if preemptID != "" {
			break
		}
	}
	if preemptID == "" {
		// Fallback for flat <ParaName>preempt_sessid</ParaName><ParaValue>...</ParaValue> without OBJ_ wrapper.
		preemptID = extractFlatXMLPair(uifResp.body, "preempt_sessid")
	}
	if preemptID == "" {
		return ErrLoginRejected
	}

	form := url.Values{}
	form.Set("preempt_sessid", preemptID)
	form.Set("action", "preempt")
	if c.token != "" {
		form.Set("_sessionTOKEN", c.token)
	}
	resp, err := c.do(ctx, http.MethodPost, "/?_type=loginData&_tag=login_preempt",
		strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return ErrLoginRejected
	}
	var reply map[string]any
	body := bytes.TrimSpace(resp.body)
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &reply) != nil {
		return ErrLoginRejected
	}
	issued, _ := reply["sess_token"].(string)
	if issued != "" {
		c.token = issued
	}
	if errMsg, _ := reply["loginErrMsg"].(string); strings.TrimSpace(errMsg) != "" {
		return ErrLoginRejected
	}
	if errType, _ := reply["loginErrType"].(string); strings.TrimSpace(errType) != "" {
		return ErrLoginRejected
	}
	needRefresh, _ := reply["login_need_refresh"].(bool)
	if !needRefresh && issued == "" {
		return ErrLoginRejected
	}
	return nil
}

// extractFlatXMLPair handles minimal ZTE XML replies that omit an outer OBJ_* element.
func extractFlatXMLPair(raw []byte, key string) string {
	needle := "<ParaName>" + key + "</ParaName>"
	s := string(raw)
	idx := strings.Index(s, needle)
	if idx < 0 {
		return ""
	}
	rest := s[idx+len(needle):]
	vStart := strings.Index(rest, "<ParaValue>")
	if vStart < 0 {
		return ""
	}
	rest = rest[vStart+len("<ParaValue>"):]
	vEnd := strings.Index(rest, "</ParaValue>")
	if vEnd < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:vEnd])
}

// Logout terminates the stock :80 session immediately so we never occupy the user's slot.
func (c *Client) Logout(ctx context.Context) error {
	if !c.logged {
		return nil
	}
	defer func() {
		c.logged = false
		c.token = ""
		clear(c.cookies)
		if t, ok := c.http.Transport.(interface{ CloseIdleConnections() }); ok {
			t.CloseIdleConnections()
		}
	}()

	encodeLogoutForm := func() string {
		form := url.Values{}
		form.Set("IF_LogOff", "1")
		if c.token != "" {
			form.Set("_sessionTOKEN", c.token)
		}
		return form.Encode()
	}
	resp, err := c.do(ctx, http.MethodPost, "/?_type=vueData&_tag=vue_logout_data",
		strings.NewReader(encodeLogoutForm()), "application/x-www-form-urlencoded")
	if err == nil && isLogoutAck(resp) {
		return nil
	}
	// Re-encode after the first attempt so any rotated x_xsrf_token is sent to logout_entry.
	resp2, err2 := c.do(ctx, http.MethodPost, "/?_type=loginData&_tag=logout_entry",
		strings.NewReader(encodeLogoutForm()), "application/x-www-form-urlencoded")
	if err2 == nil && isLogoutAck(resp2) {
		return nil
	}
	return errors.New("原厂后台登出未确认，会话将在原厂超时后自动释放")
}

func isLogoutAck(resp *rawResp) bool {
	if resp == nil || resp.status != http.StatusOK {
		return false
	}
	body := bytes.TrimSpace(resp.body)
	if len(body) == 0 {
		return false
	}
	if body[0] == '{' {
		var reply map[string]any
		if json.Unmarshal(body, &reply) != nil {
			return false
		}
		if nr, ok := reply["need_refresh"].(bool); ok {
			return nr
		}
		if errMsg, _ := reply["loginErrMsg"].(string); strings.TrimSpace(errMsg) != "" {
			return false
		}
		return false
	}
	if body[0] == '<' {
		doc, err := ParseVueXML(body)
		return err == nil && doc.CheckWriteAck() == nil
	}
	return false
}

// GetVueXML fetches a whitelisted vueData/hiddenData XML tag.
func (c *Client) GetVueXML(ctx context.Context, kind, tag string) (VueXML, error) {
	if !c.logged {
		return VueXML{}, ErrNotAuthenticated
	}
	if kind == "" {
		kind = "vueData"
	}
	q := "/?_type=" + url.QueryEscape(kind) + "&_tag=" + url.QueryEscape(tag) + "&_=" + strconv.FormatInt(time.Now().UnixMilli(), 10)
	resp, err := c.do(ctx, http.MethodGet, q, nil, "text/xml; charset=utf-8")
	if err != nil {
		return VueXML{}, err
	}
	if resp.status != http.StatusOK {
		return VueXML{}, fmt.Errorf("原厂接口 %s 返回 HTTP %d", tag, resp.status)
	}
	doc, err := ParseVueXML(resp.body)
	if err != nil {
		return VueXML{}, fmt.Errorf("原厂接口 %s 响应解析失败: %w", tag, err)
	}
	if err := doc.CheckError(); err != nil {
		return doc, err
	}
	return doc, nil
}

// GetVueJSON fetches a whitelisted vuejsonData tag into dst.
func (c *Client) GetVueJSON(ctx context.Context, tag string, params url.Values, dst any) error {
	if !c.logged {
		return ErrNotAuthenticated
	}
	q := url.Values{}
	for k, vals := range params {
		for _, v := range vals {
			q.Add(k, v)
		}
	}
	q.Set("_type", "vuejsonData")
	q.Set("_tag", tag)
	resp, err := c.do(ctx, http.MethodGet, "/?"+q.Encode(), nil, "")
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("原厂接口 %s 返回 HTTP %d", tag, resp.status)
	}
	trimmed := bytes.TrimSpace(resp.body)
	if len(trimmed) == 0 {
		return fmt.Errorf("原厂接口 %s 返回空响应", tag)
	}
	if trimmed[0] == '<' {
		if doc, perr := ParseVueXML(trimmed); perr == nil {
			if cerr := doc.CheckError(); cerr != nil {
				return cerr
			}
		}
		return fmt.Errorf("原厂接口 %s 未返回 JSON", tag)
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("原厂接口 %s JSON 响应格式异常", tag)
	}
	return nil
}

// PostVueXML submits a form POST to a whitelisted vueData tag, injecting the
// current CSRF _sessionTOKEN and checking the XML response error block.
func (c *Client) PostVueXML(ctx context.Context, tag string, fields url.Values) (VueXML, error) {
	if !c.logged {
		return VueXML{}, ErrNotAuthenticated
	}
	form := url.Values{}
	for k, vals := range fields {
		for _, v := range vals {
			form.Add(k, v)
		}
	}
	if c.token != "" {
		form.Set("_sessionTOKEN", c.token)
	}
	q := "/?_type=vueData&_tag=" + url.QueryEscape(tag)
	resp, err := c.do(ctx, http.MethodPost, q, strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return VueXML{}, err
	}
	if resp.status != http.StatusOK {
		return VueXML{}, fmt.Errorf("原厂接口 %s 写入返回 HTTP %d", tag, resp.status)
	}
	doc, err := ParseVueXML(resp.body)
	if err != nil {
		return VueXML{}, fmt.Errorf("原厂接口 %s 写入响应解析失败: %w", tag, err)
	}
	if err := doc.CheckWriteAck(); err != nil {
		return doc, err
	}
	return doc, nil
}

// VerifyIdentity confirms the login session is genuinely authenticated against
// protected stock :80 endpoints and gathers non-sensitive model/firmware info.
func (c *Client) VerifyIdentity(ctx context.Context) (DeviceIdentity, error) {
	if !c.logged {
		return DeviceIdentity{}, ErrNotAuthenticated
	}
	var id DeviceIdentity
	authenticated := false
	for _, spec := range []struct{ kind, tag string }{
		{"vueData", "vue_nowversion_lua"},
		{"hiddenData", "vue_dev_info_data"},
		{"hiddenData", "vueinfo_data"},
	} {
		doc, err := c.GetVueXML(ctx, spec.kind, spec.tag)
		if err != nil {
			if errors.Is(err, ErrSessionExpired) {
				return DeviceIdentity{}, ErrLoginRejected
			}
			continue
		}
		authenticated = true
		for _, list := range doc.Objects {
			for _, inst := range list {
				if id.Model == "" {
					for _, k := range []string{"ModelName", "DevModel", "ProductName", "Model", "BoardType"} {
						if v := strings.TrimSpace(inst[k]); v != "" {
							id.Model = v
							break
						}
					}
				}
				if id.Firmware == "" {
					for _, k := range []string{"SoftwareVer", "SoftVersion", "SoftVer", "Version", "SWVersion"} {
						if v := strings.TrimSpace(inst[k]); v != "" {
							id.Firmware = v
							break
						}
					}
				}
			}
		}
		if id.Model != "" && id.Firmware != "" {
			break
		}
	}
	if !authenticated {
		if _, err := c.GetVueXML(ctx, "vueData", "natmode_data"); err == nil {
			authenticated = true
		}
	}
	if !authenticated {
		return DeviceIdentity{}, ErrLoginRejected
	}
	return id, nil
}

// DeviceIdentity performs a best-effort non-sensitive model/firmware lookup.
func (c *Client) DeviceIdentity(ctx context.Context) DeviceIdentity {
	id, _ := c.VerifyIdentity(ctx)
	return id
}
