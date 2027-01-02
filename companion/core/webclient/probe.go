package webclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultProbeTimeout  = 700 * time.Millisecond
	maxProbeBodyBytes    = 4096
	maxLandingProbeBytes = 64 * 1024
)

// ProbeZTERouter checks whether host serves the unauthenticated stock ZTE web
// admin login-token endpoint (`GET /?_type=loginsceneData&_tag=login_token_json`).
// It never follows HTTP redirects, bypasses any system proxy, and reads at most
// 4 KiB so non-ZTE gateways (such as upstream soft routers, optical modems, or
// other vendors' routers) are rejected quickly without side effects.
func ProbeZTERouter(ctx context.Context, host string, timeout time.Duration) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return probeZTERouterWithClient(ctx, hc, h)
}

func probeZTERouterWithClient(ctx context.Context, hc *http.Client, host string) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if hc == nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	port := DefaultPort
	if strings.HasPrefix(host, "[") {
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 {
				port = n
			}
		} else {
			host = strings.Trim(host, "[]")
		}
	} else if strings.Contains(host, ":") {
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 {
				port = n
			}
		}
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	if port == DefaultPort && !strings.Contains(host, ":") {
		hostPort = host
	}
	target := "http://" + hostPort + "/?_type=loginsceneData&_tag=login_token_json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json, */*")
	req.Header.Set("Connection", "close")

	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
		if err != nil {
			return false
		}
		return isZTELoginTokenReply(body)
	}
	if resp.StatusCode != http.StatusNotFound {
		return false
	}
	// Fallback 1: Legacy ThinkLua firmware (g_isThinklua="1" without
	// login_token_json) serves a plain numeric challenge token at
	// /?_type=loginData&_tag=login_token. Check HTTP 200 before consuming the
	// body so slow 404 replies cannot eat into the Venus probe deadline, and
	// corroborate with g_isThinklua="1" on GET / so unrelated numeric endpoints
	// can never false-positive as a ZTE router.
	tTarget := "http://" + hostPort + "/?_type=loginData&_tag=login_token"
	tReq, err := http.NewRequestWithContext(ctx, http.MethodGet, tTarget, nil)
	if err == nil {
		tReq.Header.Set("User-Agent", UserAgent)
		tReq.Header.Set("Accept", "text/plain, application/xml, text/xml, */*")
		tReq.Header.Set("Connection", "close")
		if tResp, err := hc.Do(tReq); err == nil {
			statusOK := tResp.StatusCode == http.StatusOK
			var tBody []byte
			var readErr error
			if statusOK {
				tBody, readErr = io.ReadAll(io.LimitReader(tResp.Body, maxProbeBodyBytes))
			}
			tResp.Body.Close()
			if statusOK && readErr == nil && extractLegacyThinkLuaLoginToken(tBody) != "" &&
				probeLegacyThinkLuaLanding(ctx, hc, hostPort) {
				return true
			}
		}
	}
	// Fallback 2: ZTE Venus Lua firmware (e.g. ZXHN E2633).
	vTarget := "http://" + hostPort + "/function_module/login_module/login_page/logintoken_lua.lua"
	vReq, err := http.NewRequestWithContext(ctx, http.MethodGet, vTarget, nil)
	if err != nil {
		return false
	}
	vReq.Header.Set("User-Agent", UserAgent)
	vReq.Header.Set("Accept", "application/xml, text/xml, */*")
	vReq.Header.Set("Connection", "close")
	vResp, err := hc.Do(vReq)
	if err != nil {
		return false
	}
	defer vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		return false
	}
	vBody, err := io.ReadAll(io.LimitReader(vResp.Body, maxProbeBodyBytes))
	if err != nil {
		return false
	}
	return isVenusLoginTokenReply(vBody)
}

func probeLegacyThinkLuaLanding(ctx context.Context, hc *http.Client, hostPort string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostPort+"/", nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "text/html, */*")
	req.Header.Set("Connection", "close")
	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLandingProbeBytes))
	if err != nil {
		return false
	}
	return thinkluaTrueRE.Match(body)
}

func isZTELoginTokenReply(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return false
	}
	var info struct {
		LoginToken string `json:"logintoken"`
	}
	if err := json.Unmarshal(trimmed, &info); err != nil {
		return false
	}
	return strings.TrimSpace(info.LoginToken) != ""
}

// extractLegacyThinkLuaLoginToken extracts the 6..16-digit challenge token
// returned by older ZTE ThinkLua firmware at /?_type=loginData&_tag=login_token
// (either plain digits or wrapped cleanly in <ajax_response_xml_root>).
func extractLegacyThinkLuaLoginToken(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	lower := bytes.ToLower(trimmed)
	if bytes.Contains(lower, []byte("<html")) || bytes.Contains(lower, []byte("<!doctype")) {
		return ""
	}
	rest := trimmed
	if bytes.HasPrefix(rest, []byte("<?xml")) {
		end := bytes.Index(rest, []byte("?>"))
		if end < 0 {
			return ""
		}
		rest = bytes.TrimSpace(rest[end+2:])
	}
	tok := string(rest)
	if m := venusAjaxRootRE.FindSubmatch(rest); m != nil {
		if !bytes.Equal(bytes.TrimSpace(m[0]), rest) {
			return ""
		}
		tok = strings.TrimSpace(string(m[1]))
	}
	if len(tok) < 6 || len(tok) > 16 {
		return ""
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return ""
		}
	}
	return tok
}
