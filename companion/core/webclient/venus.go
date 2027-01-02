package webclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	venusSessionTokenRE   = regexp.MustCompile(`g_sessionTmpToken\s*=\s*"([^"]+)"`)
	venusDefaultUserRE    = regexp.MustCompile(`g_defaultuser\s*=\s*"([^"]+)"`)
	venusIsThinkluaRE     = regexp.MustCompile(`g_isThinklua\s*=\s*"0"`)
	thinkluaTrueRE        = regexp.MustCompile(`g_isThinklua\s*=\s*"1"`)
	venusHexEscapeRE      = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	venusAjaxRootRE       = regexp.MustCompile(`(?s)<ajax_response_xml_root>\s*([^<\s]+)\s*</ajax_response_xml_root>`)
	venusParaTokenRE      = regexp.MustCompile(`(?s)<ParaName>\s*sessionTmpToken\s*</ParaName>\s*<ParaValue>\s*([^<\s]+)\s*</ParaValue>`)
	venusParaPairRE       = regexp.MustCompile(`(?s)<ParaName>\s*([^<\s]+)\s*</ParaName>\s*<ParaValue>\s*([^<]*)\s*</ParaValue>`)
	venusLoginErrMsgRE    = regexp.MustCompile(`(?:login_err_msg|loginErrMsg|g_loginErrMsg|prompt_msg)\s*=\s*"([^"]+)"`)
	venusLockTimeRE       = regexp.MustCompile(`(?:DiaplayLockTime|DisplayLockTime|lockingTime|lockTime)\s*=\s*"?(\d+)"?`)
	venusSessionTimeoutRE = regexp.MustCompile(`(?s)<IF_ERRORSTR>\s*SessionTimeout\s*</IF_ERRORSTR>`)
)

// isVenusSessionTimeout matches only genuine Venus XML/HTML error envelopes
// (<IF_ERRORSTR>SessionTimeout</IF_ERRORSTR>), avoiding false positives on
// stock HTML template pages (venus_evhome.lp -> login_t.lp ->
// commpage_status_comm.lp) that embed JS code comparing
// `ErrorString == "SessionTimeout"` in every normal HTTP 200 page.
func isVenusSessionTimeout(body []byte) bool {
	return venusSessionTimeoutRE.Match(body)
}

func isVenusLandingPage(body []byte) bool {
	if thinkluaTrueRE.Match(body) {
		return false
	}
	return venusIsThinkluaRE.Match(body) ||
		bytes.Contains(body, []byte("logintoken_lua.lua")) ||
		venusSessionTokenRE.Match(body)
}

func isVenusLoginTokenReply(body []byte) bool {
	if isVenusSessionTimeout(body) {
		return false
	}
	m := venusAjaxRootRE.FindSubmatch(body)
	if m == nil {
		return false
	}
	tok := strings.TrimSpace(string(m[1]))
	if len(tok) < 4 || len(tok) > 128 || strings.EqualFold(tok, "SessionTimeout") {
		return false
	}
	for i := 0; i < len(tok); i++ {
		ch := tok[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func decodeJSHexEscapes(raw string) string {
	return venusHexEscapeRE.ReplaceAllStringFunc(raw, func(seq string) string {
		v, err := strconv.ParseUint(seq[2:], 16, 8)
		if err != nil {
			return seq
		}
		return string([]byte{byte(v)})
	})
}

func extractVenusSessionTokenFromXML(body []byte) string {
	if m := venusParaTokenRE.FindSubmatch(body); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

// loginVenus authenticates against ZTE Venus Lua stock firmware (for example
// ZXHN E2633 V1.0.9, where g_isThinklua == "0" and the ThinkLua
// login_token_json endpoint returns HTTP 404).
//
// Flow (verified against live ZXHN E2633 V1.0.9):
//  1. Parse g_sessionTmpToken (hex-escaped) and g_defaultuser ("user") from GET /.
//  2. GET /function_module/login_module/login_page/logintoken_lua.lua -> XML token.
//  3. POST / with Username, Password=sha256(pw+logintoken), action=login, _sessionTOKEN.
//  4. Verify authentication by reading /common_page/vue_dev_info_lua.lua (IF_ERRORID=0).
func (c *Client) loginVenus(ctx context.Context, landingBody []byte, password string) error {
	tokMatch := venusSessionTokenRE.FindSubmatch(landingBody)
	if tokMatch == nil {
		return fmt.Errorf("%w: 未在原厂登录页读取到 Venus 会话令牌", ErrLoginRejected)
	}
	sessToken := strings.TrimSpace(decodeJSHexEscapes(string(tokMatch[1])))
	if sessToken == "" {
		return fmt.Errorf("%w: 原厂登录页 Venus 会话令牌为空", ErrLoginRejected)
	}

	user := "user"
	if um := venusDefaultUserRE.FindSubmatch(landingBody); um != nil {
		if u := strings.TrimSpace(decodeJSHexEscapes(string(um[1]))); u != "" {
			user = u
		}
	}

	ltResp, err := c.do(ctx, http.MethodGet, "/function_module/login_module/login_page/logintoken_lua.lua", nil, "", nil)
	if err != nil {
		return fmt.Errorf("webclient: venus login token request failed: %w", err)
	}
	if ltResp.status != http.StatusOK {
		return fmt.Errorf("webclient: venus login token returned HTTP %d", ltResp.status)
	}
	if !isVenusLoginTokenReply(ltResp.body) {
		return fmt.Errorf("%w: 原厂登录挑战令牌无效", ErrLoginRejected)
	}
	ltMatch := venusAjaxRootRE.FindSubmatch(ltResp.body)
	loginToken := strings.TrimSpace(string(ltMatch[1]))

	digest := sha256.Sum256([]byte(password + loginToken))
	form := url.Values{}
	form.Set("Username", user)
	form.Set("Password", hex.EncodeToString(digest[:]))
	form.Set("action", "login")
	form.Set("Frm_Logintoken", "")
	form.Set("captchaCode", "")
	form.Set("_sessionTOKEN", sessToken)

	// Venus POST / returns 302 Found with Set-Cookie: SID=<authenticated-sid>
	// and Location: / on success. Do not follow the redirect automatically
	// (otherwise Go's http.Client would replay the old unauthenticated Cookie
	// header onto GET / and discard the 302 Set-Cookie).
	loginResp, err := c.doNoRedirect(ctx, http.MethodPost, "/", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", nil)
	if err != nil {
		return fmt.Errorf("webclient: venus login request failed: %w", err)
	}
	if loginResp.status != http.StatusOK && loginResp.status != http.StatusFound && loginResp.status != http.StatusSeeOther {
		return fmt.Errorf("%w: HTTP %d", ErrLoginRejected, loginResp.status)
	}
	if bytes.Contains(loginResp.body, []byte("页面过期")) {
		return fmt.Errorf("%w: 原厂登录页令牌已过期，请重试", ErrLoginRejected)
	}
	if bytes.Contains(loginResp.body, []byte("系统忙")) {
		return fmt.Errorf("%w: 路由器原厂后台提示系统忙，请稍后重试", ErrLoginRejected)
	}
	if lm := venusLockTimeRE.FindSubmatch(loginResp.body); lm != nil {
		if sec, err := strconv.Atoi(string(lm[1])); err == nil && sec > 0 {
			return fmt.Errorf("%w: 登录尝试过多已锁定 %d 秒", ErrLoginRejected, sec)
		}
	}
	if em := venusLoginErrMsgRE.FindSubmatch(loginResp.body); em != nil {
		if msg := strings.TrimSpace(decodeJSHexEscapes(string(em[1]))); msg != "" {
			return fmt.Errorf("%w: %s", ErrLoginRejected, msg)
		}
	}
	if bytes.Contains(loginResp.body, []byte("preempt_sessid")) ||
		bytes.Contains(loginResp.body, []byte("当前已有用户登录设备")) ||
		bytes.Contains(loginResp.body, []byte("其他用户正在设置设备")) {
		return fmt.Errorf("%w: 已有其他管理会话在线，请先退出浏览器中的路由器后台后重试", ErrLoginRejected)
	}

	// Authoritatively verify that the session is authenticated by requesting
	// vue_dev_info_lua.lua (unauthenticated sessions get HTTP 404 SessionTimeout).
	verifyResp, err := c.do(ctx, http.MethodGet, "/common_page/vue_dev_info_lua.lua", nil, "", nil)
	if err != nil {
		return fmt.Errorf("webclient: venus session verification failed: %w", err)
	}
	if verifyResp.status != http.StatusOK || isVenusSessionTimeout(verifyResp.body) {
		if bytes.Contains(loginResp.body, []byte("loginAlready")) || bytes.Contains(loginResp.body, []byte("ExceedMaxUser")) {
			return fmt.Errorf("%w: 已有其他管理会话在线，请先退出浏览器中的路由器后台后重试", ErrLoginRejected)
		}
		return fmt.Errorf("%w: 管理员密码错误或登录未通过", ErrLoginRejected)
	}
	if code, ok := parseErrorID(verifyResp.body); ok && code != 0 {
		return fmt.Errorf("%w: 原厂接口返回错误码 %d", ErrLoginRejected, code)
	}

	c.venus = true
	c.user = user
	c.token = sessToken
	if nextTok := extractVenusSessionTokenFromXML(verifyResp.body); nextTok != "" {
		c.token = nextTok
	}
	c.logged = true
	return nil
}

func (c *Client) deviceInfoVenus(ctx context.Context) (DeviceInfo, error) {
	resp, err := c.do(ctx, http.MethodGet, "/common_page/vue_dev_info_lua.lua", nil, "", nil)
	if err != nil {
		return DeviceInfo{}, fmt.Errorf("webclient: venus device info failed: %w", err)
	}
	if resp.status != http.StatusOK || isVenusSessionTimeout(resp.body) {
		return DeviceInfo{}, fmt.Errorf("webclient: venus device info returned HTTP %d", resp.status)
	}
	if nextTok := extractVenusSessionTokenFromXML(resp.body); nextTok != "" {
		c.token = nextTok
	}
	pairs, err := projectPairs(resp.body, identityField)
	if err != nil {
		return DeviceInfo{}, fmt.Errorf("webclient: malformed venus device info: %w", err)
	}
	info := DeviceInfo{Fields: map[string]string{}}
	for k, v := range pairs {
		if v != "" {
			info.Fields[k] = v
		}
	}
	info.Model = firstField(info.Fields, "ModelName", "ProductClass", "DevModel", "ProductName", "Model", "DevType", "BoardType")
	info.Firmware = exactField(info.Fields, "SoftwareVer", "SoftwareVersion", "SoftVersion", "SoftVer", "SWVersion", "SWVer", "Version", "CfgVersion")
	info.Hardware = firstField(info.Fields, "HardwareVer", "HardwareVersion", "HardVersion", "HWVersion", "HwVersion")
	info.Serial = firstField(info.Fields, "SerialNumber", "SN", "SerialNo")
	return info, nil
}

// prepareVenusUpDownLoad fetches a fresh sessionTmpToken from vue_manage_lua.lua
// and authorizes a one-shot config download/upload via UpDownLoad_Prevent_Ctl.lua
// with the required Check: sha256(body) integrity header.
func (c *Client) prepareVenusUpDownLoad(ctx context.Context) (string, error) {
	manageResp, err := c.do(ctx, http.MethodGet, "/common_page/vue_manage_lua.lua", nil, "", nil)
	if err != nil {
		return "", fmt.Errorf("webclient: venus manage token request failed: %w", err)
	}
	if manageResp.status != http.StatusOK || isVenusSessionTimeout(manageResp.body) {
		return "", fmt.Errorf("webclient: venus manage token returned HTTP %d", manageResp.status)
	}
	tok := extractVenusSessionTokenFromXML(manageResp.body)
	if tok == "" {
		tok = c.token
	}
	if tok == "" {
		return "", fmt.Errorf("webclient: venus manage page returned no sessionTmpToken")
	}

	prevBody := "_sessionTOKEN=" + url.QueryEscape(tok) + "&sessToken=" + url.QueryEscape(tok)
	sum := sha256.Sum256([]byte(prevBody))
	prevResp, err := c.do(
		ctx,
		http.MethodPost,
		"/common_page/UpDownLoad_Prevent_Ctl.lua",
		strings.NewReader(prevBody),
		"application/x-www-form-urlencoded",
		map[string]string{"Check": hex.EncodeToString(sum[:])},
	)
	if err != nil {
		return "", fmt.Errorf("webclient: venus UpDownLoad_Prevent_Ctl failed: %w", err)
	}
	if prevResp.status != http.StatusOK || isVenusSessionTimeout(prevResp.body) {
		return "", fmt.Errorf("webclient: venus UpDownLoad_Prevent_Ctl returned HTTP %d", prevResp.status)
	}
	if code, ok := parseErrorID(prevResp.body); !ok || code != 0 {
		return "", fmt.Errorf("webclient: venus UpDownLoad_Prevent_Ctl rejected (IF_ERRORID=%d, ok=%v)", code, ok)
	}
	if nextTok := extractVenusSessionTokenFromXML(prevResp.body); nextTok != "" {
		tok = nextTok
	}
	c.token = tok
	return tok, nil
}

func (c *Client) downloadConfigVenus(ctx context.Context) ([]byte, error) {
	tok, err := c.prepareVenusUpDownLoad(ctx)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if _, err := writer.CreateFormField("config"); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	path := "/getpage.lua?pid=101&&" + url.QueryEscape(tok) + "&nextpage=Basic_DeviceManag_t.lp"
	resp, err := c.do(ctx, http.MethodPost, path, bytes.NewReader(body.Bytes()), writer.FormDataContentType(), nil)
	if err != nil {
		return nil, fmt.Errorf("webclient: venus config download failed: %w", err)
	}
	if resp.status != http.StatusOK {
		return nil, fmt.Errorf("webclient: venus config download returned HTTP %d", resp.status)
	}
	if len(resp.body) < 8 || !bytes.Equal(resp.body[0:4], []byte{0x01, 0x02, 0x03, 0x04}) {
		trimmed := bytes.TrimSpace(resp.body)
		lower := strings.ToLower(string(trimmed[:min(len(trimmed), 64)]))
		if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") ||
			strings.HasPrefix(lower, "<head") || strings.HasPrefix(lower, "<body") || strings.HasPrefix(lower, "<script") {
			return nil, fmt.Errorf("%w: 路由器返回了 HTML 网页而非配置备份（请关闭浏览器中的路由器后台页面并重试）", ErrUnexpectedPayload)
		}
		head := resp.body
		if len(head) > 16 {
			head = head[:16]
		}
		return nil, fmt.Errorf("%w: head=%x", ErrUnexpectedPayload, head)
	}
	return resp.body, nil
}

func (c *Client) uploadConfigVenus(ctx context.Context, blob []byte) error {
	tok, err := c.prepareVenusUpDownLoad(ctx)
	if err != nil {
		return fmt.Errorf("webclient: venus restore preparation failed: %w", err)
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
	// Stock Vue frontend (app.d5c33cf.js) and pro_rightctl.lua grant the default
	// "user" role access to Basic_DeviceManag_t.lp (whereas ManagDiag_UsrCfgMgr_t.lp
	// is admin-only and triggers erroutput.lua SessionTimeout), while httpd
	// tupdownRightctl grants ConfigUpload mask=0x3 (both admin and user).
	path := "/getpage.lua?pid=100&&" + url.QueryEscape(tok) + "&nextpage=Basic_DeviceManag_t.lp"
	resp, err := c.do(ctx, http.MethodPost, path, bytes.NewReader(body.Bytes()), writer.FormDataContentType(), nil)
	if err != nil {
		return fmt.Errorf("webclient: venus config upload failed: %w", err)
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrRestoreRejected, resp.status)
	}
	if isVenusSessionTimeout(resp.body) {
		tag := "xml"
		switch {
		case bytes.Contains(resp.body, []byte("<title>404 Not Found</title>")):
			tag = "404_erroutput"
		case bytes.Contains(resp.body, []byte(`top.location.href = "/"`)):
			tag = "go2_login"
		}
		return fmt.Errorf("%w: Venus 会话超时 (%s, len=%d)", ErrRestoreRejected, tag, len(resp.body))
	}
	if code, ok := parseErrorID(resp.body); ok && code != 0 {
		return fmt.Errorf("%w: IF_ERRORID=%d", ErrRestoreRejected, code)
	}

	// Verify upload acceptance via Venus Upgrade_Query_lua.lua.
	// Stock Venus Upgrade_Query_lua.lua ALWAYS emits IF_ERRORID=0 even on
	// failure (414 busy, 412/404 upload failure, Percent=508 integrity error);
	// the authoritative state lives in OBJ_FAKE_UPGR_ID fields:
	//   needRefresh ("true"|"false"), willReboot ("true"|"false"),
	//   refreshInterval (ms), upgrDesc (localized status message).
	// Note that httpd my_upload_file schedules do_firmware_upgrade on a 2000ms
	// timer (script_delay_do), so an immediate poll before that timer fires can
	// briefly observe empty upgrDesc + needRefresh=false; allow a short grace
	// window (first 3 polls) when upgrDesc is empty while immediately rejecting
	// any non-empty error description.
	deadline := time.Now().Add(30 * time.Second)
	sawProcessing := false
	queryErrs := 0
	for poll := 0; poll < 15; poll++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		qResp, qErr := c.do(ctx, http.MethodGet, "/common_page/Upgrade_Query_lua.lua", nil, "", nil)
		if qErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			queryErrs++
			// Only infer reboot from dropped HTTP after Venus has already
			// confirmed it is actively applying the uploaded config.
			if sawProcessing && queryErrs >= 2 {
				return nil
			}
			if queryErrs >= 3 || time.Now().After(deadline) {
				return fmt.Errorf("webclient: 无法确认原厂配置恢复状态（查询失败）: %w", qErr)
			}
			timer := time.NewTimer(venusQueryErrWait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		queryErrs = 0
		if qResp.status != http.StatusOK {
			return fmt.Errorf("%w: Upgrade_Query returned HTTP %d", ErrRestoreRejected, qResp.status)
		}
		if isVenusSessionTimeout(qResp.body) {
			return fmt.Errorf("%w: Upgrade_Query 会话超时", ErrRestoreRejected)
		}
		if code, ok := parseErrorID(qResp.body); ok && code != 0 {
			return fmt.Errorf("%w: IF_ERRORID=%d", ErrRestoreRejected, code)
		}
		fields := parseVenusParaPairs(qResp.body)
		needRefresh := strings.EqualFold(fields["needRefresh"], "true")
		willReboot := strings.EqualFold(fields["willReboot"], "true")
		upgrDesc := strings.TrimSpace(fields["upgrDesc"])
		if willReboot || strings.Contains(upgrDesc, "正在重启") || strings.Contains(upgrDesc, "上传成功") {
			return nil
		}
		if needRefresh {
			sawProcessing = true
		}
		if !needRefresh {
			if upgrDesc != "" {
				return fmt.Errorf("%w: %s", ErrRestoreRejected, upgrDesc)
			}
			if poll >= 3 {
				return fmt.Errorf("%w: Upgrade_Query 未确认配置恢复将触发重启: %s", ErrRestoreRejected, snippet(qResp.body))
			}
		}
		if time.Now().After(deadline) {
			break
		}
		waitDur := 2 * time.Second
		if ms, err := strconv.Atoi(fields["refreshInterval"]); err == nil && ms > 0 {
			waitDur = time.Duration(ms) * time.Millisecond
			if waitDur > 3*time.Second {
				waitDur = 3 * time.Second
			}
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("%w: 等待原厂配置校验超时", ErrRestoreRejected)
}

var venusQueryErrWait = 800 * time.Millisecond

func parseVenusParaPairs(body []byte) map[string]string {
	out := map[string]string{}
	for _, m := range venusParaPairRE.FindAllSubmatch(body, -1) {
		k := strings.TrimSpace(string(m[1]))
		if k != "" {
			out[k] = strings.TrimSpace(string(m[2]))
		}
	}
	return out
}
