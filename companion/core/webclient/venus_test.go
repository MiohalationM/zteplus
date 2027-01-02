package webclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newFakeVenusRouter(t *testing.T, wantPass string, cfgBlob []byte, uploadMode string) *httptest.Server {
	t.Helper()
	const (
		landingTok = "1234567890"
		loginSalt  = "87654321"
		manageTok  = "222233334444"
		uploadTok  = "555566667777"
		anonSID    = "venus-sid-anon"
		authedSID  = "venus-sid-authed"
	)
	preventOK := false
	queryPoll := 0
	isAuthed := func(r *http.Request) bool {
		ck, err := r.Cookie("SID")
		return err == nil && ck.Value == authedSID
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.URL.RawQuery == "" && r.Method == http.MethodGet:
			if !isAuthed(r) {
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: anonSID})
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><script>var g_isThinklua = "0"; var g_defaultuser = "user"; var g_sessionTmpToken = "\x31\x32\x33\x34\x35\x36\x37\x38\x39\x30";</script></html>`))
		case r.URL.Path == "/" && strings.Contains(r.URL.RawQuery, "login_token_json"):
			http.NotFound(w, r)
		case r.URL.Path == "/function_module/login_module/login_page/logintoken_lua.lua":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<ajax_response_xml_root>` + loginSalt + `</ajax_response_xml_root>`))
		case r.URL.Path == "/" && r.Method == http.MethodPost:
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			if vals.Get("_sessionTOKEN") != landingTok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html>页面过期，请刷新后重试</html>`))
				return
			}
			sum := sha256.Sum256([]byte(wantPass + loginSalt))
			if vals.Get("Username") == "user" && vals.Get("Password") == hex.EncodeToString(sum[:]) {
				// Mirror real ZXHN E2633 V1.0.9 Venus login: 302 redirect carrying the authenticated SID cookie.
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: authedSID})
				w.Header().Set("Location", "/")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><script>var login_err_msg = "用户名或密码输入错误。";</script></html>`))
		case r.URL.Path == "/common_page/vue_dev_info_lua.lua":
			if !isAuthed(r) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORSTR>SessionTimeout</IF_ERRORSTR></ajax_response_xml_root>`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_DEVINFO_ID><Instance>` +
				`<ParaName>ModelName</ParaName><ParaValue>ZXHN&#32;E2633</ParaValue>` +
				`<ParaName>SoftwareVer</ParaName><ParaValue>V1.0.9</ParaValue>` +
				`<ParaName>HardwareVer</ParaName><ParaValue>V1.0.0</ParaValue>` +
				`</Instance></OBJ_DEVINFO_ID></ajax_response_xml_root>`))
		case r.URL.Path == "/common_page/vue_manage_lua.lua":
			if !isAuthed(r) {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName><ParaValue>` + manageTok + `</ParaValue></Instance></LUA_SESSION_TOKEN></ajax_response_xml_root>`))
		case r.URL.Path == "/common_page/UpDownLoad_Prevent_Ctl.lua":
			if !isAuthed(r) {
				http.NotFound(w, r)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(raw)
			if r.Header.Get("Check") != hex.EncodeToString(sum[:]) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			vals, _ := url.ParseQuery(string(raw))
			if vals.Get("_sessionTOKEN") != manageTok || vals.Get("sessToken") != manageTok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>-1452</IF_ERRORID></ajax_response_xml_root>`))
				return
			}
			preventOK = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName><ParaValue>` + uploadTok + `</ParaValue></Instance></LUA_SESSION_TOKEN></ajax_response_xml_root>`))
		case r.URL.Path == "/getpage.lua" && strings.HasPrefix(r.URL.RawQuery, "pid=101&&"+uploadTok):
			if !isAuthed(r) || !preventOK {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			preventOK = false
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cfgBlob)
		case r.URL.Path == "/getpage.lua" && r.URL.RawQuery == "pid=100&&"+uploadTok+"&nextpage=Basic_DeviceManag_t.lp":
			if !isAuthed(r) || !preventOK {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			preventOK = false
			mr, err := r.MultipartReader()
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			p, err := mr.NextPart()
			if err != nil || p.FormName() != "ConfigUpload" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uploaded, _ := io.ReadAll(p)
			if !bytes.Equal(uploaded, cfgBlob) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			if uploadMode == "timeout_xml" {
				_, _ = w.Write([]byte(`<html><head><title>404 Not Found</title></head><body><div style="display:none"><ajax_response_xml_root><IF_ERRORSTR>SessionTimeout</IF_ERRORSTR></ajax_response_xml_root></div></body></html>`))
				return
			}
			// Mirror real E2633 dist/venus_evhome.lp -> login_t.lp -> commpage_status_comm.lp:
			// normal HTTP 200 template HTML unconditionally embeds JS referencing "SessionTimeout".
			_, _ = w.Write([]byte(`<html><head><script>else if ( ErrorString == "SessionTimeout" ) { window.location.href = "/"; }</script></head><body>ok</body></html>`))
		case r.URL.Path == "/common_page/Upgrade_Query_lua.lua":
			queryPoll++
			w.WriteHeader(http.StatusOK)
			switch uploadMode {
			case "ok":
				if queryPoll == 1 {
					_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
						`<ParaName>upgrDesc</ParaName><ParaValue>处理中，请稍候……</ParaValue>` +
						`<ParaName>needRefresh</ParaName><ParaValue>true</ParaValue>` +
						`<ParaName>refreshInterval</ParaName><ParaValue>10</ParaValue>` +
						`<ParaName>willReboot</ParaName><ParaValue>false</ParaValue>` +
						`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
				} else {
					_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
						`<ParaName>upgrDesc</ParaName><ParaValue>操作成功，正在重启，请稍候……</ParaValue>` +
						`<ParaName>needRefresh</ParaName><ParaValue>false</ParaValue>` +
						`<ParaName>refreshInterval</ParaName><ParaValue>2000</ParaValue>` +
						`<ParaName>willReboot</ParaName><ParaValue>true</ParaValue>` +
						`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
				}
			case "delayed_start":
				// Mirror httpd's 2000ms script_delay_do timer: first poll sees empty
				// upgrDesc + needRefresh=false before do_firmware_upgrade fires.
				if queryPoll <= 2 {
					_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
						`<ParaName>upgrDesc</ParaName><ParaValue></ParaValue>` +
						`<ParaName>needRefresh</ParaName><ParaValue>false</ParaValue>` +
						`<ParaName>refreshInterval</ParaName><ParaValue>10</ParaValue>` +
						`<ParaName>willReboot</ParaName><ParaValue>false</ParaValue>` +
						`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
				} else {
					_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
						`<ParaName>upgrDesc</ParaName><ParaValue>操作成功，正在重启，请稍候……</ParaValue>` +
						`<ParaName>needRefresh</ParaName><ParaValue>false</ParaValue>` +
						`<ParaName>refreshInterval</ParaName><ParaValue>10</ParaValue>` +
						`<ParaName>willReboot</ParaName><ParaValue>true</ParaValue>` +
						`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
				}
			case "corrupt":
				// Mirror real stock Upgrade_Query_lua.lua: IF_ERRORID stays 0 even on integrity error!
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
					`<ParaName>upgrDesc</ParaName><ParaValue>完整性校验失败。</ParaValue>` +
					`<ParaName>needRefresh</ParaName><ParaValue>false</ParaValue>` +
					`<ParaName>refreshInterval</ParaName><ParaValue>2000</ParaValue>` +
					`<ParaName>willReboot</ParaName><ParaValue>false</ParaValue>` +
					`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
			case "query_drop":
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
			case "query_drop_then_corrupt":
				if queryPoll == 1 {
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, err := hj.Hijack(); err == nil {
							_ = conn.Close()
							return
						}
					}
				}
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
					`<ParaName>upgrDesc</ParaName><ParaValue>完整性校验失败。</ParaValue>` +
					`<ParaName>needRefresh</ParaName><ParaValue>false</ParaValue>` +
					`<ParaName>willReboot</ParaName><ParaValue>false</ParaValue>` +
					`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
			case "query_processing_then_drop":
				if queryPoll == 1 {
					_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_FAKE_UPGR_ID><Instance>` +
						`<ParaName>upgrDesc</ParaName><ParaValue>处理中，请稍候……</ParaValue>` +
						`<ParaName>needRefresh</ParaName><ParaValue>true</ParaValue>` +
						`<ParaName>refreshInterval</ParaName><ParaValue>10</ParaValue>` +
						`<ParaName>willReboot</ParaName><ParaValue>false</ParaValue>` +
						`</Instance></OBJ_FAKE_UPGR_ID></ajax_response_xml_root>`))
					return
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
			default:
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID></ajax_response_xml_root>`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestVenusFullFlowAndProbe(t *testing.T) {
	cfgBlob := append([]byte{0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04}, bytes.Repeat([]byte{0xAA}, 64)...)
	srv := newFakeVenusRouter(t, "secret-pass", cfgBlob, "ok")
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !ProbeZTERouter(context.Background(), u.Host, 2*time.Second) {
		t.Fatal("ProbeZTERouter returned false for Venus router, want true")
	}

	cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.Login(context.Background(), "wrong-pass"); !errors.Is(err, ErrLoginRejected) || !strings.Contains(err.Error(), "用户名或密码输入错误") {
		t.Fatalf("wrong password err = %v, want ErrLoginRejected with login_err_msg", err)
	}
	if err := cli.Login(context.Background(), "secret-pass"); err != nil {
		t.Fatalf("Login(secret-pass): %v", err)
	}

	info, err := cli.DeviceInfo(context.Background())
	if err != nil {
		t.Fatalf("DeviceInfo: %v", err)
	}
	if info.Model != "ZXHN E2633" || info.Firmware != "V1.0.9" || info.Hardware != "V1.0.0" {
		t.Fatalf("DeviceInfo = %+v, want ZXHN E2633 / V1.0.9 / V1.0.0", info)
	}

	gotBlob, err := cli.DownloadConfig(context.Background())
	if err != nil {
		t.Fatalf("DownloadConfig: %v", err)
	}
	if !bytes.Equal(gotBlob, cfgBlob) {
		t.Fatalf("DownloadConfig payload mismatch: len=%d", len(gotBlob))
	}

	if err := cli.UploadConfig(context.Background(), cfgBlob); err != nil {
		t.Fatalf("UploadConfig: %v", err)
	}
}

func TestVenusUploadRejectsFailureEvenWhenErrorIDIsZero(t *testing.T) {
	cfgBlob := append([]byte{0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04}, bytes.Repeat([]byte{0xBB}, 64)...)
	for _, mode := range []string{"corrupt", "errid", "timeout_xml"} {
		t.Run(mode, func(t *testing.T) {
			srv := newFakeVenusRouter(t, "secret-pass", cfgBlob, mode)
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err := cli.Login(context.Background(), "secret-pass"); err != nil {
				t.Fatalf("Login: %v", err)
			}
			err = cli.UploadConfig(context.Background(), cfgBlob)
			if !errors.Is(err, ErrRestoreRejected) {
				t.Fatalf("UploadConfig(%s) err = %v, want ErrRestoreRejected", mode, err)
			}
			if mode == "corrupt" && !strings.Contains(err.Error(), "完整性校验失败") {
				t.Fatalf("UploadConfig(corrupt) err = %v, want upgrDesc surfaced", err)
			}
			if mode == "timeout_xml" && !strings.Contains(err.Error(), "404_erroutput") {
				t.Fatalf("UploadConfig(timeout_xml) err = %v, want 404_erroutput tag", err)
			}
		})
	}
	t.Run("delayed_start", func(t *testing.T) {
		srv := newFakeVenusRouter(t, "secret-pass", cfgBlob, "delayed_start")
		defer srv.Close()

		u, _ := url.Parse(srv.URL)
		cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if err := cli.Login(context.Background(), "secret-pass"); err != nil {
			t.Fatalf("Login: %v", err)
		}
		if err := cli.UploadConfig(context.Background(), cfgBlob); err != nil {
			t.Fatalf("UploadConfig(delayed_start) err = %v, want nil", err)
		}
	})
}

func TestVenusUploadConfigQueryErrorHandling(t *testing.T) {
	prevWait := venusQueryErrWait
	venusQueryErrWait = 5 * time.Millisecond
	defer func() { venusQueryErrWait = prevWait }()

	cfgBlob := append([]byte{0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04}, bytes.Repeat([]byte{0xAA}, 64)...)

	t.Run("persistent_query_error_never_reports_success", func(t *testing.T) {
		srv := newFakeVenusRouter(t, "secret-pass", cfgBlob, "query_drop")
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		cli, _ := New(Config{Host: u.Host, HTTPClient: srv.Client()})
		if err := cli.Login(context.Background(), "secret-pass"); err != nil {
			t.Fatalf("Login: %v", err)
		}
		err := cli.UploadConfig(context.Background(), cfgBlob)
		if err == nil || !strings.Contains(err.Error(), "无法确认原厂配置恢复状态") {
			t.Fatalf("UploadConfig(query_drop) = %v, want unknown-status error", err)
		}
	})

	t.Run("transient_query_error_then_corrupt_rejects", func(t *testing.T) {
		srv := newFakeVenusRouter(t, "secret-pass", cfgBlob, "query_drop_then_corrupt")
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		cli, _ := New(Config{Host: u.Host, HTTPClient: srv.Client()})
		if err := cli.Login(context.Background(), "secret-pass"); err != nil {
			t.Fatalf("Login: %v", err)
		}
		err := cli.UploadConfig(context.Background(), cfgBlob)
		if !errors.Is(err, ErrRestoreRejected) || !strings.Contains(err.Error(), "完整性校验失败") {
			t.Fatalf("UploadConfig(query_drop_then_corrupt) = %v, want ErrRestoreRejected", err)
		}
	})

	t.Run("drop_after_processing_confirmed_allows_reboot_wait", func(t *testing.T) {
		srv := newFakeVenusRouter(t, "secret-pass", cfgBlob, "query_processing_then_drop")
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		cli, _ := New(Config{Host: u.Host, HTTPClient: srv.Client()})
		if err := cli.Login(context.Background(), "secret-pass"); err != nil {
			t.Fatalf("Login: %v", err)
		}
		if err := cli.UploadConfig(context.Background(), cfgBlob); err != nil {
			t.Fatalf("UploadConfig(query_processing_then_drop) = %v, want nil", err)
		}
	})
}

func TestVenusLoginDetectsDiaplayLockTimeAndPreemptPage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		postBody string
		wantMsg  string
	}{
		{"lockout_typo", `<html><script>var DiaplayLockTime = "45";</script></html>`, "已锁定 45 秒"},
		{"preempt_page", `<html><form><input name="preempt_sessid" value="abc"></form></html>`, "已有其他管理会话在线"},
		{"busy_page", `<html>系统忙，请重启设备后再登录。</html>`, "系统忙"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/" && r.URL.RawQuery == "" && r.Method == http.MethodGet:
					_, _ = w.Write([]byte(`<html><script>var g_isThinklua="0";var g_defaultuser="user";var g_sessionTmpToken="11112222";</script></html>`))
				case strings.Contains(r.URL.RawQuery, "login_token_json"):
					http.NotFound(w, r)
				case r.URL.Path == "/function_module/login_module/login_page/logintoken_lua.lua":
					_, _ = w.Write([]byte(`<ajax_response_xml_root>87654321</ajax_response_xml_root>`))
				case r.URL.Path == "/" && r.Method == http.MethodPost:
					_, _ = w.Write([]byte(tc.postBody))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			cli, _ := New(Config{Host: u.Host, HTTPClient: srv.Client()})
			err := cli.Login(context.Background(), "any-pw")
			if !errors.Is(err, ErrLoginRejected) || !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("Login(%s) err = %v, want ErrLoginRejected containing %q", tc.name, err, tc.wantMsg)
			}
		})
	}
}

func TestVenusTransportErrorsRedactSessionTokenQuery(t *testing.T) {
	const secretTok = "VENUS_SECRET_SESSION_TOKEN_987654321"
	cfgBlob := append([]byte{0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04}, bytes.Repeat([]byte{0xCC}, 32)...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.URL.RawQuery == "" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`<html><script>var g_isThinklua="0";var g_defaultuser="user";var g_sessionTmpToken="` + secretTok + `";</script></html>`))
		case strings.Contains(r.URL.RawQuery, "login_token_json"):
			http.NotFound(w, r)
		case r.URL.Path == "/function_module/login_module/login_page/logintoken_lua.lua":
			_, _ = w.Write([]byte(`<ajax_response_xml_root>87654321</ajax_response_xml_root>`))
		case r.URL.Path == "/" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sid-redact-test", Path: "/"})
			w.Header().Set("Location", "/")
			w.WriteHeader(http.StatusFound)
		case r.URL.Path == "/common_page/vue_dev_info_lua.lua":
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><OBJ_DEVINFO_ID><Instance><ParaName>ModelName</ParaName><ParaValue>ZXHN&#32;E2633</ParaValue></Instance></OBJ_DEVINFO_ID></ajax_response_xml_root>`))
		case r.URL.Path == "/common_page/vue_manage_lua.lua":
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName><ParaValue>` + secretTok + `</ParaValue></Instance></LUA_SESSION_TOKEN></ajax_response_xml_root>`))
		case r.URL.Path == "/common_page/UpDownLoad_Prevent_Ctl.lua":
			_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName><ParaValue>` + secretTok + `</ParaValue></Instance></LUA_SESSION_TOKEN></ajax_response_xml_root>`))
		case r.URL.Path == "/getpage.lua":
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Login(context.Background(), "secret-pass"); err != nil {
		t.Fatalf("Login: %v", err)
	}

	if _, err := cli.DownloadConfig(context.Background()); err == nil {
		t.Fatal("DownloadConfig succeeded on closed connection, want error")
	} else if strings.Contains(err.Error(), secretTok) || strings.Contains(err.Error(), "?") {
		t.Fatalf("DownloadConfig transport error leaked session query: %v", err)
	}

	if err := cli.UploadConfig(context.Background(), cfgBlob); err == nil {
		t.Fatal("UploadConfig succeeded on closed connection, want error")
	} else if strings.Contains(err.Error(), secretTok) || strings.Contains(err.Error(), "?") {
		t.Fatalf("UploadConfig transport error leaked session query: %v", err)
	}
}

func TestLegacyThinkLuaNotMisclassifiedAsVenus(t *testing.T) {
	const (
		landingTok = "9988776655"
		loginSalt  = "13572468"
		wantPass   = "router-pass"
	)

	landingHTML := `<!doctype html><html><head><title>中兴智能路由器</title>` +
		`<script>var g_isThinklua = "1"; var g_sessionTmpToken = "\x39\x39\x38\x38\x37\x37\x36\x36\x35\x35";</script>` +
		`</head></html>`

	if isVenusLandingPage([]byte(landingHTML)) {
		t.Fatal("isVenusLandingPage returned true for g_isThinklua=\"1\" page, want false")
	}

	venusTokenHit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.URL.RawQuery == "" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(landingHTML))
		case r.URL.Query().Get("_type") == "loginsceneData" && r.URL.Query().Get("_tag") == "login_token_json":
			http.NotFound(w, r)
		case r.URL.Path == "/function_module/login_module/login_page/logintoken_lua.lua":
			venusTokenHit = true
			_, _ = w.Write([]byte(`<ajax_response_xml_root>SessionTimeout</ajax_response_xml_root><html>404</html>`))
		case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token":
			_, _ = w.Write([]byte(loginSalt))
		case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_entry" && r.Method == http.MethodPost:
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			if vals.Get("_sessionTOKEN") != landingTok {
				t.Errorf("_sessionTOKEN = %q, want %q", vals.Get("_sessionTOKEN"), landingTok)
			}
			sum := sha256.Sum256([]byte(wantPass + loginSalt))
			if vals.Get("Username") == "admin" && vals.Get("Password") == hex.EncodeToString(sum[:]) {
				_, _ = w.Write([]byte(`{"sess_token":"authed-tok-e1630","login_need_refresh":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"lockingTime":60,"loginErrMsg":"","promptMsg":"您已连续{0}次登录失败。 "}`))
		case r.URL.Query().Get("_type") == "hiddenData" && r.URL.Query().Get("_tag") == "vue_dev_info_data":
			_, _ = w.Write([]byte(`<ajax_response_xml_root><OBJ_DEVINFO_ID><Instance>` +
				`<ParaName>ModelName</ParaName><ParaValue>ZXHN E1630</ParaValue>` +
				`<ParaName>SoftwareVer</ParaName><ParaValue>V1.0.0.3B1.8000</ParaValue>` +
				`</Instance></OBJ_DEVINFO_ID></ajax_response_xml_root>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !ProbeZTERouter(context.Background(), u.Host, 2*time.Second) {
		t.Fatal("ProbeZTERouter = false for legacy ThinkLua router, want true")
	}

	cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Login(context.Background(), "wrong-pass"); !errors.Is(err, ErrLoginRejected) || !strings.Contains(err.Error(), "锁定 60 秒") {
		t.Fatalf("Login(wrong-pass) = %v, want ErrLoginRejected with lockout", err)
	}
	if err := cli.Login(context.Background(), wantPass); err != nil {
		t.Fatalf("Login(valid) = %v, want nil", err)
	}
	if venusTokenHit {
		t.Fatal("legacy ThinkLua login unexpectedly hit Venus logintoken_lua.lua")
	}
	info, err := cli.DeviceInfo(context.Background())
	if err != nil {
		t.Fatalf("DeviceInfo: %v", err)
	}
	if info.Model != "ZXHN E1630" || info.Firmware != "V1.0.0.3B1.8000" {
		t.Fatalf("DeviceInfo = (%q, %q), want (ZXHN E1630, V1.0.0.3B1.8000)", info.Model, info.Firmware)
	}
}

func TestUncorroboratedNumericGatewayDoesNotReceivePasswordDigest(t *testing.T) {
	postSent := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			postSent = true
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/" && r.URL.RawQuery == "":
			_, _ = w.Write([]byte(`<!doctype html><html><title>Unrelated Gateway</title></html>`))
		case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token":
			_, _ = w.Write([]byte("12345678"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Login(context.Background(), "secret-pass"); err == nil {
		t.Fatal("Login succeeded on unrelated gateway, want error")
	}
	if postSent {
		t.Fatal("Login sent password digest POST to uncorroborated non-ZTE gateway")
	}
}

func TestLoginDoesNotLeakRawPromptMsgInErrors(t *testing.T) {
	const echoedSecret = "SECRET_SESSION_ECHO_99887766"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.URL.RawQuery == "":
			_, _ = w.Write([]byte(`<html><script>var g_isThinklua = "1"; var g_sessionTmpToken = "` + echoedSecret + `";</script></html>`))
		case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token":
			_, _ = w.Write([]byte("12345678"))
		case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_entry" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"lockingTime":0,"loginErrMsg":"","promptMsg":"echo ` + echoedSecret + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := New(Config{Host: u.Host, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.Login(context.Background(), "any-pass")
	if !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("Login err = %v, want ErrLoginRejected", err)
	}
	if strings.Contains(err.Error(), echoedSecret) {
		t.Fatalf("Login error leaked raw promptMsg secret: %v", err)
	}
}
