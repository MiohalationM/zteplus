package webclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeZTERouter(t *testing.T) {
	t.Run("matches ZTE login_token_json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("_type") == "loginsceneData" && r.URL.Query().Get("_tag") == "login_token_json" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"_sessionToken":"sess123","logintoken":"tok987"}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		if !ProbeZTERouter(context.Background(), host, time.Second) {
			t.Fatalf("ProbeZTERouter(%s) = false, want true", host)
		}
	})

	t.Run("rejects soft router HTML page", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><html><title>OpenWrt LuCI</title></html>`))
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		if ProbeZTERouter(context.Background(), host, time.Second) {
			t.Fatalf("ProbeZTERouter(%s) = true on OpenWrt HTML, want false", host)
		}
	})

	t.Run("rejects redirect without following", func(t *testing.T) {
		followed := false
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			followed = true
			_, _ = w.Write([]byte(`{"logintoken":"should-not-follow"}`))
		}))
		defer target.Close()

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/?_type=loginsceneData&_tag=login_token_json", http.StatusFound)
		}))
		defer redir.Close()

		host := strings.TrimPrefix(redir.URL, "http://")
		if ProbeZTERouter(context.Background(), host, time.Second) {
			t.Fatalf("ProbeZTERouter(%s) followed redirect and returned true", host)
		}
		if followed {
			t.Fatal("ProbeZTERouter followed HTTP redirect")
		}
	})

	t.Run("rejects empty logintoken or unrelated JSON", func(t *testing.T) {
		for _, payload := range []string{`{"status":"ok"}`, `{"logintoken":""}`, `{"_sessionToken":"only-sess"}`, `not-json`} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(payload))
			}))
			host := strings.TrimPrefix(srv.URL, "http://")
			got := ProbeZTERouter(context.Background(), host, time.Second)
			srv.Close()
			if got {
				t.Fatalf("ProbeZTERouter returned true for %q", payload)
			}
		}
	})

	t.Run("matches legacy ThinkLua login_token only with g_isThinklua=1 corroboration", func(t *testing.T) {
		for _, payload := range []string{
			"12345678",
			"  87654321\n",
			"<ajax_response_xml_root>24681357</ajax_response_xml_root>",
			`<?xml version="1.0" encoding="utf-8"?><ajax_response_xml_root>13572468</ajax_response_xml_root>`,
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/" && r.URL.RawQuery == "":
					_, _ = w.Write([]byte(`<html><script>var g_isThinklua = "1";</script></html>`))
				case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token":
					w.Header().Set("Content-Type", "text/plain")
					_, _ = w.Write([]byte(payload))
				default:
					http.NotFound(w, r)
				}
			}))
			host := strings.TrimPrefix(srv.URL, "http://")
			got := ProbeZTERouter(context.Background(), host, time.Second)
			srv.Close()
			if !got {
				t.Fatalf("ProbeZTERouter = false for legacy ThinkLua payload %q, want true", payload)
			}
		}
	})

	t.Run("rejects unrelated gateway returning numeric body without g_isThinklua=1", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write([]byte(`<!doctype html><html><title>Generic Router</title></html>`))
			case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token":
				_, _ = w.Write([]byte("12345678"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		if ProbeZTERouter(context.Background(), host, time.Second) {
			t.Fatal("ProbeZTERouter returned true for uncorroborated numeric gateway, want false")
		}
	})

	t.Run("does not stall Venus discovery on delayed 404 body from legacy probe", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token":
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusNotFound)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(1200 * time.Millisecond):
				}
			case r.URL.Path == "/function_module/login_module/login_page/logintoken_lua.lua":
				_, _ = w.Write([]byte(`<ajax_response_xml_root>87654321</ajax_response_xml_root>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		defer cancel()
		host := strings.TrimPrefix(srv.URL, "http://")
		if !ProbeZTERouter(ctx, host, 500*time.Millisecond) {
			t.Fatal("ProbeZTERouter failed for Venus router when legacy 404 body was delayed")
		}
	})

	t.Run("rejects SessionTimeout HTML on logintoken_lua.lua and invalid legacy tokens", func(t *testing.T) {
		for _, bad := range []string{
			`<ajax_response_xml_root>SessionTimeout</ajax_response_xml_root><html>404</html>`,
			`<ajax_response_xml_root>SessionTimeout</ajax_response_xml_root>`,
			`<ajax_response_xml_root><IF_ERRORSTR>SessionTimeout</IF_ERRORSTR></ajax_response_xml_root>`,
			`<html><body>12345678</body></html>`,
			`12345`,
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/function_module/login_module/login_page/logintoken_lua.lua" ||
					(r.URL.Query().Get("_type") == "loginData" && r.URL.Query().Get("_tag") == "login_token") {
					_, _ = w.Write([]byte(bad))
					return
				}
				http.NotFound(w, r)
			}))
			host := strings.TrimPrefix(srv.URL, "http://")
			got := ProbeZTERouter(context.Background(), host, time.Second)
			srv.Close()
			if got {
				t.Fatalf("ProbeZTERouter returned true for %q, want false", bad)
			}
		}
	})
}

func TestDeviceInfoExtractsLANManagerInfo(t *testing.T) {
	makeAddrXML := func(ipAddr, serverEnable string) string {
		return `<ajax_response_xml_root>` +
			`<OBJ_BRGRP_ID><Instance>` +
			`<ParaName>IPAddr</ParaName><ParaValue>` + ipAddr + `</ParaValue>` +
			`<ParaName>SubMask</ParaName><ParaValue>255.255.255.0</ParaValue>` +
			`</Instance></OBJ_BRGRP_ID>` +
			`<OBJ_DHCPHOST_ID><Instance>` +
			`<ParaName>ServerEnable</ParaName><ParaValue>` + serverEnable + `</ParaValue>` +
			`</Instance></OBJ_DHCPHOST_ID>` +
			`</ajax_response_xml_root>`
	}

	t.Run("router mode extracts private LAN IP and DHCP=true", func(t *testing.T) {
		f := newFakeRouter(t, "pw")
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("_type") == "vueData" && r.URL.Query().Get("_tag") == "addr_manager_data" {
				w.Header().Set("Content-Type", "text/xml")
				_, _ = w.Write([]byte(makeAddrXML("192.168.5.1", "1")))
				return
			}
			f.ServeHTTP(w, r)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		c, err := New(Config{Host: strings.TrimPrefix(srv.URL, "http://"), HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := c.Login(ctx, "pw"); err != nil {
			t.Fatalf("Login: %v", err)
		}
		info, err := c.DeviceInfo(ctx)
		if err != nil {
			t.Fatalf("DeviceInfo: %v", err)
		}
		if info.LANIP != "192.168.5.1" {
			t.Fatalf("LANIP = %q, want 192.168.5.1", info.LANIP)
		}
		if info.DHCPServerEnabled == nil || !*info.DHCPServerEnabled {
			t.Fatalf("DHCPServerEnabled = %v, want true", info.DHCPServerEnabled)
		}
	})

	t.Run("AP mode extracts DHCP=false and rejects non-RFC1918 IPAddr", func(t *testing.T) {
		lanIP, dhcpOn, err := extractLANManagerInfo([]byte(makeAddrXML("8.8.8.8", "0")))
		if err != nil {
			t.Fatalf("extractLANManagerInfo: %v", err)
		}
		if lanIP != "" {
			t.Fatalf("lanIP = %q, want empty for public IP", lanIP)
		}
		if dhcpOn == nil || *dhcpOn {
			t.Fatalf("dhcpOn = %v, want false", dhcpOn)
		}
	})
}
