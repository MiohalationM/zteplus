package localui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// newTestServer builds a server with a fixed token and no real device access.
//
// The deps are fully stubbed: the TCP probe always reports closed and every
// transport refuses, so no test can ever open a socket to a real router.
func newTestServer(t *testing.T) *server {
	t.Helper()
	srv := newServer("test-token-0123456789abcdef")
	srv.deps = offlineDeps()
	return srv
}

// offlineDeps returns transports that never touch the network.
func offlineDeps() workflow.Deps {
	refuse := errors.New("offline test transport")
	return workflow.Deps{
		NewWeb: func(workflow.Request) workflow.WebAPI { return nil },
		OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
			return nil, refuse
		},
		OpenTelnet: func(context.Context, workflow.Request) (workflow.Transport, error) {
			return nil, refuse
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
}

// do issues a request against an httptest server with a loopback Host.
func do(t *testing.T, handler http.Handler, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.Host = "127.0.0.1:12345"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestIndexRequiresNoTokenButServesHTML(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "ZTEPlus") {
		t.Fatal("index.html was not served")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("missing strict CSP: %q", csp)
	}
}

func TestTokenBootstrapSetsCookie(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/?token=test-token-0123456789abcdef", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?token = %d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	found := false
	for _, c := range cookies {
		if c.Name == tokenCookie {
			found = true
			if !c.HttpOnly {
				t.Fatal("the session cookie is not HttpOnly")
			}
			if c.SameSite != http.SameSiteStrictMode {
				t.Fatal("the session cookie is not SameSite=Strict")
			}
		}
	}
	if !found {
		t.Fatalf("no session cookie was set: %v", cookies)
	}
}

func TestTokenBootstrapRejectsBadToken(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/?token=wrong", nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad token = %d, want 403", rec.Code)
	}
}

func TestAPIRequiresAuth(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	for _, path := range []string{
		"/api/status",
		"/api/capabilities",
		"/api/events",
		"/api/artifacts",
		"/api/backups/download?path=foo",
	} {
		rec := do(t, h, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a token = %d, want 401", path, rec.Code)
		}
	}
}

func TestAPIAcceptsHeaderBearerQueryAndCookieTokens(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	tok := "test-token-0123456789abcdef"

	// 1. X-ZTEPlus-Token header
	rec := do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"X-ZTEPlus-Token": tok,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("header auth = %d, body=%s", rec.Code, rec.Body.String())
	}

	// 2. Authorization: Bearer <token>
	rec = do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"Authorization": "Bearer " + tok,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer auth = %d, body=%s", rec.Code, rec.Body.String())
	}

	// 3. Wrong Bearer token rejected
	rec = do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"Authorization": "Bearer nope",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bearer = %d, want 401", rec.Code)
	}

	// 4. Query ?token=
	rec = do(t, h, http.MethodGet, "/api/status?token="+tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("query token auth = %d", rec.Code)
	}

	// 5. Wrong query ?token= rejected
	rec = do(t, h, http.MethodGet, "/api/status?token=wrong", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong query token = %d, want 401", rec.Code)
	}

	// 6. Cookie auth
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Host = "127.0.0.1:12345"
	req.AddCookie(&http.Cookie{Name: tokenCookie, Value: tok})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie auth = %d", rec.Code)
	}
}

func TestAPIAcceptsWrongHeaderTokenRejected(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"X-ZTEPlus-Token": "nope",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d, want 401", rec.Code)
	}
}

func TestNonLoopbackHostRejected(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Host = "192.168.5.1:8080"
	req.Header.Set("X-ZTEPlus-Token", "test-token-0123456789abcdef")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback host = %d, want 403", rec.Code)
	}
}

func TestCrossOriginRejected(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
		"Origin":          "https://evil.example",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross origin = %d, want 403", rec.Code)
	}
}

func TestLoopbackOriginAccepted(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
		"Origin":          "http://127.0.0.1:12345",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback origin = %d", rec.Code)
	}
	rec = do(t, h, http.MethodGet, "/api/status", nil, map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
		"Origin":          "http://localhost:12345",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("localhost origin = %d", rec.Code)
	}
}

func TestStateChangingEndpointRequiresPost(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	for _, path := range []string{"/api/config", "/api/upload", "/api/pick", "/api/open-dir"} {
		rec := do(t, h, http.MethodGet, path, nil, map[string]string{
			"X-ZTEPlus-Token": "test-token-0123456789abcdef",
		})
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s = %d, want 405", path, rec.Code)
		}
	}
}

func TestConfigStoresWithoutEchoingPassword(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	body := `{"host":"192.168.5.1","web_password":"SuperSecret!","work_dir":"C:\\tmp"}`
	rec := do(t, h, http.MethodPost, "/api/config", strings.NewReader(body), map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
		"Content-Type":    "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/config = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SuperSecret") {
		t.Fatal("the response echoed the password")
	}
	cfg := srv.config()
	if cfg.WebPassword != "SuperSecret!" {
		t.Fatalf("password not stored: %q", cfg.WebPassword)
	}
	if cfg.Host != "192.168.5.1" {
		t.Fatalf("host = %q", cfg.Host)
	}
}

func TestConfigRejectsInvalidHost(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"bad host!"}`), map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid host = %d, want 400", rec.Code)
	}
}

func TestConfigRejectsBadJSON(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodPost, "/api/config", strings.NewReader("{oops"), map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json = %d, want 400", rec.Code)
	}
}

func TestConfigRejectsUnknownFields(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodPost, "/api/config",
		strings.NewReader(`{"host":"192.168.5.1","evil":"x"}`), map[string]string{
			"X-ZTEPlus-Token": "test-token-0123456789abcdef",
		})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d, want 400", rec.Code)
	}
}

func TestBodySizeLimit(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	huge := `{"host":"` + strings.Repeat("a", maxBodyBytes+1024) + `"}`
	rec := do(t, h, http.MethodPost, "/api/config", strings.NewReader(huge), map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
	})
	if rec.Code == http.StatusOK {
		t.Fatal("an oversized body was accepted")
	}
}

func TestSSEStreamDeliversEvents(t *testing.T) {
	srv := newTestServer(t)
	srv.token = "t"
	h := srv.routes()

	ts := httptest.NewServer(h)
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-ZTEPlus-Token", "t")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type = %q", ct)
	}

	// Wait for the subscription to register, then emit.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		n := len(srv.subscribers)
		srv.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	srv.emit(workflow.Event{Step: 3, Total: 10, Title: "测试事件", Detail: "detail", Level: workflow.LevelInfo, Percent: 30})

	reader := bufio.NewReader(resp.Body)
	found := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10; i++ {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "data: ") {
				var e workflow.Event
				if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(line), "data: ")), &e); err == nil {
					if e.Title == "测试事件" && e.Percent == 30 {
						found = true
						return
					}
				}
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the SSE frame")
	}
	if !found {
		t.Fatal("the SSE stream did not deliver the event")
	}
}

func TestSSEReplaysBufferedHistory(t *testing.T) {
	srv := newTestServer(t)
	srv.token = "t"
	srv.emit(workflow.Event{Step: 1, Total: 10, Title: "历史事件", Level: workflow.LevelInfo, Percent: 10})
	ts := httptest.NewServer(srv.routes())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/events", nil)
	req.Header.Set("X-ZTEPlus-Token", "t")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	done := make(chan string, 1)
	go func() {
		for i := 0; i < 10; i++ {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "data: ") {
				done <- line
				return
			}
		}
	}()
	select {
	case line := <-done:
		if !strings.Contains(line, "历史事件") {
			t.Fatalf("replayed frame = %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no replayed frame")
	}
}

func TestEmitBuffersAndCaps(t *testing.T) {
	srv := newTestServer(t)
	for i := 0; i < 700; i++ {
		srv.emit(workflow.Event{Step: 1, Total: 10, Title: fmt.Sprintf("e%d", i), Percent: i % 100})
	}
	events := srv.snapshotEvents()
	if len(events) != 500 {
		t.Fatalf("buffer = %d, want 500", len(events))
	}
	if events[len(events)-1].Title != "e699" {
		t.Fatalf("last event = %q", events[len(events)-1].Title)
	}
}

func TestConcurrentWorkflowGuard(t *testing.T) {
	srv := newTestServer(t)
	if !srv.setRunning(true) {
		t.Fatal("first run was refused")
	}
	if srv.setRunning(true) {
		t.Fatal("a concurrent run was allowed")
	}
	srv.setRunning(false)
	if !srv.setRunning(true) {
		t.Fatal("the guard did not release")
	}
	srv.setRunning(false)
}

func TestRequireLoopback(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:0":    true,
		"127.0.0.1:8080": true,
		"[::1]:8080":     true,
		"localhost:0":    true,
		":8080":          false,
		"0.0.0.0:8080":   false,
		"192.168.5.1:80": false,
		"example.com:80": false,
		"not-an-addr":    false,
	}
	for addr, wantOK := range cases {
		err := requireLoopback(addr)
		if (err == nil) != wantOK {
			t.Errorf("requireLoopback(%q) = %v, want ok=%v", addr, err, wantOK)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:1":   true,
		"127.0.0.1":     true,
		"localhost:1":   true,
		"[::1]:1":       true,
		"192.168.5.1:1": false,
		"evil.example":  false,
		"":              false,
	}
	for host, want := range cases {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestIsLoopbackOrigin(t *testing.T) {
	cases := map[string]bool{
		"http://127.0.0.1:1234": true,
		"http://localhost:1234": true,
		"https://127.0.0.1":     true,
		"http://evil.example":   false,
		"ftp://127.0.0.1":       false,
		"not a url":             false,
	}
	for origin, want := range cases {
		if got := isLoopbackOrigin(origin); got != want {
			t.Errorf("isLoopbackOrigin(%q) = %v, want %v", origin, got, want)
		}
	}
}

func TestRandomToken(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		tok, err := randomToken(24)
		if err != nil {
			t.Fatalf("randomToken: %v", err)
		}
		if len(tok) != 48 {
			t.Fatalf("token length = %d, want 48 hex chars", len(tok))
		}
		if seen[tok] {
			t.Fatal("duplicate token")
		}
		seen[tok] = true
	}
}

func TestStaticAssetsServed(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	for _, tc := range []struct{ path, wantType string }{
		{"/app.css", "text/css"},
		{"/app.js", "application/javascript"},
	} {
		rec := do(t, h, http.MethodGet, tc.path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d", tc.path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantType) {
			t.Errorf("GET %s content-type = %q", tc.path, ct)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("GET %s returned an empty body", tc.path)
		}
	}
	rec := do(t, h, http.MethodGet, "/missing.css", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /missing.css = %d, want 404", rec.Code)
	}
}

func TestUnknownPathNotFound(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/nope", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /nope = %d, want 404", rec.Code)
	}
}

func TestUIHasNoExternalReferences(t *testing.T) {
	for _, name := range []string{"ui/index.html", "ui/app.css", "ui/app.js"} {
		data, err := uiFiles.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(data)
		for _, bad := range []string{"http://", "https://", "//cdn.", "fonts.googleapis", "unpkg.com"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s references %q", name, bad)
			}
		}
	}
}

func TestUISelectabilityAndMobileRules(t *testing.T) {
	css, err := uiFiles.ReadFile("ui/app.css")
	if err != nil {
		t.Fatal(err)
	}
	text := string(css)
	for _, want := range []string{
		"user-select: none",
		"user-select: text",
		"safe-area-inset-top",
		"safe-area-inset-bottom",
		"overflow-x: clip",
		"@media (max-width: 639px)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("app.css missing expected rule %q", want)
		}
	}
}

func TestArtifactsEmpty(t *testing.T) {
	srv := newTestServer(t)
	srv.setConfig(serverConfig{WorkDir: t.TempDir()})
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/api/artifacts", nil, map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts = %d", rec.Code)
	}
	var body struct {
		OK   bool  `json:"ok"`
		Data []any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("artifacts is not JSON: %v", err)
	}
	if !body.OK {
		t.Fatalf("ok=false: %s", rec.Body.String())
	}
	if len(body.Data) != 0 {
		t.Fatalf("expected an empty artifact list, got %v", body.Data)
	}
}

func TestServerEmitIsConcurrentSafe(t *testing.T) {
	srv := newTestServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				srv.emit(workflow.Event{Step: workflow.Step(n%10 + 1), Title: "x", Percent: j})
			}
		}(i)
	}
	ch := srv.subscribe()
	wg.Wait()
	srv.unsubscribe(ch)
	if len(srv.snapshotEvents()) == 0 {
		t.Fatal("no events were buffered")
	}
}

func TestSubscribeUnsubscribe(t *testing.T) {
	srv := newTestServer(t)
	ch := srv.subscribe()
	srv.mu.Lock()
	n := len(srv.subscribers)
	srv.mu.Unlock()
	if n != 1 {
		t.Fatalf("subscribers = %d", n)
	}
	srv.unsubscribe(ch)
	srv.mu.Lock()
	n = len(srv.subscribers)
	srv.mu.Unlock()
	if n != 0 {
		t.Fatalf("subscribers after unsubscribe = %d", n)
	}
	srv.unsubscribe(ch)
}

func TestHandlerRejectsMissingConfigOnWrite(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	rec := do(t, h, http.MethodPost, "/api/backup", strings.NewReader("{}"), map[string]string{
		"X-ZTEPlus-Token": "test-token-0123456789abcdef",
	})
	if rec.Code == http.StatusOK {
		t.Fatalf("backup succeeded with no configuration: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("error body = %s", rec.Body.String())
	}
}

func TestContextCancellationStopsWriteWorkflow(t *testing.T) {
	srv := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/backup", strings.NewReader("{}")).WithContext(ctx)
	req.Host = "127.0.0.1:1"
	req.Header.Set("X-ZTEPlus-Token", "test-token-0123456789abcdef")
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("a cancelled backup returned 200: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("error body = %s", rec.Body.String())
	}
}

func TestURLQueryEscapeOfToken(t *testing.T) {
	tok := "a+b/c=d&e"
	srv := newServer(tok)
	h := srv.routes()
	u := "/?token=" + url.QueryEscape(tok)
	rec := do(t, h, http.MethodGet, u, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("escaped token = %d", rec.Code)
	}
}

func TestStartInstanceLifecycleAndSSEClose(t *testing.T) {
	// Reject non-loopback address.
	if _, err := Start(Options{ListenAddr: "0.0.0.0:0"}); err == nil {
		t.Fatal("Start accepted non-loopback address")
	}

	workDir := t.TempDir()
	profileDir := t.TempDir()
	deps := offlineDeps()

	inst, err := Start(Options{
		WorkDir:    workDir,
		ProfileDir: profileDir,
		Version:    "1.2.3-test",
		Platform:   "android",
		Deps:       &deps,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !strings.HasPrefix(inst.BaseURL(), "http://127.0.0.1:") {
		t.Fatalf("BaseURL = %q", inst.BaseURL())
	}
	if !strings.HasPrefix(inst.URL(), inst.BaseURL()+"/?token=") {
		t.Fatalf("URL = %q", inst.URL())
	}
	if len(inst.Token()) != 48 {
		t.Fatalf("Token length = %d", len(inst.Token()))
	}
	if inst.WorkDir() != workDir {
		t.Fatalf("WorkDir = %q, want %q", inst.WorkDir(), workDir)
	}

	// Verify /api/capabilities reflects android (nil hooks).
	req, _ := http.NewRequest(http.MethodGet, inst.BaseURL()+"/api/capabilities", nil)
	req.Header.Set("Authorization", "Bearer "+inst.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/capabilities: %v", err)
	}
	defer resp.Body.Close()
	var caps struct {
		OK                bool   `json:"ok"`
		Platform          string `json:"platform"`
		NativePicker      bool   `json:"native_picker"`
		NativeDirPicker   bool   `json:"native_dir_picker"`
		CanOpenDir        bool   `json:"can_open_dir"`
		UploadSupported   bool   `json:"upload_supported"`
		DownloadSupported bool   `json:"download_supported"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&caps); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	if !caps.OK || caps.Platform != "android" || caps.NativePicker || caps.NativeDirPicker || caps.CanOpenDir || !caps.UploadSupported || !caps.DownloadSupported {
		t.Fatalf("unexpected android capabilities: %+v", caps)
	}

	// Open an active SSE stream and confirm Close() exits swiftly without hanging.
	sseReq, _ := http.NewRequest(http.MethodGet, inst.BaseURL()+"/api/events?token="+inst.Token(), nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer sseResp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := inst.Close(ctx); err != nil {
		t.Fatalf("Close with open SSE: %v", err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("Close took too long (%v); SSE may not have terminated on shutdown", time.Since(start))
	}
}

func TestCapabilitiesWithDesktopHooksAndNilHook501(t *testing.T) {
	srv := newTestServer(t)
	srv.platform = "linux"
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	// Nil hooks -> 501 on /api/pick and /api/open-dir.
	rec := do(t, h, http.MethodPost, "/api/pick", strings.NewReader(`{"kind":"file","purpose":"zteplus_xz"}`), hdrs)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("pick with nil hook = %d, want 501", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/open-dir", strings.NewReader(`{"target":"work"}`), hdrs)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("open-dir with nil hook = %d, want 501", rec.Code)
	}

	// With hooks wired -> capabilities reports true and hooks are invoked.
	srv.hooks = HostHooks{
		PickFile: func(title, initialDir string, filters [][2]string) (string, bool, error) {
			return "/tmp/picked.xz", false, nil
		},
		PickDir: func(title string) (string, bool, error) { return "/tmp/dir", false, nil },
		OpenDir: func(dir string) error { return nil },
	}
	rec = do(t, h, http.MethodGet, "/api/capabilities", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"native_picker":true`) ||
		!strings.Contains(rec.Body.String(), `"native_dir_picker":true`) ||
		!strings.Contains(rec.Body.String(), `"can_open_dir":true`) {
		t.Fatalf("unexpected capabilities body: %s", rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/pick", strings.NewReader(`{"kind":"file","purpose":"zteplus_xz"}`), hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/tmp/picked.xz") {
		t.Fatalf("pick with hook = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestOnActivityChangeHookLifecycle(t *testing.T) {
	type call struct {
		busy    bool
		summary string
	}
	var (
		mu    sync.Mutex
		calls []call
	)
	srv := newTestServer(t)
	srv.hooks.OnActivityChange = func(busy bool, summary string) {
		mu.Lock()
		calls = append(calls, call{busy: busy, summary: summary})
		mu.Unlock()
	}

	rec := do(t, srv.routes(), http.MethodPost, "/api/inspect", strings.NewReader(`{}`), map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("inspect = %d: %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) < 2 {
		t.Fatalf("expected >=2 OnActivityChange calls, got %+v", calls)
	}
	if !calls[0].busy || calls[0].summary == "" {
		t.Fatalf("first call = %+v, want busy=true with summary", calls[0])
	}
	last := calls[len(calls)-1]
	if last.busy || last.summary != "" {
		t.Fatalf("last call = %+v, want busy=false, empty summary", last)
	}
}

func buildMultipartUpload(t *testing.T, field, filename string, data []byte, purpose string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if purpose != "" {
		if err := mw.WriteField("purpose", purpose); err != nil {
			t.Fatal(err)
		}
	}
	fw, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func TestUploadEndpointSecurityAndStorage(t *testing.T) {
	wd := t.TempDir()
	srv := newTestServer(t)
	srv.baseWorkDir = wd
	h := srv.routes()
	tok := srv.token

	// 1. Unauthenticated upload rejected.
	body, ct := buildMultipartUpload(t, "file", "zteplus.xz", []byte("xzpayload"), "zteplus_xz")
	rec := do(t, h, http.MethodPost, "/api/upload", body, map[string]string{"Content-Type": ct})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth upload = %d, want 401", rec.Code)
	}

	// 2. Valid .xz upload succeeds and lands under <workDir>/uploads/ with 0600 mode.
	payload := []byte("valid-xz-content")
	body, ct = buildMultipartUpload(t, "file", "../../evil/zteplus.xz", payload, "zteplus_xz")
	rec = do(t, h, http.MethodPost, "/api/upload", body, map[string]string{
		"X-ZTEPlus-Token": tok,
		"Content-Type":    ct,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid upload = %d: %s", rec.Code, rec.Body.String())
	}
	var upResp struct {
		OK   bool   `json:"ok"`
		Path string `json:"path"`
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil {
		t.Fatalf("unmarshal upload: %v", err)
	}
	uploadsDir := filepath.Join(wd, "uploads")
	if !upResp.OK || upResp.Size != int64(len(payload)) || !isWithinDir(uploadsDir, upResp.Path) {
		t.Fatalf("unexpected upload response: %+v (uploadsDir=%q)", upResp, uploadsDir)
	}
	if strings.Contains(upResp.Name, "..") || !strings.HasSuffix(upResp.Name, "zteplus.xz") {
		t.Fatalf("unsanitized filename: %q", upResp.Name)
	}
	gotData, err := os.ReadFile(upResp.Path)
	if err != nil || !bytes.Equal(gotData, payload) {
		t.Fatalf("saved content mismatch: err=%v len=%d", err, len(gotData))
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(upResp.Path); err == nil && fi.Mode().Perm() != 0o600 {
			t.Fatalf("uploaded file mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// 3. Compound .tar.gz, .tgz, .bin, .zip, .key, extensionless ELF binary, and extensionless OpenSSH key accepted.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"bundle.tar.gz", []byte("tgz")},
		{"dropbear.tgz", []byte("tgz")},
		{"dropbear", []byte("\x7fELF\x01\x01\x01\x00fake-dropbear")},
		{"config.bin", []byte("bin")},
		{"pkg.zip", []byte("zip")},
		{"router.key", []byte("key")},
		{"zteplus_ed25519", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")},
	} {
		b, c := buildMultipartUpload(t, "file", tc.name, tc.data, "")
		r := do(t, h, http.MethodPost, "/api/upload", b, map[string]string{
			"Authorization": "Bearer " + tok,
			"Content-Type":  c,
		})
		if r.Code != http.StatusOK {
			t.Fatalf("upload %s = %d: %s", tc.name, r.Code, r.Body.String())
		}
	}

	// 4. Disallowed extension (.exe, .sh) and non-key extensionless file rejected.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"malware.exe", []byte("MZ")},
		{"script.sh", []byte("#!/bin/sh")},
		{"plainfile", []byte("not a private key")},
	} {
		b, c := buildMultipartUpload(t, "file", tc.name, tc.data, "")
		r := do(t, h, http.MethodPost, "/api/upload", b, map[string]string{
			"X-ZTEPlus-Token": tok,
			"Content-Type":    c,
		})
		if r.Code != http.StatusBadRequest {
			t.Fatalf("disallowed %s = %d, want 400: %s", tc.name, r.Code, r.Body.String())
		}
	}

	// 5. Oversized file (> 10 MiB) rejected with 413.
	tooBig := bytes.Repeat([]byte("A"), int(maxUploadBytes)+1024)
	body, ct = buildMultipartUpload(t, "file", "huge.xz", tooBig, "zteplus_xz")
	rec = do(t, h, http.MethodPost, "/api/upload", body, map[string]string{
		"X-ZTEPlus-Token": tok,
		"Content-Type":    ct,
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload = %d, want 413: %s", rec.Code, rec.Body.String())
	}
}

func TestBackupDownloadSecurityAndStreaming(t *testing.T) {
	wd := t.TempDir()
	bdir := filepath.Join(wd, "backups", "20261216-010203-stock")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantBytes := []byte("STOCK-CONFIG-BIN-PAYLOAD-1234567890")
	if err := os.WriteFile(filepath.Join(bdir, "config.bin"), wantBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	outsideSecret := filepath.Join(wd, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t)
	srv.baseWorkDir = wd
	h := srv.routes()
	tok := srv.token

	// 1. Download by backup folder name serves config.bin with attachment header.
	rec := do(t, h, http.MethodGet, "/api/backups/download?path=20261216-010203-stock&token="+tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("download by dir = %d: %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), wantBytes) {
		t.Fatalf("downloaded bytes mismatch: %q", rec.Body.String())
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, "attachment;") || !strings.Contains(cd, "20261216-010203-stock-config.bin") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	// 2. Download by explicit relative file path also works with Bearer auth.
	rec = do(t, h, http.MethodGet, "/api/backups/download?path=20261216-010203-stock/config.bin", nil, map[string]string{
		"Authorization": "Bearer " + tok,
	})
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), wantBytes) {
		t.Fatalf("download by relpath = %d", rec.Code)
	}

	// 3. Path traversal & absolute path attempts strictly rejected (403).
	for _, bad := range []string{
		"../secret.txt",
		"..\\secret.txt",
		"20261216-010203-stock/../../secret.txt",
		"/etc/passwd",
		"C:\\Windows\\win.ini",
		".",
	} {
		r := do(t, h, http.MethodGet, "/api/backups/download?path="+url.QueryEscape(bad), nil, map[string]string{
			"X-ZTEPlus-Token": tok,
		})
		if r.Code != http.StatusForbidden {
			t.Fatalf("traversal %q = %d, want 403: %s", bad, r.Code, r.Body.String())
		}
	}

	// 4. Symlink escape outside backups/ rejected (on platforms that allow symlinks).
	escapeLink := filepath.Join(wd, "backups", "escape.bin")
	if err := os.Symlink(outsideSecret, escapeLink); err == nil {
		r := do(t, h, http.MethodGet, "/api/backups/download?path=escape.bin", nil, map[string]string{
			"X-ZTEPlus-Token": tok,
		})
		if r.Code != http.StatusForbidden {
			t.Fatalf("symlink escape = %d, want 403: %s", r.Code, r.Body.String())
		}
	}

	// 5. Missing backup returns 404.
	rec = do(t, h, http.MethodGet, "/api/backups/download?path=does-not-exist", nil, map[string]string{
		"X-ZTEPlus-Token": tok,
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing backup = %d, want 404", rec.Code)
	}
}

type restorePartialFakeShell struct{}

func (restorePartialFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo"):
		return "<Tbl name=\"PluginInfo\" RowCount=\"2\">\n" +
			"<Row No=\"0\"><DM name=\"ID\" val=\"zteplus\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/zteplus/start.sh\"/></Row>\n" +
			"<Row No=\"1\"><DM name=\"ID\" val=\"ssh32\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/ssh32/start.sh\"/></Row>\n" +
			"</Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (restorePartialFakeShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (restorePartialFakeShell) DownloadBytes(context.Context, string) ([]byte, error) {
	return nil, errors.New("not found")
}
func (restorePartialFakeShell) Close() error { return nil }

type restoreRejectWeb struct {
	fakeConnectWeb
	uploadErr error
}

func (w *restoreRejectWeb) UploadConfig(context.Context, []byte) error { return w.uploadErr }

func TestHandleRestoreReturnsPartialResultOnError(t *testing.T) {
	fixtureBlob, err := os.ReadFile(filepath.Join("..", "ztecfg", "testdata", "stock-fixture.bin"))
	if err != nil {
		t.Fatalf("read stock-fixture.bin: %v", err)
	}
	binPath := filepath.Join(t.TempDir(), "stock.bin")
	if err := os.WriteFile(binPath, fixtureBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t)
	srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir()})
	deps := offlineDeps()
	deps.NewWeb = func(workflow.Request) workflow.WebAPI {
		return &restoreRejectWeb{
			fakeConnectWeb: fakeConnectWeb{wantPassword: "pw", configBlob: fixtureBlob},
			uploadErr:      errors.New("IF_ERRORID=3"),
		}
	}
	deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
		return restorePartialFakeShell{}, nil
	}
	srv.deps = deps

	body := fmt.Sprintf(`{"tier":"full","confirm_full":true,"restore_config":true,"config_bin_path":%s}`, mustJSONStr(binPath))
	rec := do(t, srv.routes(), http.MethodPost, "/api/restore", strings.NewReader(body), map[string]string{
		"X-ZTEPlus-Token": srv.token,
		"Content-Type":    "application/json",
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/restore = %d, want 500: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK    bool                    `json:"ok"`
		Error string                  `json:"error"`
		Data  *workflow.RestoreResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if resp.OK {
		t.Fatal("expected ok=false on rejected config.bin upload")
	}
	if !strings.Contains(resp.Error, "导入配置备份被拒绝") {
		t.Fatalf("unexpected error = %q", resp.Error)
	}
	if resp.Data == nil {
		t.Fatalf("expected non-nil partial data in error response: %s", rec.Body.String())
	}
	if !resp.Data.Partial || !resp.Data.SSHKept || resp.Data.TelnetClosed {
		t.Fatalf("unexpected partial restore data = %+v, want Partial=true SSHKept=true TelnetClosed=false", resp.Data)
	}
	if len(resp.Data.Warnings) == 0 || len(resp.Data.Executed) == 0 {
		t.Fatalf("expected warnings & executed in partial data: %+v", resp.Data)
	}
}

type restoreResidueFakeShell struct{}

func (restoreResidueFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo"):
		return "<Tbl name=\"PluginInfo\" RowCount=\"1\">\n" +
			"<Row No=\"0\"><DM name=\"ID\" val=\"zteplus\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/zteplus/start.sh\"/></Row>\n" +
			"</Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=1\nip6tables=0\npkg=1\napp=0\nmount=0\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (restoreResidueFakeShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (restoreResidueFakeShell) DownloadBytes(context.Context, string) ([]byte, error) {
	return nil, errors.New("not found")
}
func (restoreResidueFakeShell) Close() error { return nil }

func TestHandleRestoreStandardPartialPassThroughAndUIWarnBadge(t *testing.T) {
	srv := newTestServer(t)
	srv.setConfig(serverConfig{Host: "192.168.5.1", WorkDir: t.TempDir()})
	deps := offlineDeps()
	deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
		return restoreResidueFakeShell{}, nil
	}
	srv.deps = deps

	rec := do(t, srv.routes(), http.MethodPost, "/api/restore", strings.NewReader(`{"tier":"standard"}`), map[string]string{
		"X-ZTEPlus-Token": srv.token,
		"Content-Type":    "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/restore(standard) = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool                    `json:"ok"`
		Data *workflow.RestoreResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if !resp.OK || resp.Data == nil || !resp.Data.Partial {
		t.Fatalf("expected ok=true with partial=true, got %+v (%s)", resp, rec.Body.String())
	}
	if len(resp.Data.Residue) != 2 || resp.Data.Residue[0] != "iptables" || resp.Data.Residue[1] != "pkg" {
		t.Fatalf("unexpected residue = %v", resp.Data.Residue)
	}
	if len(resp.Data.Warnings) == 0 {
		t.Fatalf("expected residue warnings in response: %+v", resp.Data)
	}

	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`res.data && res.data.partial`,
		`"部分完成（存在残留）"`,
		`"部分完成（存在告警）"`,
		`res.data.residue`,
		`res.data.warnings`,
		`delete_pre_existing_ssh`,
		`deletePreExistingSSH`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("ui/app.js missing F4/S1 handling %q", want)
		}
	}

	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), `id="deletePreExistingSSH"`) {
		t.Error(`ui/index.html missing checkbox id="deletePreExistingSSH"`)
	}
}

type restoreDeletePreSSHFakeShell struct {
	removedSSH32 bool
}

func (s *restoreDeletePreSSHFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo"):
		return "<Tbl name=\"PluginInfo\" RowCount=\"2\">\n" +
			"<Row No=\"0\"><DM name=\"ID\" val=\"zteplus\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/zteplus/start.sh\"/></Row>\n" +
			"<Row No=\"1\"><DM name=\"ID\" val=\"ssh32\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/ssh32/start.sh\"/></Row>\n" +
			"</Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil
	case strings.Contains(cmd, "rm -rf "+workflow.SSH32Dir):
		s.removedSSH32 = true
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (*restoreDeletePreSSHFakeShell) UploadBytes(context.Context, string, []byte, uint32) error {
	return nil
}
func (*restoreDeletePreSSHFakeShell) DownloadBytes(context.Context, string) ([]byte, error) {
	return nil, errors.New("not found")
}
func (*restoreDeletePreSSHFakeShell) Close() error { return nil }

func TestHandleRestoreDeletePreExistingSSHPassThrough(t *testing.T) {
	for _, tc := range []struct {
		name        string
		body        string
		wantSSHKept bool
		wantRemoved bool
	}{
		{
			name:        "default_false_preserves_unknown_ssh32",
			body:        `{"tier":"full","confirm_full":true}`,
			wantSSHKept: true,
			wantRemoved: false,
		},
		{
			name:        "explicit_true_deletes_unknown_ssh32",
			body:        `{"tier":"full","confirm_full":true,"delete_pre_existing_ssh":true}`,
			wantSSHKept: false,
			wantRemoved: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := &restoreDeletePreSSHFakeShell{}
			srv := newTestServer(t)
			srv.setConfig(serverConfig{Host: "192.168.5.1", WorkDir: t.TempDir()})
			deps := offlineDeps()
			deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
				return sh, nil
			}
			srv.deps = deps

			rec := do(t, srv.routes(), http.MethodPost, "/api/restore", strings.NewReader(tc.body), map[string]string{
				"X-ZTEPlus-Token": srv.token,
				"Content-Type":    "application/json",
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /api/restore = %d: %s", rec.Code, rec.Body.String())
			}
			var resp struct {
				OK   bool                    `json:"ok"`
				Data *workflow.RestoreResult `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !resp.OK || resp.Data == nil {
				t.Fatalf("unexpected response: %s", rec.Body.String())
			}
			if resp.Data.SSHKept != tc.wantSSHKept || sh.removedSSH32 != tc.wantRemoved {
				t.Fatalf("SSHKept=%v (want %v) removedSSH32=%v (want %v)",
					resp.Data.SSHKept, tc.wantSSHKept, sh.removedSSH32, tc.wantRemoved)
			}
		})
	}
}

type sr7410ConnectFakeWeb struct {
	wantPassword string
	model        string
	firmware     string
	configBlob   []byte
	downloads    int
}

func (w *sr7410ConnectFakeWeb) Login(_ context.Context, pw string) error {
	if pw != w.wantPassword {
		return errors.New("bad password")
	}
	return nil
}
func (w *sr7410ConnectFakeWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: w.model, Firmware: w.firmware}, nil
}
func (w *sr7410ConnectFakeWeb) DownloadConfig(context.Context) ([]byte, error) {
	w.downloads++
	return append([]byte(nil), w.configBlob...), nil
}
func (w *sr7410ConnectFakeWeb) UploadConfig(context.Context, []byte) error             { return nil }
func (w *sr7410ConnectFakeWeb) WaitForReboot(context.Context, int, func(string)) error { return nil }
func (w *sr7410ConnectFakeWeb) CloseIdleConnections()                                  {}

func TestMultiModelSR7410AutoDetectPinUnpinAndBackupIsolation(t *testing.T) {
	workDir := t.TempDir()
	profDir := t.TempDir()

	// Seed an existing BE5100 verified backup at 192.168.5.1 (cross-model collision test).
	beProf, _ := ztecfg.ProfileByID("be5100")
	beXML := []byte(`<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl></DB>`)
	beBlob, err := ztecfg.Encode(beXML, beProf.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}
	beDir := filepath.Join(workDir, "backups", "20261218-010000-stock")
	if err := os.MkdirAll(beDir, 0o700); err != nil {
		t.Fatal(err)
	}
	beCfgPath := filepath.Join(beDir, "config.bin")
	_ = os.WriteFile(beCfgPath, beBlob, 0o600)
	beSum, beSz, _ := workflow.FileDigest(beCfgPath)
	clean := true
	_ = workflow.WriteManifest(beDir, workflow.Manifest{
		SchemaVersion: 1, Host: "192.168.5.1", ProfileID: "be5100", Firmware: "V1.0.0.4B8.8000",
		CleanStock: &clean, Files: []workflow.ManifestEntry{{Path: "config.bin", Size: beSz, SHA256: beSum}},
	})

	// Build a synthetic SR7410 config.bin.
	srProf, _ := ztecfg.ProfileByID("sr7410")
	srBlob, err := ztecfg.Encode(beXML, srProf.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}

	fw := &sr7410ConnectFakeWeb{
		wantPassword: "SR7410-Test-PW",
		model:        "ZXSLC SR7410",
		firmware:     "V1.0.0.7B4.8000",
		configBlob:   srBlob,
	}
	srv := newTestServer(t)
	srv.baseWorkDir = workDir
	srv.enableProfileStore(profDir)
	deps := offlineDeps()
	deps.NewWeb = func(workflow.Request) workflow.WebAPI { return fw }
	srv.deps = deps
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}

	// 1) GET /api/status returns profiles list with be5100 first and sr7410 second.
	rec := do(t, h, http.MethodGet, "/api/status", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d: %s", rec.Code, rec.Body.String())
	}
	var stResp struct {
		OK       bool                     `json:"ok"`
		Profiles []workflow.ProfileOption `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if len(stResp.Profiles) < 2 || stResp.Profiles[0].ID != "be5100" || stResp.Profiles[1].ID != "sr7410" {
		t.Fatalf("unexpected profiles in /api/status: %+v", stResp.Profiles)
	}

	// 2) POST /api/connect with profile_id="auto" auto-detects sr7410 AND does NOT skip backup due to BE5100 backup!
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","profile_id":"auto","web_password":"SR7410-Test-PW","auto_backup":true}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/connect(sr7410) = %d: %s", rec.Code, rec.Body.String())
	}
	if fw.downloads != 1 {
		t.Fatalf("expected fresh SR7410 auto-backup despite BE5100 backup at same IP, downloads=%d", fw.downloads)
	}
	var connResp struct {
		OK      bool                   `json:"ok"`
		Data    workflow.InspectResult `json:"data"`
		Profile profileView            `json:"profile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &connResp); err != nil {
		t.Fatal(err)
	}
	if connResp.Data.ProfileID != "sr7410" || connResp.Profile.ProfileID != "auto" || connResp.Profile.ActiveProfileID != "sr7410" || connResp.Profile.ProfilePinned {
		t.Fatalf("unexpected connect profile state: data.ProfileID=%q profile=%+v", connResp.Data.ProfileID, connResp.Profile)
	}

	// 3) Re-inspect while unpinned still auto-detects sr7410.
	rec = do(t, h, http.MethodPost, "/api/inspect", strings.NewReader(`{}`), hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"profile_id":"sr7410"`) {
		t.Fatalf("POST /api/inspect(sr7410) = %d: %s", rec.Code, rec.Body.String())
	}

	// 4) POST /api/config pins sr7410, rejects unknown ID, and supports unpinning back to auto.
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"profile_id":"unknown_model"}`), hdrs)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown profile_id = %d, want 400", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"profile_id":"sr7410"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("pin sr7410 = %d: %s", rec.Code, rec.Body.String())
	}
	if !srv.config().ProfilePinned || srv.config().ProfileID != "sr7410" {
		t.Fatalf("expected pinned sr7410, got %+v", srv.config())
	}
	loaded, _ := loadSavedProfile(profDir)
	if loaded.ProfileID != "sr7410" {
		t.Fatalf("persisted profile_id = %q, want sr7410", loaded.ProfileID)
	}
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"profile_id":"auto"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("unpin to auto = %d: %s", rec.Code, rec.Body.String())
	}
	if srv.config().ProfilePinned || srv.config().ProfileID != "" {
		t.Fatalf("expected unpinned auto, got %+v", srv.config())
	}
}

func (*stockTuningLocalUIFakeShell) HostKeyFingerprint() string { return "synthetic-board" }

type stockTuningLocalUIFakeShell struct {
	files   map[string][]byte
	mutated bool
}

func (s *stockTuningLocalUIFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "test -d "+workflow.ConfigDir):
		return "yes\n", "", 0, nil
	case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
		return "V1.0.0.7B4.8000\n", "", 0, nil
	case strings.Contains(cmd, "cat /proc/capability/boardtype"):
		return "type : SR7410\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k"):
		return "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
	case strings.Contains(cmd, "mv -f"):
		s.files[workflow.StockTuningAttestationPath] = s.files[workflow.StockTuningAttestationPath+".tmp"]
		return "", "", 0, nil
	case strings.Contains(cmd, "cat '"+workflow.StockTuningAttestationPath+"'"):
		if raw, ok := s.files[workflow.StockTuningAttestationPath]; ok {
			return string(raw), "", 0, nil
		}
		return "", "", 1, nil
	case strings.Contains(cmd, "cat '"+workflow.StockTuningJournalPath+"'"):
		return `{"schema_version":1,"firmware":"V1.0.0.7B4.8000","baseline":{"sysfs:/sys/class/net/br0/queues/rx-0/rps_cpus":{"kind":"sysfs","path":"/sys/class/net/br0/queues/rx-0/rps_cpus","orig_value":"0"}}}`, "", 0, nil
	case strings.Contains(cmd, "rps_cpus"):
		s.mutated = true
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (s *stockTuningLocalUIFakeShell) UploadBytes(_ context.Context, p string, d []byte, _ uint32) error {
	s.files[p] = append([]byte(nil), d...)
	return nil
}
func (s *stockTuningLocalUIFakeShell) DownloadBytes(_ context.Context, p string) ([]byte, error) {
	d, ok := s.files[p]
	if !ok {
		return nil, errors.New("missing")
	}
	return d, nil
}
func (*stockTuningLocalUIFakeShell) Close() error { return nil }

func TestStockTuningEndpointsChunkedDecodeAndroidGateAndUIWiring(t *testing.T) {
	workDir := t.TempDir()
	srProf, _ := ztecfg.ProfileByID("sr7410")
	xml := []byte(`<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	srBlob, err := ztecfg.Encode(xml, srProf.Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}
	bdir := filepath.Join(workDir, "backups", "20261218-120000-stock")
	_ = os.MkdirAll(bdir, 0o700)
	cfgPath := filepath.Join(bdir, "config.bin")
	_ = os.WriteFile(cfgPath, srBlob, 0o600)
	sum, sz, _ := workflow.FileDigest(cfgPath)
	clean := true
	_ = workflow.WriteManifest(bdir, workflow.Manifest{
		SchemaVersion: 1, Host: "192.168.5.1", ProfileID: "sr7410", Firmware: "V1.0.0.7B4.8000", SSHBinding: changeDigest("zteplus-backup-v1\x00" + sum + "\x00ssh\x00synthetic-board"),
		CleanStock: &clean, Files: []workflow.ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
	})

	sh := &stockTuningLocalUIFakeShell{files: map[string][]byte{}}
	srv := newTestServer(t)
	srv.baseWorkDir = workDir
	srv.platform = "android"
	deps := offlineDeps()
	deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil }
	deps.Probe = func(context.Context, string, int, time.Duration) bool { return true }
	srv.deps = deps
	h := srv.routes()

	// 1) Chunked POST (ContentLength = -1) with dry_run:true MUST decode and NOT mutate router!
	reqDry := httptest.NewRequest(http.MethodPost, "/api/stock-tuning/rollback", strings.NewReader(`{"dry_run":true}`))
	reqDry.Host = "127.0.0.1:12345"
	reqDry.ContentLength = -1
	reqDry.Header.Set("X-ZTEPlus-Token", srv.token)
	recDry := httptest.NewRecorder()
	h.ServeHTTP(recDry, reqDry)
	if recDry.Code != http.StatusOK || !strings.Contains(recDry.Body.String(), `"dry_run":true`) || !strings.Contains(recDry.Body.String(), `"内核网络参数"`) {
		t.Fatalf("chunked dry_run rollback = %d: %s", recDry.Code, recDry.Body.String())
	}
	if sh.mutated {
		t.Fatal("chunked dry_run=true rollback mutated router!")
	}

	// 2) Android authorize without external_exported=true fails closed; with external_exported=true succeeds
	//    and returns backup_clean_stock cleanly.
	reqDeny := httptest.NewRequest(http.MethodPost, "/api/stock-tuning/authorize", strings.NewReader(`{}`))
	reqDeny.Host = "127.0.0.1:12345"
	reqDeny.ContentLength = -1
	reqDeny.Header.Set("X-ZTEPlus-Token", srv.token)
	recDeny := httptest.NewRecorder()
	h.ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusInternalServerError {
		t.Fatalf("Android authorize without external_exported = %d, want 500: %s", recDeny.Code, recDeny.Body.String())
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/api/stock-tuning/authorize", strings.NewReader(`{"external_exported":true}`))
	reqOK.Host = "127.0.0.1:12345"
	reqOK.ContentLength = -1
	reqOK.Header.Set("X-ZTEPlus-Token", srv.token)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK ||
		!strings.Contains(recOK.Body.String(), `"profile_id":"sr7410"`) ||
		!strings.Contains(recOK.Body.String(), `"backup_clean_stock":true`) {
		t.Fatalf("Android authorize with external_exported=true = %d: %s", recOK.Code, recOK.Body.String())
	}

	// 2b) POST /api/inspect populates stock_tuning (attestation_valid, backup_clean_stock,
	//     baseline_count, changed_items) and silently mirrors the router journal locally.
	recInsp := do(t, h, http.MethodPost, "/api/inspect", strings.NewReader(`{}`), map[string]string{
		"X-ZTEPlus-Token": srv.token,
		"Content-Type":    "application/json",
	})
	if recInsp.Code != http.StatusOK {
		t.Fatalf("POST /api/inspect = %d: %s", recInsp.Code, recInsp.Body.String())
	}
	var inspPayload struct {
		OK   bool                   `json:"ok"`
		Data workflow.InspectResult `json:"data"`
	}
	if err := json.Unmarshal(recInsp.Body.Bytes(), &inspPayload); err != nil {
		t.Fatalf("decode inspect: %v", err)
	}
	if !inspPayload.OK || inspPayload.Data.StockTuning == nil {
		t.Fatalf("expected stock_tuning in inspect response: %s", recInsp.Body.String())
	}
	st := inspPayload.Data.StockTuning
	if !st.AttestationPresent || !st.AttestationValid || st.BaselineCount != 1 || st.JournalSource != "router" {
		t.Fatalf("unexpected stock_tuning in inspect: %+v", st)
	}
	if st.BackupCleanStock == nil || !*st.BackupCleanStock {
		t.Fatalf("expected BackupCleanStock=true in inspect, got %v", st.BackupCleanStock)
	}
	if len(st.ChangedItems) != 1 || st.ChangedItems[0] != "内核网络参数" {
		t.Fatalf("expected plain-Chinese changed_items, got %v", st.ChangedItems)
	}
	mirrorFile := filepath.Join(workDir, "stock-tuning-journals", "192.168.5.1-journal.json")
	if _, err := os.Stat(mirrorFile); err != nil {
		t.Fatalf("expected silent local journal mirror at %s: %v", mirrorFile, err)
	}

	// 3) Embedded UI wiring and terminology audit (plain Chinese, single merged rollback flow,
	//    trouble-only home rescue banner, disclaimer, zero jargon & zero forbidden terms).
	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := uiFiles.ReadFile("ui/app.css")
	if err != nil {
		t.Fatal(err)
	}
	html, js, css := string(htmlBytes), string(jsBytes), string(cssBytes)
	for _, want := range []string{
		`id="gateProfile"`,
		`id="profile-pill"`,
		`id="stock-tuning-rescue-banner"`,
		"ZTEPlus 控制台暂时打不开 · 可一键撤销 AI 的原厂修改",
		"查看并撤销 AI 修改",
		"彻底还原原厂",
		`id="btn-quick-stock-tuning"`,
		`id="card-stock-tuning" hidden`,
		`data-action="stock-tuning-rollback"`,
		"AI 原厂修改应急撤销",
		"撤销 AI 原厂修改",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("ui/index.html missing %q", want)
		}
	}
	for _, removed := range []string{
		`id="stock-tuning-android-wrap"`,
		`id="stockTuningExternalExported"`,
		`id="btn-stock-tuning-goto-vault"`,
		`id="btn-stock-tuning-authorize"`,
		`可选：向路由器写入备份核验记录`,
		`仅本机访问 · 127.0.0.1`,
	} {
		if strings.Contains(html, removed) {
			t.Errorf("ui/index.html should not contain removed block %q", removed)
		}
	}
	if strings.Contains(html, `id="stock-tuning-details"`) {
		t.Error("stock tuning card should no longer be buried inside collapsible stock-tuning-details")
	}
	if idxCard, idxVault := strings.Index(html, `id="card-stock-tuning"`), strings.Index(html, `id="card-backup-vault"`); idxCard < 0 || idxVault < 0 || idxCard > idxVault {
		t.Errorf("card-stock-tuning (%d) should appear above card-backup-vault (%d)", idxCard, idxVault)
	}
	if strings.Contains(html, `stock-tuning-rollback-dry`) || strings.Contains(js, `stock-tuning-rollback-dry`) {
		t.Error("old separate stock-tuning-rollback-dry button/action should be merged into single stock-tuning-rollback flow")
	}
	for _, want := range []string{
		`/api/stock-tuning/rollback`,
		`storage_mode === "app_internal"`,
		`storage_mode === "sandbox"`,
		`profile_id`,
		`!zteRunning && sshAuthed && !!st && baselineCount > 0`,
		`当前没有需要撤销的 AI 原厂修改`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("ui/app.js missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"伴侣",
		"代理",
		"SHA256SUMS",
		"SHA-256：",
		"摘要 ",
		"仅支持 BE5100",
		"仅限 BE5100",
		"签发冷备与救援凭证",
		"签发解锁凭证",
		"预演救援回滚",
		"SSH 一键救援回滚",
		"高阶运维与救援（v1.1）",
		"调优基线",
	} {
		if strings.Contains(html, forbidden) || strings.Contains(js, forbidden) || strings.Contains(css, forbidden) {
			t.Errorf("embedded UI contains forbidden wording %q", forbidden)
		}
	}

	// 4) Empty POST to /api/stock-tuning/rollback defaults to dry_run=true (fail-safe).
	reqEmpty := httptest.NewRequest(http.MethodPost, "/api/stock-tuning/rollback", nil)
	reqEmpty.Host = "127.0.0.1:12345"
	reqEmpty.Header.Set("X-ZTEPlus-Token", srv.token)
	recEmpty := httptest.NewRecorder()
	h.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK || !strings.Contains(recEmpty.Body.String(), `"dry_run":true`) {
		t.Fatalf("empty rollback POST should default to dry_run=true, got %d: %s", recEmpty.Code, recEmpty.Body.String())
	}

	// 5) Unpinned active profile is kept for display only (requestFromConfig sends "")
	//    and cleared when host changes via POST /api/config.
	srv.setConfig(serverConfig{Host: "192.168.5.1", WorkDir: workDir, ProfileID: "sr7410", ProfilePinned: false})
	if got := srv.requestFromConfig().ProfileID; got != "" {
		t.Fatalf("unpinned requestFromConfig().ProfileID = %q, want empty string", got)
	}
	recHost := do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.6.1"}`), map[string]string{
		"X-ZTEPlus-Token": srv.token,
		"Content-Type":    "application/json",
	})
	if recHost.Code != http.StatusOK {
		t.Fatalf("POST /api/config host swap = %d: %s", recHost.Code, recHost.Body.String())
	}
	if got := srv.config().ProfileID; got != "" {
		t.Fatalf("active unpinned ProfileID after host change = %q, want empty", got)
	}
}
