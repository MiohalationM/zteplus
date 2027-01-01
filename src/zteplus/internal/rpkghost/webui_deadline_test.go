package rpkghost

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

func TestPluginUIResponseWriteTimeoutClassification(t *testing.T) {
	reqNormal := httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/demo/", nil)
	reqWS := httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/demo/ws", nil)
	reqWS.Header.Set("Connection", "Upgrade")
	reqWS.Header.Set("Upgrade", "websocket")

	if d, unlim := pluginUIResponseWriteTimeout(reqWS, &http.Response{StatusCode: http.StatusSwitchingProtocols}); !unlim || d != 0 {
		t.Fatalf("101 upgrade = (%v, %v), want unlimited", d, unlim)
	}
	if d, unlim := pluginUIResponseWriteTimeout(reqNormal, &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}},
	}); !unlim || d != 0 {
		t.Fatalf("SSE = (%v, %v), want unlimited", d, unlim)
	}
	if d, unlim := pluginUIResponseWriteTimeout(reqNormal, &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Disposition": []string{`attachment; filename="cap.pcap"`}},
	}); unlim || d != pluginUIDownloadTimeout {
		t.Fatalf("attachment download = (%v, %v), want %v", d, unlim, pluginUIDownloadTimeout)
	}
	if d, unlim := pluginUIResponseWriteTimeout(reqNormal, &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
	}); unlim || d != pluginUIDownloadTimeout {
		t.Fatalf("octet-stream download = (%v, %v), want %v", d, unlim, pluginUIDownloadTimeout)
	}
	// Non-101 response to a WebSocket upgrade request must use the short regular write timeout,
	// even if upstream sends application/octet-stream.
	if d, unlim := pluginUIResponseWriteTimeout(reqWS, &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
	}); unlim || d != pluginUIWriteTimeout {
		t.Fatalf("non-101 WS fallback = (%v, %v), want %v", d, unlim, pluginUIWriteTimeout)
	}
	if d, unlim := pluginUIResponseWriteTimeout(reqNormal, &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}); unlim || d != pluginUIWriteTimeout {
		t.Fatalf("regular JSON = (%v, %v), want %v", d, unlim, pluginUIWriteTimeout)
	}
}

func TestServeUIEnforcesWriteDeadlineOnSlowNonUpgradeConsumerAndKeepsSSEAlive(t *testing.T) {
	origWrite := pluginUIWriteTimeout
	pluginUIWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { pluginUIWriteTimeout = origWrite })

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			chunk := bytes.Repeat([]byte("X"), 64<<10)
			for i := 0; i < 256; i++ { // 16 MiB total to fill kernel TCP send/recv buffers
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: first\n\n"))
			if fl != nil {
				fl.Flush()
			}
			// Sleep past pluginUIWriteTimeout (200 ms) to verify SSE remains unlimited.
			time.Sleep(350 * time.Millisecond)
			_, _ = w.Write([]byte("data: second\n\n"))
			if fl != nil {
				fl.Flush()
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	m := &Manager{
		plugins: map[string]*managedPlugin{
			"demo": {
				rec: &pluginRecord{
					ID: "demo",
					Manifest: rpkg.Manifest{
						ID:    "demo",
						Kind:  rpkg.KindPage,
						WebUI: &rpkg.WebUISpec{Port: port, Path: "/"},
					},
				},
				ports: activePorts{adminPort: port},
			},
		},
	}

	slowDone := make(chan time.Duration, 1)
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/rpkg-ui/demo")
		start := time.Now()
		if rest == "/slow" {
			defer func() {
				select {
				case slowDone <- time.Since(start):
				default:
				}
			}()
		}
		m.ServeUI(w, r, "demo", rest)
	}))
	defer host.Close()

	// 1. Slow consumer sends a WS upgrade request, receives non-101 200 OK with 16 MiB body,
	// and pauses reading without closing TCP socket. Host handler must exit promptly via write deadline.
	hostURL, err := url.Parse(host.URL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", hostURL.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	rawReq := fmt.Sprintf("GET /api/v1/rpkg-ui/demo/slow HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", hostURL.Host)
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200 OK") {
		t.Fatalf("expected 200 OK status line, got %q err=%v", statusLine, err)
	}
	// Stop reading now while keeping the TCP connection open.
	select {
	case elapsed := <-slowDone:
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("host ServeUI took too long to abort slow consumer: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("host ServeUI handler hung on slow non-101 consumer despite finite write deadline")
	}

	// 2. SSE response stays open past pluginUIWriteTimeout and delivers both events cleanly.
	resp, err := http.Get(host.URL + "/api/v1/rpkg-ui/demo/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read SSE body: %v", err)
	}
	gotSSE := buf.String()
	if !strings.Contains(gotSSE, "data: first") || !strings.Contains(gotSSE, "data: second") {
		t.Fatalf("SSE stream truncated prematurely: %q", gotSSE)
	}
}
