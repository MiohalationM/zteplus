package webadapter

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
)

func TestDownloadHTTPSArtifactRequiresSHA256ForBinaries(t *testing.T) {
	payload := []byte("fake-xz-payload-bytes")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write([]byte(`{"version":"1.0.0"}`))
		case "/zteplus.xz":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	// Empty SHA-256 on binary artifact must be rejected BEFORE any download.
	if _, err := downloadHTTPSArtifactWithClient(context.Background(), ts.Client(), ts.URL+"/zteplus.xz", ""); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("empty sha256 on binary = %v, want SHA-256 rejection", err)
	}

	// Short/malformed SHA-256 must be rejected.
	if _, err := downloadHTTPSArtifactWithClient(context.Background(), ts.Client(), ts.URL+"/zteplus.xz", "deadbeef"); err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatalf("short sha256 = %v, want 64-hex rejection", err)
	}

	// Empty SHA-256 on manifest.json is permitted (authenticated by Ed25519 signature).
	man, err := downloadHTTPSArtifactWithClient(context.Background(), ts.Client(), ts.URL+"/manifest.json", "")
	if err != nil || !strings.Contains(string(man), `"1.0.0"`) {
		t.Fatalf("manifest.json download = (%q, %v)", string(man), err)
	}

	// Valid 64-hex SHA-256 succeeds.
	got, err := downloadHTTPSArtifactWithClient(context.Background(), ts.Client(), ts.URL+"/zteplus.xz", wantHex)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("verified binary download = (%q, %v)", string(got), err)
	}

	// Mismatched 64-hex SHA-256 fails.
	badHex := strings.Repeat("0", 64)
	if badHex == wantHex {
		badHex = strings.Repeat("1", 64)
	}
	if _, err := downloadHTTPSArtifactWithClient(context.Background(), ts.Client(), ts.URL+"/zteplus.xz", badHex); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("mismatched sha256 = %v, want SHA-256 mismatch error", err)
	}
}

func TestProbeConsoleHTTP(t *testing.T) {
	if DefaultDeps().ProbeConsoleHTTP == nil {
		t.Fatal("DefaultDeps().ProbeConsoleHTTP is nil")
	}

	status := http.StatusOK
	body := `{"setup_required":true,"authenticated":false}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/state" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatalf("split host/port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("atoi port: %v", err)
	}

	if err := ProbeConsoleHTTP(context.Background(), host, port, 2*time.Second); err != nil {
		t.Fatalf("ProbeConsoleHTTP(200 JSON) = %v, want nil", err)
	}

	status = http.StatusServiceUnavailable
	if err := ProbeConsoleHTTP(context.Background(), host, port, 2*time.Second); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("ProbeConsoleHTTP(503) = %v, want HTTP 503 error", err)
	}

	status = http.StatusOK
	body = "<html>not json</html>"
	if err := ProbeConsoleHTTP(context.Background(), host, port, 2*time.Second); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Fatalf("ProbeConsoleHTTP(non-JSON) = %v, want JSON error", err)
	}
}

func TestNewArtifactHTTPClientPolicy(t *testing.T) {
	client := newArtifactHTTPClient()
	if client.Timeout != 0 {
		t.Fatalf("client.Timeout = %v, want 0 (managed by header/idle/max watchdogs)", client.Timeout)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("client.Transport = %T, want *http.Transport", client.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("tr.Proxy is nil, want http.ProxyFromEnvironment")
	}
	if reflect.ValueOf(tr.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("tr.Proxy is not http.ProxyFromEnvironment")
	}
	if tr.DialContext == nil {
		t.Fatal("tr.DialContext is nil")
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Fatalf("tr.TLSHandshakeTimeout = %v, want 10s", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != artifactHeaderTimeout {
		t.Fatalf("tr.ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, artifactHeaderTimeout)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLSClientConfig.MinVersion = %v, want TLS 1.2", tr.TLSClientConfig)
	}

	httpsReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "example.com"}}
	httpReq := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	if err := client.CheckRedirect(httpsReq, []*http.Request{httpsReq}); err != nil {
		t.Fatalf("HTTPS redirect rejected: %v", err)
	}
	if err := client.CheckRedirect(httpReq, []*http.Request{httpsReq}); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("HTTP downgrade redirect = %v, want HTTPS error", err)
	}
	if err := client.CheckRedirect(httpsReq, make([]*http.Request, 6)); err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("excessive redirects = %v, want redirect limit error", err)
	}
}

type countingCloseBody struct {
	io.ReadCloser
	closes atomic.Int32
}

func (c *countingCloseBody) Close() error {
	c.closes.Add(1)
	return c.ReadCloser.Close()
}

type countingCloseTransport struct {
	base http.RoundTripper
	last atomic.Pointer[countingCloseBody]
}

func (t *countingCloseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	wrapped := &countingCloseBody{ReadCloser: resp.Body}
	t.last.Store(wrapped)
	resp.Body = wrapped
	return resp, nil
}

func setArtifactTestTimeouts(t *testing.T, header, idle, max time.Duration) {
	t.Helper()
	origHeader, origIdle, origMax := artifactHeaderTimeout, artifactIdleStallTimeout, artifactMaxDownloadTimeout
	artifactHeaderTimeout, artifactIdleStallTimeout, artifactMaxDownloadTimeout = header, idle, max
	t.Cleanup(func() {
		artifactHeaderTimeout, artifactIdleStallTimeout, artifactMaxDownloadTimeout = origHeader, origIdle, origMax
	})
}

func TestDownloadHTTPSArtifactProgressAndWatchdog(t *testing.T) {
	chunk := []byte(strings.Repeat("a", 8192))
	fullPayload := make([]byte, 0, len(chunk)*5)
	for i := 0; i < 5; i++ {
		fullPayload = append(fullPayload, chunk...)
	}
	sum := sha256.Sum256(fullPayload)
	wantHex := hex.EncodeToString(sum[:])

	stallRelease := make(chan struct{})
	defer close(stallRelease)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/slow-steady.bin":
			w.Header().Set("Content-Length", strconv.Itoa(len(fullPayload)))
			w.WriteHeader(http.StatusOK)
			for i := 0; i < 5; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				fl.Flush()
				if i < 4 {
					select {
					case <-time.After(45 * time.Millisecond):
					case <-r.Context().Done():
						return
					}
				}
			}
		case "/stall.bin":
			w.Header().Set("Content-Length", strconv.Itoa(len(fullPayload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(chunk)
			fl.Flush()
			select {
			case <-stallRelease:
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	t.Run("slow_steady_download_exceeding_idle_timeout_succeeds_with_progress", func(t *testing.T) {
		setArtifactTestTimeouts(t, 2*time.Second, 120*time.Millisecond, 5*time.Second)

		rt := &countingCloseTransport{base: ts.Client().Transport}
		client := &http.Client{Transport: rt, Timeout: 0}

		type sample struct {
			downloaded, total, speed int64
		}
		var (
			mu      sync.Mutex
			samples []sample
		)
		ctx := workflow.WithDownloadProgress(context.Background(), func(downloaded, total, speedBps int64) {
			mu.Lock()
			samples = append(samples, sample{downloaded: downloaded, total: total, speed: speedBps})
			mu.Unlock()
		})

		got, err := downloadHTTPSArtifactWithClient(ctx, client, ts.URL+"/slow-steady.bin", wantHex)
		if err != nil {
			t.Fatalf("slow steady download failed: %v", err)
		}
		if len(got) != len(fullPayload) {
			t.Fatalf("got %d bytes, want %d", len(got), len(fullPayload))
		}
		body := rt.last.Load()
		if body == nil || body.closes.Load() != 1 {
			t.Fatalf("expected exactly 1 Close(), got %v", body)
		}
		mu.Lock()
		gotSamples := append([]sample(nil), samples...)
		mu.Unlock()
		if len(gotSamples) < 2 {
			t.Fatalf("expected multiple live progress callbacks, got %d: %+v", len(gotSamples), gotSamples)
		}
		last := gotSamples[len(gotSamples)-1]
		if last.downloaded != int64(len(fullPayload)) || last.total != int64(len(fullPayload)) {
			t.Fatalf("final progress sample = %+v, want downloaded=total=%d", last, len(fullPayload))
		}
		if last.speed <= 0 {
			t.Fatalf("expected positive sliding-window speed, got %+v", last)
		}
	})

	t.Run("mid_stream_stall_fails_promptly_and_closes_body_once", func(t *testing.T) {
		setArtifactTestTimeouts(t, 2*time.Second, 100*time.Millisecond, 5*time.Second)

		rt := &countingCloseTransport{base: ts.Client().Transport}
		client := &http.Client{Transport: rt, Timeout: 0}

		start := time.Now()
		_, err := downloadHTTPSArtifactWithClient(context.Background(), client, ts.URL+"/stall.bin", wantHex)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected idle stall error, got nil")
		}
		if !strings.Contains(err.Error(), "无新数据") || !strings.Contains(err.Error(), "已下载") {
			t.Fatalf("err = %q, want Chinese idle stall message", err.Error())
		}
		if elapsed > 2*time.Second {
			t.Fatalf("stall timeout took too long: %v", elapsed)
		}
		body := rt.last.Load()
		if body == nil || body.closes.Load() != 1 {
			closes := int32(-1)
			if body != nil {
				closes = body.closes.Load()
			}
			t.Fatalf("expected exactly 1 body Close() via sync.Once, got %d", closes)
		}
	})
}
