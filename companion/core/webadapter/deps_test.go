package webadapter

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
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
	if client.Timeout != 120*time.Second {
		t.Fatalf("client.Timeout = %v, want 120s", client.Timeout)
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
	if tr.ResponseHeaderTimeout != 12*time.Second {
		t.Fatalf("tr.ResponseHeaderTimeout = %v, want 12s", tr.ResponseHeaderTimeout)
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
