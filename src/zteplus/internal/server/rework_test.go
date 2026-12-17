package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/server"
)

func newTestHTTPServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

// TestSetupIsAtomicUnderConcurrency proves two concurrent first-time setup
// requests can never both succeed.
func TestSetupIsAtomicUnderConcurrency(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	s := server.New(be, server.Config{Listen: "127.0.0.1:0", CoreAPIBase: be.CoreAPIBase()})
	ts := newTestHTTPServer(t, s.Handler())

	const workers = 8
	var wg sync.WaitGroup
	statuses := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body, _ := json.Marshal(map[string]string{"password": "concurrent-setup-pass"})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			statuses[i] = resp.StatusCode
		}(i)
	}
	wg.Wait()
	created, conflicts := 0, 0
	for _, code := range statuses {
		switch code {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicts++
		}
	}
	if created != 1 || conflicts != workers-1 {
		t.Fatalf("setup race: created=%d conflicts=%d statuses=%v", created, conflicts, statuses)
	}
}

// coreProxyMutation sends one mutating /api/core request with optional Origin
// and CSRF headers.
func coreProxyMutation(t *testing.T, base string, jar []*http.Cookie, origin, csrf string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, base+"/api/core/proxies/PROXY",
		bytes.NewReader([]byte(`{"name":"香港 01"}`)))
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if csrf != "" {
		req.Header.Set(auth.CSRFHeader, csrf)
	}
	for _, ck := range jar {
		req.AddCookie(ck)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestCoreProxyMutationAuth(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()

	if code := coreProxyMutation(t, ts.URL, c.jar, "http://evil.example", c.csrf); code != http.StatusForbidden {
		t.Fatalf("cross-origin mutation accepted: %d", code)
	}
	if code := coreProxyMutation(t, ts.URL, c.jar, "", ""); code != http.StatusForbidden {
		t.Fatalf("headerless CSRF-less replay accepted: %d", code)
	}
	if code := coreProxyMutation(t, ts.URL, c.jar, "", c.csrf); code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Fatalf("valid CSRF rejected: %d", code)
	}
	// zashboard mutates same-origin without a CSRF header.
	if code := coreProxyMutation(t, ts.URL, c.jar, ts.URL, ""); code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Fatalf("same-origin zashboard mutation rejected: %d", code)
	}
	// An invalid CSRF header is always rejected, even same-origin.
	if code := coreProxyMutation(t, ts.URL, c.jar, ts.URL, "wrong-token"); code != http.StatusForbidden {
		t.Fatalf("invalid CSRF accepted: %d", code)
	}
}

func TestCoreProxyReadNeedsSession(t *testing.T) {
	_, _, ts := testServer(t, false)
	resp, err := http.Get(ts.URL + "/api/core/version")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated core read: %d", resp.StatusCode)
	}
}
