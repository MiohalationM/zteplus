package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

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
	s := server.New(be, server.Config{Listen: "127.0.0.1:0"})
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
