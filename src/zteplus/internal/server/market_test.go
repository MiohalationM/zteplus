package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type marketTransport func(*http.Request) (*http.Response, error)

func (f marketTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func makeMarketDemoRPKG(t *testing.T) ([]byte, string) {
	t.Helper()
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(`{"format":1,"id":"demo","name":"Demo","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh"}`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755)
	pub, priv, _ := rpkg.GenerateKeypair()
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz", PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), rpkg.FormatPublicKey(pub)
}

func TestMarketOffline(t *testing.T) {
	for _, name := range []string{"user/..", "user/.", "other/path/a", "user/@host", "https://example.test", "foo/bar?x", "foo/bar#x"} {
		if validRepo(name) {
			t.Fatal(name)
		}
	}
	pkgBytes, key := makeMarketDemoRPKG(t)
	fail := false
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
			t.Fatal("unexpected target or credentials")
		}
		var body []byte
		status := 200
		header := http.Header{}
		switch req.URL.Path {
		case "/search/repositories":
			if req.URL.Query().Get("q") != "topic:zteplus-plugin archived:false demo" {
				t.Fatal("missing topic")
			}
			body = []byte(`{"items":[{"full_name":"a/demo","description":"only this","unknown":"discard"},{"full_name":"a/old","archived":true}]}`)
		case "/repos/a/demo/releases/latest":
			body = []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"a.rpkg","size":%d},{"state":"uploaded","id":5,"name":"a.pub","size":%d},{"state":"uploaded","name":"ignore.exe","size":1,"id":6}]}`, len(pkgBytes), len(key)))
		case "/repos/a/demo/releases/assets/5":
			body = []byte(key)
		case "/repos/a/demo/releases/assets/4":
			if req.Header.Get("Accept") != "application/octet-stream" {
				t.Fatal("unexpected accept")
			}
			body = pkgBytes
			if fail {
				status = 302
				header.Set("Location", "https://other.invalid/bad")
			}
		default:
			t.Fatal("unexpected route: " + req.URL.Path)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: header, ContentLength: int64(len(body)), Request: req}, nil
	})
	client := &http.Client{Transport: transport, CheckRedirect: marketRedirect}
	run := func(q marketQuery, want bool) string {
		t.Helper()
		w := httptest.NewRecorder()
		err := serveMarket(t.Context(), w, client, q, nil)
		if (err == nil) != want {
			t.Fatalf("serveMarket(%+v) err=%v wantOK=%v", q, err, want)
		}
		return w.Body.String()
	}
	rows := run(marketQuery{Query: "demo"}, true)
	if !strings.Contains(rows, "a/demo") || strings.Contains(rows, "old") || strings.Contains(rows, "discard") {
		t.Fatal("bad projection")
	}
	q := marketQuery{Repo: "a/demo"}
	if strings.Contains(run(q, true), "ignore.exe") {
		t.Fatal("unrelated file")
	}
	// Download & inspect WITHOUT key succeeds (optional signature!).
	q.Package = 4
	if out := run(q, true); !strings.Contains(out, `"signed_unverified"`) {
		t.Fatalf("expected signed_unverified without pubkey, got %s", out)
	}
	// Download & inspect WITH matching key verifies!
	q.Key = 5
	if out := run(q, true); !strings.Contains(out, `"verified"`) {
		t.Fatalf("expected verified with pubkey, got %s", out)
	}
	// Disallowed redirect target is rejected.
	fail = true
	run(q, false)
}

type countingReadCloser struct {
	r io.Reader
	n int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReadCloser) Close() error { return nil }

func buildMultipartUpload(t *testing.T, filename string, payload []byte) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("package", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

func TestTmpfsCopyBudgetAndUploadFailClosed(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })

	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	// Direct budget helper checks.
	tmpFreeSpace = func(string) (int64, error) { return 0, errors.New("statfs failed") }
	if _, err := tmpfsCopyBudget(config.DefaultFlashFloorBytes); err == nil {
		t.Fatal("expected error when FreeSpace fails")
	}
	tmpFreeSpace = func(string) (int64, error) { return config.DefaultFlashFloorBytes, nil }
	if _, err := tmpfsCopyBudget(config.DefaultFlashFloorBytes); err == nil {
		t.Fatal("expected error when free == floor")
	}
	const free6MiB = int64(6 << 20)
	wantBudget := free6MiB - config.DefaultFlashFloorBytes
	tmpFreeSpace = func(string) (int64, error) { return free6MiB, nil }
	if got, err := tmpfsCopyBudget(config.DefaultFlashFloorBytes); err != nil || got != wantBudget {
		t.Fatalf("tmpfsCopyBudget(6MiB)=(%d,%v) want (%d,nil)", got, err, wantBudget)
	}
	tmpFreeSpace = func(string) (int64, error) { return 100 << 20, nil }
	if got, err := tmpfsCopyBudget(config.DefaultFlashFloorBytes); err != nil || got != rpkg.MaxPackage {
		t.Fatalf("tmpfsCopyBudget(100MiB)=(%d,%v) want (%d,nil)", got, err, rpkg.MaxPackage)
	}

	s := &Server{}

	// 1. FreeSpace error fails closed with 503 temp_unavailable and writes zero temp files.
	tmpFreeSpace = func(string) (int64, error) { return 0, errors.New("statfs unavailable") }
	ct, body := buildMultipartUpload(t, "demo.rpkg", []byte("small-payload"))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/inspect", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	s.handleRPKGUpload(w, req, false)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "temp_unavailable") {
		t.Fatalf("FreeSpace error upload=%d %s want 503 temp_unavailable", w.Code, w.Body.String())
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected zero temp files on FreeSpace error, entries=%v err=%v", entries, err)
	}

	// 2. Low tmpfs (6 MiB free, 2.5 MiB floor -> 3.5 MiB budget) rejects 4 MiB upload with 503,
	// stops reading before the full 4 MiB payload, and removes temp file cleanly.
	tmpFreeSpace = func(string) (int64, error) { return free6MiB, nil }
	payload4MiB := bytes.Repeat([]byte("A"), 4<<20)
	ct, body = buildMultipartUpload(t, "big.rpkg", payload4MiB)
	counter := &countingReadCloser{r: bytes.NewReader(body)}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/inspect", nil)
	req.Body = counter
	req.Header.Set("Content-Type", ct)
	w = httptest.NewRecorder()
	s.handleRPKGUpload(w, req, false)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "temp_unavailable") {
		t.Fatalf("low tmpfs upload=%d %s want 503 temp_unavailable", w.Code, w.Body.String())
	}
	// multipart.Reader uses a small internal bufio buffer (4 KiB), so allow a modest buffer margin
	// while still proving LimitReader stopped well short of consuming the 4 MiB upload.
	if counter.n > wantBudget+(64<<10) {
		t.Fatalf("upload read %d bytes, expected <= %d (budget=%d)", counter.n, wantBudget+(64<<10), wantBudget)
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected temp file cleaned up after low tmpfs rejection, entries=%v err=%v", entries, err)
	}
}

type marketGateStubBackend struct {
	Backend
	client     *http.Client
	pkgBusy    bool
	pkgRelease int
	status     model.Status
}

func (b *marketGateStubBackend) MarketClient() *http.Client { return b.client }
func (b *marketGateStubBackend) Status() model.Status       { return b.status }

func (b *marketGateStubBackend) TryPackageWork() (func(), bool) {
	if b.pkgBusy {
		return nil, false
	}
	return func() { b.pkgRelease++ }, true
}

func TestMarketDownloadGateAndFailClosedTmpfs(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })

	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	pkgBytes, _ := makeMarketDemoRPKG(t)
	assetDownloads := 0
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		var body []byte
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body = []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"a.rpkg","size":%d}]}`, len(pkgBytes)))
		case "/repos/a/demo/releases/assets/4":
			assetDownloads++
			body = pkgBytes
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(bytes.NewReader(body)),
			Header:        http.Header{},
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	hc := &http.Client{Transport: transport, CheckRedirect: marketRedirect}

	stub := &marketGateStubBackend{client: hc}
	s := &Server{be: stub}

	callMarket := func(payload string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		return w
	}

	// 1. Holding s.rpkgGate blocks market package download with 409 busy without hitting GitHub.
	if !s.rpkgGate.TryLock() {
		t.Fatal("failed to lock rpkgGate for test")
	}
	w := callMarket(`{"repo":"a/demo","package":4}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"busy"`) {
		t.Fatalf("market download while rpkgGate held=%d %s want 409 busy", w.Code, w.Body.String())
	}
	if assetDownloads != 0 {
		t.Fatalf("asset download started despite rpkgGate held: %d", assetDownloads)
	}
	// Listing releases (package == 0) is still permitted while upload gate is held.
	w = callMarket(`{"repo":"a/demo"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("market list while rpkgGate held=%d %s want 200", w.Code, w.Body.String())
	}
	s.rpkgGate.Unlock()

	// 2. Busy TryPackageWork() returns 409 busy and releases s.rpkgGate cleanly.
	stub.pkgBusy = true
	w = callMarket(`{"repo":"a/demo","package":4}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"busy"`) {
		t.Fatalf("market download while TryPackageWork busy=%d %s want 409 busy", w.Code, w.Body.String())
	}
	if !s.rpkgGate.TryLock() {
		t.Fatal("s.rpkgGate leaked after TryPackageWork rejected")
	}
	s.rpkgGate.Unlock()
	stub.pkgBusy = false

	// 3. tmpFreeSpace error fails closed before downloading asset.
	tmpFreeSpace = func(string) (int64, error) { return 0, errors.New("statfs failed") }
	w = httptest.NewRecorder()
	if err := serveMarket(t.Context(), w, hc, marketQuery{Repo: "a/demo", Package: 4}, nil); err == nil {
		t.Fatal("expected serveMarket error when tmpFreeSpace fails")
	}
	if assetDownloads != 0 {
		t.Fatalf("asset downloaded despite tmpFreeSpace error: %d", assetDownloads)
	}

	// 4. Insufficient tmpfs fails closed before downloading asset.
	tmpFreeSpace = func(string) (int64, error) { return int64(len(pkgBytes)) + config.DefaultFlashFloorBytes - 1, nil }
	w = httptest.NewRecorder()
	if err := serveMarket(t.Context(), w, hc, marketQuery{Repo: "a/demo", Package: 4}, nil); err == nil {
		t.Fatal("expected serveMarket error when tmpfs insufficient")
	}
	if assetDownloads != 0 {
		t.Fatalf("asset downloaded despite insufficient tmpfs: %d", assetDownloads)
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected zero temp files, entries=%v err=%v", entries, err)
	}
}

func TestMarketSortAndEnrichedMetadata(t *testing.T) {
	var seen []string
	longBody := strings.Repeat("更新", 700) // 1400 runes -> must truncate to <= 1200 runes
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.RequestURI())
		var body []byte
		switch req.URL.Path {
		case "/search/repositories":
			body = []byte(`{"items":[
				{
					"full_name":"a/rich",
					"description":"rich plugin",
					"stargazers_count":42,
					"forks_count":7,
					"updated_at":"2026-12-20T10:00:00Z",
					"pushed_at":"2026-12-21T10:00:00Z",
					"topics":["dns","privacy","t3","t4","t5","t6","t7","t8","t9","t10","t11","t12","t13","zteplus-cat-network","zteplus-lite","zteplus-usb","this-topic-is-way-too-long-to-keep-in-output"],
					"html_url":"https://github.com/a/rich"
				},
				{
					"full_name":"a/unsafe",
					"description":"bad url",
					"stargazers_count":1,
					"pushed_at":"2026-12-19T00:00:00Z",
					"topics":["  ","valid"],
					"html_url":"https://evil.example/a/unsafe"
				},
				{
					"full_name":"a/js",
					"description":"js url",
					"html_url":"javascript:alert(1)"
				}
			]}`)
		case "/repos/a/rich/releases/latest":
			payload := map[string]any{
				"tag_name":     "v2.1.0",
				"name":         "Release 2.1",
				"published_at": "2026-12-22T08:00:00Z",
				"html_url":     "https://github.com/a/rich/releases/tag/v2.1.0",
				"body":         "  line1\r\n" + longBody + "  ",
				"assets": []map[string]any{
					{"state": "uploaded", "id": 1, "name": "rich-arm64.rpkg", "size": 100, "download_count": 120},
					{"state": "uploaded", "id": 2, "name": "rich-any.rpkg", "size": 80, "download_count": 30},
					{"state": "uploaded", "id": 3, "name": "rich.pub", "size": 64, "download_count": 99},
					{"state": "uploaded", "id": 4, "name": "ignore.zip", "size": 10, "download_count": 500},
				},
			}
			var err error
			body, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(bytes.NewReader(body)),
			Header:        http.Header{},
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	hc := &http.Client{Transport: transport, CheckRedirect: marketRedirect}
	stub := &marketGateStubBackend{client: hc}
	s := &Server{be: stub}

	call := func(payload string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		return w
	}

	// Invalid sort is rejected with 400 invalid_market before calling GitHub.
	w := call(`{"sort":"downloads"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_market"`) {
		t.Fatalf("expected 400 invalid_market for bad sort, got %d %s", w.Code, w.Body.String())
	}
	if len(seen) != 0 {
		t.Fatalf("unexpected upstream calls for invalid sort: %v", seen)
	}

	// Empty query with default sort -> sort=stars&order=desc.
	w = call(`{"query":""}`)
	if w.Code != http.StatusOK {
		t.Fatalf("default empty search failed: %d %s", w.Code, w.Body.String())
	}
	var repos []marketRepo
	if err := json.Unmarshal(w.Body.Bytes(), &repos); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen[0], "sort=stars&order=desc") {
		t.Fatalf("expected default empty search sorted by stars, got %s", seen[0])
	}
	if len(repos) != 3 {
		t.Fatalf("expected 3 repos, got %d", len(repos))
	}
	rich := repos[0]
	if rich.Forks != 7 || rich.UpdatedAt != "2026-12-20T10:00:00Z" || rich.PushedAt != "2026-12-21T10:00:00Z" ||
		rich.HTMLURL != "https://github.com/a/rich" || len(rich.Topics) != 12 {
		t.Fatalf("unexpected enriched repo: %+v", rich)
	}
	wantPriority := []string{"zteplus-cat-network", "zteplus-lite", "zteplus-usb"}
	for _, want := range wantPriority {
		found := false
		for _, got := range rich.Topics {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("priority topic %q dropped from %v", want, rich.Topics)
		}
	}
	if rich.Topics[0] != "dns" || rich.Topics[8] != "t9" || rich.Topics[9] != "zteplus-cat-network" ||
		rich.Topics[10] != "zteplus-lite" || rich.Topics[11] != "zteplus-usb" {
		t.Fatalf("unexpected topic ordering/preservation: %v", rich.Topics)
	}
	if repos[1].HTMLURL != "" || repos[1].UpdatedAt != "2026-12-19T00:00:00Z" || len(repos[1].Topics) != 1 || repos[1].Topics[0] != "valid" {
		t.Fatalf("expected unsafe URL cleared and pushed_at fallback, got %+v", repos[1])
	}
	if repos[2].HTMLURL != "" {
		t.Fatalf("expected javascript URL cleared, got %+v", repos[2])
	}

	// Keyword with default sort -> omits sort= (best match).
	if w := call(`{"query":"dns"}`); w.Code != http.StatusOK {
		t.Fatalf("keyword default sort failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(seen[1], "sort=") {
		t.Fatalf("expected default keyword search to omit sort, got %s", seen[1])
	}

	// Explicit sort=updated.
	if w := call(`{"query":"dns","sort":"updated"}`); w.Code != http.StatusOK {
		t.Fatalf("sort=updated failed: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(seen[2], "sort=updated&order=desc") {
		t.Fatalf("expected sort=updated&order=desc, got %s", seen[2])
	}

	// Explicit sort=stars with keyword.
	if w := call(`{"query":"dns","sort":"stars"}`); w.Code != http.StatusOK {
		t.Fatalf("sort=stars failed: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(seen[3], "sort=stars&order=desc") {
		t.Fatalf("expected sort=stars&order=desc, got %s", seen[3])
	}

	// Explicit sort=best with empty query omits sort=.
	if w := call(`{"query":"","sort":"best"}`); w.Code != http.StatusOK {
		t.Fatalf("sort=best failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(seen[4], "sort=") {
		t.Fatalf("expected sort=best to omit sort, got %s", seen[4])
	}

	// Release metadata enrichment: downloads, total_downloads (.rpkg only), published_at, truncated body.
	w = call(`{"repo":"a/rich"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("release fetch failed: %d %s", w.Code, w.Body.String())
	}
	var rel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
		t.Fatal(err)
	}
	if rel.Name != "Release 2.1" || rel.PublishedAt != "2026-12-22T08:00:00Z" ||
		rel.HTMLURL != "https://github.com/a/rich/releases/tag/v2.1.0" || rel.TotalDownloads != 150 {
		t.Fatalf("unexpected release metadata: name=%q pub=%q url=%q total=%d", rel.Name, rel.PublishedAt, rel.HTMLURL, rel.TotalDownloads)
	}
	if rel.RecommendedPackageID != 1 || rel.HostArch != marketHostArch() {
		t.Fatalf("unexpected recommendation metadata: rec=%d arch=%q", rel.RecommendedPackageID, rel.HostArch)
	}
	if len(rel.Assets) != 3 || rel.Assets[0].Downloads != 120 || rel.Assets[1].Downloads != 30 || rel.Assets[2].Downloads != 99 {
		t.Fatalf("unexpected release assets: %+v", rel.Assets)
	}
	if !strings.HasPrefix(rel.Body, "line1\n") || !strings.HasSuffix(rel.Body, "…") || utf8.RuneCountInString(rel.Body) > 1200 {
		t.Fatalf("unexpected sanitized release body: runes=%d head=%q tail=%q",
			utf8.RuneCountInString(rel.Body), rel.Body[:min(len(rel.Body), 20)], rel.Body[max(0, len(rel.Body)-10):])
	}
}

type marketDispatchStubBackend struct {
	*marketGateStubBackend
	rpkgBackend
	inv rpkghost.Inventory
}

func (b *marketDispatchStubBackend) RPKGList() rpkghost.Inventory { return b.inv }

func TestClassifyMarketAsset(t *testing.T) {
	cases := []struct {
		name    string
		arch    string
		variant string
	}{
		{"tailscale-arm64.rpkg", "arm64", ""},
		{"tailscale-arm64-slim.rpkg", "arm64", "slim"},
		{"tailscale-aarch64-full.rpkg", "arm64", "full"},
		{"demo-arm64-mini.rpkg", "arm64", "slim"},
		{"demo-arm64-compact.rpkg", "arm64", "slim"},
		{"demo-arm64-small.rpkg", "arm64", "slim"},
		{"demo-arm64-complete.rpkg", "arm64", "full"},
		{"demo-arm64-plus.rpkg", "arm64", "full"},
		{"demo-lite.rpkg", "armv5", ""},
		{"demo-arm5.rpkg", "armv5", ""},
		{"demo-arm.rpkg", "armv5", ""},
		{"demo-armv6.rpkg", "other", ""},
		{"demo-linux-armv5-soft.rpkg", "armv5", ""},
		{"demo-arm64-lite.rpkg", "arm64", "slim"},
		{"demo-lite-aarch64.rpkg", "arm64", "slim"},
		{"demo-amd64-lite.rpkg", "other", "slim"},
		{"demo-any-lite.rpkg", "any", "slim"},
		{"demo-full-arm5.rpkg", "armv5", "full"},
		{"mini-dns-arm64.rpkg", "arm64", ""},
		{"demo-mini-dns-arm64.rpkg", "arm64", ""},
		{"full-dns-arm64.rpkg", "arm64", ""},
		{"lite-dns-arm64.rpkg", "arm64", ""},
		{"demo-slim-dns-arm64.rpkg", "arm64", ""},
		{"demo-all.rpkg", "any", ""},
		{"demo-armv5.rpkg", "armv5", ""},
		{"demo-armv5_soft.rpkg", "armv5", ""},
		{"demo-armhf-lite.rpkg", "other", "slim"},
		{"demo-armel.rpkg", "armv5", ""},
		{"demo-armv7.rpkg", "other", ""},
		{"demo-armhf.rpkg", "other", ""},
		{"demo-x86_64.rpkg", "other", ""},
		{"demo-amd64.rpkg", "other", ""},
		{"demo-mipsle.rpkg", "other", ""},
		{"demo-riscv64.rpkg", "other", ""},
		{"demo-any.rpkg", "any", ""},
		{"demo-noarch.rpkg", "any", ""},
		{"demo.rpkg", "", ""},
		{"DEMO_ARM64_SLIM.RPKG", "arm64", "slim"},
		{"demo-shared.rpkg", "", "shared"},
		{"demo-arm64-shared.rpkg", "arm64", "shared"},
		{"demo-any-shared.rpkg", "any", "shared"},
		{"demo-thin.rpkg", "", "shared"},
		{"demo-box.rpkg", "", "shared"},
		{"demo-arm64-box.rpkg", "arm64", "shared"},
		{"demo-thin-arm64.rpkg", "arm64", "shared"},
		{"DEMO_ARM64_SHARED.RPKG", "arm64", "shared"},
		{"shared-dns-arm64.rpkg", "arm64", ""},
		{"box-dns-arm64.rpkg", "arm64", ""},
		{"shared.rpkg", "", ""},
	}
	for _, tc := range cases {
		arch, variant := classifyMarketAsset(tc.name)
		if arch != tc.arch || variant != tc.variant {
			t.Errorf("classifyMarketAsset(%q)=(%q,%q) want (%q,%q)", tc.name, arch, variant, tc.arch, tc.variant)
		}
	}
}

func TestSelectMarketPackage(t *testing.T) {
	const MiB = int64(1 << 20)
	dualAssets := []marketAsset{
		{ID: 1, Name: "tailscale-arm64.rpkg", Size: 19 * MiB, State: "uploaded"},
		{ID: 2, Name: "tailscale-arm64-slim.rpkg", Size: 6 * MiB, State: "uploaded"},
		{ID: 3, Name: "tailscale-armv5-slim.rpkg", Size: 5 * MiB, State: "uploaded"},
		{ID: 4, Name: "tailscale.pub", Size: 64, State: "uploaded"},
	}

	// 1. Big flash (30 MiB free -> 27.5 MiB installable): picks full.
	ann, rec, reason, budget, amb := selectMarketPackage(dualAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 1 || amb || budget != 30*MiB-config.DefaultFlashFloorBytes-64*1024 {
		t.Fatalf("big flash got rec=%+v amb=%v budget=%d", rec, amb, budget)
	}
	if ann[0].Variant != "full" || !ann[0].ArchMatch || !ann[0].FitsStorage ||
		ann[1].Variant != "slim" || !ann[1].ArchMatch || !ann[1].FitsStorage ||
		ann[2].ArchMatch || ann[3].ArchMatch || ann[3].Variant != "" {
		t.Fatalf("big flash annotations=%+v", ann)
	}
	if reason != "本机空间充裕，已自动匹配完整版" {
		t.Fatalf("unexpected big flash reason: %q", reason)
	}

	// 2. Tight flash BE5100 (10 MiB free -> 7.5 MiB installable): falls back to slim.
	ann, rec, reason, budget, amb = selectMarketPackage(dualAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  10 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 2 || amb || ann[0].FitsStorage || !ann[1].FitsStorage || ann[0].Variant != "full" || ann[1].Variant != "slim" {
		t.Fatalf("tight flash got rec=%+v amb=%v ann=%+v", rec, amb, ann)
	}
	if !strings.Contains(reason, "已自动匹配精简版") || !strings.Contains(reason, formatCompactMiB(budget)) {
		t.Fatalf("unexpected tight flash reason: %q (budget=%d)", reason, budget)
	}

	// 3. Installed slim upgrade on tight flash (3.4 MiB free -> 0.9 MiB installable + 6.0 MiB reclaimable).
	const free34 = 34 * MiB / 10
	ann, rec, _, budget, amb = selectMarketPackage(dualAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  free34,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		ReclaimableBytes: 6 * MiB,
	})
	if rec.ID != 2 || amb || !ann[1].FitsStorage || ann[0].FitsStorage || budget < 6*MiB {
		t.Fatalf("slim upgrade got rec=%+v amb=%v budget=%d ann=%+v", rec, amb, budget, ann)
	}

	// 4. Insufficient space for even slim (3.0 MiB free, fresh install).
	ann, rec, reason, _, amb = selectMarketPackage(dualAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  3 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 0 || !amb || ann[0].FitsStorage || ann[1].FitsStorage || !strings.Contains(reason, "当前可用空间不足") {
		t.Fatalf("no-space got rec=%+v amb=%v reason=%q ann=%+v", rec, amb, reason, ann)
	}

	// 5. Ambiguous dual same-arch same-variant assets.
	_, rec, _, _, amb = selectMarketPackage([]marketAsset{
		{ID: 21, Name: "foo-arm64-a.rpkg", Size: 2 * MiB, State: "uploaded"},
		{ID: 22, Name: "foo-arm64-b.rpkg", Size: 2 * MiB, State: "uploaded"},
	}, marketHostInfo{Arch: "arm64", PluginFreeBytes: 20 * MiB, PluginFloorBytes: config.DefaultFlashFloorBytes})
	if rec.ID != 21 || !amb {
		t.Fatalf("ambiguous got rec=%+v amb=%v", rec, amb)
	}

	// 6. Single-variant arm64 + lite keeps Variant empty and marks lite ArchMatch=false.
	ann, rec, reason, _, amb = selectMarketPackage([]marketAsset{
		{ID: 31, Name: "demo-arm64.rpkg", Size: MiB, State: "uploaded"},
		{ID: 32, Name: "demo-lite.rpkg", Size: MiB, State: "uploaded"},
	}, marketHostInfo{Arch: "arm64", PluginFreeBytes: -1, PluginFloorBytes: config.DefaultFlashFloorBytes})
	if rec.ID != 31 || amb || ann[0].Variant != "" || !ann[0].ArchMatch || ann[1].ArchMatch || reason != "已自动匹配本机架构" {
		t.Fatalf("single-variant got rec=%+v amb=%v reason=%q ann=%+v", rec, amb, reason, ann)
	}

	// 7. Unspecified arch fallback when no arm64/any exists.
	ann, rec, _, _, amb = selectMarketPackage([]marketAsset{
		{ID: 41, Name: "demo.rpkg", Size: MiB, State: "uploaded"},
	}, marketHostInfo{Arch: "arm64", PluginFreeBytes: -1, PluginFloorBytes: config.DefaultFlashFloorBytes})
	if rec.ID != 41 || amb || !ann[0].ArchMatch {
		t.Fatalf("unspecified fallback got rec=%+v amb=%v ann=%+v", rec, amb, ann)
	}

	// 8. Only incompatible arch assets fail closed.
	ann, rec, reason, _, amb = selectMarketPackage([]marketAsset{
		{ID: 51, Name: "demo-lite.rpkg", Size: MiB, State: "uploaded"},
		{ID: 52, Name: "demo-x86_64.rpkg", Size: MiB, State: "uploaded"},
	}, marketHostInfo{Arch: "arm64", PluginFreeBytes: 20 * MiB, PluginFloorBytes: config.DefaultFlashFloorBytes})
	if rec.ID != 0 || !amb || ann[0].ArchMatch || ann[1].ArchMatch || reason == "" {
		t.Fatalf("incompatible got rec=%+v amb=%v reason=%q ann=%+v", rec, amb, reason, ann)
	}
}

func TestHandleMarketAutoDispatchReclaimable(t *testing.T) {
	const MiB = int64(1 << 20)
	const free34 = 34 * MiB / 10
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`{"tag_name":"v2.0","assets":[
			{"state":"uploaded","id":101,"name":"ts-arm64.rpkg","size":%d},
			{"state":"uploaded","id":102,"name":"ts-arm64-slim.rpkg","size":%d},
			{"state":"uploaded","id":103,"name":"ts.pub","size":64}
		]}`, 19*MiB, 6*MiB)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(strings.NewReader(body)),
			Header:        http.Header{},
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	base := &marketGateStubBackend{
		client: &http.Client{Transport: transport, CheckRedirect: marketRedirect},
		status: model.Status{
			Storage: model.StorageStatus{
				PluginFreeBytes:        free34,
				PluginFloorBytes:       config.DefaultFlashFloorBytes,
				PluginInstallableBytes: free34 - config.DefaultFlashFloorBytes,
			},
		},
	}
	be := &marketDispatchStubBackend{
		marketGateStubBackend: base,
		inv: rpkghost.Inventory{
			Items: []rpkghost.Item{{ID: "ts", MarketRepo: "Example/TS", DiskBytes: 6 * MiB}},
		},
	}
	s := &Server{be: be}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"example/ts"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.handleMarket(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("handleMarket failed: %d %s", w.Code, w.Body.String())
	}
	var rel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
		t.Fatal(err)
	}
	if rel.RecommendedPackageID != 102 || rel.PluginFreeBytes != free34 || rel.PluginBudgetBytes < 6*MiB || rel.HostArch != marketHostArch() {
		t.Fatalf("unexpected release dispatch: %+v", rel)
	}
	if rel.Assets[0].Variant != "full" || rel.Assets[0].FitsStorage || rel.Assets[1].Variant != "slim" || !rel.Assets[1].FitsStorage {
		t.Fatalf("unexpected asset flags: %+v", rel.Assets)
	}
	if len(rel.InstalledRuntimes) != 0 {
		t.Fatalf("expected empty installed_runtimes when no runtime installed, got %v", rel.InstalledRuntimes)
	}
	if strings.Contains(w.Body.String(), "installed_runtimes") {
		t.Fatalf("expected installed_runtimes omitted when empty, got %s", w.Body.String())
	}
}

func TestSelectMarketPackageSharedRuntime(t *testing.T) {
	const MiB = int64(1 << 20)
	triAssets := []marketAsset{
		{ID: 1, Name: "ddns-arm64.rpkg", Size: 12 * MiB, State: "uploaded"},
		{ID: 2, Name: "ddns-arm64-slim.rpkg", Size: 5 * MiB, State: "uploaded"},
		{ID: 3, Name: "ddns-any-shared.rpkg", Size: 2 * 1024, State: "uploaded"},
		{ID: 4, Name: "ddns-armv5-shared.rpkg", Size: 2 * 1024, State: "uploaded"},
	}

	// 1. HasSharedRuntime == true prefers shared over full and slim.
	ann, rec, reason, _, amb := selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		HasSharedRuntime: true,
	})
	if rec.ID != 3 || amb {
		t.Fatalf("shared runtime host got rec=%+v amb=%v", rec, amb)
	}
	if ann[0].Variant != "full" || ann[1].Variant != "slim" || ann[2].Variant != "shared" || ann[3].ArchMatch {
		t.Fatalf("unexpected variant annotations: %+v", ann)
	}
	if reason != "已装官方公共组件，推荐轻量版（省闪存与内存）" {
		t.Fatalf("unexpected shared runtime reason: %q", reason)
	}

	// 2. InstalledRuntimes non-empty (even if HasSharedRuntime is false) still prefers shared.
	_, rec, reason, _, amb = selectMarketPackage(triAssets, marketHostInfo{
		Arch:              "arm64",
		PluginFreeBytes:   30 * MiB,
		PluginFloorBytes:  config.DefaultFlashFloorBytes,
		InstalledRuntimes: map[string]string{"zteplus-box": "1.0.0"},
	})
	if rec.ID != 3 || amb || reason != "已装官方公共组件，推荐轻量版（省闪存与内存）" {
		t.Fatalf("installed runtime host got rec=%+v amb=%v reason=%q", rec, amb, reason)
	}

	// 3. BuiltinApplets non-empty also enables shared preference.
	_, rec, reason, _, amb = selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		BuiltinApplets:   []string{"ddns"},
	})
	if rec.ID != 3 || amb || reason != "已装官方公共组件，推荐轻量版（省闪存与内存）" {
		t.Fatalf("builtin applets host got rec=%+v amb=%v reason=%q", rec, amb, reason)
	}

	// 4. HasSharedRuntime == false with plentiful space still picks full (zero regression).
	ann, rec, reason, _, amb = selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 1 || amb || ann[0].Variant != "full" || reason != "本机空间充裕，已自动匹配完整版" {
		t.Fatalf("no runtime big flash got rec=%+v amb=%v reason=%q ann=%+v", rec, amb, reason, ann)
	}

	// 5. Dual full + shared (no slim) with no shared runtime picks full and labels both variants.
	dualFullShared := []marketAsset{
		{ID: 11, Name: "wol-arm64.rpkg", Size: 8 * MiB, State: "uploaded"},
		{ID: 12, Name: "wol-arm64-shared.rpkg", Size: 2 * 1024, State: "uploaded"},
	}
	ann, rec, reason, _, amb = selectMarketPackage(dualFullShared, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  20 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 11 || amb || ann[0].Variant != "full" || ann[1].Variant != "shared" || reason != "本机空间充裕，已自动匹配完整版" {
		t.Fatalf("dual full+shared got rec=%+v amb=%v reason=%q ann=%+v", rec, amb, reason, ann)
	}

	// 6. Tight flash that fits slim (but not full) without shared runtime still picks slim.
	_, rec, reason, _, amb = selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  10 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 2 || amb || !strings.Contains(reason, "已自动匹配精简版") {
		t.Fatalf("tight flash fitting slim got rec=%+v amb=%v reason=%q", rec, amb, reason)
	}

	// 7. Very tight flash where neither full nor slim fits falls back to shared with clear hint.
	ann, rec, reason, _, amb = selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  3 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	})
	if rec.ID != 3 || amb || ann[0].FitsStorage || ann[1].FitsStorage || !ann[2].FitsStorage {
		t.Fatalf("very tight flash got rec=%+v amb=%v ann=%+v", rec, amb, ann)
	}
	if reason != "内置空间紧凑，推荐轻量版（需配合官方公共组件使用）" {
		t.Fatalf("unexpected very tight flash reason: %q", reason)
	}

	// 8. HasSharedRuntime == true when no shared asset exists falls back to full.
	_, rec, reason, _, amb = selectMarketPackage(triAssets[:2], marketHostInfo{
		Arch:             "arm64",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		HasSharedRuntime: true,
	})
	if rec.ID != 1 || amb || reason != "本机空间充裕，已自动匹配完整版" {
		t.Fatalf("shared runtime without shared asset got rec=%+v amb=%v reason=%q", rec, amb, reason)
	}
}

func TestMarketHostInfoPopulatesInstalledRuntimes(t *testing.T) {
	const MiB = int64(1 << 20)
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`{"tag_name":"v2.1","assets":[
			{"state":"uploaded","id":201,"name":"ddns-arm64.rpkg","size":%d},
			{"state":"uploaded","id":202,"name":"ddns-arm64-slim.rpkg","size":%d},
			{"state":"uploaded","id":203,"name":"ddns-any-shared.rpkg","size":2048}
		]}`, 12*MiB, 5*MiB)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(strings.NewReader(body)),
			Header:        http.Header{},
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	base := &marketGateStubBackend{
		client: &http.Client{Transport: transport, CheckRedirect: marketRedirect},
		status: model.Status{
			Storage: model.StorageStatus{
				PluginFreeBytes:  30 * MiB,
				PluginFloorBytes: config.DefaultFlashFloorBytes,
			},
		},
	}
	be := &marketDispatchStubBackend{
		marketGateStubBackend: base,
		inv: rpkghost.Inventory{
			Items: []rpkghost.Item{
				{ID: "zteplus-box", Manifest: rpkg.Manifest{ID: "zteplus-box", Kind: rpkg.KindRuntime, Version: "1.2.0"}},
				{ID: "alpha-rt", Manifest: rpkg.Manifest{ID: "alpha-rt", Kind: rpkg.KindRuntime, Version: "0.9.0"}},
				{ID: "ddns", MarketRepo: "Example/DDNS", DiskBytes: 4096, Manifest: rpkg.Manifest{ID: "ddns", Kind: rpkg.KindService, Version: "1.0.0"}},
				{ID: "usb-app", MarketRepo: "Example/USB-App", StorageLocation: rpkghost.StorageUSB, DiskBytes: 8 << 20, Manifest: rpkg.Manifest{ID: "usb-app", Kind: rpkg.KindService, Version: "1.0.0"}},
				{ID: "cron", Manifest: rpkg.Manifest{ID: "cron", Kind: rpkg.KindTask, Version: "1.0.0"}},
				{ID: "page", Manifest: rpkg.Manifest{ID: "page", Kind: rpkg.KindPage, Version: "1.0.0"}},
			},
		},
	}

	host := marketHostInfoFromBackend(be, 0)
	if !host.HasSharedRuntime || len(host.InstalledRuntimes) != 2 ||
		host.InstalledRuntimes["zteplus-box"] != "1.2.0" || host.InstalledRuntimes["alpha-rt"] != "0.9.0" {
		t.Fatalf("marketHostInfoFromBackend runtimes=%+v", host)
	}

	s := &Server{be: be}
	hostForRel := s.marketHostForRelease("example/ddns", be)
	if !hostForRel.HasSharedRuntime || hostForRel.ReclaimableBytes != 4096 || len(hostForRel.InstalledRuntimes) != 2 {
		t.Fatalf("marketHostForRelease=%+v", hostForRel)
	}
	usbHostForRel := s.marketHostForRelease("example/usb-app", be)
	if usbHostForRel.ReclaimableBytes != 0 {
		t.Fatalf("USB plugin must not credit internal ReclaimableBytes, got %d", usbHostForRel.ReclaimableBytes)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"example/ddns"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.handleMarket(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("handleMarket failed: %d %s", w.Code, w.Body.String())
	}
	var rel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
		t.Fatal(err)
	}
	if rel.RecommendedPackageID != 203 || rel.RecommendedReason != "已装官方公共组件，推荐轻量版（省闪存与内存）" {
		t.Fatalf("unexpected shared recommendation: %+v", rel)
	}
	if rel.SharedPackageID != 203 || rel.StandalonePackageID != 201 || rel.SharedRuntimeRepo != "" {
		t.Fatalf("unexpected third-party shared metadata: shared=%d standalone=%d repo=%q", rel.SharedPackageID, rel.StandalonePackageID, rel.SharedRuntimeRepo)
	}
	if rel.InstalledRuntimeVersions["zteplus-box"] != "1.2.0" || rel.InstalledRuntimeVersions["alpha-rt"] != "0.9.0" {
		t.Fatalf("unexpected installed_runtime_versions: %+v", rel.InstalledRuntimeVersions)
	}
	if strings.Join(rel.InstalledRuntimes, ",") != "alpha-rt,zteplus-box" {
		t.Fatalf("expected sorted installed_runtimes [alpha-rt zteplus-box], got %v", rel.InstalledRuntimes)
	}

	// Official MiohalationM/zteplus-plugin-* repo gets default SharedRuntimeRepo; zteplus-plugin-box itself does not.
	offHost := s.marketHostForRelease("MiohalationM/zteplus-plugin-ddns", be)
	offRel := annotateMarketRelease(rel, offHost)
	if offRel.SharedRuntimeRepo != "MiohalationM/zteplus-plugin-box" {
		t.Fatalf("official plugin SharedRuntimeRepo = %q, want MiohalationM/zteplus-plugin-box", offRel.SharedRuntimeRepo)
	}
	boxHost := s.marketHostForRelease("MiohalationM/zteplus-plugin-box", be)
	boxRel := annotateMarketRelease(rel, boxHost)
	if boxRel.SharedRuntimeRepo != "" {
		t.Fatalf("zteplus-plugin-box must not self-reference SharedRuntimeRepo, got %q", boxRel.SharedRuntimeRepo)
	}
}

func TestMarketRuntimeOutdated409(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }

	payload := bytes.Repeat([]byte("a"), 1024)
	release := `{"tag_name":"v1","assets":[{"state":"uploaded","id":501,"name":"thin-arm64-shared.rpkg","size":1024}]}`
	client := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		body := release
		if req.URL.Path == "/repos/MiohalationM/zteplus-plugin-demo/releases/assets/501" {
			body = string(payload)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
	})}
	be := &marketInstallStubBackend{
		marketGateStubBackend: &marketGateStubBackend{client: client},
		onInstall: func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error) {
			return rpkghost.Item{}, &rpkghost.MissingDependencyError{
				ID:               "zteplus-box",
				MinVersion:       "2.0.0",
				InstalledVersion: "1.0.0",
				Repo:             "MiohalationM/zteplus-plugin-box",
			}
		},
	}
	s := &Server{be: be}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"MiohalationM/zteplus-plugin-demo","package":501,"install":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.handleMarket(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 runtime_outdated from market install, got %d %s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["error"] != "runtime_outdated" || out["reason"] != "outdated" || out["required_id"] != "zteplus-box" ||
		out["required_min_version"] != "2.0.0" || out["installed_version"] != "1.0.0" ||
		out["required_repo"] != "MiohalationM/zteplus-plugin-box" {
		t.Fatalf("unexpected market runtime_outdated body: %+v", out)
	}
}

func TestMarketAssetCompatibilityJSON(t *testing.T) {
	for _, tc := range []struct {
		name        string
		match, fits bool
	}{
		{"demo-arm64.rpkg", true, false},
		{"demo-arm5.rpkg", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := marketHostInfo{Arch: "arm64", PluginFloorBytes: config.DefaultFlashFloorBytes, PluginFreeBytes: config.DefaultFlashFloorBytes}
			if tc.fits {
				host.PluginFreeBytes += 1 << 20
			}
			assets, rec, reason, _, _ := selectMarketPackage([]marketAsset{{ID: 1, Name: tc.name, Size: 4096}}, host)
			raw, err := json.Marshal(assets[0])
			if err != nil {
				t.Fatal(err)
			}
			var flags map[string]any
			if err := json.Unmarshal(raw, &flags); err != nil {
				t.Fatal(err)
			}
			if flags["arch_match"] != tc.match || flags["fits_storage"] != tc.fits || rec.ID != 0 || reason == "" {
				t.Fatalf("bad release flags=%s recommendation=%d reason=%q", raw, rec.ID, reason)
			}
		})
	}
}

func TestMarketStorageBudget(t *testing.T) {
	const floor = config.DefaultFlashFloorBytes
	const reserve = 64 * 1024
	for _, tc := range []struct {
		name                       string
		free, total, reclaim, want int64
	}{
		{"below floor", floor - 1, 0, reserve + 4096, 4095},
		{"reserve deficit", floor + 1, 0, reserve + 4095, 4096},
		{"zero free known", 0, 8 << 20, floor, 0},
		{"unknown", 0, 0, 4096, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &marketGateStubBackend{status: model.Status{Storage: model.StorageStatus{
				PluginFreeBytes: tc.free, PluginTotalBytes: tc.total, PluginInstallableBytes: 1,
			}}}
			host := marketHostInfoFromBackend(b, tc.reclaim)
			assets, _, _, budget, _ := selectMarketPackage([]marketAsset{{ID: 1, Name: "demo-any.rpkg", Size: 4096}}, host)
			if budget != tc.want || assets[0].FitsStorage != (tc.want < 0 || tc.want >= 4096) {
				t.Fatalf("budget=%d want=%d asset=%+v", budget, tc.want, assets[0])
			}
		})
	}
}

type failAfterReadCloser struct {
	data []byte
	pos  int
	err  error
}

func (f *failAfterReadCloser) Read(p []byte) (int, error) {
	if f.pos >= len(f.data) {
		return 0, f.err
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	return n, nil
}

func (f *failAfterReadCloser) Close() error { return nil }

func TestMarketErrorClassificationAndSanitizedLogging(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, key := makeMarketDemoRPKG(t)

	type mode string
	const (
		modeInterruptedIO mode = "interrupted_io"
		modeTruncated     mode = "truncated"
		modeTimeout       mode = "timeout"
		modeOversize      mode = "oversize"
		modeMissingAsset  mode = "missing_asset"
		modeSignedURLFail mode = "signed_url_fail"
	)

	for _, tc := range []struct {
		m       mode
		wantErr string
	}{
		{modeInterruptedIO, marketInterrupted.Error()},
		{modeTruncated, marketInterrupted.Error()},
		{modeTimeout, marketTimeout.Error()},
		{modeOversize, marketChanged.Error()},
		{modeMissingAsset, marketChanged.Error()},
		{modeSignedURLFail, marketInterrupted.Error()},
	} {
		t.Run(string(tc.m), func(t *testing.T) {
			transport := marketTransport(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/repos/a/demo/releases/latest":
					body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"a.rpkg","size":%d},{"state":"uploaded","id":5,"name":"a.pub","size":%d}]}`, len(pkgBytes), len(key)))
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
				case "/repos/a/demo/releases/assets/5":
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(key)), Header: http.Header{}, ContentLength: int64(len(key)), Request: req}, nil
				case "/repos/a/demo/releases/assets/4":
					switch tc.m {
					case modeInterruptedIO:
						return &http.Response{
							StatusCode:    200,
							Body:          &failAfterReadCloser{data: pkgBytes[:len(pkgBytes)/2], err: io.ErrUnexpectedEOF},
							Header:        http.Header{},
							ContentLength: int64(len(pkgBytes)),
							Request:       req,
						}, nil
					case modeTruncated:
						return &http.Response{
							StatusCode:    200,
							Body:          io.NopCloser(bytes.NewReader(pkgBytes[:len(pkgBytes)/2])),
							Header:        http.Header{},
							ContentLength: -1,
							Request:       req,
						}, nil
					case modeTimeout:
						return &http.Response{
							StatusCode:    200,
							Body:          &failAfterReadCloser{data: pkgBytes[:10], err: context.DeadlineExceeded},
							Header:        http.Header{},
							ContentLength: int64(len(pkgBytes)),
							Request:       req,
						}, nil
					case modeOversize:
						extra := append(append([]byte{}, pkgBytes...), 'X')
						return &http.Response{
							StatusCode:    200,
							Body:          io.NopCloser(bytes.NewReader(extra)),
							Header:        http.Header{},
							ContentLength: -1,
							Request:       req,
						}, nil
					case modeSignedURLFail:
						return nil, &url.Error{
							Op:  "Get",
							URL: "https://release-assets.githubusercontent.com/file?sig=SUPER_SECRET_TOKEN",
							Err: io.ErrUnexpectedEOF,
						}
					}
				}
				t.Fatalf("unexpected route: %s", req.URL.Path)
				return nil, nil
			})
			var logBuf bytes.Buffer
			hc := &http.Client{Transport: transport, CheckRedirect: marketRedirect}
			s := &Server{
				be:  &marketGateStubBackend{client: hc},
				log: log.New(&logBuf, "", 0),
			}
			pkgID := 4
			if tc.m == modeMissingAsset {
				pkgID = 999
			}
			payload := fmt.Sprintf(`{"repo":"a/demo","package":%d,"key":5}`, pkgID)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.handleMarket(w, req)
			if w.Code != http.StatusBadGateway {
				t.Fatalf("status=%d body=%s want 502", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tc.wantErr) {
				t.Fatalf("body=%s want %q", w.Body.String(), tc.wantErr)
			}
			logged := logBuf.String()
			if !strings.Contains(logged, "market: repo=a/demo") {
				t.Fatalf("expected diagnostic log line, got %q", logged)
			}
			if strings.Contains(logged, "SUPER_SECRET_TOKEN") {
				t.Fatalf("signed URL query leaked into log: %q", logged)
			}
		})
	}
}

type gatedReadCloser struct {
	data    []byte
	pos     int
	mid     int
	hitMid  chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gatedReadCloser) Read(p []byte) (int, error) {
	if g.pos >= len(g.data) {
		return 0, io.EOF
	}
	if g.pos >= g.mid {
		g.once.Do(func() { close(g.hitMid) })
		<-g.release
	}
	end := len(g.data)
	if g.pos < g.mid && g.mid < end {
		end = g.mid
	}
	n := copy(p, g.data[g.pos:end])
	g.pos += n
	return n, nil
}

func (g *gatedReadCloser) Close() error { return nil }

func TestMarketProgressTrackingNonBlocking(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)
	gated := &gatedReadCloser{
		data:    pkgBytes,
		mid:     len(pkgBytes) / 2,
		hitMid:  make(chan struct{}),
		release: make(chan struct{}),
	}
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo-arm64.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{StatusCode: 200, Body: gated, Header: http.Header{}, ContentLength: int64(len(pkgBytes)), Request: req}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	hc := &http.Client{Transport: transport, CheckRedirect: marketRedirect}
	s := &Server{be: &marketGateStubBackend{client: hc}}

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		done <- w
	}()

	select {
	case <-gated.hitMid:
	case <-time.After(5 * time.Second):
		close(gated.release)
		t.Fatal("timed out waiting for mid-download pause")
	}

	// Progress endpoint must not block while marketGate & rpkgGate are held.
	pw := httptest.NewRecorder()
	s.handleMarketProgress(pw, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil))
	if pw.Code != http.StatusOK {
		close(gated.release)
		t.Fatalf("progress status=%d body=%s", pw.Code, pw.Body.String())
	}
	var snap marketProgress
	if err := json.Unmarshal(pw.Body.Bytes(), &snap); err != nil {
		close(gated.release)
		t.Fatal(err)
	}
	if !snap.Active || snap.Phase != "downloading" || snap.FileName != "demo-arm64.rpkg" || snap.TotalBytes != int64(len(pkgBytes)) {
		close(gated.release)
		t.Fatalf("unexpected active progress snapshot: %+v", snap)
	}

	close(gated.release)
	w := <-done
	if w.Code != http.StatusOK {
		t.Fatalf("market inspect failed: %d %s", w.Code, w.Body.String())
	}

	pw2 := httptest.NewRecorder()
	s.handleMarketProgress(pw2, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil))
	var finalSnap marketProgress
	if err := json.Unmarshal(pw2.Body.Bytes(), &finalSnap); err != nil {
		t.Fatal(err)
	}
	if finalSnap.Active || finalSnap.Phase != "done" || finalSnap.DownloadedBytes != int64(len(pkgBytes)) {
		t.Fatalf("unexpected final progress snapshot: %+v", finalSnap)
	}
}

func saveMarketKnobs(t *testing.T) {
	t.Helper()
	origTTL := marketCacheTTL
	origMeta := marketMetaTimeout
	origHeader := marketHeaderTimeout
	origStall := marketIdleStallTimeout
	origMax := marketDownloadMaxTimeout
	origInstall := marketInstallTimeout
	origRetries := marketMaxResumeAttempts
	origBackoff := marketRetryBackoff
	origOfficialCDN := marketOfficialCDNBase
	origMirrors := marketMirrorPrefixes
	origMirrorHdr := marketMirrorHeaderTimeout
	origMirrorIdle := marketMirrorIdleTimeout
	origPubTTL := marketPubKeyCacheTTL
	t.Cleanup(func() {
		marketCacheTTL = origTTL
		marketMetaTimeout = origMeta
		marketHeaderTimeout = origHeader
		marketIdleStallTimeout = origStall
		marketDownloadMaxTimeout = origMax
		marketInstallTimeout = origInstall
		marketMaxResumeAttempts = origRetries
		marketRetryBackoff = origBackoff
		marketOfficialCDNBase = origOfficialCDN
		marketMirrorPrefixes = origMirrors
		marketMirrorHeaderTimeout = origMirrorHdr
		marketMirrorIdleTimeout = origMirrorIdle
		marketPubKeyCacheTTL = origPubTTL
	})
}

func TestMarketSupersedingAndCache(t *testing.T) {
	saveMarketKnobs(t)
	marketCacheTTL = 200 * time.Millisecond

	search1Entered := make(chan struct{})
	var search1Canceled atomic.Bool
	var searchCalls atomic.Int32
	var releaseCalls atomic.Int32

	const MiB = int64(1 << 20)
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/search/repositories":
			n := searchCalls.Add(1)
			q := req.URL.Query().Get("q")
			if strings.HasSuffix(q, " first") {
				close(search1Entered)
				<-req.Context().Done()
				search1Canceled.Store(true)
				return nil, req.Context().Err()
			}
			body := fmt.Sprintf(`{"items":[{"full_name":"a/r%d","description":"d%d","topics":["t1"]}]}`, n, n)
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(strings.NewReader(body)),
				Header:        http.Header{},
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		case "/repos/a/dual/releases/latest":
			releaseCalls.Add(1)
			body := fmt.Sprintf(`{"tag_name":"v1","html_url":"https://evil.example/bad","assets":[
				{"state":"uploaded","id":1,"name":"dual-arm64.rpkg","size":%d},
				{"state":"uploaded","id":2,"name":"dual-arm64-slim.rpkg","size":%d}
			]}`, 12*MiB, 4*MiB)
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(strings.NewReader(body)),
				Header:        http.Header{},
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
			return nil, nil
		}
	})

	var logBuf bytes.Buffer
	stub := &marketGateStubBackend{
		client: &http.Client{Transport: transport, CheckRedirect: marketRedirect},
		status: model.Status{
			Storage: model.StorageStatus{
				PluginFreeBytes:  20 * MiB,
				PluginFloorBytes: config.DefaultFlashFloorBytes,
			},
		},
	}
	s := &Server{
		be:  stub,
		log: log.New(&logBuf, "", 0),
	}

	// 1. Search 1 blocks; Search 2 arrives and supersedes Search 1 without 409 market_busy.
	res1 := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"first","sort":"stars"}`))
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		res1 <- w
	}()
	select {
	case <-search1Entered:
	case <-time.After(3 * time.Second):
		t.Fatal("search 1 never reached transport")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"second","sort":"updated"}`))
	w2 := httptest.NewRecorder()
	s.handleMarket(w2, req2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "a/r2") {
		t.Fatalf("search 2 failed: %d %s", w2.Code, w2.Body.String())
	}
	w1 := <-res1
	if w1.Code != statusClientClosedRequest || !strings.Contains(w1.Body.String(), `"request_canceled"`) {
		t.Fatalf("search 1=%d %s want 499 request_canceled", w1.Code, w1.Body.String())
	}
	if !search1Canceled.Load() {
		t.Fatal("expected search 1 upstream context canceled")
	}
	if logBuf.Len() != 0 {
		t.Fatalf("expected no error log for superseded request, got %q", logBuf.String())
	}

	// 2. Search 3 with same normalized key (" Second ", updated) hits cache (0 new upstream calls).
	before := searchCalls.Load()
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"  Second  ","sort":"updated"}`))
	w3 := httptest.NewRecorder()
	s.handleMarket(w3, req3)
	if w3.Code != http.StatusOK || !strings.Contains(w3.Body.String(), "a/r2") || searchCalls.Load() != before {
		t.Fatalf("expected cache hit: code=%d body=%s calls=%d->%d", w3.Code, w3.Body.String(), before, searchCalls.Load())
	}

	// 3. refresh:true bypasses cache and updates entry.
	req4 := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"second","sort":"updated","refresh":true}`))
	w4 := httptest.NewRecorder()
	s.handleMarket(w4, req4)
	if w4.Code != http.StatusOK || !strings.Contains(w4.Body.String(), "a/r3") || searchCalls.Load() != before+1 {
		t.Fatalf("expected refresh miss: code=%d body=%s calls=%d->%d", w4.Code, w4.Body.String(), before, searchCalls.Load())
	}

	// 4. TTL expiry triggers upstream re-fetch.
	time.Sleep(marketCacheTTL + 30*time.Millisecond)
	req5 := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"second","sort":"updated"}`))
	w5 := httptest.NewRecorder()
	s.handleMarket(w5, req5)
	if w5.Code != http.StatusOK || !strings.Contains(w5.Body.String(), "a/r4") || searchCalls.Load() != before+2 {
		t.Fatalf("expected TTL expiry miss: code=%d body=%s calls=%d->%d", w5.Code, w5.Body.String(), before, searchCalls.Load())
	}

	// 5. Release lookup caches raw sanitized release and re-runs selectMarketPackage with live host storage.
	marketCacheTTL = 5 * time.Second
	relReq := func(repo string) marketRelease {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(fmt.Sprintf(`{"repo":%q}`, repo)))
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("release failed: %d %s", w.Code, w.Body.String())
		}
		var rel marketRelease
		if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
			t.Fatal(err)
		}
		return rel
	}
	rBig := relReq("a/dual")
	if rBig.RecommendedPackageID != 1 || rBig.HTMLURL != "" || releaseCalls.Load() != 1 {
		t.Fatalf("big flash release=%+v calls=%d", rBig, releaseCalls.Load())
	}
	// Shrink free space without refreshing: cache hit MUST still re-annotate and recommend slim (id=2).
	stub.status.Storage.PluginFreeBytes = 10 * MiB
	rSmall := relReq("A/Dual")
	if rSmall.RecommendedPackageID != 2 || rSmall.PluginFreeBytes != 10*MiB || rSmall.Assets[0].FitsStorage || !rSmall.Assets[1].FitsStorage || releaseCalls.Load() != 1 {
		t.Fatalf("small flash cached release=%+v calls=%d", rSmall, releaseCalls.Load())
	}

	// 6. LRU cap of 12 entries and clone isolation.
	var mc marketCache
	for i := 0; i < 15; i++ {
		mc.putSearch(fmt.Sprintf("k%d", i), []marketRepo{{Name: fmt.Sprintf("a/r%d", i), Topics: []string{"t1"}}})
	}
	if _, ok := mc.getSearch("k0"); ok {
		t.Fatal("expected oldest entry k0 evicted")
	}
	got, ok := mc.getSearch("k14")
	if !ok {
		t.Fatal("expected newest entry k14 present")
	}
	got[0].Name = "mutated"
	got[0].Topics[0] = "mutated"
	got2, ok := mc.getSearch("k14")
	if !ok || got2[0].Name != "a/r14" || got2[0].Topics[0] != "t1" {
		t.Fatalf("cache mutated by caller: %+v", got2)
	}
}

func TestMarketReadConcurrentWithDownload(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)
	gated := &gatedReadCloser{
		data:    pkgBytes,
		mid:     len(pkgBytes) / 2,
		hitMid:  make(chan struct{}),
		release: make(chan struct{}),
	}
	var releaseLookups atomic.Int32
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		var body []byte
		switch req.URL.Path {
		case "/search/repositories":
			body = []byte(`{"items":[{"full_name":"a/demo","description":"ok"}]}`)
		case "/repos/a/demo/releases/latest":
			releaseLookups.Add(1)
			body = []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo-arm64.rpkg","size":%d}]}`, len(pkgBytes)))
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{StatusCode: 200, Body: gated, Header: http.Header{}, ContentLength: int64(len(pkgBytes)), Request: req}, nil
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: transport, CheckRedirect: marketRedirect}}}

	dlDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`))
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		dlDone <- w
	}()

	select {
	case <-gated.hitMid:
	case <-time.After(3 * time.Second):
		close(gated.release)
		t.Fatal("download did not reach midpoint")
	}

	// Both catalog search and release lookup must succeed concurrently while download holds rpkgGate.
	sw := httptest.NewRecorder()
	s.handleMarket(sw, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"demo"}`)))
	if sw.Code != http.StatusOK || !strings.Contains(sw.Body.String(), "a/demo") {
		close(gated.release)
		t.Fatalf("concurrent search failed: %d %s", sw.Code, sw.Body.String())
	}

	rw := httptest.NewRecorder()
	s.handleMarket(rw, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo"}`)))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"tag_name":"v1"`) {
		close(gated.release)
		t.Fatalf("concurrent release lookup failed: %d %s", rw.Code, rw.Body.String())
	}
	// Download fetched releases/latest once and populated marketCache, so the concurrent release lookup reuses it without hitting GitHub again.
	if releaseLookups.Load() != 1 {
		close(gated.release)
		t.Fatalf("expected 1 release lookup (download populates marketCache), got %d", releaseLookups.Load())
	}

	close(gated.release)
	dw := <-dlDone
	if dw.Code != http.StatusOK {
		t.Fatalf("download failed: %d %s", dw.Code, dw.Body.String())
	}
}

type slowChunkReader struct {
	data     []byte
	pos      int
	chunk    int
	interval time.Duration
}

func (s *slowChunkReader) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	time.Sleep(s.interval)
	end := min(len(s.data), s.pos+s.chunk)
	n := copy(p, s.data[s.pos:end])
	s.pos += n
	return n, nil
}

func (s *slowChunkReader) Close() error { return nil }

type stallReadCloser struct {
	data   []byte
	pos    int
	mid    int
	closed chan struct{}
	once   sync.Once
}

func (s *stallReadCloser) Read(p []byte) (int, error) {
	if s.pos >= s.mid {
		<-s.closed
		return 0, errors.New("body closed")
	}
	end := min(s.mid, s.pos+len(p))
	n := copy(p, s.data[s.pos:end])
	s.pos += n
	return n, nil
}

func (s *stallReadCloser) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func TestMarketSlowSteadyDownloadAndIdleStall(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)

	// 1. Slow steady download exceeding marketIdleStallTimeout in total duration succeeds.
	marketIdleStallTimeout = 140 * time.Millisecond
	marketDownloadMaxTimeout = 5 * time.Second
	marketHeaderTimeout = 2 * time.Second
	marketMaxResumeAttempts = 3
	marketRetryBackoff = 10 * time.Millisecond

	chunk := max(1, len(pkgBytes)/8)
	slowTransport := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{
				StatusCode:    200,
				Body:          &slowChunkReader{data: pkgBytes, chunk: chunk, interval: 40 * time.Millisecond},
				Header:        http.Header{},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	sSlow := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: slowTransport, CheckRedirect: marketRedirect}}}
	start := time.Now()
	wSlow := httptest.NewRecorder()
	sSlow.handleMarket(wSlow, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	elapsed := time.Since(start)
	if wSlow.Code != http.StatusOK || elapsed < marketIdleStallTimeout {
		t.Fatalf("slow steady download failed: code=%d elapsed=%v body=%s", wSlow.Code, elapsed, wSlow.Body.String())
	}

	// 2. Mid-stream stall (no ETag) fails promptly with progress-rich stall timeout message.
	stallTransport := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{
				StatusCode:    200,
				Body:          &stallReadCloser{data: pkgBytes, mid: len(pkgBytes) / 2, closed: make(chan struct{})},
				Header:        http.Header{},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	sStall := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: stallTransport, CheckRedirect: marketRedirect}}}
	wStall := httptest.NewRecorder()
	sStall.handleMarket(wStall, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if wStall.Code != http.StatusBadGateway ||
		!strings.Contains(wStall.Body.String(), marketTimeout.Error()) ||
		!strings.Contains(wStall.Body.String(), "无新数据") ||
		!strings.Contains(wStall.Body.String(), "已下载 ") {
		t.Fatalf("mid-stream stall=%d %s", wStall.Code, wStall.Body.String())
	}

	// 3. Zero bytes + stall does NOT retry even with strong ETag.
	var zeroAttempts atomic.Int32
	zeroStallTransport := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			zeroAttempts.Add(1)
			hdr := http.Header{"Etag": {`"strong-etag"`}}
			return &http.Response{
				StatusCode:    200,
				Body:          &stallReadCloser{data: pkgBytes, mid: 0, closed: make(chan struct{})},
				Header:        hdr,
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	sZero := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: zeroStallTransport, CheckRedirect: marketRedirect}}}
	wZero := httptest.NewRecorder()
	sZero.handleMarket(wZero, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if wZero.Code != http.StatusBadGateway || zeroAttempts.Load() != 1 {
		t.Fatalf("zero-byte stall retried unexpectedly: code=%d attempts=%d body=%s", wZero.Code, zeroAttempts.Load(), wZero.Body.String())
	}

	// 4. Total download ceiling timeout message.
	marketIdleStallTimeout = 2 * time.Second
	marketDownloadMaxTimeout = 100 * time.Millisecond
	sCeil := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: stallTransport, CheckRedirect: marketRedirect}}}
	wCeil := httptest.NewRecorder()
	sCeil.handleMarket(wCeil, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if wCeil.Code != http.StatusBadGateway ||
		!strings.Contains(wCeil.Body.String(), marketTimeout.Error()) ||
		!strings.Contains(wCeil.Body.String(), "总时限") ||
		!strings.Contains(wCeil.Body.String(), "已下载 ") {
		t.Fatalf("ceiling timeout=%d %s", wCeil.Code, wCeil.Body.String())
	}
}

func TestMarketRangeIfRangeResume(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	marketIdleStallTimeout = 120 * time.Millisecond
	marketDownloadMaxTimeout = 5 * time.Second
	marketHeaderTimeout = 2 * time.Second
	marketMaxResumeAttempts = 3
	marketRetryBackoff = 5 * time.Millisecond

	pkgBytes, key := makeMarketDemoRPKG(t)
	mid := len(pkgBytes) / 2
	const etag = `"pkg-v1-sha256"`

	makeServer := func(handler func(attempt int, req *http.Request) (*http.Response, error)) *Server {
		var attempts atomic.Int32
		tr := marketTransport(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/repos/a/demo/releases/latest":
				body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d},{"state":"uploaded","id":5,"name":"demo.pub","size":%d}]}`, len(pkgBytes), len(key)))
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
			case "/repos/a/demo/releases/assets/5":
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(key)), Header: http.Header{}, ContentLength: int64(len(key)), Request: req}, nil
			case "/repos/a/demo/releases/assets/4":
				return handler(int(attempts.Add(1)), req)
			}
			t.Fatalf("unexpected route: %s", req.URL.Path)
			return nil, nil
		})
		return &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}
	}

	// A. Resume on mid-stream EOF with 206 Partial Content verifies Range, If-Range, and Ed25519 signature.
	sEOF := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
		if attempt == 1 {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
				Header:        http.Header{"Etag": {etag}},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		if req.Header.Get("Range") != fmt.Sprintf("bytes=%d-", mid) || req.Header.Get("If-Range") != etag {
			t.Fatalf("unexpected resume headers: Range=%q If-Range=%q", req.Header.Get("Range"), req.Header.Get("If-Range"))
		}
		rest := pkgBytes[mid:]
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       io.NopCloser(bytes.NewReader(rest)),
			Header: http.Header{
				"Etag":          {etag},
				"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes))},
			},
			ContentLength: int64(len(rest)),
			Request:       req,
		}, nil
	})
	wEOF := httptest.NewRecorder()
	sEOF.handleMarket(wEOF, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"key":5}`)))
	if wEOF.Code != http.StatusOK || !strings.Contains(wEOF.Body.String(), `"verified"`) {
		t.Fatalf("EOF resume failed: %d %s", wEOF.Code, wEOF.Body.String())
	}
	if sEOF.marketProg.Resumes != 1 || sEOF.marketProg.MaxResumes != 3 {
		t.Fatalf("unexpected resume progress: %+v", sEOF.marketProg)
	}

	// B. Resume on mid-stream stall with 206 Partial Content.
	sStall := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
		if attempt == 1 {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &stallReadCloser{data: pkgBytes, mid: mid, closed: make(chan struct{})},
				Header:        http.Header{"Etag": {etag}},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		rest := pkgBytes[mid:]
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       io.NopCloser(bytes.NewReader(rest)),
			Header: http.Header{
				"Etag":          {etag},
				"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes))},
			},
			ContentLength: int64(len(rest)),
			Request:       req,
		}, nil
	})
	wStall := httptest.NewRecorder()
	sStall.handleMarket(wStall, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"key":5}`)))
	if wStall.Code != http.StatusOK || !strings.Contains(wStall.Body.String(), `"verified"`) {
		t.Fatalf("stall resume failed: %d %s", wStall.Code, wStall.Body.String())
	}

	// C. 200 OK fallback resets temp file and succeeds from byte 0.
	s200 := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
		if attempt == 1 {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &failAfterReadCloser{data: bytes.Repeat([]byte("Z"), mid), err: io.ErrUnexpectedEOF},
				Header:        http.Header{"Etag": {etag}},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(bytes.NewReader(pkgBytes)),
			Header:        http.Header{"Etag": {`"pkg-v2"`}},
			ContentLength: int64(len(pkgBytes)),
			Request:       req,
		}, nil
	})
	w200 := httptest.NewRecorder()
	s200.handleMarket(w200, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"key":5}`)))
	if w200.Code != http.StatusOK || !strings.Contains(w200.Body.String(), `"verified"`) {
		t.Fatalf("200 fallback resume failed: %d %s", w200.Code, w200.Body.String())
	}

	// D. Bad Content-Range / mismatched Content-Length / mismatched ETag / 416 reject immediately with marketChanged.
	for _, tc := range []struct {
		name   string
		status int
		cr     string
		cl     int64
		reETag string
	}{
		{"wrong_start", 206, fmt.Sprintf("bytes %d-%d/%d", mid-1, len(pkgBytes)-1, len(pkgBytes)), int64(len(pkgBytes) - mid + 1), etag},
		{"wrong_end", 206, fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-2, len(pkgBytes)), int64(len(pkgBytes) - mid - 1), etag},
		{"wrong_total", 206, fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes)+1), int64(len(pkgBytes) - mid), etag},
		{"wrong_cl", 206, fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes)), int64(len(pkgBytes) - mid - 1), etag},
		{"wrong_etag", 206, fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes)), int64(len(pkgBytes) - mid), `"other"`},
		{"status_416", 416, "", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var count atomic.Int32
			sBad := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
				count.Add(1)
				if attempt == 1 {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
						Header:        http.Header{"Etag": {etag}},
						ContentLength: int64(len(pkgBytes)),
						Request:       req,
					}, nil
				}
				hdr := http.Header{}
				if tc.cr != "" {
					hdr.Set("Content-Range", tc.cr)
				}
				if tc.reETag != "" {
					hdr.Set("ETag", tc.reETag)
				}
				return &http.Response{
					StatusCode:    tc.status,
					Body:          io.NopCloser(bytes.NewReader(pkgBytes[mid:])),
					Header:        hdr,
					ContentLength: tc.cl,
					Request:       req,
				}, nil
			})
			w := httptest.NewRecorder()
			sBad.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
			if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), marketChanged.Error()) || count.Load() != 2 {
				t.Fatalf("%s: code=%d count=%d body=%s", tc.name, w.Code, count.Load(), w.Body.String())
			}
		})
	}

	// E. Zero-progress spin guard stops after 2 zero-byte resume attempts (total 3 HTTP calls, not 4).
	var zeroSpin atomic.Int32
	sSpin := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
		zeroSpin.Add(1)
		if attempt == 1 {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
				Header:        http.Header{"Etag": {etag}},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       &failAfterReadCloser{data: nil, err: io.ErrUnexpectedEOF},
			Header: http.Header{
				"Etag":          {etag},
				"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes))},
			},
			ContentLength: int64(len(pkgBytes) - mid),
			Request:       req,
		}, nil
	})
	wSpin := httptest.NewRecorder()
	sSpin.handleMarket(wSpin, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if wSpin.Code != http.StatusBadGateway || zeroSpin.Load() != 3 || !strings.Contains(wSpin.Body.String(), marketInterrupted.Error()) {
		t.Fatalf("zero-progress spin=%d calls=%d body=%s", wSpin.Code, zeroSpin.Load(), wSpin.Body.String())
	}

	// F. Retry exhaustion after making progress on each attempt (total 4 HTTP calls: 1 initial + 3 resumes).
	var exhaustCalls atomic.Int32
	offset := 0
	sExhaust := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
		exhaustCalls.Add(1)
		if attempt == 1 {
			offset = 10
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &failAfterReadCloser{data: pkgBytes[:10], err: io.ErrUnexpectedEOF},
				Header:        http.Header{"Etag": {etag}},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		start := offset
		offset += 10
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       &failAfterReadCloser{data: pkgBytes[start:offset], err: io.ErrUnexpectedEOF},
			Header: http.Header{
				"Etag":          {etag},
				"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", start, len(pkgBytes)-1, len(pkgBytes))},
			},
			ContentLength: int64(len(pkgBytes) - start),
			Request:       req,
		}, nil
	})
	wExhaust := httptest.NewRecorder()
	sExhaust.handleMarket(wExhaust, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if wExhaust.Code != http.StatusBadGateway || exhaustCalls.Load() != 4 || !strings.Contains(wExhaust.Body.String(), "已下载 ") {
		t.Fatalf("exhaust=%d calls=%d body=%s", wExhaust.Code, exhaustCalls.Load(), wExhaust.Body.String())
	}

	// G. Weak ETag must NOT trigger Range resume.
	var weakCalls atomic.Int32
	sWeak := makeServer(func(attempt int, req *http.Request) (*http.Response, error) {
		weakCalls.Add(1)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
			Header:        http.Header{"Etag": {`W/"weak"`}},
			ContentLength: int64(len(pkgBytes)),
			Request:       req,
		}, nil
	})
	wWeak := httptest.NewRecorder()
	sWeak.handleMarket(wWeak, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if wWeak.Code != http.StatusBadGateway || weakCalls.Load() != 1 {
		t.Fatalf("weak etag resumed: code=%d calls=%d body=%s", wWeak.Code, weakCalls.Load(), wWeak.Body.String())
	}
}

func TestMarketCancelEndpointAndClientDisconnect(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	pkgBytes, _ := makeMarketDemoRPKG(t)

	runCancelCase := func(t *testing.T, opID string, cancelFn func(s *Server, cancelReq context.CancelFunc), afterDone func(s *Server)) {
		t.Helper()
		hitMid := make(chan struct{})
		var once sync.Once
		tr := marketTransport(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/repos/a/demo/releases/latest":
				body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
			case "/repos/a/demo/releases/assets/4":
				return &http.Response{
					StatusCode: 200,
					Body: &stallReadCloser{
						data:   pkgBytes,
						mid:    len(pkgBytes) / 2,
						closed: make(chan struct{}),
					},
					Header:        http.Header{"Etag": {`"cancel-etag"`}},
					ContentLength: int64(len(pkgBytes)),
					Request:       req,
				}, nil
			}
			t.Fatalf("unexpected route: %s", req.URL.Path)
			return nil, nil
		})
		// Wrap transport body to signal hitMid cleanly.
		signalTr := marketTransport(func(req *http.Request) (*http.Response, error) {
			resp, err := tr.RoundTrip(req)
			if err == nil && req.URL.Path == "/repos/a/demo/releases/assets/4" {
				resp.Body = &hitMidReadCloser{
					rc:     resp.Body,
					target: len(pkgBytes) / 2,
					onHit:  func() { once.Do(func() { close(hitMid) }) },
				}
			}
			return resp, err
		})
		var logBuf bytes.Buffer
		s := &Server{
			be:  &marketGateStubBackend{client: &http.Client{Transport: signalTr, CheckRedirect: marketRedirect}},
			log: log.New(&logBuf, "", 0),
		}

		reqCtx, reqCancel := context.WithCancel(t.Context())
		defer reqCancel()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			payload := fmt.Sprintf(`{"repo":"a/demo","package":4,"op_id":%q}`, opID)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload)).WithContext(reqCtx)
			w := httptest.NewRecorder()
			s.handleMarket(w, req)
			done <- w
		}()

		select {
		case <-hitMid:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for midpoint")
		}

		cancelFn(s, reqCancel)

		select {
		case w := <-done:
			if w.Code != statusClientClosedRequest || !strings.Contains(w.Body.String(), `"canceled"`) {
				t.Fatalf("expected 499 canceled, got %d %s", w.Code, w.Body.String())
			}
		case <-time.After(3 * time.Second):
			t.Fatal("download did not abort promptly after cancel")
		}
		if afterDone != nil {
			afterDone(s)
		}
		if logBuf.Len() != 0 {
			t.Fatalf("expected no upstream error log on cancel, got %q", logBuf.String())
		}
		if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
			t.Fatalf("expected temp file removed, entries=%v err=%v", entries, err)
		}
		if !s.rpkgGate.TryLock() {
			t.Fatal("rpkgGate leaked after cancel")
		}
		s.rpkgGate.Unlock()

		pw := httptest.NewRecorder()
		s.handleMarketProgress(pw, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil))
		var snap marketProgress
		if err := json.Unmarshal(pw.Body.Bytes(), &snap); err != nil {
			t.Fatal(err)
		}
		if snap.Active || snap.Phase != "canceled" || snap.Error != "已取消下载" {
			t.Fatalf("unexpected canceled progress snapshot: %+v", snap)
		}
	}

	t.Run("cancel_endpoint", func(t *testing.T) {
		runCancelCase(t, "op-cancel-1", func(s *Server, _ context.CancelFunc) {
			cw := httptest.NewRecorder()
			s.handleMarketCancel(cw, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"op-cancel-1"}`)))
			if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":true`) || !strings.Contains(cw.Body.String(), `"status":"canceled"`) || !strings.Contains(cw.Body.String(), `"op_id":"op-cancel-1"`) {
				t.Fatalf("cancel endpoint=%d %s", cw.Code, cw.Body.String())
			}
		}, func(s *Server) {
			cw2 := httptest.NewRecorder()
			s.handleMarketCancel(cw2, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"op-cancel-1"}`)))
			if cw2.Code != http.StatusOK || !strings.Contains(cw2.Body.String(), `"canceled":true`) || !strings.Contains(cw2.Body.String(), `"status":"canceled"`) || !strings.Contains(cw2.Body.String(), `"op_id":"op-cancel-1"`) {
				t.Fatalf("second cancel=%d %s", cw2.Code, cw2.Body.String())
			}
		})
	})

	t.Run("client_disconnect", func(t *testing.T) {
		runCancelCase(t, "op-cancel-2", func(_ *Server, cancelReq context.CancelFunc) {
			cancelReq()
		}, nil)
	})
}

type hitMidReadCloser struct {
	rc     io.ReadCloser
	read   int
	target int
	onHit  func()
}

func (h *hitMidReadCloser) Read(p []byte) (int, error) {
	if h.read >= h.target {
		h.onHit()
	}
	n, err := h.rc.Read(p)
	h.read += n
	if h.read >= h.target {
		h.onHit()
	}
	return n, err
}

func (h *hitMidReadCloser) Close() error { return h.rc.Close() }

func TestMarketProgressStalledSec(t *testing.T) {
	s := &Server{
		marketProg: marketProgress{
			Active:   true,
			Phase:    "downloading",
			SpeedBps: 34000,
		},
		marketLastByteAt: time.Now().Add(-5 * time.Second),
	}
	pw := httptest.NewRecorder()
	s.handleMarketProgress(pw, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil))
	var snap marketProgress
	if err := json.Unmarshal(pw.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.StalledSec < 5 || snap.SpeedBps != 0 {
		t.Fatalf("expected stalled snapshot (stalled>=5, speed=0), got %+v", snap)
	}

	s.setMarketLastByteAt(time.Now().Add(-1 * time.Second))
	pw2 := httptest.NewRecorder()
	s.handleMarketProgress(pw2, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil))
	var fresh marketProgress
	if err := json.Unmarshal(pw2.Body.Bytes(), &fresh); err != nil {
		t.Fatal(err)
	}
	if fresh.StalledSec != 0 || fresh.SpeedBps != 34000 {
		t.Fatalf("expected fresh snapshot (stalled=0, speed=34000), got %+v", fresh)
	}
}

type marketInstallStubBackend struct {
	*marketGateStubBackend
	rpkgBackend
	onInstall func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error)
}

func (b *marketInstallStubBackend) RPKGList() rpkghost.Inventory { return rpkghost.Inventory{} }

func (b *marketInstallStubBackend) RPKGInstall(ctx context.Context, r io.ReaderAt, size int64, _ ed25519.PublicKey, repo string, pkgID int64) (rpkghost.Item, error) {
	if b.onInstall != nil {
		return b.onInstall(ctx, r, size, repo, pkgID)
	}
	return rpkghost.Item{ID: "demo"}, nil
}

func withSession(req *http.Request, id string) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), sessionKey, auth.Session{ID: id}))
}

func TestMarketOpIDValidationAndCancelBoundary(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())
	marketInstallTimeout = 5 * time.Second

	pkgBytes, _ := makeMarketDemoRPKG(t)

	// 1. Validation & idle cancel.
	sVal := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected upstream call: %s", req.URL.Path)
		return nil, nil
	})}}}
	for _, bad := range []string{
		`{"repo":"a/demo","package":4,"op_id":"bad/id"}`,
		`{"repo":"a/demo","package":4,"op_id":"bad id"}`,
		fmt.Sprintf(`{"repo":"a/demo","package":4,"op_id":"%s"}`, strings.Repeat("a", 65)),
	} {
		w := httptest.NewRecorder()
		sVal.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(bad)))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_market"`) {
			t.Fatalf("bad market op_id=%s got %d %s", bad, w.Code, w.Body.String())
		}
	}
	for _, badCancel := range []string{
		``,
		`{}`,
		`{"op_id":""}`,
		`{bad-json`,
		`{"op_id":"bad/id"}`,
		`{"op_id":123}`,
		`{"op_id":"` + strings.Repeat("x", 600) + `"}`,
	} {
		w := httptest.NewRecorder()
		sVal.handleMarketCancel(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(badCancel)))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_market"`) || !strings.Contains(w.Body.String(), "缺少有效的操作标识") {
			t.Fatalf("bad cancel body=%s got %d %s", badCancel, w.Code, w.Body.String())
		}
	}
	nilBodyReq := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", nil)
	nilBodyReq.Body = nil
	nilBodyW := httptest.NewRecorder()
	sVal.handleMarketCancel(nilBodyW, nilBodyReq)
	if nilBodyW.Code != http.StatusBadRequest || !strings.Contains(nilBodyW.Body.String(), `"invalid_market"`) {
		t.Fatalf("nil body cancel=%d %s", nilBodyW.Code, nilBodyW.Body.String())
	}

	makeInstallServer := func(bodyFn func(*http.Request) io.ReadCloser, onInstall func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error)) *Server {
		tr := marketTransport(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/repos/a/demo/releases/latest":
				body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, ContentLength: int64(len(body)), Request: req}, nil
			case "/repos/a/demo/releases/assets/4":
				return &http.Response{StatusCode: 200, Body: bodyFn(req), Header: http.Header{"Etag": {`"v1"`}}, ContentLength: int64(len(pkgBytes)), Request: req}, nil
			}
			t.Fatalf("unexpected route: %s", req.URL.Path)
			return nil, nil
		})
		return &Server{
			be: &marketInstallStubBackend{
				marketGateStubBackend: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}},
				onInstall:             onInstall,
			},
			log: log.New(io.Discard, "", 0),
		}
	}

	// 2. Cancel during downloading before beforeInstall -> RPKGInstall NEVER called;
	// mismatch op_id returns mismatch; cross-session returns 403.
	t.Run("cancel_before_install_and_isolation", func(t *testing.T) {
		hitMid := make(chan struct{})
		var once sync.Once
		var installCalled atomic.Bool
		s := makeInstallServer(func(*http.Request) io.ReadCloser {
			return &hitMidReadCloser{
				rc:     &stallReadCloser{data: pkgBytes, mid: len(pkgBytes) / 2, closed: make(chan struct{})},
				target: len(pkgBytes) / 2,
				onHit:  func() { once.Do(func() { close(hitMid) }) },
			}
		}, func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error) {
			installCalled.Store(true)
			return rpkghost.Item{ID: "demo"}, nil
		})
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"op-dl-1"}`)), "A")
			w := httptest.NewRecorder()
			s.handleMarket(w, req)
			done <- w
		}()
		select {
		case <-hitMid:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for download midpoint")
		}

		// Progress exposes op_id to owning session and hides it from other sessions.
		pw := httptest.NewRecorder()
		s.handleMarketProgress(pw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "A"))
		var prog marketProgress
		if err := json.Unmarshal(pw.Body.Bytes(), &prog); err != nil || prog.OpID != "op-dl-1" {
			t.Fatalf("unexpected progress op_id: err=%v prog=%+v", err, prog)
		}
		pwOther := httptest.NewRecorder()
		s.handleMarketProgress(pwOther, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "B"))
		var otherProg marketProgress
		if err := json.Unmarshal(pwOther.Body.Bytes(), &otherProg); err != nil || otherProg != (marketProgress{}) {
			t.Fatalf("cross-session progress leaked: err=%v body=%s", err, pwOther.Body.String())
		}

		// Mismatched op_id does not cancel.
		mw := httptest.NewRecorder()
		s.handleMarketCancel(mw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"other-op"}`)), "A"))
		if mw.Code != http.StatusOK || !strings.Contains(mw.Body.String(), `"status":"mismatch"`) || !strings.Contains(mw.Body.String(), `"canceled":false`) {
			t.Fatalf("mismatch cancel=%d %s", mw.Code, mw.Body.String())
		}

		// Cross-session cancel with matching op_id returns 403 forbidden; empty op_id returns 400.
		fw := httptest.NewRecorder()
		s.handleMarketCancel(fw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"op-dl-1"}`)), "B"))
		if fw.Code != http.StatusForbidden || !strings.Contains(fw.Body.String(), `"forbidden"`) {
			t.Fatalf("cross-session cancel got %d %s", fw.Code, fw.Body.String())
		}
		ew := httptest.NewRecorder()
		s.handleMarketCancel(ew, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{}`)), "B"))
		if ew.Code != http.StatusBadRequest || !strings.Contains(ew.Body.String(), `"invalid_market"`) {
			t.Fatalf("empty cancel op_id got %d %s", ew.Code, ew.Body.String())
		}

		// Same session with matching op_id cancels.
		cw := httptest.NewRecorder()
		s.handleMarketCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"op-dl-1"}`)), "A"))
		if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":true`) || !strings.Contains(cw.Body.String(), `"status":"canceled"`) || !strings.Contains(cw.Body.String(), `"op_id":"op-dl-1"`) {
			t.Fatalf("valid cancel=%d %s", cw.Code, cw.Body.String())
		}

		w := <-done
		if w.Code != statusClientClosedRequest || !strings.Contains(w.Body.String(), `"canceled"`) {
			t.Fatalf("expected 499 canceled, got %d %s", w.Code, w.Body.String())
		}
		if installCalled.Load() {
			t.Fatal("RPKGInstall MUST NOT be called when canceled during download")
		}
	})

	// 3. Cancel AFTER entering RPKGInstall returns status:"installing", and RPKGInstall completes
	// even after original HTTP request context is canceled.
	t.Run("cancel_after_entering_install_completes", func(t *testing.T) {
		inInstall := make(chan struct{})
		releaseInstall := make(chan struct{})
		var installCtxErr atomic.Value
		s := makeInstallServer(func(*http.Request) io.ReadCloser {
			return io.NopCloser(bytes.NewReader(pkgBytes))
		}, func(ctx context.Context, _ io.ReaderAt, _ int64, _ string, _ int64) (rpkghost.Item, error) {
			close(inInstall)
			<-releaseInstall
			if err := ctx.Err(); err != nil {
				installCtxErr.Store(err.Error())
			} else {
				installCtxErr.Store("")
			}
			return rpkghost.Item{ID: "demo"}, nil
		})

		reqCtx, reqCancel := context.WithCancel(t.Context())
		defer reqCancel()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"op-inst-1"}`)).WithContext(reqCtx), "A")
			w := httptest.NewRecorder()
			s.handleMarket(w, req)
			done <- w
		}()
		select {
		case <-inInstall:
		case <-time.After(3 * time.Second):
			close(releaseInstall)
			t.Fatal("timed out waiting for RPKGInstall")
		}

		cw := httptest.NewRecorder()
		s.handleMarketCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"op-inst-1"}`)), "A"))
		if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":false`) || !strings.Contains(cw.Body.String(), `"status":"installing"`) || !strings.Contains(cw.Body.String(), `"op_id":"op-inst-1"`) {
			close(releaseInstall)
			t.Fatalf("installing cancel=%d %s", cw.Code, cw.Body.String())
		}
		// Simulate late client disconnect after entering installing.
		reqCancel()
		close(releaseInstall)

		w := <-done
		if w.Code != http.StatusOK {
			t.Fatalf("install should complete despite client disconnect, got %d %s", w.Code, w.Body.String())
		}
		if got, _ := installCtxErr.Load().(string); got != "" {
			t.Fatalf("installCtx was canceled: %s", got)
		}
		pw := httptest.NewRecorder()
		s.handleMarketProgress(pw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "A"))
		var snap marketProgress
		if err := json.Unmarshal(pw.Body.Bytes(), &snap); err != nil || snap.Phase != "done" || snap.Active {
			t.Fatalf("unexpected final progress: err=%v snap=%+v", err, snap)
		}
	})

	// 4. Install error after client disconnect must NOT be misclassified as canceled.
	t.Run("install_error_after_disconnect_not_canceled", func(t *testing.T) {
		inInstall := make(chan struct{})
		releaseInstall := make(chan struct{})
		s := makeInstallServer(func(*http.Request) io.ReadCloser {
			return io.NopCloser(bytes.NewReader(pkgBytes))
		}, func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error) {
			close(inInstall)
			<-releaseInstall
			return rpkghost.Item{}, errors.New("disk write failed")
		})
		reqCtx, reqCancel := context.WithCancel(t.Context())
		defer reqCancel()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true}`)).WithContext(reqCtx), "A")
			w := httptest.NewRecorder()
			s.handleMarket(w, req)
			done <- w
		}()
		<-inInstall
		reqCancel()
		close(releaseInstall)
		w := <-done
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "disk write failed") {
			t.Fatalf("expected 502 with install error, got %d %s", w.Code, w.Body.String())
		}
		pw := httptest.NewRecorder()
		s.handleMarketProgress(pw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "A"))
		var snap marketProgress
		if err := json.Unmarshal(pw.Body.Bytes(), &snap); err != nil || snap.Phase != "error" || !strings.HasPrefix(snap.OpID, "op-") {
			t.Fatalf("expected error phase with auto op_id, err=%v snap=%+v", err, snap)
		}
	})
}

func TestMarketStrictETagAndAcceptEncoding(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())
	marketRetryBackoff = 5 * time.Millisecond

	// Unit checks for strongETagHeader.
	valid := []http.Header{
		{"Etag": {`"abc123"`}},
		{"Etag": {`  "abc-123!"  `}},
		{"Etag": {`""`}},
		{"Etag": {"\"\x80\xff\""}},
	}
	for _, h := range valid {
		if got := strongETagHeader(h); got == "" {
			t.Fatalf("expected valid strong ETag for %v", h)
		}
	}
	invalid := []http.Header{
		{},
		{"Etag": {`"a"`, `"a"`}},
		{"Etag": {`"a"`, `"b"`}},
		{"Etag": {`W/"abc"`}},
		{"Etag": {`w/"abc"`}},
		{"Etag": {`abc`}},
		{"Etag": {`"abc`}},
		{"Etag": {`abc"`}},
		{"Etag": {`"a"b"`}},
		{"Etag": {`"a b"`}},
		{"Etag": {"\"a\tb\""}},
		{"Etag": {"\"a\x7fb\""}},
	}
	for _, h := range invalid {
		if got := strongETagHeader(h); got != "" {
			t.Fatalf("expected empty for invalid ETag %q, got %q", h.Values("ETag"), got)
		}
	}

	pkgBytes, _ := makeMarketDemoRPKG(t)
	mid := len(pkgBytes) / 2
	const strong = `"strict-v1"`

	// 206 missing/weak/duplicate ETag must fail immediately with marketChanged, and Accept-Encoding: identity must always be sent.
	for _, tc := range []struct {
		name  string
		hdr2  http.Header
		want  string
		calls int32
	}{
		{"206_missing_etag", http.Header{}, marketChanged.Error(), 2},
		{"206_weak_etag", http.Header{"Etag": {`W/` + strong}}, marketChanged.Error(), 2},
		{"206_dup_etag", http.Header{"Etag": {strong, strong}}, marketChanged.Error(), 2},
		{"206_malformed_etag", http.Header{"Etag": {`"a"b"`}}, marketChanged.Error(), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			tr := marketTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/repos/a/demo/releases/latest" {
					body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
				}
				if req.Header.Get("Accept-Encoding") != "identity" {
					t.Fatalf("missing Accept-Encoding: identity on attempt %d (got %q)", calls.Load()+1, req.Header.Get("Accept-Encoding"))
				}
				if calls.Add(1) == 1 {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
						Header:        http.Header{"Etag": {strong}},
						ContentLength: int64(len(pkgBytes)),
						Request:       req,
					}, nil
				}
				hdr := tc.hdr2.Clone()
				hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes)))
				return &http.Response{
					StatusCode:    http.StatusPartialContent,
					Body:          io.NopCloser(bytes.NewReader(pkgBytes[mid:])),
					Header:        hdr,
					ContentLength: int64(len(pkgBytes) - mid),
					Request:       req,
				}, nil
			})
			s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}
			w := httptest.NewRecorder()
			s.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
			if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), tc.want) || calls.Load() != tc.calls {
				t.Fatalf("%s: code=%d calls=%d body=%s", tc.name, w.Code, calls.Load(), w.Body.String())
			}
		})
	}

	// Unquoted/duplicate ETag on initial 200 must NOT resume.
	for _, tc := range []struct {
		name string
		hdr  http.Header
	}{
		{"200_unquoted_etag", http.Header{"Etag": {`unquoted`}}},
		{"200_dup_etag", http.Header{"Etag": {strong, strong}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			tr := marketTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/repos/a/demo/releases/latest" {
					body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
				}
				if req.Header.Get("Accept-Encoding") != "identity" {
					t.Fatalf("missing Accept-Encoding: identity (got %q)", req.Header.Get("Accept-Encoding"))
				}
				calls.Add(1)
				return &http.Response{
					StatusCode:    http.StatusOK,
					Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
					Header:        tc.hdr.Clone(),
					ContentLength: int64(len(pkgBytes)),
					Request:       req,
				}, nil
			})
			s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}
			w := httptest.NewRecorder()
			s.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
			if w.Code != http.StatusBadGateway || calls.Load() != 1 {
				t.Fatalf("%s: expected no resume (1 call), got code=%d calls=%d body=%s", tc.name, w.Code, calls.Load(), w.Body.String())
			}
		})
	}
}

func TestMarketReadSlotPerSessionAndCap(t *testing.T) {
	// 1. Session B does NOT cancel Session A, while Session A's second request supersedes A's first.
	a1Entered := make(chan struct{})
	bEntered := make(chan struct{})
	releaseB := make(chan struct{})
	var a1Canceled, bCanceled atomic.Bool

	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		q := req.URL.Query().Get("q")
		switch {
		case strings.HasSuffix(q, " a1"):
			close(a1Entered)
			<-req.Context().Done()
			a1Canceled.Store(true)
			return nil, req.Context().Err()
		case strings.HasSuffix(q, " b1"):
			close(bEntered)
			select {
			case <-releaseB:
				body := `{"items":[{"full_name":"a/b1","description":"ok"}]}`
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
			case <-req.Context().Done():
				bCanceled.Store(true)
				return nil, req.Context().Err()
			}
		default:
			body := `{"items":[{"full_name":"a/a2","description":"ok"}]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		}
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}

	resA1 := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		s.handleMarket(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"a1"}`)), "A"))
		resA1 <- w
	}()
	<-a1Entered

	resB := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		s.handleMarket(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"b1"}`)), "B"))
		resB <- w
	}()
	<-bEntered

	// Session A's first request must NOT have been canceled by Session B.
	if a1Canceled.Load() {
		close(releaseB)
		t.Fatal("session B canceled session A")
	}

	// Session A's second request supersedes A1 without canceling B.
	wA2 := httptest.NewRecorder()
	s.handleMarket(wA2, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"a2"}`)), "A"))
	if wA2.Code != http.StatusOK || !strings.Contains(wA2.Body.String(), "a/a2") {
		close(releaseB)
		t.Fatalf("a2 failed: %d %s", wA2.Code, wA2.Body.String())
	}
	wA1 := <-resA1
	if wA1.Code != statusClientClosedRequest || !a1Canceled.Load() {
		close(releaseB)
		t.Fatalf("expected a1 superseded (499), got %d canceled=%v", wA1.Code, a1Canceled.Load())
	}
	close(releaseB)
	wB := <-resB
	if wB.Code != http.StatusOK || bCanceled.Load() {
		t.Fatalf("session B should succeed unaffected, got %d canceled=%v body=%s", wB.Code, bCanceled.Load(), wB.Body.String())
	}

	// 2. Global concurrency cap = marketMaxConcurrentReads (3) and map cleanup.
	var lim marketReadLimiter
	var slot marketReadSlot
	var active, peak atomic.Int32
	entered3 := make(chan struct{}, 3)
	gate := make(chan struct{})
	fourthDone := make(chan struct{})

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		sid := fmt.Sprintf("sess:%d", i)
		go func() {
			defer wg.Done()
			_, rel, err := slot.acquire(t.Context(), sid, &lim)
			if err != nil {
				t.Errorf("acquire %s: %v", sid, err)
				return
			}
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			entered3 <- struct{}{}
			<-gate
			active.Add(-1)
			rel()
		}()
	}
	for i := 0; i < 3; i++ {
		<-entered3
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(fourthDone)
		_, rel, err := slot.acquire(t.Context(), "sess:3", &lim)
		if err != nil {
			t.Errorf("acquire sess:3: %v", err)
			return
		}
		cur := active.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		active.Add(-1)
		rel()
	}()
	// Wait briefly to confirm the 4th session cannot bypass the cap while 3 slots are held.
	select {
	case <-fourthDone:
		close(gate)
		t.Fatal("4th session bypassed global read cap of 3")
	case <-time.After(30 * time.Millisecond):
	}
	close(gate)
	wg.Wait()

	if peak.Load() > marketMaxConcurrentReads {
		t.Fatalf("peak concurrency %d exceeded cap %d", peak.Load(), marketMaxConcurrentReads)
	}
	slot.mu.Lock()
	leftover := len(slot.sessions)
	slot.mu.Unlock()
	if leftover != 0 {
		t.Fatalf("expected 0 leftover session entries, got %d", leftover)
	}
}

type fixedChunkReader struct {
	step int
}

func (f *fixedChunkReader) Read(p []byte) (int, error) {
	n := min(len(p), f.step)
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	return n, nil
}

func TestProgressReaderSlidingWindowSpeed(t *testing.T) {
	fakeNow := time.Unix(1_700_000_000, 0)
	pr := &progressReader{
		r:   &fixedChunkReader{step: 4 * 1024},
		now: func() time.Time { return fakeNow },
	}
	pr.reset(0)

	buf := make([]byte, 8*1024)
	// Phase 1: 200 KiB/s (4 KiB every 20 ms) for 3.2 s.
	for i := 0; i < 160; i++ {
		fakeNow = fakeNow.Add(20 * time.Millisecond)
		if _, err := pr.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	fastSpeed := pr.calcSpeed(fakeNow)
	if fastSpeed < 180*1024 || fastSpeed > 220*1024 {
		t.Fatalf("fast phase speed=%d B/s want ~200 KiB/s", fastSpeed)
	}

	// Phase 2: drop to 20 KiB/s (400 B every 20 ms) for 3.2 s.
	pr.r = &fixedChunkReader{step: 400}
	for i := 0; i < 160; i++ {
		fakeNow = fakeNow.Add(20 * time.Millisecond)
		if _, err := pr.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	slowSpeed := pr.calcSpeed(fakeNow)
	if slowSpeed < 15*1024 || slowSpeed >= 35*1024 {
		t.Fatalf("slow phase speed=%d B/s want ~20 KiB/s (sliding window collapsed?)", slowSpeed)
	}
}

func TestPrepareMarketClientsHeaderTimeout(t *testing.T) {
	origTr := &http.Transport{ResponseHeaderTimeout: 12 * time.Second}
	base := &http.Client{Transport: origTr}

	meta := prepareMarketMetaClient(base)
	dl := prepareMarketDownloadClient(base)

	metaTr, ok := meta.Transport.(*http.Transport)
	if !ok || metaTr == origTr || metaTr.ResponseHeaderTimeout < 30*time.Second || meta.Timeout != marketMetaTimeout || meta.CheckRedirect == nil {
		t.Fatalf("bad meta client: timeout=%v tr=%+v", meta.Timeout, meta.Transport)
	}
	dlTr, ok := dl.Transport.(*http.Transport)
	if !ok || dlTr == origTr || dlTr.ResponseHeaderTimeout < 30*time.Second || dl.Timeout != 0 || dl.CheckRedirect == nil ||
		dlTr.DisableKeepAlives || dlTr.MaxIdleConnsPerHost < 4 || dlTr.IdleConnTimeout < 30*time.Second {
		t.Fatalf("bad download client: timeout=%v tr=%+v", dl.Timeout, dl.Transport)
	}
	if origTr.ResponseHeaderTimeout != 12*time.Second {
		t.Fatalf("original transport mutated: %v", origTr.ResponseHeaderTimeout)
	}

	// Calling prepareMarketDownloadClient again must NOT double-clone *http.Transport.
	dl2 := prepareMarketDownloadClient(dl)
	if dl2.Transport != dl.Transport {
		t.Fatal("prepareMarketDownloadClient unnecessarily double-cloned transport")
	}

	// Custom non-*http.Transport RoundTripper is preserved untouched.
	customRT := marketTransport(func(*http.Request) (*http.Response, error) { return nil, nil })
	customClient := prepareMarketMetaClient(&http.Client{Transport: customRT})
	if customClient.Transport == nil {
		t.Fatal("custom RoundTripper lost")
	}
	if _, isHTTP := customClient.Transport.(*http.Transport); isHTTP {
		t.Fatal("custom RoundTripper unexpectedly replaced")
	}

	// Nil transport clones http.DefaultTransport and ensures ResponseHeaderTimeout >= 30s.
	nilClient := prepareMarketMetaClient(&http.Client{})
	if nilTr, ok := nilClient.Transport.(*http.Transport); !ok || nilTr.ResponseHeaderTimeout < 30*time.Second {
		t.Fatalf("nil transport not upgraded: %+v", nilClient.Transport)
	}

	// Custom RoundTripper implementing marketConfigurableTransport is upgraded without double-cloning.
	wrapped := &stubConfigurableMarketTransport{tr: &http.Transport{ResponseHeaderTimeout: 12 * time.Second, DisableKeepAlives: true}}
	wrappedDL := prepareMarketDownloadClient(&http.Client{Transport: wrapped})
	wrappedGot, ok := wrappedDL.Transport.(*stubConfigurableMarketTransport)
	if !ok || wrappedGot == wrapped || wrappedGot.tr.ResponseHeaderTimeout < 30*time.Second || wrappedGot.tr.DisableKeepAlives || wrappedGot.tr.MaxIdleConnsPerHost < 4 {
		t.Fatalf("configurable transport not upgraded: %+v", wrappedDL.Transport)
	}
	if prepareMarketDownloadClient(wrappedDL).Transport != wrappedDL.Transport {
		t.Fatal("configurable transport unexpectedly double-cloned")
	}
}

type stubConfigurableMarketTransport struct{ tr *http.Transport }

func (s *stubConfigurableMarketTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.tr.RoundTrip(req)
}

func (s *stubConfigurableMarketTransport) ConfigureMarketTransport(
	needsClone func(*http.Transport) bool,
	configure func(*http.Transport) *http.Transport,
) http.RoundTripper {
	if !needsClone(s.tr) {
		return s
	}
	return &stubConfigurableMarketTransport{tr: configure(s.tr)}
}

func TestMarketIncludeRepoTopics(t *testing.T) {
	saveMarketKnobs(t)
	marketCacheTTL = 5 * time.Second

	var repoCalls atomic.Int32
	var failRepo atomic.Bool
	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		var body string
		status := http.StatusOK
		switch req.URL.Path {
		case "/repos/a/direct/releases/latest":
			body = `{"tag_name":"v1.0","assets":[{"state":"uploaded","id":1,"name":"direct-arm64.rpkg","size":1024,"download_count":0}]}`
		case "/repos/a/direct":
			repoCalls.Add(1)
			body = `{"full_name":"a/direct","stargazers_count":55,"topics":["zteplus-plugin","zteplus-usb","net"],"html_url":"https://github.com/a/direct"}`
		case "/repos/a/fail/releases/latest":
			body = `{"tag_name":"v1.0","assets":[{"state":"uploaded","id":2,"name":"fail-arm64.rpkg","size":1024}]}`
		case "/repos/a/fail":
			repoCalls.Add(1)
			if failRepo.Load() {
				status = http.StatusForbidden
				body = `{"message":"rate limit"}`
			} else {
				body = `{"full_name":"a/fail","stargazers_count":9,"topics":["zteplus-usb"],"html_url":"https://evil.example/x"}`
			}
		case "/search/repositories":
			body = `{"items":[{"full_name":"a/cached","description":"ok","stargazers_count":12,"topics":["zteplus-plugin","zteplus-lite"],"html_url":"https://github.com/a/cached"}]}`
		case "/repos/a/cached/releases/latest":
			body = `{"tag_name":"v2.0","assets":[{"state":"uploaded","id":3,"name":"cached-arm64.rpkg","size":1024}]}`
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{
			StatusCode:    status,
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}

	call := func(payload string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload)))
		return w
	}

	// 1. include_repo: false makes ZERO /repos/<repo> calls.
	w := call(`{"repo":"a/direct"}`)
	if w.Code != http.StatusOK || repoCalls.Load() != 0 {
		t.Fatalf("include_repo:false code=%d repoCalls=%d body=%s", w.Code, repoCalls.Load(), w.Body.String())
	}

	// 2. include_repo: true fetches /repos/a/direct and populates fields.
	w = call(`{"repo":"a/direct","include_repo":true}`)
	if w.Code != http.StatusOK || repoCalls.Load() != 1 {
		t.Fatalf("include_repo:true code=%d repoCalls=%d body=%s", w.Code, repoCalls.Load(), w.Body.String())
	}
	var rel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
		t.Fatal(err)
	}
	if !rel.RepoTopicsKnown || rel.RepoStars != 55 || rel.RepoHTMLURL != "https://github.com/a/direct" || len(rel.RepoTopics) != 3 || rel.RepoTopics[1] != "zteplus-usb" {
		t.Fatalf("unexpected enriched release: %+v", rel)
	}

	// 3. Repeat lookup hits repoMeta cache (no extra /repos/a/direct call).
	w = call(`{"repo":"a/direct","include_repo":true}`)
	if w.Code != http.StatusOK || repoCalls.Load() != 1 {
		t.Fatalf("cached include_repo code=%d repoCalls=%d", w.Code, repoCalls.Load())
	}

	// 4. Failure of /repos/a/fail degrades gracefully (HTTP 200, repo_topics_known: false) and is NOT cached.
	failRepo.Store(true)
	w = call(`{"repo":"a/fail","include_repo":true}`)
	if w.Code != http.StatusOK || repoCalls.Load() != 2 {
		t.Fatalf("failed repo meta should still return 200: code=%d calls=%d body=%s", w.Code, repoCalls.Load(), w.Body.String())
	}
	var failRel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &failRel); err != nil || failRel.RepoTopicsKnown {
		t.Fatalf("expected repo_topics_known=false, err=%v rel=%+v", err, failRel)
	}
	failRepo.Store(false)
	w = call(`{"repo":"a/fail","include_repo":true}`)
	if w.Code != http.StatusOK || repoCalls.Load() != 3 {
		t.Fatalf("expected recovery fetch after uncached failure: code=%d calls=%d", w.Code, repoCalls.Load())
	}
	var recRel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &recRel); err != nil || !recRel.RepoTopicsKnown || recRel.RepoHTMLURL != "" {
		t.Fatalf("expected recovered sanitized repo meta, err=%v rel=%+v", err, recRel)
	}

	// 5. Cached search populates repoMetas so direct lookup avoids /repos/<repo>.
	before := repoCalls.Load()
	if w := call(`{"query":"cached"}`); w.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", w.Code, w.Body.String())
	}
	w = call(`{"repo":"a/cached","include_repo":true}`)
	if w.Code != http.StatusOK || repoCalls.Load() != before {
		t.Fatalf("expected search-populated repo meta hit, code=%d calls=%d->%d", w.Code, before, repoCalls.Load())
	}
	var cachedRel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &cachedRel); err != nil || !cachedRel.RepoTopicsKnown || cachedRel.RepoStars != 12 {
		t.Fatalf("unexpected search-populated repo meta: err=%v rel=%+v", err, cachedRel)
	}

	// 6. repoMeta cache LRU cap (24).
	var mc marketCache
	for i := 0; i < marketRepoMetaMaxEntries+5; i++ {
		mc.putRepoMeta(fmt.Sprintf("a/r%d", i), marketRepoMeta{Topics: []string{"t1"}, Stars: i})
	}
	if _, ok := mc.getRepoMeta("a/r0"); ok {
		t.Fatal("expected oldest repoMeta evicted")
	}
	if got, ok := mc.getRepoMeta(fmt.Sprintf("a/r%d", marketRepoMetaMaxEntries+4)); !ok || len(got.Topics) != 1 {
		t.Fatalf("expected newest repoMeta retained, got ok=%v meta=%+v", ok, got)
	}
}

type closeCountReadCloser struct {
	closes atomic.Int32
}

func (c *closeCountReadCloser) Read([]byte) (int, error) { return 0, io.EOF }
func (c *closeCountReadCloser) Close() error {
	c.closes.Add(1)
	return nil
}

func TestMarketReleaseZeroTotalDownloadsAndIdleWatchSingleClose(t *testing.T) {
	// 1. Explicit "total_downloads":0 in release JSON.
	raw, err := json.Marshal(marketRelease{Tag: "v1.0", TotalDownloads: 0, Assets: []marketAsset{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"total_downloads":0`) {
		t.Fatalf("expected explicit total_downloads:0 in JSON, got %s", raw)
	}

	// 2. idleWatchReader invokes underlying Close() exactly once even when timeout + cancel + Stop() all fire.
	rc := &closeCountReadCloser{}
	ctx, cancel := context.WithCancel(t.Context())
	iw := newIdleWatchReader(ctx, rc, 20*time.Millisecond, cancel)
	time.Sleep(50 * time.Millisecond) // allow timer onTimeout to fire
	cancel()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			iw.Stop()
		}()
	}
	wg.Wait()
	if got := rc.closes.Load(); got != 1 {
		t.Fatalf("expected rc.Close() called exactly once, got %d", got)
	}
}

func TestMarketEarlyCancelTombstoneAndTerminalDone(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)

	// 1. Early cancel tombstone prevents GitHub calls and RPKGInstall.
	var githubCalls, installCalls atomic.Int32
	trEarly := marketTransport(func(req *http.Request) (*http.Response, error) {
		githubCalls.Add(1)
		t.Errorf("unexpected GitHub request for early-canceled op: %s", req.URL.Path)
		return nil, errors.New("unexpected upstream call")
	})
	sEarly := &Server{
		be: &marketInstallStubBackend{
			marketGateStubBackend: &marketGateStubBackend{client: &http.Client{Transport: trEarly, CheckRedirect: marketRedirect}},
			onInstall: func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error) {
				installCalls.Add(1)
				return rpkghost.Item{ID: "demo"}, nil
			},
		},
		log: log.New(io.Discard, "", 0),
	}

	cw := httptest.NewRecorder()
	sEarly.handleMarketCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"early-1"}`)), "A"))
	if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":true`) || !strings.Contains(cw.Body.String(), `"status":"canceled"`) || !strings.Contains(cw.Body.String(), `"op_id":"early-1"`) {
		t.Fatalf("early cancel=%d %s", cw.Code, cw.Body.String())
	}

	// Different session cannot hijack or cancel session A's tombstone.
	cwOther := httptest.NewRecorder()
	sEarly.handleMarketCancel(cwOther, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"early-1"}`)), "B"))
	if cwOther.Code != http.StatusForbidden {
		t.Fatalf("cross-session early cancel=%d %s want 403", cwOther.Code, cwOther.Body.String())
	}

	mw := httptest.NewRecorder()
	sEarly.handleMarket(mw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"early-1"}`)), "A"))
	if mw.Code != statusClientClosedRequest || !strings.Contains(mw.Body.String(), `"canceled"`) {
		t.Fatalf("early-canceled market=%d %s want 499 canceled", mw.Code, mw.Body.String())
	}
	if githubCalls.Load() != 0 || installCalls.Load() != 0 {
		t.Fatalf("expected 0 GitHub and 0 install calls, got github=%d install=%d", githubCalls.Load(), installCalls.Load())
	}
	pwA := httptest.NewRecorder()
	sEarly.handleMarketProgress(pwA, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "A"))
	var snapA marketProgress
	if err := json.Unmarshal(pwA.Body.Bytes(), &snapA); err != nil || snapA.Phase != "canceled" || snapA.OpID != "early-1" {
		t.Fatalf("session A early-canceled progress: err=%v snap=%+v", err, snapA)
	}
	pwB := httptest.NewRecorder()
	sEarly.handleMarketProgress(pwB, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "B"))
	if strings.Contains(pwB.Body.String(), "early-1") || strings.Contains(pwB.Body.String(), "a/demo") {
		t.Fatalf("session B leaked early-canceled progress: %s", pwB.Body.String())
	}

	// Pre-cancel map stays bounded at marketPreCancelMaxEntries (32).
	for i := 0; i < marketPreCancelMaxEntries+5; i++ {
		w := httptest.NewRecorder()
		sEarly.handleMarketCancel(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(fmt.Sprintf(`{"op_id":"pc-%d"}`, i))), "A"))
		if w.Code != http.StatusOK {
			t.Fatalf("pc-%d cancel failed: %d", i, w.Code)
		}
	}
	sEarly.marketDlMu.Lock()
	pcLen := len(sEarly.marketPreCanceled)
	sEarly.marketDlMu.Unlock()
	if pcLen > marketPreCancelMaxEntries {
		t.Fatalf("marketPreCanceled grew beyond cap: %d > %d", pcLen, marketPreCancelMaxEntries)
	}

	// 2. Terminal done state reachable after both success and 502 error.
	var failAsset atomic.Bool
	trDone := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			if failAsset.Load() {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("missing")), Request: req}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	sDone := &Server{
		be: &marketInstallStubBackend{
			marketGateStubBackend: &marketGateStubBackend{client: &http.Client{Transport: trDone, CheckRedirect: marketRedirect}},
		},
		log: log.New(io.Discard, "", 0),
	}

	// Success -> late cancel reports status:"done", canceled:false.
	wOK := httptest.NewRecorder()
	sDone.handleMarket(wOK, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"done-ok"}`)), "A"))
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", wOK.Code, wOK.Body.String())
	}
	cOK := httptest.NewRecorder()
	sDone.handleMarketCancel(cOK, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"done-ok"}`)), "A"))
	if cOK.Code != http.StatusOK || !strings.Contains(cOK.Body.String(), `"canceled":false`) || !strings.Contains(cOK.Body.String(), `"status":"done"`) {
		t.Fatalf("late cancel after success=%d %s", cOK.Code, cOK.Body.String())
	}
	cOKOther := httptest.NewRecorder()
	sDone.handleMarketCancel(cOKOther, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"done-ok"}`)), "B"))
	if cOKOther.Code != http.StatusForbidden {
		t.Fatalf("cross-session late cancel=%d want 403", cOKOther.Code)
	}

	// Failure (502) -> late cancel reports status:"done", canceled:false (NEVER canceled:true).
	failAsset.Store(true)
	wErr := httptest.NewRecorder()
	sDone.handleMarket(wErr, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"done-err"}`)), "A"))
	if wErr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d %s", wErr.Code, wErr.Body.String())
	}
	cErr := httptest.NewRecorder()
	sDone.handleMarketCancel(cErr, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"done-err"}`)), "A"))
	if cErr.Code != http.StatusOK || !strings.Contains(cErr.Body.String(), `"canceled":false`) || !strings.Contains(cErr.Body.String(), `"status":"done"`) {
		t.Fatalf("late cancel after 502=%d %s", cErr.Code, cErr.Body.String())
	}

	// Recent ops map stays bounded at marketRecentOpMaxEntries (16).
	sDone.marketDlMu.Lock()
	now := time.Now()
	for i := 0; i < marketRecentOpMaxEntries+5; i++ {
		sDone.recordMarketRecentOpLocked(fmt.Sprintf("rec-%d", i), "sess:A", marketDlDone, now.Add(time.Duration(i)*time.Millisecond))
	}
	recLen := len(sDone.marketDlRecent)
	sDone.marketDlMu.Unlock()
	if recLen > marketRecentOpMaxEntries {
		t.Fatalf("marketDlRecent grew beyond cap: %d > %d", recLen, marketRecentOpMaxEntries)
	}
}

func TestMarketSharedReadCapMixedSearchAndRelease(t *testing.T) {
	saveMarketKnobs(t)
	marketCacheTTL = 0

	entered := make(chan string, 4)
	releaseS1 := make(chan struct{})
	releaseS2 := make(chan struct{})
	releaseR1 := make(chan struct{})
	fourthEntered := make(chan struct{}, 1)

	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/search/repositories":
			q := req.URL.Query().Get("q")
			switch {
			case strings.HasSuffix(q, " s1"):
				entered <- "s1"
				<-releaseS1
			case strings.HasSuffix(q, " s2"):
				entered <- "s2"
				<-releaseS2
			default:
				fourthEntered <- struct{}{}
			}
			body := `{"items":[{"full_name":"a/demo","description":"ok"}]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/r1/releases/latest":
			entered <- "r1"
			<-releaseR1
			body := `{"tag_name":"v1","assets":[]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/r2/releases/latest":
			fourthEntered <- struct{}{}
			body := `{"tag_name":"v2","assets":[]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
			return nil, nil
		}
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}

	var wg sync.WaitGroup
	startReq := func(sess, body string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			s.handleMarket(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(body)), sess))
			if w.Code != http.StatusOK {
				t.Errorf("sess=%s body=%s got %d %s", sess, body, w.Code, w.Body.String())
			}
		}()
	}

	// 2 searches + 1 release occupy all 3 shared read permits.
	startReq("A", `{"query":"s1"}`)
	startReq("B", `{"query":"s2"}`)
	startReq("C", `{"repo":"a/r1"}`)
	for i := 0; i < 3; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			close(releaseS1)
			close(releaseS2)
			close(releaseR1)
			t.Fatal("timed out waiting for first 3 mixed reads")
		}
	}

	// 4th release lookup must wait for a shared permit.
	startReq("D", `{"repo":"a/r2"}`)
	select {
	case <-fourthEntered:
		close(releaseS1)
		close(releaseS2)
		close(releaseR1)
		t.Fatal("4th mixed read (release) bypassed shared server cap of 3")
	case <-time.After(40 * time.Millisecond):
	}

	// Releasing s1 lets the 4th request proceed.
	close(releaseS1)
	select {
	case <-fourthEntered:
	case <-time.After(3 * time.Second):
		close(releaseS2)
		close(releaseR1)
		t.Fatal("4th mixed read did not proceed after s1 released permit")
	}
	close(releaseS2)
	close(releaseR1)
	wg.Wait()
}

func TestMarketSessionScopedProgress(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)
	gated := &gatedReadCloser{
		data:    pkgBytes,
		mid:     len(pkgBytes) / 2,
		hitMid:  make(chan struct{}),
		release: make(chan struct{}),
	}
	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo-arm64.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{StatusCode: 200, Body: gated, ContentLength: int64(len(pkgBytes)), Request: req}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		s.handleMarket(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"op_id":"prog-a"}`)), "A"))
		done <- w
	}()

	select {
	case <-gated.hitMid:
	case <-time.After(3 * time.Second):
		close(gated.release)
		t.Fatal("timed out waiting for midpoint")
	}

	// Session B receives idle empty marketProgress with zero leakage.
	pwB := httptest.NewRecorder()
	s.handleMarketProgress(pwB, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "B"))
	if pwB.Code != http.StatusOK {
		close(gated.release)
		t.Fatalf("session B progress status=%d", pwB.Code)
	}
	var snapB marketProgress
	if err := json.Unmarshal(pwB.Body.Bytes(), &snapB); err != nil {
		close(gated.release)
		t.Fatal(err)
	}
	if snapB.Active || snapB.OpID != "" || snapB.Repo != "" || snapB.FileName != "" || snapB.Error != "" || snapB.Phase != "" {
		close(gated.release)
		t.Fatalf("session B leaked progress: %+v", snapB)
	}

	// Session A receives full progress.
	pwA := httptest.NewRecorder()
	s.handleMarketProgress(pwA, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "A"))
	var snapA marketProgress
	if err := json.Unmarshal(pwA.Body.Bytes(), &snapA); err != nil {
		close(gated.release)
		t.Fatal(err)
	}
	if !snapA.Active || snapA.OpID != "prog-a" || snapA.Repo != "a/demo" || snapA.FileName != "demo-arm64.rpkg" {
		close(gated.release)
		t.Fatalf("session A missing progress: %+v", snapA)
	}

	close(gated.release)
	w := <-done
	if w.Code != http.StatusOK {
		t.Fatalf("download failed: %d %s", w.Code, w.Body.String())
	}
}

type expireAtEndReadCloser struct {
	data []byte
	pos  int
	ctx  context.Context
}

func (e *expireAtEndReadCloser) Read(p []byte) (int, error) {
	if e.pos >= len(e.data) {
		return 0, io.EOF
	}
	n := copy(p, e.data[e.pos:])
	e.pos += n
	if e.pos >= len(e.data) {
		// Return the final bytes with nil error only after deadline has expired.
		<-e.ctx.Done()
		return n, nil
	}
	return n, nil
}

func (e *expireAtEndReadCloser) Close() error { return nil }

func TestMarketCeilingExpiryAtFinalReadAndBeforeInstall(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)

	// Case 1: deadline expires right as final read returns (offset == expectedSize, readErr == nil).
	marketDownloadMaxTimeout = 60 * time.Millisecond
	marketIdleStallTimeout = 2 * time.Second
	var installCalls atomic.Int32
	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &expireAtEndReadCloser{data: pkgBytes, ctx: req.Context()},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	s := &Server{
		be: &marketInstallStubBackend{
			marketGateStubBackend: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}},
			onInstall: func(context.Context, io.ReaderAt, int64, string, int64) (rpkghost.Item, error) {
				installCalls.Add(1)
				return rpkghost.Item{ID: "demo"}, nil
			},
		},
		log: log.New(io.Discard, "", 0),
	}
	w := httptest.NewRecorder()
	s.handleMarket(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"ceil-end"}`)), "A"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), marketTimeout.Error()) {
		t.Fatalf("expected 502 marketTimeout (not 499 canceled), got %d %s", w.Code, w.Body.String())
	}
	if installCalls.Load() != 0 {
		t.Fatalf("RPKGInstall MUST NOT be called when deadline expired at final read")
	}
	cw := httptest.NewRecorder()
	s.handleMarketCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"ceil-end"}`)), "A"))
	if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"canceled":false`) || !strings.Contains(cw.Body.String(), `"status":"done"`) {
		t.Fatalf("cancel after ceiling expiry=%d %s", cw.Code, cw.Body.String())
	}

	// Case 2: deadline expires before transitionMarketBeforeInstall runs.
	expiredDlCtx, expiredCancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expiredCancel()
	op := &marketDownloadOp{opID: "ceil-bi", sessionID: "sess:A", state: marketDlActive}
	obs := &marketObserver{phase: "downloading"}
	s.marketDlOp = op
	err := s.transitionMarketBeforeInstall(op, expiredDlCtx, t.Context(), obs, int64(len(pkgBytes)))
	if !errors.Is(err, marketTimeout) || op.state != marketDlDone || !errors.Is(obs.cause, context.DeadlineExceeded) {
		t.Fatalf("beforeInstall deadline expiry: err=%v state=%v cause=%v", err, op.state, obs.cause)
	}
	s.marketDlOp = nil
}

func TestMarketStrictOWSAndContentRange(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())
	marketRetryBackoff = 5 * time.Millisecond

	// Strict OWS on ETag: ASCII space/tab accepted; Unicode NBSP rejected.
	if got := strongETagHeader(http.Header{"Etag": {" \t\"abc\"\t "}}); got != `"abc"` {
		t.Fatalf("expected valid OWS-trimmed ETag, got %q", got)
	}
	for _, bad := range []string{"\u00a0\"abc\"", "\"abc\"\u00a0", "\u00a0\"abc\"\u00a0"} {
		if got := strongETagHeader(http.Header{"Etag": {bad}}); got != "" {
			t.Fatalf("expected NBSP ETag %q rejected, got %q", bad, got)
		}
	}

	// Strict Content-Range header validation.
	if !parseContentRangeHeader(http.Header{"Content-Range": {" \tbytes 10-19/20\t "}}, 10, 20) {
		t.Fatal("expected valid Content-Range with HTTP OWS accepted")
	}
	for _, tc := range []struct {
		name string
		hdr  http.Header
	}{
		{"plus_start", http.Header{"Content-Range": {"bytes +10-19/20"}}},
		{"plus_end", http.Header{"Content-Range": {"bytes 10-+19/20"}}},
		{"plus_total", http.Header{"Content-Range": {"bytes 10-19/+20"}}},
		{"space_in_range", http.Header{"Content-Range": {"bytes 10 -19/20"}}},
		{"nbsp_prefix", http.Header{"Content-Range": {"\u00a0bytes 10-19/20"}}},
		{"nbsp_suffix", http.Header{"Content-Range": {"bytes 10-19/20\u00a0"}}},
		{"duplicate_headers", http.Header{"Content-Range": {"bytes 10-19/20", "bytes 10-19/20"}}},
		{"missing_header", http.Header{}},
	} {
		if parseContentRangeHeader(tc.hdr, 10, 20) {
			t.Fatalf("%s: expected invalid Content-Range rejected: %v", tc.name, tc.hdr)
		}
	}

	// End-to-end 206 resume rejects duplicate Content-Range headers immediately.
	pkgBytes, _ := makeMarketDemoRPKG(t)
	mid := len(pkgBytes) / 2
	const etag = `"strict-cr"`
	var calls atomic.Int32
	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/repos/a/demo/releases/latest" {
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		}
		if calls.Add(1) == 1 {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Body:          &failAfterReadCloser{data: pkgBytes[:mid], err: io.ErrUnexpectedEOF},
				Header:        http.Header{"Etag": {etag}},
				ContentLength: int64(len(pkgBytes)),
				Request:       req,
			}, nil
		}
		cr := fmt.Sprintf("bytes %d-%d/%d", mid, len(pkgBytes)-1, len(pkgBytes))
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       io.NopCloser(bytes.NewReader(pkgBytes[mid:])),
			Header: http.Header{
				"Etag":          {etag},
				"Content-Range": {cr, cr},
			},
			ContentLength: int64(len(pkgBytes) - mid),
			Request:       req,
		}, nil
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}
	w := httptest.NewRecorder()
	s.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4}`)))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), marketChanged.Error()) || calls.Load() != 2 {
		t.Fatalf("dup Content-Range resume: code=%d calls=%d body=%s", w.Code, calls.Load(), w.Body.String())
	}
}

func TestMarketRepoTopicsKnownDistinction(t *testing.T) {
	saveMarketKnobs(t)
	marketCacheTTL = 5 * time.Second

	var repoCalls atomic.Int32
	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		var body string
		switch req.URL.Path {
		case "/repos/a/absent/releases/latest",
			"/repos/a/null/releases/latest",
			"/repos/a/empty/releases/latest",
			"/repos/a/s-absent/releases/latest",
			"/repos/a/s-null/releases/latest",
			"/repos/a/s-empty/releases/latest":
			body = `{"tag_name":"v1","assets":[{"state":"uploaded","id":1,"name":"p-arm64.rpkg","size":1024}]}`
		case "/repos/a/absent":
			repoCalls.Add(1)
			body = `{"full_name":"a/absent","stargazers_count":3}`
		case "/repos/a/null":
			repoCalls.Add(1)
			body = `{"full_name":"a/null","stargazers_count":4,"topics":null}`
		case "/repos/a/empty":
			repoCalls.Add(1)
			body = `{"full_name":"a/empty","stargazers_count":5,"topics":[]}`
		case "/search/repositories":
			body = `{"items":[
				{"full_name":"a/s-absent","description":"absent"},
				{"full_name":"a/s-null","description":"null","topics":null},
				{"full_name":"a/s-empty","description":"empty","topics":[]}
			]}`
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
	})
	s := &Server{be: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}}}

	fetchRel := func(repo string) marketRelease {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleMarket(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(fmt.Sprintf(`{"repo":%q,"include_repo":true}`, repo))))
		if w.Code != http.StatusOK {
			t.Fatalf("%s failed: %d %s", repo, w.Code, w.Body.String())
		}
		var rel marketRelease
		if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
			t.Fatal(err)
		}
		return rel
	}

	if rel := fetchRel("a/absent"); rel.RepoTopicsKnown {
		t.Fatalf("absent topics: expected repo_topics_known=false, got %+v", rel)
	}
	if rel := fetchRel("a/null"); rel.RepoTopicsKnown {
		t.Fatalf("null topics: expected repo_topics_known=false, got %+v", rel)
	}
	if rel := fetchRel("a/empty"); !rel.RepoTopicsKnown {
		t.Fatalf("empty [] topics: expected repo_topics_known=true, got %+v", rel)
	}

	// Search-populated repoMeta AND search JSON response must distinguish absent/null from explicit [].
	before := repoCalls.Load()
	sw := httptest.NewRecorder()
	s.handleMarket(sw, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"query":"topics"}`)))
	if sw.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", sw.Code, sw.Body.String())
	}
	var searchRows []marketRepo
	if err := json.Unmarshal(sw.Body.Bytes(), &searchRows); err != nil || len(searchRows) != 3 {
		t.Fatalf("search JSON decode failed: err=%v rows=%+v", err, searchRows)
	}
	if searchRows[0].TopicsKnown || searchRows[1].TopicsKnown || !searchRows[2].TopicsKnown {
		t.Fatalf("search JSON topics_known mismatch: absent=%v null=%v empty=%v",
			searchRows[0].TopicsKnown, searchRows[1].TopicsKnown, searchRows[2].TopicsKnown)
	}
	if rel := fetchRel("a/s-absent"); rel.RepoTopicsKnown {
		t.Fatalf("search absent topics: expected repo_topics_known=false, got %+v", rel)
	}
	if rel := fetchRel("a/s-null"); rel.RepoTopicsKnown {
		t.Fatalf("search null topics: expected repo_topics_known=false, got %+v", rel)
	}
	if rel := fetchRel("a/s-empty"); !rel.RepoTopicsKnown {
		t.Fatalf("search empty [] topics: expected repo_topics_known=true, got %+v", rel)
	}
	if repoCalls.Load() != before {
		t.Fatalf("expected search-populated cache hits without /repos calls, calls=%d->%d", before, repoCalls.Load())
	}
}

type writeHookResponseWriter struct {
	*httptest.ResponseRecorder
	onFirstWrite func()
	once         sync.Once
}

func (w *writeHookResponseWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		if w.onFirstWrite != nil {
			w.onFirstWrite()
		}
	})
	return w.ResponseRecorder.Write(p)
}

func TestMarketTerminalFinalizedBeforeHTTPWrite(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)
	tr := marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d}]}`, len(pkgBytes)))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/a/demo/releases/assets/4":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
		}
		t.Fatalf("unexpected route: %s", req.URL.Path)
		return nil, nil
	})
	s := &Server{
		be: &marketInstallStubBackend{
			marketGateStubBackend: &marketGateStubBackend{client: &http.Client{Transport: tr, CheckRedirect: marketRedirect}},
		},
		log: log.New(io.Discard, "", 0),
	}

	var cancelDuringWrite, progressDuringWrite string
	var cancelCode int
	rw := &writeHookResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		onFirstWrite: func() {
			cw := httptest.NewRecorder()
			s.handleMarketCancel(cw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market/cancel", strings.NewReader(`{"op_id":"write-race"}`)), "A"))
			cancelCode = cw.Code
			cancelDuringWrite = cw.Body.String()

			pw := httptest.NewRecorder()
			s.handleMarketProgress(pw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/market/progress", nil), "A"))
			progressDuringWrite = pw.Body.String()
		},
	}

	s.handleMarket(rw, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"install":true,"op_id":"write-race"}`)), "A"))
	if rw.Code != http.StatusOK {
		t.Fatalf("install status=%d body=%s want 200", rw.Code, rw.Body.String())
	}
	if cancelCode != http.StatusOK || !strings.Contains(cancelDuringWrite, `"canceled":false`) || !strings.Contains(cancelDuringWrite, `"status":"done"`) {
		t.Fatalf("expected cancel during HTTP Write to observe status:done, got %d %s", cancelCode, cancelDuringWrite)
	}
	if !strings.Contains(progressDuringWrite, `"phase":"done"`) || !strings.Contains(progressDuringWrite, `"active":false`) {
		t.Fatalf("expected progress during HTTP Write to already be done/inactive, got %s", progressDuringWrite)
	}
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestMarketAssetMetadataParsingAndMirrorHelpers(t *testing.T) {
	saveMarketKnobs(t)

	goodHex := strings.Repeat("a1", 32)
	if got := parseGitHubAssetSHA256("SHA256:" + strings.ToUpper(goodHex)); got != goodHex {
		t.Fatalf("parseGitHubAssetSHA256 uppercase = %q, want %q", got, goodHex)
	}
	for _, bad := range []string{"", "md5:" + goodHex, "sha256:" + goodHex[:63], "sha256:" + goodHex + "0", "sha256:" + strings.Repeat("zz", 32)} {
		if got := parseGitHubAssetSHA256(bad); got != "" {
			t.Fatalf("parseGitHubAssetSHA256(%q) = %q, want empty", bad, got)
		}
	}

	const repo = "Owner/Demo-Plugin"
	goodURL := "https://github.com/owner/demo-plugin/releases/download/v1.2.3/demo-arm64.rpkg"
	if got := validMarketReleaseDownloadURL(repo, goodURL); got != goodURL {
		t.Fatalf("validMarketReleaseDownloadURL valid = %q, want %q", got, goodURL)
	}
	for _, bad := range []string{
		"",
		"http://github.com/Owner/Demo-Plugin/releases/download/v1/demo.rpkg",
		"https://evil.example/Owner/Demo-Plugin/releases/download/v1/demo.rpkg",
		"https://user:pass@github.com/Owner/Demo-Plugin/releases/download/v1/demo.rpkg",
		"https://github.com/other/Demo-Plugin/releases/download/v1/demo.rpkg",
		"https://github.com/Owner/Demo-Plugin/releases/download/v1/demo.rpkg?x=1",
		"https://github.com/Owner/Demo-Plugin/releases/download/v1/demo.rpkg#frag",
		"https://github.com/Owner/Demo-Plugin/releases/download/v1/../demo.rpkg",
		"https://github.com/Owner/Demo-Plugin/releases/download/../v1/demo.rpkg",
		"https://github.com/Owner/Demo-Plugin/releases/download/v1/sub/demo.rpkg",
		"https://github.com/Owner/Demo-Plugin/releases/download/v1%2fsub/demo.rpkg",
		"https://github.com/Owner/Demo-Plugin/releases/download/v1/demo.rpkg#",
	} {
		if got := validMarketReleaseDownloadURL(repo, bad); got != "" {
			t.Fatalf("validMarketReleaseDownloadURL(%q) = %q, want empty", bad, got)
		}
	}

	if got := marketMirrorSourceLabel(""); got != "GitHub 直连" {
		t.Fatalf("marketMirrorSourceLabel(\"\") = %q", got)
	}
	if got := marketMirrorSourceLabel("https://edgeone.gh-proxy.org/"); got != "镜像 edgeone.gh-proxy.org" {
		t.Fatalf("marketMirrorSourceLabel = %q", got)
	}

	// Verify mirror redirect policy and header stripping cross-host.
	redir := marketMirrorRedirect("mirror.example.test")
	prevReq, _ := http.NewRequest(http.MethodGet, "https://mirror.example.test/start", nil)
	for _, allowed := range []string{
		"https://mirror.example.test/hop2",
		"https://github.com/a/b/releases/download/v1/x.rpkg",
		"https://release-assets.githubusercontent.com/abc",
		"https://objects.githubusercontent.com/abc",
	} {
		nextReq, _ := http.NewRequest(http.MethodGet, allowed, nil)
		nextReq.Header.Set("Referer", "https://mirror.example.test/")
		nextReq.Header.Set("Authorization", "Bearer secret")
		nextReq.Header.Set("Cookie", "sid=1")
		if err := redir(nextReq, []*http.Request{prevReq}); err != nil {
			t.Fatalf("expected redirect to %s allowed, got %v", allowed, err)
		}
		if nextReq.URL.Host != "mirror.example.test" {
			if nextReq.Header.Get("Referer") != "" || nextReq.Header.Get("Authorization") != "" || nextReq.Header.Get("Cookie") != "" {
				t.Fatalf("sensitive headers not stripped redirecting to %s: %+v", allowed, nextReq.Header)
			}
		}
	}
	for _, blocked := range []string{
		"http://mirror.example.test/insecure",
		"https://evil.example.test/phish",
		"https://user@github.com/a/b",
	} {
		nextReq, _ := http.NewRequest(http.MethodGet, blocked, nil)
		if err := redir(nextReq, []*http.Request{prevReq}); err == nil {
			t.Fatalf("expected redirect to %s blocked", blocked)
		}
	}
	tooMany, _ := http.NewRequest(http.MethodGet, "https://mirror.example.test/hop7", nil)
	if err := redir(tooMany, make([]*http.Request, 6)); err == nil {
		t.Fatal("expected >5 redirects blocked")
	}

	// Verify fetchMarketRelease captures digest & browser_download_url internally without leaking them in JSON.
	rawURL := "https://github.com/a/demo/releases/download/v1/demo.rpkg"
	body := fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":128,"digest":"sha256:%s","browser_download_url":%q}]}`, goodHex, rawURL)
	c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
	})}
	rel, err := fetchMarketRelease(t.Context(), c, "a/demo", nil)
	if err != nil {
		t.Fatalf("fetchMarketRelease: %v", err)
	}
	if len(rel.Assets) != 1 || rel.Assets[0].sha256Hex != goodHex || rel.Assets[0].downloadURL != rawURL {
		t.Fatalf("internal asset metadata not captured: %+v", rel.Assets)
	}
	encoded, err := json.Marshal(annotateMarketRelease(rel, unknownMarketHost()))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"digest", "browser_download_url", goodHex, rawURL} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("public release JSON leaked %q: %s", leak, encoded)
		}
	}
}

func TestMarketDownloadWithMirrorsFallbackAndSHA256(t *testing.T) {
	saveMarketKnobs(t)
	marketRetryBackoff = 5 * time.Millisecond
	marketMirrorHeaderTimeout = 200 * time.Millisecond
	marketMirrorIdleTimeout = 300 * time.Millisecond

	const (
		repo    = "a/demo"
		pkgURL  = "https://github.com/a/demo/releases/download/v1/demo.rpkg"
		mirror1 = "https://m1.example.test/"
		mirror2 = "https://m2.example.test/"
	)
	pkgBytes, _ := makeMarketDemoRPKG(t)
	pkgSHA := sha256HexBytes(pkgBytes)
	poisoned := append([]byte(nil), pkgBytes...)
	poisoned[0] ^= 0xff

	marketMirrorPrefixes = []string{mirror1, mirror2}

	newTmp := func(t *testing.T) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "dl-*.rpkg")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}

	// 1. Poisoned mirror 1 rejected by SHA-256 -> resets temp file -> mirror 2 succeeds.
	t.Run("poisoned_mirror_falls_back_to_valid_mirror", func(t *testing.T) {
		var order []string
		var sources []string
		c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case mirror1 + pkgURL:
				order = append(order, "m1")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(poisoned)), ContentLength: int64(len(poisoned)), Request: req}, nil
			case mirror2 + pkgURL:
				order = append(order, "m2")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
			default:
				t.Fatalf("unexpected URL: %s", req.URL.String())
				return nil, nil
			}
		})}
		obs := &marketObserver{onUpdate: func(fn func(*marketProgress)) {
			var p marketProgress
			fn(&p)
			if p.Source != "" {
				sources = append(sources, p.Source)
			}
		}}
		tmp := newTmp(t)
		pkg := marketAsset{ID: 4, Name: "demo.rpkg", Size: int64(len(pkgBytes)), sha256Hex: pkgSHA, downloadURL: pkgURL}
		n, err := downloadMarketAssetWithMirrors(t.Context(), c, repo, pkg, tmp, true, obs)
		if err != nil || n != int64(len(pkgBytes)) {
			t.Fatalf("download failed: n=%d err=%v", n, err)
		}
		if got, err := os.ReadFile(tmp.Name()); err != nil || !bytes.Equal(got, pkgBytes) {
			t.Fatalf("downloaded bytes mismatch: err=%v len=%d", err, len(got))
		}
		if strings.Join(order, ",") != "m1,m2" {
			t.Fatalf("order=%v want m1,m2", order)
		}
		if len(sources) != 2 || sources[0] != "镜像 m1.example.test" || sources[1] != "镜像 m2.example.test" {
			t.Fatalf("sources=%v", sources)
		}
	})

	// 2. All mirrors poisoned -> falls back to direct GitHub; if direct also mismatches SHA-256 -> returns marketChanged.
	t.Run("all_mirrors_bad_falls_back_to_direct_and_checks_direct_sha", func(t *testing.T) {
		var order []string
		directPayload := pkgBytes
		c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case mirror1 + pkgURL:
				order = append(order, "m1")
				return &http.Response{StatusCode: 502, Body: io.NopCloser(strings.NewReader("bad")), Request: req}, nil
			case mirror2 + pkgURL:
				order = append(order, "m2")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(poisoned)), ContentLength: int64(len(poisoned)), Request: req}, nil
			case "https://api.github.com/repos/a/demo/releases/assets/4":
				order = append(order, "direct")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(directPayload)), ContentLength: int64(len(directPayload)), Request: req}, nil
			default:
				t.Fatalf("unexpected URL: %s", req.URL.String())
				return nil, nil
			}
		})}
		pkg := marketAsset{ID: 4, Name: "demo.rpkg", Size: int64(len(pkgBytes)), sha256Hex: pkgSHA, downloadURL: pkgURL}
		tmp1 := newTmp(t)
		n, err := downloadMarketAssetWithMirrors(t.Context(), c, repo, pkg, tmp1, true, nil)
		if err != nil || n != int64(len(pkgBytes)) || strings.Join(order, ",") != "m1,m2,direct" {
			t.Fatalf("direct fallback got n=%d err=%v order=%v", n, err, order)
		}

		order = nil
		directPayload = poisoned
		tmp2 := newTmp(t)
		if _, err := downloadMarketAssetWithMirrors(t.Context(), c, repo, pkg, tmp2, true, nil); !errors.Is(err, marketChanged) {
			t.Fatalf("expected marketChanged when direct SHA-256 mismatches, got %v", err)
		}
		if strings.Join(order, ",") != "m1,m2,direct" {
			t.Fatalf("order=%v want m1,m2,direct", order)
		}
	})

	// 3. Assets without a GitHub SHA-256 digest always use direct GitHub (even
	// when a .pub signature asset exists), so an unverified same-size mirror
	// response can never exit the candidate loop without falling back.
	t.Run("eligibility_requires_digest", func(t *testing.T) {
		var hits []string
		c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			hits = append(hits, req.URL.Host)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
		})}
		pkg := marketAsset{ID: 4, Name: "demo.rpkg", Size: int64(len(pkgBytes)), downloadURL: pkgURL}
		if _, err := downloadMarketAssetWithMirrors(t.Context(), c, repo, pkg, newTmp(t), true, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Join(hits, ",") != "api.github.com" {
			t.Fatalf("missing digest must use direct GitHub only, got %v", hits)
		}

		// With digest + downloadURL, mirror is tried first and verified by SHA-256.
		hits = nil
		pkgWithDigest := pkg
		pkgWithDigest.sha256Hex = pkgSHA
		if _, err := downloadMarketAssetWithMirrors(t.Context(), c, repo, pkgWithDigest, newTmp(t), true, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Join(hits, ",") != "m1.example.test" {
			t.Fatalf("digest-pinned asset with downloadURL should try mirror first, got %v", hits)
		}
	})
}

func TestMarketPubKeyMirrorCacheAndParallel(t *testing.T) {
	saveMarketKnobs(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }
	t.Setenv("TMPDIR", t.TempDir())

	const (
		repo   = "a/demo"
		pkgURL = "https://github.com/a/demo/releases/download/v1/demo.rpkg"
		keyURL = "https://github.com/a/demo/releases/download/v1/demo.pub"
		mirror = "https://m1.example.test/"
	)
	marketMirrorPrefixes = []string{mirror}
	marketCacheTTL = 5 * time.Second
	marketPubKeyCacheTTL = 10 * time.Minute

	pkgBytes, keyText := makeMarketDemoRPKG(t)
	pkgSHA := sha256HexBytes(pkgBytes)
	keyBytes := []byte(keyText)
	keySHA := sha256HexBytes(keyBytes)

	// 1. Pubkey with SHA-256 rejects tampered mirror, falls back to direct, then caches (0 hits on second call).
	var cache marketCache
	var pubHits []string
	tamperedKey := []byte(strings.Repeat("x", len(keyBytes)))
	c1 := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case mirror + keyURL:
			pubHits = append(pubHits, "mirror")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(tamperedKey)), ContentLength: int64(len(tamperedKey)), Request: req}, nil
		case "https://api.github.com/repos/a/demo/releases/assets/5":
			pubHits = append(pubHits, "direct")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(keyBytes)), ContentLength: int64(len(keyBytes)), Request: req}, nil
		default:
			t.Fatalf("unexpected URL: %s", req.URL.String())
			return nil, nil
		}
	})}
	keyWithSHA := marketAsset{ID: 5, Name: "demo.pub", Size: int64(len(keyBytes)), sha256Hex: keySHA, downloadURL: keyURL}
	if _, err := fetchMarketPubKey(t.Context(), c1, repo, keyWithSHA, &cache, nil); err != nil {
		t.Fatalf("fetchMarketPubKey fallback: %v", err)
	}
	if strings.Join(pubHits, ",") != "mirror,direct" {
		t.Fatalf("pubHits=%v want mirror,direct", pubHits)
	}
	pubHits = nil
	if _, err := fetchMarketPubKey(t.Context(), c1, repo, keyWithSHA, &cache, nil); err != nil {
		t.Fatalf("fetchMarketPubKey cached: %v", err)
	}
	if len(pubHits) != 0 {
		t.Fatalf("expected pubkey cache hit (0 requests), got %v", pubHits)
	}

	// 2. Pubkey WITHOUT SHA-256 NEVER hits mirror.
	pubHits = nil
	keyNoSHA := marketAsset{ID: 6, Name: "demo.pub", Size: int64(len(keyBytes)), downloadURL: keyURL}
	c2 := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://api.github.com/repos/a/demo/releases/assets/6":
			pubHits = append(pubHits, "direct")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(keyBytes)), ContentLength: int64(len(keyBytes)), Request: req}, nil
		default:
			t.Fatalf("unsigned pubkey without sha256 touched unexpected URL: %s", req.URL.String())
			return nil, nil
		}
	})}
	if _, err := fetchMarketPubKey(t.Context(), c2, repo, keyNoSHA, &cache, nil); err != nil {
		t.Fatalf("fetchMarketPubKey no sha: %v", err)
	}
	if strings.Join(pubHits, ",") != "direct" {
		t.Fatalf("pubHits=%v want direct only", pubHits)
	}

	// 3. Pubkey LRU cap at 24 entries.
	var lruCache marketCache
	sampleKey, _ := rpkg.ParsePublicKey(keyText)
	for i := 0; i < marketPubKeyMaxEntries+4; i++ {
		lruCache.putPubKey(fmt.Sprintf("k-%d", i), sampleKey)
	}
	lruCache.mu.Lock()
	gotLen := len(lruCache.pubkeys)
	lruCache.mu.Unlock()
	if gotLen != marketPubKeyMaxEntries {
		t.Fatalf("pubkey cache size=%d want %d", gotLen, marketPubKeyMaxEntries)
	}

	// 4. Parallel .pub + .rpkg: .rpkg finishes BEFORE .pub; phase transitions to "pubkey" only after .rpkg finishes.
	pkgDone := make(chan struct{})
	releasePub := make(chan struct{})
	var phaseMu sync.Mutex
	var phases []string
	var rpkgSawPubPending atomic.Bool
	relJSON := fmt.Sprintf(
		`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"demo.rpkg","size":%d,"digest":"sha256:%s","browser_download_url":%q},{"state":"uploaded","id":5,"name":"demo.pub","size":%d,"digest":"sha256:%s","browser_download_url":%q}]}`,
		len(pkgBytes), pkgSHA, pkgURL, len(keyBytes), keySHA, keyURL,
	)
	var metaCalls atomic.Int32
	cPar := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://api.github.com/repos/a/demo/releases/latest":
			metaCalls.Add(1)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(relJSON)), ContentLength: int64(len(relJSON)), Request: req}, nil
		case mirror + keyURL:
			<-releasePub
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(keyBytes)), ContentLength: int64(len(keyBytes)), Request: req}, nil
		case mirror + pkgURL:
			select {
			case <-releasePub:
			default:
				rpkgSawPubPending.Store(true)
			}
			go func() {
				<-pkgDone
				close(releasePub)
			}()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
		default:
			t.Fatalf("unexpected URL: %s", req.URL.String())
			return nil, nil
		}
	})}
	obs := &marketObserver{onUpdate: func(fn func(*marketProgress)) {
		var p marketProgress
		fn(&p)
		phaseMu.Lock()
		if p.Phase != "" && (len(phases) == 0 || phases[len(phases)-1] != p.Phase) {
			phases = append(phases, p.Phase)
			if p.Phase == "pubkey" {
				close(pkgDone)
			}
		}
		phaseMu.Unlock()
	}}
	w := httptest.NewRecorder()
	var parCache marketCache
	err := serveMarketInternal(t.Context(), w, cPar, marketQuery{Repo: repo, Package: 4, Key: 5}, nil, unknownMarketHost(), obs, &parCache, nil)
	if err != nil {
		t.Fatalf("parallel serveMarketInternal: %v", err)
	}
	if !rpkgSawPubPending.Load() {
		t.Fatal("expected .rpkg download to start concurrently while .pub was still pending")
	}
	if !strings.Contains(w.Body.String(), `"verified"`) {
		t.Fatalf("expected verified inspect result, got %s", w.Body.String())
	}
	phaseMu.Lock()
	gotPhases := strings.Join(phases, ",")
	phaseMu.Unlock()
	if gotPhases != "metadata,downloading,pubkey,installing" {
		t.Fatalf("phases=%q want metadata,downloading,pubkey,installing", gotPhases)
	}

	// 5. Fast .pub failure cancels blocked .rpkg promptly and returns pubkey error.
	rpkgCanceled := make(chan struct{})
	cFailPub := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://api.github.com/repos/a/demo/releases/assets/5":
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("missing")), Request: req}, nil
		case "https://api.github.com/repos/a/demo/releases/assets/4":
			<-req.Context().Done()
			close(rpkgCanceled)
			return nil, req.Context().Err()
		default:
			t.Fatalf("unexpected URL: %s", req.URL.String())
			return nil, nil
		}
	})}
	cachedNoSHARel := marketRelease{
		Tag: "v1",
		Assets: []marketAsset{
			{ID: 4, Name: "demo.rpkg", Size: int64(len(pkgBytes)), State: "uploaded"},
			{ID: 5, Name: "demo.pub", Size: int64(len(keyBytes)), State: "uploaded"},
		},
	}
	err = serveMarketInternal(t.Context(), httptest.NewRecorder(), cFailPub, marketQuery{Repo: repo, Package: 4, Key: 5}, nil, unknownMarketHost(), &marketObserver{}, nil, &cachedNoSHARel)
	if err == nil || !strings.Contains(err.Error(), "未找到") {
		t.Fatalf("expected pubkey 404 error, got %v", err)
	}
	select {
	case <-rpkgCanceled:
	case <-time.After(time.Second):
		t.Fatal("blocked .rpkg download was not canceled after .pub failure")
	}

	// 6. handleMarket reuses cached marketRelease when q.Package > 0 matches (no second /releases/latest call).
	var handleMetaCalls atomic.Int32
	cHandle := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://api.github.com/repos/a/demo/releases/latest":
			handleMetaCalls.Add(1)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(relJSON)), ContentLength: int64(len(relJSON)), Request: req}, nil
		case mirror + keyURL:
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(keyBytes)), ContentLength: int64(len(keyBytes)), Request: req}, nil
		case mirror + pkgURL:
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
		default:
			t.Fatalf("unexpected URL: %s", req.URL.String())
			return nil, nil
		}
	})}
	s := &Server{
		be:  &marketGateStubBackend{client: cHandle},
		log: log.New(io.Discard, "", 0),
	}
	rwMeta := httptest.NewRecorder()
	s.handleMarket(rwMeta, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo"}`)))
	if rwMeta.Code != http.StatusOK || handleMetaCalls.Load() != 1 {
		t.Fatalf("metadata fetch code=%d calls=%d", rwMeta.Code, handleMetaCalls.Load())
	}
	rwInst := httptest.NewRecorder()
	s.handleMarket(rwInst, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(`{"repo":"a/demo","package":4,"key":5}`)))
	if rwInst.Code != http.StatusOK || !strings.Contains(rwInst.Body.String(), `"verified"`) {
		t.Fatalf("install/inspect using cached release failed: code=%d body=%s", rwInst.Code, rwInst.Body.String())
	}
	if handleMetaCalls.Load() != 1 {
		t.Fatalf("expected cached release reuse (1 metadata call), got %d", handleMetaCalls.Load())
	}
}

type marketUSBAndBoxStubBackend struct {
	*marketGateStubBackend
	applets        []string
	usbBound       bool
	usbFreeBytes   int64
	stageDir       string
	stageErr       error
	installedOpts  *rpkghost.InstallOptions
	installedPath  string
	installedBytes int64
	installedRepo  string
	installedPkgID int64
}

func (b *marketUSBAndBoxStubBackend) BuiltinApplets() []string { return b.applets }

func (b *marketUSBAndBoxStubBackend) ActiveUSBFreeSpace() (int64, bool) {
	if !b.usbBound {
		return 0, false
	}
	return b.usbFreeBytes, true
}

func (b *marketUSBAndBoxStubBackend) ActiveUSBStageDir() (string, error) {
	if b.stageErr != nil {
		return "", b.stageErr
	}
	return b.stageDir, nil
}

func (b *marketUSBAndBoxStubBackend) RPKGInstallWithOptions(_ context.Context, r io.ReaderAt, size int64, _ ed25519.PublicKey, repo string, assetID int64, opts rpkghost.InstallOptions) (rpkghost.Item, error) {
	if f, ok := r.(*os.File); ok {
		b.installedPath = f.Name()
	}
	cp := opts
	b.installedOpts = &cp
	b.installedBytes = size
	b.installedRepo = repo
	b.installedPkgID = assetID
	return rpkghost.Item{ID: "big-usb", StorageLocation: opts.Storage}, nil
}

func TestMarketUSBStorageAndBuiltinApplets(t *testing.T) {
	const MiB = int64(1 << 20)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })

	tmpDir := t.TempDir()
	usbStage := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	pkgBytes, _ := makeMarketDemoRPKG(t)
	var hits atomic.Int32
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		var body []byte
		switch req.URL.Path {
		case "/repos/example/ddns/releases/latest":
			body = []byte(fmt.Sprintf(`{"tag_name":"v2.1.0","assets":[
				{"state":"uploaded","id":1,"name":"ddns-arm64.rpkg","size":%d},
				{"state":"uploaded","id":2,"name":"ddns-arm64-slim.rpkg","size":%d},
				{"state":"uploaded","id":3,"name":"ddns-any-shared.rpkg","size":%d},
				{"state":"uploaded","id":4,"name":"ddns-big-arm64.rpkg","size":%d},
				{"state":"uploaded","id":5,"name":"ddns-demo-arm64.rpkg","size":%d}
			]}`, 12*MiB, 5*MiB, 2*1024, 40*MiB, len(pkgBytes)))
		case "/repos/example/ddns/releases/assets/5":
			body = pkgBytes
		case "/repos/example/ddns/releases/assets/4":
			t.Fatalf("oversized internal download should fail before fetching asset")
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(bytes.NewReader(body)),
			Header:        http.Header{},
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	hc := &http.Client{Transport: transport, CheckRedirect: marketRedirect}
	const usbFree = 256 * MiB
	stub := &marketUSBAndBoxStubBackend{
		marketGateStubBackend: &marketGateStubBackend{
			client: hc,
			status: model.Status{
				Storage: model.StorageStatus{
					PluginFreeBytes:  10 * MiB,
					PluginFloorBytes: config.DefaultFlashFloorBytes,
				},
			},
		},
		applets:      []string{"home-dns", "ddns"},
		usbBound:     true,
		usbFreeBytes: usbFree,
		stageDir:     usbStage,
	}
	s := &Server{be: stub, log: log.New(io.Discard, "", 0)}

	call := func(payload string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/market", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleMarket(w, req)
		return w
	}

	// 1. Invalid storage is rejected with 400 invalid_storage before hitting upstream.
	w := call(`{"repo":"example/suite","storage":"nfs"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_storage"`) {
		t.Fatalf("invalid storage got %d %s, want 400 invalid_storage", w.Code, w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid storage should not hit upstream, got %d hits", hits.Load())
	}

	// 2. Release metadata exposes sorted builtin_applets, prefers -shared.rpkg,
	//    and reports USB budget + fits_usb=true while fits_storage=false for 40 MiB package.
	w = call(`{"repo":"example/ddns"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("release fetch failed: %d %s", w.Code, w.Body.String())
	}
	var rel marketRelease
	if err := json.Unmarshal(w.Body.Bytes(), &rel); err != nil {
		t.Fatal(err)
	}
	wantApplets := `["ddns","home-dns"]`
	if gotApplets, _ := json.Marshal(rel.BuiltinApplets); string(gotApplets) != wantApplets {
		t.Fatalf("builtin_applets=%s want %s", gotApplets, wantApplets)
	}
	if rel.RecommendedPackageID != 3 {
		t.Fatalf("RecommendedPackageID=%d want 3 (-shared.rpkg)", rel.RecommendedPackageID)
	}
	wantUSBBudget := usbFree - rpkghost.USBFloorBytes - 64*1024
	if !rel.USBBound || rel.USBFreeBytes != usbFree || rel.USBBudgetBytes != wantUSBBudget {
		t.Fatalf("USB release fields=(bound=%v free=%d budget=%d) want (true,%d,%d)",
			rel.USBBound, rel.USBFreeBytes, rel.USBBudgetBytes, usbFree, wantUSBBudget)
	}
	var bigAsset *marketAsset
	for i := range rel.Assets {
		if rel.Assets[i].ID == 4 {
			bigAsset = &rel.Assets[i]
			break
		}
	}
	if bigAsset == nil {
		t.Fatalf("40 MiB .rpkg asset was dropped from release: %+v", rel.Assets)
	}
	if bigAsset.FitsStorage || !bigAsset.FitsUSB {
		t.Fatalf("40 MiB asset flags=(fits_storage=%v fits_usb=%v), want (false,true)",
			bigAsset.FitsStorage, bigAsset.FitsUSB)
	}

	// 3. Internal flash rejects >32 MiB package with clear USB hint before downloading.
	tmpFreeSpace = func(string) (int64, error) { return 256 * MiB, nil }
	w = call(`{"repo":"example/ddns","package":4,"install":true}`)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "USB") {
		t.Fatalf("oversized internal install got %d %s, want USB guidance", w.Code, w.Body.String())
	}

	// 4. storage="usb" with install=true stages inside ActiveUSBStageDir (NOT /tmp)
	//    and invokes RPKGInstallWithOptions with Storage="usb".
	var checkedDir string
	tmpFreeSpace = func(dir string) (int64, error) {
		checkedDir = dir
		return 256 * MiB, nil
	}
	w = call(`{"repo":"example/ddns","package":5,"install":true,"storage":"usb"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("usb install failed: %d %s", w.Code, w.Body.String())
	}
	if checkedDir != usbStage {
		t.Fatalf("tmpFreeSpace checked %q, want usb stage dir %q", checkedDir, usbStage)
	}
	if stub.installedOpts == nil || stub.installedOpts.Storage != rpkghost.StorageUSB {
		t.Fatalf("installedOpts=%+v want Storage=usb", stub.installedOpts)
	}
	if filepath.Dir(stub.installedPath) != usbStage {
		t.Fatalf("staged file %q not under usb stage dir %q", stub.installedPath, usbStage)
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("TMPDIR must remain empty on USB install, entries=%v err=%v", entries, err)
	}
	if entries, err := os.ReadDir(usbStage); err != nil || len(entries) != 0 {
		t.Fatalf("USB stage file must be cleaned up after install, entries=%v err=%v", entries, err)
	}

	// 4b. Explicit storage="internal" passes InstallOptions{Storage: "internal"} (M22).
	stub.installedOpts = nil
	w = call(`{"repo":"example/ddns","package":5,"install":true,"storage":"internal"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("explicit internal install failed: %d %s", w.Code, w.Body.String())
	}
	if stub.installedOpts == nil || stub.installedOpts.Storage != rpkghost.StorageInternal {
		t.Fatalf("explicit internal installedOpts=%+v want Storage=internal", stub.installedOpts)
	}

	// 5. storage="usb" with install=false runs InspectWithLimits cleanly.
	checkedDir = ""
	w = call(`{"repo":"example/ddns","package":5,"install":false,"storage":"usb"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"signed_unverified"`) || checkedDir != usbStage {
		t.Fatalf("usb inspect failed: %d checkedDir=%q body=%s", w.Code, checkedDir, w.Body.String())
	}

	// 6. storage="usb" without RPKGInstallWithOptions returns ErrUSBUnavailable.
	plainUSB := &marketGateStubBackend{client: hc}
	err := serveMarketWithBackend(t.Context(), httptest.NewRecorder(), hc, marketQuery{
		Repo: "example/ddns", Package: 5, Install: true, Storage: "usb",
	}, plainUSB, nil, unknownMarketHost(), nil, nil, &rel)
	if !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("expected ErrUSBUnavailable without ActiveUSBStageDir, got %v", err)
	}

	err = serveMarketWithBackend(t.Context(), httptest.NewRecorder(), hc, marketQuery{
		Repo: "example/ddns", Package: 5, Install: true, Storage: "usb",
	}, &stageOnlyStub{dir: usbStage}, nil, unknownMarketHost(), nil, nil, &rel)
	if !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("expected ErrUSBUnavailable without RPKGInstallWithOptions, got %v", err)
	}

	// 7. Insufficient USB free space fails cleanly before downloading.
	tmpFreeSpace = func(string) (int64, error) { return rpkghost.USBFloorBytes - 1, nil }
	err = serveMarketWithBackend(t.Context(), httptest.NewRecorder(), hc, marketQuery{
		Repo: "example/ddns", Package: 5, Install: true, Storage: "usb",
	}, stub, nil, unknownMarketHost(), nil, nil, &rel)
	if err == nil || !strings.Contains(err.Error(), "USB") {
		t.Fatalf("expected USB space error, got %v", err)
	}

	// 8. Unbound USB always serializes "fits_usb":false in raw JSON (M23).
	stub.usbBound = false
	w = call(`{"repo":"example/ddns","refresh":true}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"fits_usb":false`) {
		t.Fatalf("expected raw JSON to contain \"fits_usb\":false, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"shared_runtime_matched":true`) {
		t.Fatalf("expected raw JSON to contain \"shared_runtime_matched\":true when builtin applet matches, got %s", w.Body.String())
	}

	// 9. shared_runtime_matched is false/omitted when no matching runtime or applet exists (M25).
	noMatch := annotateMarketRelease(rel, marketHostInfo{
		Arch:              "arm64",
		Repo:              "example/ddns",
		PluginFreeBytes:   30 * MiB,
		PluginFloorBytes:  config.DefaultFlashFloorBytes,
		InstalledRuntimes: map[string]string{"unrelated": "1.0.0"},
		BuiltinApplets:    []string{"other"},
	})
	if noMatch.SharedRuntimeMatched {
		t.Fatalf("expected SharedRuntimeMatched=false for unrelated runtimes/applets")
	}
	if b, _ := json.Marshal(noMatch); !strings.Contains(string(b), `"shared_runtime_matched":false`) {
		t.Fatalf("expected explicit \"shared_runtime_matched\":false in JSON: %s", b)
	}

	// 10. Omitted storage with install=true inherits existing USB placement before the 32 MiB cap (M22)
	//     and uses confined OpenUSBStageRoot without falling back to ActiveUSBStageDir (M3).
	tmpFreeSpace = func(string) (int64, error) { return 256 * MiB, nil }
	bigSize := int64(34 * MiB)
	bigPayload := make([]byte, bigSize)
	bigHC := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/repos/example/bigusb/releases/latest":
			body := []byte(fmt.Sprintf(`{"tag_name":"v2","assets":[{"state":"uploaded","id":40,"name":"bigusb-arm64.rpkg","size":%d}]}`, bigSize))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
		case "/repos/example/bigusb/releases/assets/40":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(bigPayload)), ContentLength: bigSize, Request: req}, nil
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
			return nil, nil
		}
	})}
	inheritStub := &marketUSBInheritStub{
		marketUSBAndBoxStubBackend: &marketUSBAndBoxStubBackend{
			marketGateStubBackend: &marketGateStubBackend{client: bigHC},
			usbBound:              true,
			usbFreeBytes:          256 * MiB,
			stageDir:              usbStage,
		},
		items: []rpkghost.Item{{ID: "bigusb", MarketRepo: "example/bigusb", StorageLocation: rpkghost.StorageUSB}},
	}
	rw := httptest.NewRecorder()
	err = serveMarketWithBackend(t.Context(), rw, bigHC, marketQuery{
		Repo: "example/bigusb", Package: 40, Install: true, Storage: "",
	}, inheritStub, inheritStub, unknownMarketHost(), nil, nil, nil)
	if err != nil {
		t.Fatalf("omitted-storage >32 MiB USB upgrade failed: %v", err)
	}
	if inheritStub.installedOpts == nil || inheritStub.installedOpts.Storage != rpkghost.StorageUSB {
		t.Fatalf("expected inherited Storage=usb, got %+v", inheritStub.installedOpts)
	}
	if inheritStub.openCalls.Load() != 1 || inheritStub.dirCalls.Load() != 0 {
		t.Fatalf("expected OpenUSBStageRoot=1 ActiveUSBStageDir=0, got %d/%d", inheritStub.openCalls.Load(), inheritStub.dirCalls.Load())
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("TMPDIR must stay empty on inherited USB upgrade: %v %v", entries, err)
	}
	if entries, err := os.ReadDir(usbStage); err != nil || len(entries) != 0 {
		t.Fatalf("USB stage file leaked: %v %v", entries, err)
	}

	// OpenUSBStageRoot failure must NOT fall back to ActiveUSBStageDir.
	inheritStub.openErr = os.ErrNotExist
	err = serveMarketWithBackend(t.Context(), httptest.NewRecorder(), bigHC, marketQuery{
		Repo: "example/bigusb", Package: 40, Install: true, Storage: "usb",
	}, inheritStub, inheritStub, unknownMarketHost(), nil, nil, nil)
	if !errors.Is(err, os.ErrNotExist) || inheritStub.dirCalls.Load() != 0 {
		t.Fatalf("expected OpenUSBStageRoot error without fallback, got err=%v dirCalls=%d", err, inheritStub.dirCalls.Load())
	}
}

type marketUSBInheritStub struct {
	*marketUSBAndBoxStubBackend
	items     []rpkghost.Item
	openErr   error
	openCalls atomic.Int32
	dirCalls  atomic.Int32
}

func (b *marketUSBInheritStub) RPKGList() rpkghost.Inventory {
	return rpkghost.Inventory{Items: b.items}
}
func (b *marketUSBInheritStub) RPKGConfigFiles(string) (map[string]string, error) {
	return nil, nil
}
func (b *marketUSBInheritStub) RPKGInspect(context.Context, io.ReaderAt, int64, ed25519.PublicKey) (*rpkg.Report, error) {
	return nil, nil
}
func (b *marketUSBInheritStub) RPKGInstall(context.Context, io.ReaderAt, int64, ed25519.PublicKey, string, int64) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *marketUSBInheritStub) RPKGConfigure(context.Context, string, rpkghost.ConfigPatch) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *marketUSBInheritStub) RPKGStart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *marketUSBInheritStub) RPKGStop(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *marketUSBInheritStub) RPKGRestart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *marketUSBInheritStub) RPKGRollback(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *marketUSBInheritStub) RPKGRemove(context.Context, string) error { return nil }
func (b *marketUSBInheritStub) RPKGLogs(string) (string, error)          { return "", nil }
func (b *marketUSBInheritStub) RPKGRunAction(context.Context, string, string) (rpkghost.ActionResult, error) {
	return rpkghost.ActionResult{}, nil
}
func (b *marketUSBInheritStub) RPKGServeUI(http.ResponseWriter, *http.Request, string, string) {}
func (b *marketUSBInheritStub) RPKGPlacements() []rpkghost.Placement                           { return nil }
func (b *marketUSBInheritStub) OpenUSBStageRoot() (*os.Root, string, error) {
	b.openCalls.Add(1)
	if b.openErr != nil {
		return nil, "", b.openErr
	}
	root, err := os.OpenRoot(b.stageDir)
	if err != nil {
		return nil, "", err
	}
	return root, b.stageDir, nil
}
func (b *marketUSBInheritStub) ActiveUSBStageDir() (string, error) {
	b.dirCalls.Add(1)
	return b.marketUSBAndBoxStubBackend.ActiveUSBStageDir()
}

func TestSelectMarketPackageUnrelatedRuntimeIgnored(t *testing.T) {
	const MiB = int64(1 << 20)
	triAssets := []marketAsset{
		{ID: 1, Name: "ddns-arm64.rpkg", Size: 12 * MiB, State: "uploaded"},
		{ID: 2, Name: "ddns-arm64-slim.rpkg", Size: 5 * MiB, State: "uploaded"},
		{ID: 3, Name: "ddns-any-shared.rpkg", Size: 2 * 1024, State: "uploaded"},
	}

	// Unrelated third-party runtime must NOT trigger shared preference over full.
	_, rec, _, _, _ := selectMarketPackage(triAssets, marketHostInfo{
		Arch:              "arm64",
		Repo:              "example/zteplus-plugin-ddns",
		PluginFreeBytes:   30 * MiB,
		PluginFloorBytes:  config.DefaultFlashFloorBytes,
		InstalledRuntimes: map[string]string{"other-runtime": "1.0.0"},
	})
	if rec.ID != 1 {
		t.Fatalf("unrelated runtime picked %d, want 1 (full)", rec.ID)
	}

	// Unrelated BuiltinApplets must NOT trigger shared preference over full.
	_, rec, _, _, _ = selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		Repo:             "example/zteplus-plugin-ddns",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		BuiltinApplets:   []string{"home-dns"},
	})
	if rec.ID != 1 {
		t.Fatalf("unrelated builtin applet picked %d, want 1 (full)", rec.ID)
	}

	// Matching BuiltinApplets triggers shared.
	_, rec, _, _, _ = selectMarketPackage(triAssets, marketHostInfo{
		Arch:             "arm64",
		Repo:             "example/zteplus-plugin-ddns",
		PluginFreeBytes:  30 * MiB,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		BuiltinApplets:   []string{"ddns"},
	})
	if rec.ID != 3 {
		t.Fatalf("matching builtin applet picked %d, want 3 (shared)", rec.ID)
	}

	// Matching runtime ID by repo slug triggers shared.
	_, rec, _, _, _ = selectMarketPackage(triAssets, marketHostInfo{
		Arch:              "arm64",
		Repo:              "example/zteplus-plugin-ddns",
		PluginFreeBytes:   30 * MiB,
		PluginFloorBytes:  config.DefaultFlashFloorBytes,
		InstalledRuntimes: map[string]string{"ddns": "1.0.0"},
	})
	if rec.ID != 3 {
		t.Fatalf("matching runtime slug picked %d, want 3 (shared)", rec.ID)
	}
}

type stageOnlyStub struct{ dir string }

func (s *stageOnlyStub) ActiveUSBStageDir() (string, error) { return s.dir, nil }

func TestHasMatchingSharedRuntimeBuiltinAliases(t *testing.T) {
	for slug, alias := range map[string]string{"wireguard": "wg-panel", "tailscale": "tailscale-ui"} {
		host := marketHostInfo{Repo: "owner/zteplus-plugin-" + slug, BuiltinApplets: []string{alias}}
		if !hasMatchingSharedRuntime(host) {
			t.Errorf("%s should match %s", slug, alias)
		}
		host.Repo = "owner/zteplus-plugin-unrelated"
		if hasMatchingSharedRuntime(host) {
			t.Errorf("unexpected match for %s", alias)
		}
	}
}

func TestMarketOfficialPluginCDNFirstAndFallback(t *testing.T) {
	saveMarketKnobs(t)

	const (
		cdnBase      = "https://dl.zteplus.org"
		mirror1      = "https://m1.example.test/"
		officialRepo = "MiohalationM/zteplus-plugin-ddns"
		officialPkg  = "https://github.com/MiohalationM/zteplus-plugin-ddns/releases/download/v1.2.0/ddns.rpkg"
		officialKey  = "https://github.com/MiohalationM/zteplus-plugin-ddns/releases/download/v1.2.0/publisher.pub"
		cdnPkg       = "https://dl.zteplus.org/plugins/zteplus-plugin-ddns/v1.2.0/ddns.rpkg"
		cdnKey       = "https://dl.zteplus.org/plugins/zteplus-plugin-ddns/v1.2.0/publisher.pub"
		commRepo     = "someone/zteplus-plugin-demo"
		commPkg      = "https://github.com/someone/zteplus-plugin-demo/releases/download/v1.0.0/demo.rpkg"
	)
	marketOfficialCDNBase = cdnBase
	marketMirrorPrefixes = []string{mirror1}

	pkgBytes, keyText := makeMarketDemoRPKG(t)
	pkgSHA := sha256HexBytes(pkgBytes)
	keyBytes := []byte(keyText)
	keySHA := sha256HexBytes(keyBytes)
	badPkg := append([]byte(nil), pkgBytes...)
	badPkg[0] ^= 0xff

	newTmp := func(t *testing.T) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "official-cdn-*.rpkg")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}

	// 1. Official plugin asset + pubkey hit dl.zteplus.org first with label "官方加速 dl.zteplus.org".
	t.Run("official_plugin_hits_cdn_first", func(t *testing.T) {
		var urls, labels []string
		c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			urls = append(urls, req.URL.String())
			switch req.URL.String() {
			case cdnPkg:
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
			case cdnKey:
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(keyBytes)), ContentLength: int64(len(keyBytes)), Request: req}, nil
			default:
				t.Fatalf("expected only official CDN hits, got %s", req.URL.String())
				return nil, nil
			}
		})}
		obs := &marketObserver{onUpdate: func(fn func(*marketProgress)) {
			var p marketProgress
			fn(&p)
			if p.Source != "" {
				labels = append(labels, p.Source)
			}
		}}
		tmp := newTmp(t)
		n, err := downloadMarketAssetWithMirrors(t.Context(), c, officialRepo, marketAsset{
			ID: 11, Name: "ddns.rpkg", Size: int64(len(pkgBytes)), sha256Hex: pkgSHA, downloadURL: officialPkg,
		}, tmp, true, obs)
		if err != nil || n != int64(len(pkgBytes)) {
			t.Fatalf("download failed: n=%d err=%v", n, err)
		}
		var cache marketCache
		if _, err := fetchMarketPubKey(t.Context(), c, officialRepo, marketAsset{
			ID: 12, Name: "publisher.pub", Size: int64(len(keyBytes)), sha256Hex: keySHA, downloadURL: officialKey,
		}, &cache, nil); err != nil {
			t.Fatalf("fetchMarketPubKey failed: %v", err)
		}
		if strings.Join(urls, ",") != cdnPkg+","+cdnKey {
			t.Fatalf("urls=%v want [%s %s]", urls, cdnPkg, cdnKey)
		}
		if len(labels) != 1 || labels[0] != "官方加速 dl.zteplus.org" {
			t.Fatalf("labels=%v want [官方加速 dl.zteplus.org]", labels)
		}
	})

	// 2. Tampered/HTTP-502 official CDN falls back cleanly to third-party mirror then direct.
	t.Run("official_cdn_failure_and_mismatch_fall_back", func(t *testing.T) {
		var order []string
		c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case cdnPkg:
				order = append(order, "cdn-bad")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(badPkg)), ContentLength: int64(len(badPkg)), Request: req}, nil
			case mirror1 + officialPkg:
				order = append(order, "mirror")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
			case cdnKey:
				order = append(order, "cdn-key-502")
				return &http.Response{StatusCode: 502, Body: io.NopCloser(strings.NewReader("bad gateway")), Request: req}, nil
			case mirror1 + officialKey:
				order = append(order, "mirror-key")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(keyBytes)), ContentLength: int64(len(keyBytes)), Request: req}, nil
			default:
				t.Fatalf("unexpected URL: %s", req.URL.String())
				return nil, nil
			}
		})}
		tmp := newTmp(t)
		if _, err := downloadMarketAssetWithMirrors(t.Context(), c, officialRepo, marketAsset{
			ID: 11, Name: "ddns.rpkg", Size: int64(len(pkgBytes)), sha256Hex: pkgSHA, downloadURL: officialPkg,
		}, tmp, true, nil); err != nil {
			t.Fatalf("fallback download failed: %v", err)
		}
		var cache marketCache
		if _, err := fetchMarketPubKey(t.Context(), c, officialRepo, marketAsset{
			ID: 12, Name: "publisher.pub", Size: int64(len(keyBytes)), sha256Hex: keySHA, downloadURL: officialKey,
		}, &cache, nil); err != nil {
			t.Fatalf("fallback pubkey failed: %v", err)
		}
		if strings.Join(order, ",") != "cdn-bad,mirror,cdn-key-502,mirror-key" {
			t.Fatalf("order=%v", order)
		}
	})

	// 3. Community repo and non-plugin MiohalationM repos never map to official CDN.
	t.Run("non_official_repos_do_not_map", func(t *testing.T) {
		for _, bad := range []string{
			commPkg,
			"https://github.com/MiohalationM/zteplus/releases/download/v2.3.0/zteplus.xz",
			"https://github.com/MiohalationM/zteplus-plugin-/releases/download/v1.0.0/a.rpkg",
			"https://github.com/MiohalationM/zteplus-plugin-ddns/releases/download/v1.0.0/../a.rpkg",
		} {
			if got, _, _, ok := officialMarketAssetCDN(bad); ok {
				t.Fatalf("officialMarketAssetCDN(%q) unexpectedly mapped to %q", bad, got)
			}
		}
		var gotURL string
		c := &http.Client{Transport: marketTransport(func(req *http.Request) (*http.Response, error) {
			gotURL = req.URL.String()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(pkgBytes)), ContentLength: int64(len(pkgBytes)), Request: req}, nil
		})}
		tmp := newTmp(t)
		if _, err := downloadMarketAssetWithMirrors(t.Context(), c, commRepo, marketAsset{
			ID: 21, Name: "demo.rpkg", Size: int64(len(pkgBytes)), sha256Hex: pkgSHA, downloadURL: commPkg,
		}, tmp, true, nil); err != nil {
			t.Fatalf("community download failed: %v", err)
		}
		if gotURL != mirror1+commPkg {
			t.Fatalf("community repo hit %q, want %q", gotURL, mirror1+commPkg)
		}
	})
}
