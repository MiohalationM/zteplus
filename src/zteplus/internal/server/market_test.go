package server

import (
	"bytes"
	"context"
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
	"testing"
	"time"
	"unicode/utf8"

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
					"topics":["dns","privacy","t3","t4","t5","t6","t7","this-topic-is-way-too-long-to-keep-in-output"],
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
		rich.HTMLURL != "https://github.com/a/rich" || len(rich.Topics) != 6 || rich.Topics[5] != "t6" {
		t.Fatalf("unexpected enriched repo: %+v", rich)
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
	if rel.Name != "Release 2.1" || rel.PublishedAt != "2026-12-22T08:00:00Z" || rel.TotalDownloads != 150 {
		t.Fatalf("unexpected release metadata: name=%q pub=%q total=%d", rel.Name, rel.PublishedAt, rel.TotalDownloads)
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
