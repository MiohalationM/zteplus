package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type cacheReclaimStubBackend struct {
	marketGateStubBackend
	reclaimCalls int
	onReclaim    func() int64
	installed    bool
}

func (b *cacheReclaimStubBackend) RPKGReclaimStoppedCache() int64 {
	b.reclaimCalls++
	if b.onReclaim != nil {
		return b.onReclaim()
	}
	return 0
}

func (b *cacheReclaimStubBackend) RPKGList() rpkghost.Inventory {
	return rpkghost.Inventory{Items: []rpkghost.Item{}}
}
func (b *cacheReclaimStubBackend) RPKGConfigFiles(string) (map[string]string, error) {
	return nil, nil
}
func (b *cacheReclaimStubBackend) RPKGInspect(context.Context, io.ReaderAt, int64, ed25519.PublicKey) (*rpkg.Report, error) {
	return &rpkg.Report{Manifest: rpkg.Manifest{ID: "demo", Name: "Demo", Version: "1.0.0", Kind: rpkg.KindService}}, nil
}
func (b *cacheReclaimStubBackend) RPKGInstall(context.Context, io.ReaderAt, int64, ed25519.PublicKey, string, int64) (rpkghost.Item, error) {
	b.installed = true
	return rpkghost.Item{Manifest: rpkg.Manifest{ID: "demo", Name: "Demo", Version: "1.0.0", Kind: rpkg.KindService}}, nil
}
func (b *cacheReclaimStubBackend) RPKGConfigure(context.Context, string, rpkghost.ConfigPatch) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *cacheReclaimStubBackend) RPKGStart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *cacheReclaimStubBackend) RPKGStop(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *cacheReclaimStubBackend) RPKGRestart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *cacheReclaimStubBackend) RPKGRollback(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *cacheReclaimStubBackend) RPKGRemove(context.Context, string) error { return nil }
func (b *cacheReclaimStubBackend) RPKGLogs(string) (string, error)          { return "", nil }
func (b *cacheReclaimStubBackend) RPKGRunAction(context.Context, string, string) (rpkghost.ActionResult, error) {
	return rpkghost.ActionResult{}, nil
}
func (b *cacheReclaimStubBackend) RPKGServeUI(http.ResponseWriter, *http.Request, string, string) {}
func (b *cacheReclaimStubBackend) RPKGPlacements() []rpkghost.Placement                           { return nil }

func TestUploadAndMarketDownloadReclaimStoppedCacheWhenTmpfsTight(t *testing.T) {
	disableMarketAPIMirror(t)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	t.Setenv("TMPDIR", t.TempDir())

	pkgBytes, _ := makeMarketDemoRPKG(t)

	// 1a. Local upload reclaims stopped cache when tmpfs free space is initially below floor.
	freeBytes := config.DefaultFlashFloorBytes - 1
	tmpFreeSpace = func(string) (int64, error) { return freeBytes, nil }

	stub := &cacheReclaimStubBackend{}
	stub.onReclaim = func() int64 {
		freeBytes += 16 << 20
		return 16 << 20
	}
	s := &Server{be: stub}

	ct, body := buildMultipartUpload(t, "demo.rpkg", pkgBytes)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/inspect", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	s.handleRPKGUpload(w, req, false)
	if w.Code != http.StatusOK {
		t.Fatalf("upload after cache reclaim=%d %s want 200", w.Code, w.Body.String())
	}
	if stub.reclaimCalls != 1 {
		t.Fatalf("upload reclaim calls=%d want 1", stub.reclaimCalls)
	}

	// 1b. Local upload also reclaims stopped cache when copyLimit is positive but smaller than upload size.
	freeBytes = config.DefaultFlashFloorBytes + int64(len(pkgBytes))/2
	stub.reclaimCalls = 0
	ct, body = buildMultipartUpload(t, "demo.rpkg", pkgBytes)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/inspect", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w = httptest.NewRecorder()
	s.handleRPKGUpload(w, req, false)
	if w.Code != http.StatusOK {
		t.Fatalf("tight-budget upload after cache reclaim=%d %s want 200", w.Code, w.Body.String())
	}
	if stub.reclaimCalls != 1 {
		t.Fatalf("tight-budget upload reclaim calls=%d want 1", stub.reclaimCalls)
	}

	// 2. Market download reclaims stopped cache before refusing low tmpfs.
	freeBytes = int64(len(pkgBytes)) + config.DefaultFlashFloorBytes - 1
	stub.reclaimCalls = 0
	downloads := 0
	transport := marketTransport(func(req *http.Request) (*http.Response, error) {
		var respBody []byte
		switch req.URL.Path {
		case "/repos/a/demo/releases/latest":
			respBody = []byte(fmt.Sprintf(`{"tag_name":"v1","assets":[{"state":"uploaded","id":4,"name":"a.rpkg","size":%d}]}`, len(pkgBytes)))
		case "/repos/a/demo/releases/assets/4":
			downloads++
			respBody = pkgBytes
		default:
			t.Fatalf("unexpected route: %s", req.URL.Path)
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(bytes.NewReader(respBody)),
			Header:        http.Header{},
			ContentLength: int64(len(respBody)),
			Request:       req,
		}, nil
	})
	hc := &http.Client{Transport: transport, CheckRedirect: marketRedirect}
	stub.client = hc

	w = httptest.NewRecorder()
	if err := serveMarket(t.Context(), w, hc, marketQuery{Repo: "a/demo", Package: 4, Install: true}, stub); err != nil {
		t.Fatalf("serveMarket after cache reclaim failed: %v", err)
	}
	if stub.reclaimCalls != 1 || downloads != 1 || !stub.installed {
		t.Fatalf("reclaimCalls=%d downloads=%d installed=%v", stub.reclaimCalls, downloads, stub.installed)
	}
	if !strings.Contains(w.Body.String(), `"demo"`) {
		t.Fatalf("unexpected market install response: %s", w.Body.String())
	}
}
