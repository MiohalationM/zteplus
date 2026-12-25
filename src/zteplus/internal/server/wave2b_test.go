package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type usbGateStub struct {
	Backend
	bound    bool
	ejected  bool
	unbound  bool
	optsSeen []rpkghost.InstallOptions
	legacy   int
}

func (b *usbGateStub) BindUSBVolumeAny(string) (any, error) {
	b.bound = true
	return map[string]any{"ok": true}, nil
}

func (b *usbGateStub) EjectUSBVolume(context.Context) error {
	b.ejected = true
	return nil
}

func (b *usbGateStub) UnbindUSBVolumeAny(context.Context) (any, error) {
	b.unbound = true
	return map[string]any{"ok": true}, nil
}

func (b *usbGateStub) RPKGList() rpkghost.Inventory {
	return rpkghost.Inventory{Items: []rpkghost.Item{}}
}
func (b *usbGateStub) RPKGConfigFiles(string) (map[string]string, error) { return nil, nil }
func (b *usbGateStub) RPKGInspect(context.Context, io.ReaderAt, int64, ed25519.PublicKey) (*rpkg.Report, error) {
	return nil, nil
}
func (b *usbGateStub) RPKGInstall(context.Context, io.ReaderAt, int64, ed25519.PublicKey, string, int64) (rpkghost.Item, error) {
	b.legacy++
	return rpkghost.Item{ID: "demo", StorageLocation: rpkghost.StorageInternal}, nil
}
func (b *usbGateStub) RPKGInstallWithOptions(_ context.Context, _ io.ReaderAt, _ int64, _ ed25519.PublicKey, _ string, _ int64, opts rpkghost.InstallOptions) (rpkghost.Item, error) {
	b.optsSeen = append(b.optsSeen, opts)
	return rpkghost.Item{ID: "demo", StorageLocation: opts.Storage}, nil
}
func (b *usbGateStub) RPKGConfigure(context.Context, string, rpkghost.ConfigPatch) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *usbGateStub) RPKGStart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *usbGateStub) RPKGStop(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *usbGateStub) RPKGRestart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *usbGateStub) RPKGRollback(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *usbGateStub) RPKGRemove(context.Context, string) error { return nil }
func (b *usbGateStub) RPKGLogs(string) (string, error)          { return "", nil }
func (b *usbGateStub) RPKGRunAction(context.Context, string, string) (rpkghost.ActionResult, error) {
	return rpkghost.ActionResult{}, nil
}
func (b *usbGateStub) RPKGServeUI(http.ResponseWriter, *http.Request, string, string) {}
func (b *usbGateStub) RPKGPlacements() []rpkghost.Placement                           { return nil }

func TestRPKGUSBEjectAndUnbindReturn409WhenGateHeld(t *testing.T) {
	stub := &usbGateStub{}
	s := &Server{be: stub}

	s.rpkgGate.Lock()
	defer s.rpkgGate.Unlock()

	w := httptest.NewRecorder()
	s.handleRPKGUSBEject(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/usb/eject", nil))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"busy"`) || stub.ejected {
		t.Fatalf("eject while rpkgGate held = %d %s (ejected=%v), want 409 busy", w.Code, w.Body.String(), stub.ejected)
	}

	w = httptest.NewRecorder()
	s.handleRPKGUSBUnbind(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/usb/unbind", nil))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"busy"`) || stub.unbound {
		t.Fatalf("unbind while rpkgGate held = %d %s (unbound=%v), want 409 busy", w.Code, w.Body.String(), stub.unbound)
	}

	w = httptest.NewRecorder()
	s.handleRPKGUSBBind(w, httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/usb/bind", strings.NewReader(`{"mount_point":"/mnt/usb0"}`)))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"busy"`) || stub.bound {
		t.Fatalf("bind while rpkgGate held = %d %s (bound=%v), want 409 busy", w.Code, w.Body.String(), stub.bound)
	}
}

func TestRPKGUploadExplicitInternalStoragePassesOption(t *testing.T) {
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 64 << 20, nil }

	stub := &usbGateStub{}
	s := &Server{be: stub}

	upload := func(query string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("package", "demo.rpkg")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte("synthetic-rpkg-bytes"))
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install"+query, &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		s.handleRPKGInstall(w, req)
		return w
	}

	w := upload("?storage=internal")
	if w.Code != http.StatusOK || len(stub.optsSeen) != 1 || stub.optsSeen[0].Storage != rpkghost.StorageInternal || stub.legacy != 0 {
		t.Fatalf("explicit internal upload = %d opts=%+v legacy=%d body=%s", w.Code, stub.optsSeen, stub.legacy, w.Body.String())
	}

	w = upload("")
	if w.Code != http.StatusOK || stub.legacy != 1 || len(stub.optsSeen) != 1 {
		t.Fatalf("default empty storage upload = %d opts=%+v legacy=%d body=%s", w.Code, stub.optsSeen, stub.legacy, w.Body.String())
	}
}

func TestEnsureSafeUSBStageDirRejectsSymlink(t *testing.T) {
	base := t.TempDir()
	target := t.TempDir()
	link := filepath.Join(base, ".stage")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureSafeUSBStageDir(link); err == nil {
		t.Fatal("expected symlink stage dir to be rejected")
	}
}

type mcpSummaryStub struct {
	Backend
	items []rpkghost.MCPStatus
}

func (b *mcpSummaryStub) RPKGMCP() []rpkghost.MCPStatus { return b.items }

func TestPluginMCPSanitizesRuntimeSummary(t *testing.T) {
	const (
		canaryTok  = "sk-synthetic-canary-9876543210"
		canaryPass = "supersecretpass99"
	)
	s := &Server{
		be: &mcpSummaryStub{
			items: []rpkghost.MCPStatus{
				{
					ID:        "demo-svc",
					Name:      "Demo",
					Revision:  1,
					Publisher: "test",
					Tool:      "plugin_demo_svc_status",
					Enabled:   true,
					Available: true,
					State:     "running",
					RuntimeSummary: &rpkghost.RuntimeSummary{
						Text: "Authorization: Bearer " + canaryTok + " connected",
						Metrics: map[string]string{
							"api_token": canaryTok,
							"password":  canaryPass,
							"peers":     "3",
						},
						UpdatedAt: "2026-12-25T00:00:00Z",
					},
				},
			},
		},
	}

	tools := s.pluginTools()
	if len(tools) != 1 {
		t.Fatalf("got %d tools, want 1", len(tools))
	}
	res, err := tools[0].Handler(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("tool handler error: %v", err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(canaryTok)) || bytes.Contains(raw, []byte(canaryPass)) {
		t.Fatalf("MCP output leaked secret from RuntimeSummary: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"peers":"3"`)) || !bytes.Contains(raw, []byte(`[REDACTED]`)) {
		t.Fatalf("expected sanitized metrics preserved and sensitive keys redacted: %s", raw)
	}
}
