package server

import (
	"archive/tar"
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
	"sync/atomic"
	"testing"

	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type uploadUSBStub struct {
	Backend
	items        []rpkghost.Item
	usbBound     bool
	usbFree      int64
	stageDir     string
	openErr      error
	openCalls    atomic.Int32
	dirCalls     atomic.Int32
	legacyCalled bool
	legacyPath   string
	legacySize   int64
	optsCalled   bool
	optsStorage  string
	optsPath     string
	optsSize     int64
}

func (b *uploadUSBStub) RPKGList() rpkghost.Inventory                      { return rpkghost.Inventory{Items: b.items} }
func (b *uploadUSBStub) RPKGConfigFiles(string) (map[string]string, error) { return nil, nil }
func (b *uploadUSBStub) RPKGInspect(context.Context, io.ReaderAt, int64, ed25519.PublicKey) (*rpkg.Report, error) {
	return nil, nil
}
func (b *uploadUSBStub) RPKGInstall(_ context.Context, r io.ReaderAt, size int64, _ ed25519.PublicKey, _ string, _ int64) (rpkghost.Item, error) {
	b.legacyCalled = true
	b.legacySize = size
	if f, ok := r.(*os.File); ok {
		b.legacyPath = f.Name()
	}
	return rpkghost.Item{ID: "legacy-usb", StorageLocation: rpkghost.StorageUSB}, nil
}
func (b *uploadUSBStub) RPKGInstallWithOptions(_ context.Context, r io.ReaderAt, size int64, _ ed25519.PublicKey, _ string, _ int64, opts rpkghost.InstallOptions) (rpkghost.Item, error) {
	b.optsCalled = true
	b.optsStorage = opts.Storage
	b.optsSize = size
	if f, ok := r.(*os.File); ok {
		b.optsPath = f.Name()
	}
	return rpkghost.Item{ID: "opts-usb", StorageLocation: opts.Storage}, nil
}
func (b *uploadUSBStub) RPKGConfigure(context.Context, string, rpkghost.ConfigPatch) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *uploadUSBStub) RPKGStart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *uploadUSBStub) RPKGStop(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *uploadUSBStub) RPKGRestart(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *uploadUSBStub) RPKGRollback(context.Context, string) (rpkghost.Item, error) {
	return rpkghost.Item{}, nil
}
func (b *uploadUSBStub) RPKGRemove(context.Context, string) error { return nil }
func (b *uploadUSBStub) RPKGLogs(string) (string, error)          { return "", nil }
func (b *uploadUSBStub) RPKGRunAction(context.Context, string, string) (rpkghost.ActionResult, error) {
	return rpkghost.ActionResult{}, nil
}
func (b *uploadUSBStub) RPKGServeUI(http.ResponseWriter, *http.Request, string, string) {}
func (b *uploadUSBStub) RPKGPlacements() []rpkghost.Placement                           { return nil }
func (b *uploadUSBStub) ActiveUSBFreeSpace() (int64, bool) {
	if !b.usbBound {
		return 0, false
	}
	return b.usbFree, true
}
func (b *uploadUSBStub) OpenUSBStageRoot() (*os.Root, string, error) {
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
func (b *uploadUSBStub) ActiveUSBStageDir() (string, error) {
	b.dirCalls.Add(1)
	return b.stageDir, nil
}

func buildLargeTestRPKG(t *testing.T, id string, padBytes int) []byte {
	t.Helper()
	src := t.TempDir()
	mb, _ := json.Marshal(rpkg.Manifest{
		Format:  1,
		ID:      id,
		Name:    id,
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindTask,
		Entry:   "bin/run.sh",
	})
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("rpkg.Pack: %v", err)
	}
	// Trailing bytes after the valid rpkg tar/header? No — rpkg.Inspect checks exact ArchiveSize!
	// Use a deterministic incompressible-ish padding file inside payload? Too slow to gzip 33 MiB.
	// Instead use "store" format? Check if rpkg.Pack supports raw/non-compressed or simply write random-free data with gzip?
	// Let's write a file inside assets/ using Pack with tar.gz? Wait: tar.gz compresses zeros tightly.
	_ = padBytes
	return buf.Bytes()
}

func makeMultipartRPKG(t *testing.T, filename string, data []byte) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("package", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &body, mw.FormDataContentType()
}

func TestHandleRPKGUploadConfinedUSBRootAndOmittedInheritance(t *testing.T) {
	const MiB = int64(1 << 20)
	origFree := tmpFreeSpace
	t.Cleanup(func() { tmpFreeSpace = origFree })
	tmpFreeSpace = func(string) (int64, error) { return 256 * MiB, nil }

	tmpDir := t.TempDir()
	usbStage := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	// 1. Explicit ?storage=usb uses confined OpenUSBStageRoot without falling back and cleans up.
	smallPkg := buildLargeTestRPKG(t, "small-usb", 0)
	stub := &uploadUSBStub{
		usbBound: true,
		usbFree:  256 * MiB,
		stageDir: usbStage,
		items:    []rpkghost.Item{{ID: "usb-existing", StorageLocation: rpkghost.StorageUSB}},
	}
	s := &Server{be: stub}

	body, ct := makeMultipartRPKG(t, "small-usb.rpkg", smallPkg)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install?storage=usb", body)
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	s.handleRPKGUpload(w, req, true)
	if w.Code != http.StatusOK || !stub.optsCalled || stub.optsStorage != rpkghost.StorageUSB {
		t.Fatalf("explicit usb upload failed: code=%d body=%s optsCalled=%v storage=%q", w.Code, w.Body.String(), stub.optsCalled, stub.optsStorage)
	}
	if stub.openCalls.Load() != 1 || stub.dirCalls.Load() != 0 || filepath.Dir(stub.optsPath) != usbStage {
		t.Fatalf("expected confined OpenUSBStageRoot only: open=%d dir=%d path=%q", stub.openCalls.Load(), stub.dirCalls.Load(), stub.optsPath)
	}
	if entries, err := os.ReadDir(usbStage); err != nil || len(entries) != 0 {
		t.Fatalf("USB stage dir leaked temp file: %v %v", entries, err)
	}

	// OpenUSBStageRoot failure rejects explicit ?storage=usb without falling back to ActiveUSBStageDir.
	stub.openErr = os.ErrNotExist
	stub.optsCalled = false
	body2, ct2 := makeMultipartRPKG(t, "small-usb.rpkg", smallPkg)
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install?storage=usb", body2)
	req2.Header.Set("Content-Type", ct2)
	w2 := httptest.NewRecorder()
	s.handleRPKGUpload(w2, req2, true)
	if w2.Code != http.StatusConflict || stub.dirCalls.Load() != 0 {
		t.Fatalf("expected 409 without fallback, got code=%d dirCalls=%d body=%s", w2.Code, stub.dirCalls.Load(), w2.Body.String())
	}

	// 2. Build a >32 MiB .rpkg quickly using raw Pack (format: "tar.gz" over pseudo-random payload).
	stub.openErr = nil
	stub.openCalls.Store(0)
	stub.legacyCalled = false
	stub.optsCalled = false

	// Build a deterministic 33 MiB uncompressed tar .rpkg archive (fast, zero gzip overhead).
	buildBigPkg := func(id string) []byte {
		t.Helper()
		mb, err := json.Marshal(rpkg.Manifest{
			Format:  1,
			ID:      id,
			Name:    id,
			Version: "1.0.0",
			Arch:    rpkg.ArchAny,
			Kind:    rpkg.KindTask,
			Entry:   "bin/run.sh",
		})
		if err != nil {
			t.Fatal(err)
		}
		runScript := []byte("#!/bin/sh\nexit 0\n")
		blob := make([]byte, 33*MiB)
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		for _, entry := range []struct {
			name string
			mode int64
			data []byte
		}{
			{"manifest.json", 0o644, mb},
			{"bin/run.sh", 0o755, runScript},
			{"blob.bin", 0o644, blob},
		} {
			if err := tw.WriteHeader(&tar.Header{
				Name:     entry.name,
				Mode:     entry.mode,
				Size:     int64(len(entry.data)),
				Typeflag: tar.TypeReg,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(entry.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if int64(out.Len()) <= rpkg.MaxPackage {
			t.Fatalf("expected packed archive > 32 MiB, got %d", out.Len())
		}
		if _, err := rpkg.InspectWithLimits(t.Context(), bytes.NewReader(out.Bytes()), int64(out.Len()), nil, rpkghost.USBMaxPackage, rpkghost.USBMaxExpanded); err != nil {
			t.Fatalf("InspectWithLimits big %s: %v", id, err)
		}
		return out.Bytes()
	}

	// 2a. Omitted storage with >32 MiB UNKNOWN plugin must be rejected with 413 (keeps 32 MiB cap).
	unknownBig := buildBigPkg("unknown-big")
	bUnk, ctUnk := makeMultipartRPKG(t, "unknown-big.rpkg", unknownBig)
	reqUnk := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install", bUnk)
	reqUnk.Header.Set("Content-Type", ctUnk)
	wUnk := httptest.NewRecorder()
	s.handleRPKGUpload(wUnk, reqUnk, true)
	if wUnk.Code != http.StatusRequestEntityTooLarge || stub.legacyCalled || stub.optsCalled {
		t.Fatalf("unknown >32 MiB omitted storage got code=%d body=%s legacy=%v opts=%v, want 413", wUnk.Code, wUnk.Body.String(), stub.legacyCalled, stub.optsCalled)
	}
	if entries, err := os.ReadDir(usbStage); err != nil || len(entries) != 0 {
		t.Fatalf("USB stage dir leaked after 413: %v %v", entries, err)
	}

	// 2b. Omitted storage with >32 MiB matching an installed USB plugin succeeds via legacy RPKGInstall (Storage: "").
	existingBig := buildBigPkg("usb-existing")
	bEx, ctEx := makeMultipartRPKG(t, "usb-existing.rpkg", existingBig)
	reqEx := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install", bEx)
	reqEx.Header.Set("Content-Type", ctEx)
	wEx := httptest.NewRecorder()
	s.handleRPKGUpload(wEx, reqEx, true)
	if wEx.Code != http.StatusOK || !stub.legacyCalled || stub.optsCalled {
		t.Fatalf("matching >32 MiB omitted storage failed: code=%d body=%s legacy=%v opts=%v", wEx.Code, wEx.Body.String(), stub.legacyCalled, stub.optsCalled)
	}
	if filepath.Dir(stub.legacyPath) != usbStage {
		t.Fatalf("omitted storage >32 MiB upgrade did not stage on USB: %q", stub.legacyPath)
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("TMPDIR must stay empty on >32 MiB omitted-storage USB upgrade: %v %v", entries, err)
	}
	if entries, err := os.ReadDir(usbStage); err != nil || len(entries) != 0 {
		t.Fatalf("USB stage dir leaked after upgrade: %v %v", entries, err)
	}

	// 2c. Chunked (ContentLength == -1) omitted storage >32 MiB spills from /tmp to USB cleanly.
	stub.legacyCalled = false
	stub.legacyPath = ""
	bCh, ctCh := makeMultipartRPKG(t, "usb-existing.rpkg", existingBig)
	reqCh := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install", io.NopCloser(bytes.NewReader(bCh.Bytes())))
	reqCh.ContentLength = -1
	reqCh.Header.Set("Content-Type", ctCh)
	wCh := httptest.NewRecorder()
	s.handleRPKGUpload(wCh, reqCh, true)
	if wCh.Code != http.StatusOK || !stub.legacyCalled || filepath.Dir(stub.legacyPath) != usbStage {
		t.Fatalf("chunked omitted-storage USB upgrade failed: code=%d legacy=%v path=%q body=%s", wCh.Code, stub.legacyCalled, stub.legacyPath, wCh.Body.String())
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("TMPDIR leaked temp file after chunked spill: %v %v", entries, err)
	}
	if entries, err := os.ReadDir(usbStage); err != nil || len(entries) != 0 {
		t.Fatalf("USB stage dir leaked after chunked spill: %v %v", entries, err)
	}

	// 2d. Explicit ?storage=usb allows >32 MiB unknown plugin up to 128 MiB.
	bExp, ctExp := makeMultipartRPKG(t, "unknown-big.rpkg", unknownBig)
	reqExp := httptest.NewRequest(http.MethodPost, "/api/v1/rpkg/install?storage=usb", bExp)
	reqExp.Header.Set("Content-Type", ctExp)
	wExp := httptest.NewRecorder()
	s.handleRPKGUpload(wExp, reqExp, true)
	if wExp.Code != http.StatusOK || !stub.optsCalled || stub.optsStorage != rpkghost.StorageUSB || stub.optsSize <= rpkg.MaxPackage {
		t.Fatalf("explicit usb >32 MiB unknown failed: code=%d opts=%v storage=%q size=%d body=%s", wExp.Code, stub.optsCalled, stub.optsStorage, stub.optsSize, wExp.Body.String())
	}
}
