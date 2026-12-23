package localui

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestHandleUploadStreamsWithoutTouchingTempDir(t *testing.T) {
	// Simulate Android's unwritable /data/local/tmp default for os.TempDir().
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing", "android-tmp"))

	workDir := t.TempDir()
	srv := &server{}
	srv.setConfig(serverConfig{Host: "192.168.5.1", WorkDir: workDir})

	// Payload > 2 MiB (the previous ParseMultipartForm memory threshold) would
	// have spilled to os.TempDir() and failed with permission denied on Android.
	payload := bytes.Repeat([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x01, 0x02}, 450*1024) // ~3.5 MiB

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "zteplus.xz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.handleUpload(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with unwritable TMPDIR, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool   `json:"ok"`
		Path string `json:"path"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Size != int64(len(payload)) {
		t.Fatalf("unexpected upload response: %+v", resp)
	}
	got, err := os.ReadFile(resp.Path)
	if err != nil {
		t.Fatalf("read uploaded file: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("uploaded payload mismatch: got %d bytes want %d", len(got), len(payload))
	}
}
