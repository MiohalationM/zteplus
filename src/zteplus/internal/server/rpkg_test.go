package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
)

func buildDemoRPKG(t *testing.T, signed bool) ([]byte, string) {
	t.Helper()
	src := t.TempDir()
	manifest := `{
  "format": 1,
  "id": "demo-app",
  "name": "Demo App",
  "version": "1.0.0",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh",
  "config_files": [{"name": "config.yaml", "default": "port: 8080\n"}],
  "web_ui": {"static_dir": "web", "mount": "menu"},
  "actions": [{"id": "check", "label": "Check", "command": "bin/check.sh"}]
}`
	files := map[string]string{
		"manifest.json":  manifest,
		"bin/run.sh":     "#!/bin/sh\necho demo-started\nwhile true; do sleep 1; done\n",
		"bin/check.sh":   "#!/bin/sh\necho check-ok\n",
		"web/index.html": "<h1>Demo UI</h1>",
	}
	for rel, body := range files {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	opts := rpkg.PackOptions{Format: "tar.gz"}
	var pubStr string
	if signed {
		pub, priv, err := rpkg.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		opts.PrivateKey = priv
		pubStr = rpkg.FormatPublicKey(pub)
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, opts); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return buf.Bytes(), pubStr
}

func TestRPKGInspectInstallLifecycleAndUI(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)

	host, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(t.TempDir(), "plugins"),
		Runtime:       filepath.Join(t.TempDir(), "run"),
		Floor:         1024,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.StopAll(context.Background()) })

	router := &devmock.SignedRouter{Backend: be, Host: host}
	srv := server.New(router, server.Config{SessionTTL: 0, DevMock: true})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	c := newClient(t, ts)
	c.login()

	// Upload unsigned .rpkg -> inspect and install succeed cleanly without a .pub file!
	rawPkg, _ := buildDemoRPKG(t, false)
	upload := func(endpoint string, pkg []byte, pub string) (*http.Response, []byte) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("package", "demo-app.rpkg")
		_, _ = fw.Write(pkg)
		if pub != "" {
			_ = mw.WriteField("public_key", pub)
		}
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+endpoint, &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set(auth.CSRFHeader, c.csrf)
		for _, ck := range c.jar {
			req.AddCookie(ck)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, data
	}

	resp, data := upload("/api/v1/rpkg/inspect", rawPkg, "")
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"unsigned"`) {
		t.Fatalf("inspect=%d %s", resp.StatusCode, data)
	}

	resp, data = upload("/api/v1/rpkg/install", rawPkg, "")
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"demo-app"`) {
		t.Fatalf("install=%d %s", resp.StatusCode, data)
	}

	resp, inventory, _ := c.doRaw(http.MethodGet, "/api/v1/rpkg", nil, false)
	if resp.StatusCode != 200 || bytes.Contains(inventory, []byte("port: 8080")) || !bytes.Contains(inventory, []byte("config_file_names")) {
		t.Fatalf("inventory=%s", inventory)
	}
	resp, files, _ := c.doRaw(http.MethodGet, "/api/v1/rpkg/demo-app/config", nil, false)
	if resp.StatusCode != 200 || !bytes.Contains(files, []byte("port: 8080")) || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("config=%s", files)
	}

	// Start -> logs -> custom action -> Web UI -> Stop -> Remove.
	resp, out, _ := c.do(http.MethodPost, "/api/v1/rpkg/demo-app/start", nil, true)
	if resp.StatusCode != 200 || out["running"] != true {
		t.Fatalf("start=%d %v", resp.StatusCode, out)
	}
	var logsOut string
	for i := 0; i < 40; i++ {
		resp, out, _ = c.do(http.MethodGet, "/api/v1/rpkg/demo-app/logs", nil, false)
		if resp.StatusCode == 200 {
			logsOut, _ = out["logs"].(string)
			if strings.Contains(logsOut, "demo-started") {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(logsOut, "demo-started") {
		t.Fatalf("logs=%q", logsOut)
	}
	resp, out, _ = c.do(http.MethodPost, "/api/v1/rpkg/demo-app/action/check", nil, true)
	if resp.StatusCode != 200 || out["ok"] != true || !strings.Contains(out["output"].(string), "check-ok") {
		t.Fatalf("action=%d %v", resp.StatusCode, out)
	}
	resp, rawUI, _ := c.doRaw(http.MethodGet, "/api/v1/rpkg-ui/demo-app/", nil, false)
	if resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'self'") || resp.StatusCode != 200 || !strings.Contains(string(rawUI), "Demo UI") {
		t.Fatalf("ui=%d %s", resp.StatusCode, rawUI)
	}

	for _, origin := range []string{"", "http://other.invalid", strings.Replace(ts.URL, "http:", "https:", 1), ts.URL} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/rpkg-ui/demo-app/", nil)
		for _, ck := range c.jar {
			req.AddCookie(ck)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if (origin == ts.URL && res.StatusCode != 200) || (origin != ts.URL && res.StatusCode != 403) {
			t.Fatalf("UI origin %q: %d", origin, res.StatusCode)
		}
	}

	// Signed package with wrong pubkey must fail; with right pubkey succeeds.
	signedPkg, pubStr := buildDemoRPKG(t, true)
	wrongPub, _, _ := rpkg.GenerateKeypair()
	resp, _ = upload("/api/v1/rpkg/inspect", signedPkg, rpkg.FormatPublicKey(wrongPub))
	if resp.StatusCode != 400 {
		t.Fatalf("expected 400 on wrong pubkey, got %d", resp.StatusCode)
	}
	resp, data = upload("/api/v1/rpkg/inspect", signedPkg, pubStr)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 on matching pubkey, got %d %s", resp.StatusCode, data)
	}
	var rep rpkg.Report
	if err := json.Unmarshal(data, &rep); err != nil || rep.SignatureStatus != rpkg.SigVerified {
		t.Fatalf("expected verified signature, got %+v", rep)
	}

	resp, _, _ = c.do(http.MethodPost, "/api/v1/rpkg/demo-app/remove", nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("remove=%d", resp.StatusCode)
	}

	// Streaming multipart edge cases: public_key before package, duplicate package,
	// missing package, empty package, invalid extension, oversized public_key & extra field.
	doMultipart := func(endpoint string, writeParts func(*multipart.Writer)) (*http.Response, []byte) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		writeParts(mw)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+endpoint, &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set(auth.CSRFHeader, c.csrf)
		for _, ck := range c.jar {
			req.AddCookie(ck)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, data
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		_ = mw.WriteField("public_key", pubStr)
		_ = mw.WriteField("note", "ok")
		fw, _ := mw.CreateFormFile("package", "signed-first-key.rpkg")
		_, _ = fw.Write(signedPkg)
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), rpkg.SigVerified) {
		t.Fatalf("pubkey-before-package inspect=%d %s", resp.StatusCode, data)
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		fw1, _ := mw.CreateFormFile("package", "one.rpkg")
		_, _ = fw1.Write(rawPkg)
		fw2, _ := mw.CreateFormFile("package", "two.rpkg")
		_, _ = fw2.Write(rawPkg)
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "invalid_upload") {
		t.Fatalf("duplicate package=%d %s", resp.StatusCode, data)
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		_ = mw.WriteField("note", "no package")
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "missing_package") {
		t.Fatalf("missing package=%d %s", resp.StatusCode, data)
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		_, _ = mw.CreateFormFile("package", "empty.rpkg")
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "invalid_package") {
		t.Fatalf("empty package=%d %s", resp.StatusCode, data)
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		fw, _ := mw.CreateFormFile("package", "bad.zip")
		_, _ = fw.Write(rawPkg)
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "invalid_package") {
		t.Fatalf("invalid extension=%d %s", resp.StatusCode, data)
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		_ = mw.WriteField("public_key", strings.Repeat("a", 512))
		fw, _ := mw.CreateFormFile("package", "demo.rpkg")
		_, _ = fw.Write(rawPkg)
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "invalid_public_key") {
		t.Fatalf("oversized pubkey=%d %s", resp.StatusCode, data)
	}

	resp, data = doMultipart("/api/v1/rpkg/inspect", func(mw *multipart.Writer) {
		_ = mw.WriteField("extra", strings.Repeat("x", 4097))
		fw, _ := mw.CreateFormFile("package", "demo.rpkg")
		_, _ = fw.Write(rawPkg)
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(data), "too_large") {
		t.Fatalf("oversized extra field=%d %s", resp.StatusCode, data)
	}

	// Inline script install + rich ConfigBundle response (config_files, run_script, stop_script).
	resp, data, _ = c.doRaw(http.MethodPost, "/api/v1/rpkg/script", map[string]any{
		"id":         "inline-empty",
		"run_script": "   ",
	}, true)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(data), "invalid_script") {
		t.Fatalf("empty run_script=%d %s", resp.StatusCode, data)
	}

	resp, data, _ = c.doRaw(http.MethodPost, "/api/v1/rpkg/script", map[string]any{
		"id":          "inline-demo",
		"name":        "Inline Demo",
		"run_script":  "#!/bin/sh\necho inline-run\nwhile true; do sleep 1; done\n",
		"stop_script": "#!/bin/sh\necho inline-stop\n",
		"config_file": "app.conf",
		"config_raw":  "mode=safe\n",
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"inline-demo"`) {
		t.Fatalf("install script=%d %s", resp.StatusCode, data)
	}

	resp, data, _ = c.doRaw(http.MethodGet, "/api/v1/rpkg/inline-demo/config", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("script config bundle=%d %s", resp.StatusCode, data)
	}
	var bundle rpkghost.ConfigBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatalf("decode config bundle: %v (%s)", err, data)
	}
	if bundle.ConfigFiles["app.conf"] != "mode=safe\n" || !strings.Contains(bundle.RunScript, "inline-run") || !strings.Contains(bundle.StopScript, "inline-stop") {
		t.Fatalf("unexpected config bundle: %+v", bundle)
	}

	// Icon upload/get/delete endpoints with sandbox CSP headers.
	resp, _, _ = c.doRaw(http.MethodGet, "/api/v1/rpkg/inline-demo/icon", nil, false)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 before icon upload, got %d", resp.StatusCode)
	}
	putIcon := func(filename string, raw []byte) (*http.Response, []byte) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("icon", filename)
		_, _ = fw.Write(raw)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/rpkg/inline-demo/icon", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set(auth.CSRFHeader, c.csrf)
		for _, ck := range c.jar {
			req.AddCookie(ck)
		}
		res, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, b
	}

	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"></svg>`)
	resp, data = putIcon("my.svg", svg)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"custom_icon":true`) || !strings.Contains(string(data), `"/api/v1/rpkg/inline-demo/icon?v=`) {
		t.Fatalf("put svg icon=%d %s", resp.StatusCode, data)
	}
	resp, iconRaw, _ := c.doRaw(http.MethodGet, "/api/v1/rpkg/inline-demo/icon?v=test", nil, false)
	if resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Content-Type") != "image/svg+xml" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		resp.Header.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		!bytes.Equal(iconRaw, svg) {
		t.Fatalf("get svg icon=%d headers=%v body=%q", resp.StatusCode, resp.Header, iconRaw)
	}
	// Reject invalid content & oversized icon.
	resp, _ = putIcon("fake.png", []byte("not-png"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on fake png, got %d", resp.StatusCode)
	}
	resp, _ = putIcon("huge.png", append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, make([]byte, rpkg.MaxIconSize)...))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on huge icon, got %d", resp.StatusCode)
	}
	// Delete custom icon -> reverts to 404.
	resp, data, _ = c.doRaw(http.MethodDelete, "/api/v1/rpkg/inline-demo/icon", nil, true)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(data), `"custom_icon":true`) {
		t.Fatalf("delete icon=%d %s", resp.StatusCode, data)
	}
	resp, _, _ = c.doRaw(http.MethodGet, "/api/v1/rpkg/inline-demo/icon", nil, false)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after delete icon, got %d", resp.StatusCode)
	}
}
