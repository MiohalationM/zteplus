package server_test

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
	"sync"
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

	httpsURL := strings.Replace(ts.URL, "http:", "https:", 1)
	for _, origin := range []string{"", "http://other.invalid", httpsURL, ts.URL} {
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
		wantOK := origin == ts.URL || origin == httpsURL
		if (wantOK && res.StatusCode != 200) || (!wantOK && res.StatusCode != 403) {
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

func TestHandleRPKGUIOriginCheckBehindProxy(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)

	host, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(t.TempDir(), "rpkg"),
		Runtime:       filepath.Join(t.TempDir(), "run"),
		Floor:         1024,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.StopAll(context.Background()) })

	pkg, _ := buildDemoRPKG(t, false)
	if _, err := host.Install(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}

	router := &devmock.SignedRouter{Backend: be, Host: host}
	srv := server.New(router, server.Config{SessionTTL: 0, DevMock: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	c := newClient(t, ts)
	c.login()

	for _, tc := range []struct {
		name       string
		method     string
		origin     string
		wantOrigin int // 403 means rejected by origin check; 0 means passed origin check
	}{
		{"https same host behind TLS proxy", http.MethodPost, "https://router.example.com", 0},
		{"http same host", http.MethodPost, "http://router.example.com", 0},
		{"https evil cross-origin", http.MethodPost, "https://evil.example", http.StatusForbidden},
		{"empty origin on POST rejected", http.MethodPost, "", http.StatusForbidden},
		{"empty origin on GET allowed", http.MethodGet, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, ts.URL+"/api/v1/rpkg-ui/demo-app/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "router.example.com"
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			for _, ck := range c.jar {
				req.AddCookie(ck)
			}
			resp, err := c.hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if tc.wantOrigin == http.StatusForbidden {
				if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "origin_invalid") {
					t.Fatalf("expected 403 origin_invalid, got %d %s", resp.StatusCode, raw)
				}
			} else if resp.StatusCode == http.StatusForbidden && strings.Contains(string(raw), "origin_invalid") {
				t.Fatalf("unexpected origin_invalid rejection: %d %s", resp.StatusCode, raw)
			}
		})
	}
}

func TestRPKGClearRollbackAndRuntimeOutdatedAPI(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)

	host, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(t.TempDir(), "rpkg"),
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
	defer ts.Close()

	c := newClient(t, ts)
	c.login()

	packVer := func(id, kind, ver string, reqPkg *rpkg.PackageDependency) []byte {
		src := t.TempDir()
		m := rpkg.Manifest{
			Format:      1,
			ID:          id,
			Name:        id,
			Version:     ver,
			Arch:        rpkg.ArchAny,
			Kind:        kind,
			Entry:       "bin/run.sh",
			RequiresPkg: reqPkg,
		}
		mb, _ := json.Marshal(m)
		_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
		_ = os.WriteFile(filepath.Join(src, "manifest.json"), mb, 0o644)
		_ = os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte("#!/bin/sh\necho "+ver+"\n"), 0o755)
		var buf bytes.Buffer
		if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	// 1. DELETE /api/v1/rpkg/{id}/rollback lifecycle.
	v1 := packVer("rb-api", rpkg.KindTask, "1.0.0", nil)
	v2 := packVer("rb-api", rpkg.KindTask, "2.0.0", nil)
	if _, err := host.Install(context.Background(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Install(context.Background(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	resp, data, _ := c.doRaw(http.MethodDelete, "/api/v1/rpkg/rb-api/rollback", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE rollback=%d %s", resp.StatusCode, data)
	}
	var out struct {
		OK         bool          `json:"ok"`
		ID         string        `json:"id"`
		FreedBytes int64         `json:"freed_bytes"`
		Item       rpkghost.Item `json:"item"`
	}
	if err := json.Unmarshal(data, &out); err != nil || !out.OK || out.ID != "rb-api" || out.FreedBytes <= 0 || out.Item.RollbackAvailable || out.Item.PrevBytes != 0 {
		t.Fatalf("unexpected DELETE rollback response: %s (err=%v)", data, err)
	}
	// Second DELETE is idempotent with freed_bytes == 0.
	resp, data, _ = c.doRaw(http.MethodDelete, "/api/v1/rpkg/rb-api/rollback", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"freed_bytes":0`) {
		t.Fatalf("second DELETE rollback=%d %s", resp.StatusCode, data)
	}
	// Missing plugin returns 404.
	resp, _, _ = c.doRaw(http.MethodDelete, "/api/v1/rpkg/no-such-plugin/rollback", nil, true)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing DELETE rollback=%d want 404", resp.StatusCode)
	}

	// 2. Starting a plugin whose required runtime is outdated returns 409 runtime_outdated.
	rt := packVer("zteplus-box", rpkg.KindRuntime, "1.0.0", nil)
	dep := packVer("thin-api", rpkg.KindService, "1.0.0", &rpkg.PackageDependency{
		ID:         "zteplus-box",
		MinVersion: "2.0.0",
		Repo:       "MiohalationM/zteplus-plugin-box",
	})
	if _, err := host.Install(context.Background(), bytes.NewReader(rt), int64(len(rt)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Install(context.Background(), bytes.NewReader(dep), int64(len(dep)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	resp, data, _ = c.doRaw(http.MethodPost, "/api/v1/rpkg/thin-api/start", nil, true)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 runtime_outdated on start, got %d %s", resp.StatusCode, data)
	}
	var errOut map[string]any
	if err := json.Unmarshal(data, &errOut); err != nil {
		t.Fatal(err)
	}
	if errOut["error"] != "runtime_outdated" || errOut["reason"] != "outdated" || errOut["required_id"] != "zteplus-box" ||
		errOut["required_min_version"] != "2.0.0" || errOut["installed_version"] != "1.0.0" ||
		errOut["required_repo"] != "MiohalationM/zteplus-plugin-box" {
		t.Fatalf("unexpected runtime_outdated JSON: %+v", errOut)
	}
}

func TestRPKGPublicInstallDependencyGatesAndReasons(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)

	usbDir := t.TempDir()
	const volID = "11112222333344445555666677779999"
	metaDir := filepath.Join(usbDir, ".zteplus")
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metaDir, "volume-id"), []byte(volID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	usbMounted := true

	rpkgRoot := filepath.Join(t.TempDir(), "rpkg")
	rpkgRun := filepath.Join(t.TempDir(), "run")
	host, err := rpkghost.New(rpkghost.Options{
		Root:    rpkgRoot,
		Runtime: rpkgRun,
		Floor:   1024,
		Free:    func(string) (int64, error) { return 50 << 20, nil },
		USBFree: func(string) (int64, error) { return 256 << 20, nil },
		USBActiveVolume: func() (string, string, bool) {
			if !usbMounted {
				return "", "", false
			}
			return usbDir, volID, true
		},
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.StopAll(context.Background()) })

	router := &devmock.SignedRouter{Backend: be, Host: host}
	srv := server.New(router, server.Config{SessionTTL: 0, DevMock: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	c := newClient(t, ts)
	c.login()

	pack := func(id, kind, ver string, reqPkg *rpkg.PackageDependency) []byte {
		src := t.TempDir()
		mb, _ := json.Marshal(rpkg.Manifest{
			Format:      1,
			ID:          id,
			Name:        id,
			Version:     ver,
			Arch:        rpkg.ArchAny,
			Kind:        kind,
			Entry:       "bin/run.sh",
			RequiresPkg: reqPkg,
		})
		_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
		_ = os.WriteFile(filepath.Join(src, "manifest.json"), mb, 0o644)
		_ = os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755)
		var buf bytes.Buffer
		if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	uploadInstall := func(path string, raw []byte) (*http.Response, map[string]any) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("package", "pkg.rpkg")
		_, _ = fw.Write(raw)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, &body)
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
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return res, m
	}

	// 1. Missing runtime blocks public install with 409 runtime_outdated / reason=missing.
	thin := pack("thin-gate", rpkg.KindTask, "1.0.0", &rpkg.PackageDependency{
		ID: "zteplus-box", MinVersion: "2.0.0", Repo: "MiohalationM/zteplus-plugin-box",
	})
	resp, body := uploadInstall("/api/v1/rpkg/install", thin)
	if resp.StatusCode != http.StatusConflict || body["error"] != "runtime_outdated" || body["reason"] != "missing" {
		t.Fatalf("missing runtime install = %d %+v", resp.StatusCode, body)
	}
	// Verify flash was NOT mutated.
	if len(host.List().Items) != 0 {
		t.Fatalf("rejected install mutated registry: %+v", host.List().Items)
	}

	// 2. Optional runtime still installs cleanly (200).
	optPlug := pack("opt-gate", rpkg.KindTask, "1.0.0", &rpkg.PackageDependency{
		ID: "zteplus-box", MinVersion: "2.0.0", Repo: "MiohalationM/zteplus-plugin-box", Optional: true,
	})
	resp, body = uploadInstall("/api/v1/rpkg/install", optPlug)
	if resp.StatusCode != http.StatusOK || body["id"] != "opt-gate" {
		t.Fatalf("optional runtime install = %d %+v", resp.StatusCode, body)
	}

	// 3. Outdated runtime blocks public install with 409 runtime_outdated / reason=outdated.
	oldUSBBox := pack("zteplus-box", rpkg.KindRuntime, "1.0.0", nil)
	if _, err := host.InstallWithOptions(context.Background(), bytes.NewReader(oldUSBBox), int64(len(oldUSBBox)), nil, "", 0, rpkghost.InstallOptions{Storage: rpkghost.StorageUSB}); err != nil {
		t.Fatal(err)
	}
	resp, body = uploadInstall("/api/v1/rpkg/install?storage=internal", thin)
	if resp.StatusCode != http.StatusConflict || body["error"] != "runtime_outdated" || body["reason"] != "outdated" {
		t.Fatalf("outdated runtime install = %d %+v", resp.StatusCode, body)
	}

	// 4. Compatible USB runtime that is detached returns 409 runtime_unavailable / reason=usb_detached.
	newUSBBox := pack("zteplus-box", rpkg.KindRuntime, "2.0.0", nil)
	if _, err := host.InstallWithOptions(context.Background(), bytes.NewReader(newUSBBox), int64(len(newUSBBox)), nil, "", 0, rpkghost.InstallOptions{Storage: rpkghost.StorageUSB}); err != nil {
		t.Fatal(err)
	}
	usbMounted = false
	resp, body = uploadInstall("/api/v1/rpkg/install", thin)
	if resp.StatusCode != http.StatusConflict || body["error"] != "runtime_unavailable" || body["reason"] != "usb_detached" {
		t.Fatalf("usb_detached runtime install = %d %+v", resp.StatusCode, body)
	}

	// 5. Compatible USB runtime that is quarantined returns 409 runtime_unavailable / reason=quarantined.
	usbMounted = true
	if err := os.WriteFile(filepath.Join(usbDir, ".zteplus", "plugins", "zteplus-box", "pkg", "bin", "run.sh"), []byte("#!/bin/sh\necho tampered\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	host2, err := rpkghost.New(rpkghost.Options{
		Root:            rpkgRoot,
		Runtime:         rpkgRun,
		Floor:           1024,
		Free:            func(string) (int64, error) { return 50 << 20, nil },
		USBFree:         func(string) (int64, error) { return 256 << 20, nil },
		USBActiveVolume: func() (string, string, bool) { return usbDir, volID, true },
		DisableCgroup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host2.StopAll(context.Background()) })
	router2 := &devmock.SignedRouter{Backend: be, Host: host2}
	srv2 := server.New(router2, server.Config{SessionTTL: 0, DevMock: true})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	c2 := newClient(t, ts2)
	c2.login()
	var body2 bytes.Buffer
	mw2 := multipart.NewWriter(&body2)
	fw2, _ := mw2.CreateFormFile("package", "pkg.rpkg")
	_, _ = fw2.Write(thin)
	_ = mw2.Close()
	req2, _ := http.NewRequest(http.MethodPost, ts2.URL+"/api/v1/rpkg/install", &body2)
	req2.Header.Set("Content-Type", mw2.FormDataContentType())
	req2.Header.Set(auth.CSRFHeader, c2.csrf)
	for _, ck := range c2.jar {
		req2.AddCookie(ck)
	}
	res2, err := c2.hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	var m2 map[string]any
	_ = json.Unmarshal(raw2, &m2)
	if res2.StatusCode != http.StatusConflict || m2["error"] != "runtime_unavailable" || m2["reason"] != "quarantined" {
		t.Fatalf("quarantined runtime install = %d %s", res2.StatusCode, raw2)
	}
}

type cancelObservingRPKGBackend struct {
	*devmock.SignedRouter
	mu            sync.Mutex
	installCtxErr error
	actionCtxErr  error
	installDone   chan struct{}
	actionDone    chan struct{}
	cancelClient  func()
}

func (b *cancelObservingRPKGBackend) RPKGInstall(ctx context.Context, r io.ReaderAt, size int64, pub ed25519.PublicKey, repo string, assetID int64) (rpkghost.Item, error) {
	defer close(b.installDone)
	if b.cancelClient != nil {
		b.cancelClient()
		time.Sleep(30 * time.Millisecond)
	}
	b.mu.Lock()
	b.installCtxErr = ctx.Err()
	b.mu.Unlock()
	if ctx.Err() != nil {
		return rpkghost.Item{}, ctx.Err()
	}
	return rpkghost.Item{ID: "self-tunnel", Manifest: rpkg.Manifest{ID: "self-tunnel", Version: "1.1.0"}}, nil
}

func (b *cancelObservingRPKGBackend) RPKGRestart(ctx context.Context, id string) (rpkghost.Item, error) {
	defer close(b.actionDone)
	if b.cancelClient != nil {
		b.cancelClient()
		time.Sleep(30 * time.Millisecond)
	}
	b.mu.Lock()
	b.actionCtxErr = ctx.Err()
	b.mu.Unlock()
	if ctx.Err() != nil {
		return rpkghost.Item{}, ctx.Err()
	}
	return rpkghost.Item{ID: id, Running: true}, nil
}

func TestRPKGInstallAndActionSurviveClientDisconnect(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)
	host, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(t.TempDir(), "rpkg"),
		Runtime:       filepath.Join(t.TempDir(), "run"),
		Floor:         1024,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.StopAll(context.Background()) })

	obs := &cancelObservingRPKGBackend{
		SignedRouter: &devmock.SignedRouter{Backend: be, Host: host},
		installDone:  make(chan struct{}),
		actionDone:   make(chan struct{}),
	}
	srv := server.New(obs, server.Config{SessionTTL: 0, DevMock: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := newClient(t, ts)
	c.login()

	// 1. Install commit continues even if the uploading client disconnects mid-install (e.g. upgrading ssh-tunnel over itself).
	src := t.TempDir()
	mb, _ := json.Marshal(rpkg.Manifest{
		Format: 1, ID: "self-tunnel", Name: "Self Tunnel", Version: "1.1.0",
		Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh",
	})
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), mb, 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte("#!/bin/sh\nsleep 1\n"), 0o755)
	var pkgBuf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &pkgBuf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("package", "self-tunnel.rpkg")
	_, _ = fw.Write(pkgBuf.Bytes())
	_ = mw.Close()

	reqCtx, cancelReq := context.WithCancel(context.Background())
	obs.cancelClient = cancelReq
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, ts.URL+"/api/v1/rpkg/install", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(auth.CSRFHeader, c.csrf)
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	_, _ = c.hc.Do(req)
	select {
	case <-obs.installDone:
	case <-time.After(3 * time.Second):
		t.Fatal("install handler did not complete")
	}
	obs.mu.Lock()
	installErr := obs.installCtxErr
	obs.mu.Unlock()
	if installErr != nil {
		t.Fatalf("install ctx was canceled on client disconnect: %v", installErr)
	}

	// 2. Restart action continues even if client disconnects mid-restart.
	actCtx, cancelAct := context.WithCancel(context.Background())
	obs.cancelClient = cancelAct
	actReq, _ := http.NewRequestWithContext(actCtx, http.MethodPost, ts.URL+"/api/v1/rpkg/self-tunnel/restart", nil)
	actReq.Header.Set(auth.CSRFHeader, c.csrf)
	for _, ck := range c.jar {
		actReq.AddCookie(ck)
	}
	_, _ = c.hc.Do(actReq)
	select {
	case <-obs.actionDone:
	case <-time.After(3 * time.Second):
		t.Fatal("action handler did not complete")
	}
	obs.mu.Lock()
	actErr := obs.actionCtxErr
	obs.mu.Unlock()
	if actErr != nil {
		t.Fatalf("action ctx was canceled on client disconnect: %v", actErr)
	}
}

type stubRPKGUIBackend struct {
	*devmock.SignedRouter
	serve func(w http.ResponseWriter, r *http.Request, id, rest string)
}

func (s *stubRPKGUIBackend) RPKGServeUI(w http.ResponseWriter, r *http.Request, id, rest string) {
	s.serve(w, r, id, rest)
}

func TestRPKGUIStaticAssetCacheControl(t *testing.T) {
	be, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(be.Close)
	hash, _ := auth.HashPassword("test-password-123")
	_ = be.SetPasswordHash(hash)
	stub := &stubRPKGUIBackend{
		SignedRouter: &devmock.SignedRouter{Backend: be},
		serve: func(w http.ResponseWriter, r *http.Request, id, rest string) {
			switch rest {
			case "missing.js":
				http.Error(w, "not found", http.StatusNotFound)
			case "secret.js":
				w.Header().Set("Content-Type", "application/javascript")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("// dynamic"))
			case "revalidate.js":
				w.Header().Set("Content-Type", "application/javascript")
				w.Header().Set("Cache-Control", "no-cache")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("// revalidate"))
			case "short.js", "zero.js", "strict.js", "private.js", "fresh.js":
				w.Header().Set("Content-Type", "application/javascript")
				w.Header().Add("Cache-Control", "public, max-age=120")
				w.Header().Add("Cache-Control", map[string]string{"short.js": "Max-Age = 45", "zero.js": "max-age=0", "strict.js": "must-revalidate", "private.js": "no-store", "fresh.js": "no-cache"}[rest])
				w.WriteHeader(http.StatusOK)
			case "public.js":
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
				w.Header().Set("Cache-Control", "public, max-age=86400")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("// clamped"))
			case "html-as.js":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>error</html>"))
			case "cookie.js":
				w.Header().Set("Content-Type", "application/javascript")
				w.Header().Set("Set-Cookie", "a=1")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("// cookie"))
			case "notmod.css":
				w.WriteHeader(http.StatusNotModified)
			case "style.css":
				w.Header().Set("Content-Type", "text/css; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("body{}"))
			case "app.js":
				w.Header().Set("Content-Type", "application/javascript")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("console.log(1)"))
			case "assets/icon.svg":
				w.Header().Set("Content-Type", "image/svg+xml")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<svg/>"))
			default:
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}
		},
	}
	srv := server.New(stub, server.Config{SessionTTL: 0, DevMock: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	c := newClient(t, ts)
	c.login()

	for _, tc := range []struct {
		path     string
		wantCode int
		wantCC   string
	}{
		{"/api/v1/rpkg-ui/ssh-tunnel/style.css", http.StatusOK, "private, max-age=300"},
		{"/api/v1/rpkg-ui/ssh-tunnel/app.js", http.StatusOK, "private, max-age=300"},
		{"/api/v1/rpkg-ui/ssh-tunnel/assets/icon.svg", http.StatusOK, "private, max-age=300"},
		{"/api/v1/rpkg-ui/ssh-tunnel/short.js", http.StatusOK, "private, max-age=45"},
		{"/api/v1/rpkg-ui/ssh-tunnel/zero.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/strict.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/private.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/fresh.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/public.js", http.StatusOK, "private, max-age=300"},
		{"/api/v1/rpkg-ui/ssh-tunnel/notmod.css", http.StatusNotModified, "private, max-age=300"},
		{"/api/v1/rpkg-ui/ssh-tunnel/", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/index.html", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/api/status", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/api/app.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/missing.js", http.StatusNotFound, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/secret.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/revalidate.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/html-as.js", http.StatusOK, "no-store"},
		{"/api/v1/rpkg-ui/ssh-tunnel/cookie.js", http.StatusOK, "no-store"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			resp, _, _ := c.doRaw(http.MethodGet, tc.path, nil, false)
			if resp.StatusCode != tc.wantCode {
				t.Fatalf("GET %s status = %d, want %d", tc.path, resp.StatusCode, tc.wantCode)
			}
			if got := resp.Header.Get("Cache-Control"); got != tc.wantCC {
				t.Fatalf("GET %s Cache-Control = %q, want %q", tc.path, got, tc.wantCC)
			}
		})
	}
}
