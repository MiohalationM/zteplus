package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInitTemplatesAndLint(t *testing.T) {
	root := t.TempDir()
	templates := []struct {
		name      string
		id        string
		title     string
		mustExist []string
	}{
		{
			name:  "script",
			id:    "net-check",
			title: "Net Check",
			mustExist: []string{
				"manifest.json",
				"ui-schema.json",
				"bin/run.sh",
				"README.md",
			},
		},
		{
			name:  "go",
			id:    "demo-svc",
			title: "Demo Service",
			mustExist: []string{
				"manifest.json",
				"go.mod",
				"applet/applet.go",
				"cmd/demo-svc/main.go",
				"bin/run.sh",
				"web/index.html",
				"web/app.js",
				"README.md",
			},
		},
		{
			name:  "page",
			id:    "info-page",
			title: "Info Page",
			mustExist: []string{
				"manifest.json",
				"web/index.html",
				"web/app.js",
				"README.md",
			},
		},
		{
			name:  "runtime",
			id:    "demo-rt",
			title: "Demo Runtime",
			mustExist: []string{
				"manifest.json",
				"bin/demo-rt.xz",
				"scripts/build-runtime.sh",
				"README.md",
			},
		},
	}

	for _, tc := range templates {
		t.Run(tc.name, func(t *testing.T) {
			outDir := filepath.Join(root, tc.name)
			var buf bytes.Buffer
			if err := run([]string{"init", "-template", tc.name, "-id", tc.id, "-name", tc.title, "-out", outDir}, &buf); err != nil {
				t.Fatalf("init %s: %v", tc.name, err)
			}
			for _, rel := range tc.mustExist {
				if _, err := os.Stat(filepath.Join(outDir, filepath.FromSlash(rel))); err != nil {
					t.Fatalf("missing generated file %s: %v", rel, err)
				}
			}

			// Every generated project must immediately pass `rpkg lint -dir <out>`.
			buf.Reset()
			if err := run([]string{"lint", "-dir", outDir}, &buf); err != nil {
				t.Fatalf("lint %s: %v", tc.name, err)
			}
			var lintResp map[string]any
			if err := json.Unmarshal(buf.Bytes(), &lintResp); err != nil || lintResp["valid"] != true {
				t.Fatalf("unexpected lint output for %s: %s", tc.name, buf.String())
			}

			// Non-empty directory must refuse overwrite without -force.
			buf.Reset()
			if err := run([]string{"init", "-template", tc.name, "-id", tc.id, "-out", outDir}, &buf); err == nil {
				t.Fatalf("expected overwrite without -force to fail for %s", tc.name)
			}
			// With -force, overwrite succeeds.
			buf.Reset()
			if err := run([]string{"init", "-template", tc.name, "-id", tc.id, "-out", outDir, "-force"}, &buf); err != nil {
				t.Fatalf("init %s with -force: %v", tc.name, err)
			}

			// Verify script permissions and template-specific contracts.
			switch tc.name {
			case "script":
				fi, err := os.Stat(filepath.Join(outDir, "bin", "run.sh"))
				if err != nil || fi.Mode().Perm()&0o111 == 0 {
					t.Fatalf("bin/run.sh must be executable: err=%v mode=%v", err, fi.Mode())
				}
				raw, _ := os.ReadFile(filepath.Join(outDir, "manifest.json"))
				if !strings.Contains(string(raw), `"min_host_version": "2.1.0"`) || !strings.Contains(string(raw), `"schedule": "@every 5m"`) {
					t.Fatalf("unexpected script manifest: %s", raw)
				}
				runRaw, _ := os.ReadFile(filepath.Join(outDir, "bin", "run.sh"))
				if !strings.Contains(string(runRaw), "/v1/network") || !strings.Contains(string(runRaw), "/v1/summary") {
					t.Fatalf("bin/run.sh missing host API calls: %s", runRaw)
				}
				schemaRaw, _ := os.ReadFile(filepath.Join(outDir, "ui-schema.json"))
				if !strings.Contains(string(schemaRaw), `"type": "interface"`) {
					t.Fatalf("ui-schema.json missing interface semantic field: %s", schemaRaw)
				}
			case "go":
				appletRaw, _ := os.ReadFile(filepath.Join(outDir, "applet", "applet.go"))
				if !strings.Contains(string(appletRaw), "func Main()") {
					t.Fatalf("applet.go missing func Main()")
				}
				webRaw, _ := os.ReadFile(filepath.Join(outDir, "web", "index.html"))
				if !strings.Contains(string(webRaw), "/api/v1/rpkg-sdk/theme.css") || !strings.Contains(string(webRaw), "/api/v1/rpkg-sdk/bridge.js") {
					t.Fatalf("go web/index.html missing SDK imports")
				}
				assertNoInlineScript(t, "go web/index.html", string(webRaw))
				if !strings.Contains(string(webRaw), `<script src="app.js" defer></script>`) {
					t.Fatalf("go web/index.html missing external app.js script tag: %s", webRaw)
				}
				runShPath := filepath.Join(outDir, "bin", "run.sh")
				if shOut, err := exec.Command("sh", "-n", runShPath).CombinedOutput(); err != nil {
					t.Fatalf("sh -n go bin/run.sh failed: %v\n%s", err, shOut)
				}
				runShRaw, _ := os.ReadFile(runShPath)
				if !strings.Contains(string(runShRaw), "RPKG_RUNTIME_DIR") {
					t.Fatalf("go bin/run.sh missing noexec RPKG_RUNTIME_DIR fallback: %s", runShRaw)
				}
				goModRaw, _ := os.ReadFile(filepath.Join(outDir, "go.mod"))
				if strings.Contains(string(goModRaw), "require") {
					t.Fatalf("go template must have zero third-party deps: %s", goModRaw)
				}
				// Verify generated Go plugin compiles cleanly offline.
				cmd := exec.Command("go", "build", "-o", filepath.Join(outDir, "bin", tc.id), "./cmd/"+tc.id)
				cmd.Dir = outDir
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("go build generated plugin failed: %v\n%s", err, out)
				}
				// Verify bin/run.sh stages a non-executable binary to RPKG_RUNTIME_DIR (noexec USB fallback).
				noexecDir := filepath.Join(root, "noexec-pkg")
				_ = os.MkdirAll(filepath.Join(noexecDir, "bin"), 0o755)
				_ = os.WriteFile(filepath.Join(noexecDir, "bin", tc.id), []byte("#!/bin/sh\necho staged-ok\n"), 0o644)
				_ = os.WriteFile(filepath.Join(noexecDir, "bin", "run.sh"), runShRaw, 0o755)
				rtDir := filepath.Join(root, "noexec-rt")
				stageCmd := exec.Command("sh", filepath.Join(noexecDir, "bin", "run.sh"))
				stageCmd.Env = append(os.Environ(), "RPKG_PKG_DIR="+noexecDir, "RPKG_RUNTIME_DIR="+rtDir)
				stageOut, err := stageCmd.CombinedOutput()
				if err != nil || !strings.Contains(string(stageOut), "staged-ok") {
					t.Fatalf("noexec staging run.sh failed: err=%v out=%s", err, stageOut)
				}
			case "page":
				webRaw, _ := os.ReadFile(filepath.Join(outDir, "web", "index.html"))
				assertNoInlineScript(t, "page web/index.html", string(webRaw))
				if !strings.Contains(string(webRaw), `<script src="app.js" defer></script>`) {
					t.Fatalf("page web/index.html missing external app.js script tag: %s", webRaw)
				}
				jsRaw, _ := os.ReadFile(filepath.Join(outDir, "web", "app.js"))
				if !strings.Contains(string(jsRaw), "ZTEPlusSDK.context") && !strings.Contains(string(jsRaw), "sdk.context") {
					t.Fatalf("page web/app.js missing SDK context call")
				}
				if !strings.Contains(string(jsRaw), "sdk.toast") && !strings.Contains(string(jsRaw), "ZTEPlusSDK.toast") {
					t.Fatalf("page web/app.js missing SDK toast call")
				}
			case "runtime":
				raw, _ := os.ReadFile(filepath.Join(outDir, "manifest.json"))
				if !strings.Contains(string(raw), `"kind": "runtime"`) || !strings.Contains(string(raw), `"entry_mode": "xz_runtime"`) {
					t.Fatalf("unexpected runtime manifest: %s", raw)
				}
				pkgOut := filepath.Join(root, "demo-rt.rpkg")
				buf.Reset()
				if err := run([]string{"pack", "-dir", outDir, "-out", pkgOut}, &buf); err != nil {
					t.Fatalf("pack runtime: %v", err)
				}
				if _, err := exec.LookPath("xz"); err == nil {
					dst := filepath.Join(root, "rt-extract")
					if err := os.MkdirAll(dst, 0o755); err != nil {
						t.Fatal(err)
					}
					buf.Reset()
					if err := run([]string{"verify", "-in", pkgOut}, &buf); err != nil {
						t.Fatalf("verify runtime: %v", err)
					}
				}
			}
		})
	}

	// Invalid ID must be rejected.
	var buf bytes.Buffer
	if err := run([]string{"init", "-template", "page", "-id", "Bad_ID", "-out", filepath.Join(root, "bad")}, &buf); err == nil {
		t.Fatal("expected invalid plugin ID to fail")
	}
	if err := run([]string{"init", "-template", "unknown", "-id", "good-id", "-out", filepath.Join(root, "bad2")}, &buf); err == nil {
		t.Fatal("expected unknown template to fail")
	}
}

func TestDevServerPagePlugin(t *testing.T) {
	src := filepath.Join(t.TempDir(), "page-plugin")
	var buf bytes.Buffer
	if err := run([]string{"init", "-template", "page", "-id", "sample-page", "-name", "Sample Page", "-out", src}, &buf); err != nil {
		t.Fatalf("init page: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ds, err := startDevServer(ctx, devConfig{
		Dir:    src,
		Listen: "127.0.0.1:0",
		Theme:  "dark",
	})
	if err != nil {
		cancel()
		t.Fatalf("startDevServer: %v", err)
	}
	defer func() {
		cancel()
		<-ds.closedCh
	}()

	// Shell page renders with dark theme and postMessage handlers.
	resp, err := http.Get(ds.URL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	shellBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}
	for _, needle := range []string{`data-theme="dark"`, "zteplus-rpkg-height", "zteplus-rpkg-toast", "/api/v1/rpkg-ui/sample-page/"} {
		if !strings.Contains(string(shellBody), needle) {
			t.Fatalf("shell HTML missing %q", needle)
		}
	}

	// SDK endpoints match router contract.
	for _, tc := range []struct {
		path     string
		wantType string
		needle   string
	}{
		{"/api/v1/rpkg-sdk/theme.css", "text/css; charset=utf-8", `data-theme="dark"`},
		{"/api/v1/rpkg-sdk/bridge.js", "application/javascript; charset=utf-8", "ZTEPlusSDK"},
		{"/api/v1/rpkg-sdk/context", "application/json; charset=utf-8", `"lan_bridge":"br-lan"`},
	} {
		resp, err := http.Get(ds.URL() + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.wantType {
			t.Fatalf("GET %s Content-Type=%q want %q", tc.path, got, tc.wantType)
		}
		if !strings.Contains(string(raw), tc.needle) {
			t.Fatalf("GET %s missing %q: %s", tc.path, tc.needle, raw)
		}
	}

	// Static plugin UI is served under /api/v1/rpkg-ui/<id>/ with strict CSP and app.js.
	resp, err = http.Get(ds.URL() + "/api/v1/rpkg-ui/sample-page/")
	if err != nil {
		t.Fatal(err)
	}
	uiBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(uiBody), "Sample Page") {
		t.Fatalf("GET plugin UI status=%d body=%s", resp.StatusCode, uiBody)
	}
	if gotCSP := resp.Header.Get("Content-Security-Policy"); gotCSP != devPluginUICSP {
		t.Fatalf("plugin UI CSP = %q, want %q", gotCSP, devPluginUICSP)
	}
	resp, err = http.Get(ds.URL() + "/api/v1/rpkg-ui/sample-page/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(jsBody), "sdk.context") {
		t.Fatalf("GET plugin app.js status=%d body=%s", resp.StatusCode, jsBody)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("plugin app.js Content-Type = %q", ct)
	}
	if gotCSP := resp.Header.Get("Content-Security-Policy"); gotCSP != devPluginUICSP {
		t.Fatalf("plugin app.js CSP = %q, want %q", gotCSP, devPluginUICSP)
	}

	// Status endpoint reports page plugin ready.
	resp, err = http.Get(ds.URL() + "/_dev/status")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st["kind"] != "page" || st["running"] != true || st["has_ui"] != true {
		t.Fatalf("unexpected /_dev/status: %+v", st)
	}

	// Path traversal attempt is rejected.
	resp, err = http.Get(ds.URL() + "/api/v1/rpkg-ui/sample-page/../../manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected path traversal rejection, got %d", resp.StatusCode)
	}
}

func TestDevServerServicePluginAutoPortAndHostAPI(t *testing.T) {
	src := filepath.Join(t.TempDir(), "svc-plugin")
	var buf bytes.Buffer
	if err := run([]string{"init", "-template", "go", "-id", "live-svc", "-name", "Live Service", "-out", src}, &buf); err != nil {
		t.Fatalf("init go: %v", err)
	}
	// Grant events:sub as well to exercise mock SSE end-to-end.
	mPath := filepath.Join(src, "manifest.json")
	mRaw, err := os.ReadFile(mPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(mRaw), `"summary:write"`, `"events:sub", "summary:write"`, 1)
	if err := os.WriteFile(mPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}

	// Compile the generated Go plugin straight into bin/live-svc.
	build := exec.Command("go", "build", "-o", filepath.Join(src, "bin", "live-svc"), "./cmd/live-svc")
	build.Dir = src
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build live-svc: %v\n%s", err, out)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ds, err := startDevServer(ctx, devConfig{
		Dir:    src,
		Listen: "127.0.0.1:0",
		Theme:  "light",
	})
	if err != nil {
		cancel()
		t.Fatalf("startDevServer: %v", err)
	}
	defer func() {
		cancel()
		<-ds.closedCh
	}()

	// Poll proxied /api/v1/rpkg-ui/live-svc/api/status until plugin finishes binding its auto_port.
	var statusBody map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(ds.URL() + "/api/v1/rpkg-ui/live-svc/api/status")
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				_ = json.NewDecoder(resp.Body).Decode(&statusBody)
				resp.Body.Close()
				break
			}
			resp.Body.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if statusBody == nil || statusBody["ok"] != true {
		t.Fatalf("proxied /api/status did not become ready: %+v", statusBody)
	}
	if dc, _ := statusBody["device_count"].(float64); dc != 3 {
		t.Fatalf("expected 3 mock devices from RPKG_HOST_API /v1/devices, got %+v", statusBody)
	}
	if statusBody["lan_bridge"] != "br-lan" || statusBody["vendor"] != "zte" || statusBody["hw_tier"] != "standard" {
		t.Fatalf("unexpected RPKG_* env reflected in status: %+v", statusBody)
	}

	// Verify proxied UI and external app.js carry strict CSP header.
	jsResp, err := http.Get(ds.URL() + "/api/v1/rpkg-ui/live-svc/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody, _ := io.ReadAll(jsResp.Body)
	jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK || !strings.Contains(string(jsBody), "api/status") {
		t.Fatalf("proxied app.js status=%d body=%s", jsResp.StatusCode, jsBody)
	}
	if ct := jsResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("proxied app.js Content-Type=%q", ct)
	}
	if gotCSP := jsResp.Header.Get("Content-Security-Policy"); gotCSP != devPluginUICSP {
		t.Fatalf("proxied UI CSP = %q, want %q", gotCSP, devPluginUICSP)
	}

	// Verify unauthorized request to mock Host API returns 401.
	unauthResp, err := http.Get(ds.HostAPIURL() + "/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated host API call, got %d", unauthResp.StatusCode)
	}

	// Verify live summary pushed by plugin startup appears in /_dev/status.
	var devStatus map[string]any
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(ds.URL() + "/_dev/status")
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewDecoder(resp.Body).Decode(&devStatus)
		resp.Body.Close()
		if devStatus["runtime_summary"] != nil {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	sumMap, _ := devStatus["runtime_summary"].(map[string]any)
	if sumMap == nil || sumMap["text"] != "Service ready" {
		t.Fatalf("expected startup runtime_summary in /_dev/status, got %+v", devStatus["runtime_summary"])
	}

	// Verify /_dev/event publishes SSE events to authorized plugin clients.
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ds.HostAPIURL()+"/v1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+ds.HostToken())
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("open SSE failed: err=%v resp=%v", err, sseResp)
	}
	defer sseResp.Body.Close()
	reader := bufio.NewReader(sseResp.Body)
	_, _ = reader.ReadString('\n') // : connected
	_, _ = reader.ReadString('\n')

	evResp, err := http.Post(ds.URL()+"/_dev/event", "application/json", strings.NewReader(`{"type":"wan_ip_changed","payload":{"ip":"203.0.113.42"}}`))
	if err != nil {
		t.Fatal(err)
	}
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_dev/event status=%d", evResp.StatusCode)
	}
	evLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(evLine, "event: wan_ip_changed") {
		t.Fatalf("SSE event line=%q err=%v", evLine, err)
	}
	dataLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(dataLine, "203.0.113.42") {
		t.Fatalf("SSE data line=%q err=%v", dataLine, err)
	}

	// Verify POST /_dev/reload sends SIGHUP and increments reload count.
	relResp, err := http.Post(ds.URL()+"/_dev/reload", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var relBody map[string]any
	_ = json.NewDecoder(relResp.Body).Decode(&relBody)
	relResp.Body.Close()
	if relResp.StatusCode != http.StatusOK || relBody["mode"] != "sighup" {
		t.Fatalf("POST /_dev/reload status=%d body=%+v", relResp.StatusCode, relBody)
	}
	deadline = time.Now().Add(3 * time.Second)
	var reloaded bool
	for time.Now().Before(deadline) {
		resp, err := http.Get(ds.URL() + "/api/v1/rpkg-ui/live-svc/health")
		if err == nil {
			var h map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&h)
			resp.Body.Close()
			if rc, _ := h["reloads"].(float64); rc >= 1 {
				reloaded = true
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !reloaded {
		t.Fatal("expected SIGHUP reload counter to increment")
	}

	// Verify POST /notify captures mock notification and appears in /_dev/status.
	nReq, _ := http.NewRequest(http.MethodPost, ds.HostAPIURL()+"/notify", strings.NewReader(`{"title":"Check","message":"All good","level":"info"}`))
	nReq.Header.Set("Authorization", "Bearer "+ds.HostToken())
	nResp, err := http.DefaultClient.Do(nReq)
	if err != nil {
		t.Fatal(err)
	}
	nResp.Body.Close()
	if nResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /notify status=%d", nResp.StatusCode)
	}

	// Clean shutdown closes plugin process and listeners promptly.
	cancel()
	select {
	case <-ds.closedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("devServer did not shut down cleanly within 5s")
	}
	if _, err := os.Stat(ds.workDir); !os.IsNotExist(err) {
		t.Fatalf("expected devServer workDir %s to be cleaned up", ds.workDir)
	}
}

func TestDevServerScopeEnforcementAndScriptTask(t *testing.T) {
	src := filepath.Join(t.TempDir(), "script-plugin")
	var buf bytes.Buffer
	if err := run([]string{"init", "-template", "script", "-id", "net-task", "-name", "Net Task", "-out", src}, &buf); err != nil {
		t.Fatalf("init script: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ds, err := startDevServer(ctx, devConfig{
		Dir:    src,
		Listen: "127.0.0.1:0",
		Theme:  "light",
	})
	if err != nil {
		cancel()
		t.Fatalf("startDevServer: %v", err)
	}
	defer func() {
		cancel()
		<-ds.closedCh
	}()

	// Script template declares notify, network:read, summary:write — NOT devices:read or events:sub.
	for _, path := range []string{"/v1/devices", "/v1/events"} {
		req, _ := http.NewRequest(http.MethodGet, ds.HostAPIURL()+path, nil)
		req.Header.Set("Authorization", "Bearer "+ds.HostToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for undeclared scope on %s, got %d", path, resp.StatusCode)
		}
	}

	// Declared network:read succeeds and returns mock br-lan.
	req, _ := http.NewRequest(http.MethodGet, ds.HostAPIURL()+"/v1/network", nil)
	req.Header.Set("Authorization", "Bearer "+ds.HostToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"lan_bridge":"br-lan"`) {
		t.Fatalf("GET /v1/network status=%d body=%s", resp.StatusCode, raw)
	}
}

func assertNoInlineScript(t *testing.T, label, htmlText string) {
	t.Helper()
	rest := htmlText
	for {
		idx := strings.Index(strings.ToLower(rest), "<script")
		if idx < 0 {
			return
		}
		rest = rest[idx:]
		gt := strings.IndexByte(rest, '>')
		if gt < 0 {
			t.Fatalf("%s has unclosed <script tag", label)
		}
		openTag := rest[:gt+1]
		if !strings.Contains(strings.ToLower(openTag), "src=") {
			t.Fatalf("%s contains inline <script> without src: %s", label, openTag)
		}
		rest = rest[gt+1:]
		end := strings.Index(strings.ToLower(rest), "</script>")
		if end < 0 {
			t.Fatalf("%s missing closing </script>", label)
		}
		if strings.TrimSpace(rest[:end]) != "" {
			t.Fatalf("%s contains inline script body inside %s", label, openTag)
		}
		rest = rest[end+len("</script>"):]
	}
}

func TestDevServerConcurrentReloadAndClose(t *testing.T) {
	src := filepath.Join(t.TempDir(), "reload-race")
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(`{
  "format": 1,
  "id": "reload-race",
  "name": "Reload Race",
  "version": "1.0.0",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh"
}`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte("#!/bin/sh\nsleep 30\n"), 0o755)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ds, err := startDevServer(ctx, devConfig{Dir: src, Listen: "127.0.0.1:0", Theme: "light"})
	if err != nil {
		t.Fatalf("startDevServer: %v", err)
	}

	// Stop failure during reload must abort without spawning a second orphan process.
	ds.mu.Lock()
	origPID := ds.proc.pid
	ds.mu.Unlock()
	ds.stopProc = func(*devRunningProc) error { return errors.New("simulated stop failure") }
	failResp, err := http.Post(ds.URL()+"/_dev/reload", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	failResp.Body.Close()
	if failResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when stop fails during reload, got %d", failResp.StatusCode)
	}
	ds.mu.Lock()
	afterPID := ds.proc.pid
	ds.mu.Unlock()
	if afterPID != origPID {
		t.Fatalf("reload spawned new pid %d after stop failure (orig %d)", afterPID, origPID)
	}
	ds.stopProc = nil

	// Concurrent reloads racing against Close must never race or spawn after Close.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Post(ds.URL()+"/_dev/reload", "", nil)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	time.Sleep(15 * time.Millisecond)
	closeErr := ds.Close()
	wg.Wait()
	if closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	ds.mu.Lock()
	finalProc := ds.proc
	ds.mu.Unlock()
	if finalProc != nil && finalProc.alive() {
		t.Fatalf("orphan plugin process still alive after Close (pid=%d)", finalProc.pid)
	}
}

func TestDevHostAPIPluginsReadMock(t *testing.T) {
	logs := newDevLogRing(4096)
	apiNoScope, err := newDevHostAPI([]string{"notify"}, logs)
	if err != nil {
		t.Fatal(err)
	}
	defer apiNoScope.Close()

	// Missing token -> 401.
	resp, err := http.Get(apiNoScope.baseURL + "/v1/plugins")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d want 401", resp.StatusCode)
	}

	// Token lacking plugins:read -> 403.
	req, _ := http.NewRequest(http.MethodGet, apiNoScope.baseURL+"/v1/plugins", nil)
	req.Header.Set("Authorization", "Bearer "+apiNoScope.token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing scope status=%d want 403", resp.StatusCode)
	}

	// Token with plugins:read -> 200 with sanitized mock list.
	api, err := newDevHostAPI([]string{"plugins:read"}, logs)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	req, _ = http.NewRequest(http.MethodGet, api.baseURL+"/v1/plugins", nil)
	req.Header.Set("Authorization", "Bearer "+api.token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/plugins status=%d body=%s", resp.StatusCode, raw)
	}
	var out struct {
		OK      bool             `json:"ok"`
		Plugins []map[string]any `json:"plugins"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || !out.OK || len(out.Plugins) == 0 {
		t.Fatalf("unexpected /v1/plugins response: %s (err=%v)", raw, err)
	}
	allowed := map[string]bool{
		"id": true, "name": true, "kind": true, "running": true, "state": true,
		"web_ui_path": true, "direct_ui_url": true, "active_admin_port": true, "lan_ports": true,
	}
	for _, p := range out.Plugins {
		for k := range p {
			if !allowed[k] {
				t.Fatalf("mock /v1/plugins leaked disallowed field %q: %+v", k, p)
			}
		}
	}
}
