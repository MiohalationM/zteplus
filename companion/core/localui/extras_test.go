package localui

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
)

type sshKeysFakeShell struct {
	authKeys []byte
}

func (f *sshKeysFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "mv -f") && strings.Contains(cmd, "authorized_keys") {
		return "", "", 0, nil
	}
	return "", "", 0, nil
}

func (f *sshKeysFakeShell) UploadBytes(_ context.Context, remote string, data []byte, _ uint32) error {
	if strings.Contains(remote, "authorized_keys") {
		f.authKeys = append([]byte(nil), data...)
	}
	return nil
}

func (f *sshKeysFakeShell) DownloadBytes(_ context.Context, remote string) ([]byte, error) {
	if strings.Contains(remote, "authorized_keys") {
		return append([]byte(nil), f.authKeys...), nil
	}
	return nil, os.ErrNotExist
}

func (f *sshKeysFakeShell) Close() error { return nil }

func TestExtrasEndpointsDiagnosticsMigrationSSHKeysAndUpdates(t *testing.T) {
	workDir := t.TempDir()
	cleanBlob := buildSyntheticConfigBin(t, false)
	cleanTrue := true
	seedBackupDir(t, workDir, "20260417-120000-stock", cleanBlob, workflow.Manifest{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC),
		Host:          "192.168.5.1",
		ProfileID:     "be5100",
		Model:         "BE5100",
		Firmware:      "V1.0.0.4B8.8000",
		CleanStock:    &cleanTrue,
	}, true)

	kp1, err := sshclient.GenerateEd25519Keypair("device-a")
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := sshclient.GenerateEd25519Keypair("device-b")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(workDir, "keys", "zteplus_ed25519")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sshclient.WriteKeyFile(keyPath, kp1.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}

	fakeShell := &sshKeysFakeShell{
		authKeys: []byte(kp1.PublicKeyLine + "\n" + kp2.PublicKeyLine + "\n"),
	}

	// Sign a synthetic manifest with a fresh Ed25519 release key and override
	// BuiltinReleasePublicKey for this offline test.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	origPub := workflow.BuiltinReleasePublicKey
	workflow.BuiltinReleasePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { workflow.BuiltinReleasePublicKey = origPub })

	fakeSHA := strings.Repeat("a", 64)
	payload := "ZTEPLUS-MANIFEST-V1\nversion=1.2.0\nbuild=abc1234\npublished_at=2026-12-18T00:00:00Z\nurl=https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/zteplus.xz\nsha256=" + fakeSHA + "\nsize=1024\n"
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
	manifestJSON, _ := json.Marshal(map[string]any{
		"version":            "1.2.0",
		"build":              "abc1234",
		"published_at":       "2026-12-18T00:00:00Z",
		"notes":              "## ZTEPlus v1.2.0\r\n- **下载进度**：实时速度与进度条\r\n",
		"url":                "https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/zteplus.xz",
		"sha256":             fakeSHA,
		"size":               1024,
		"manifest_signature": sig,
	})

	srv := newServer("test-token-extras")
	srv.version = "1.0.0"
	srv.baseWorkDir = workDir
	srv.gatewayProbe = func() GatewayInfo {
		return GatewayInfo{Detected: "192.168.31.1", Source: "default_route", Candidates: []string{"192.168.31.1", "192.168.5.1"}}
	}
	srv.setConfig(serverConfig{
		Host:       "192.168.5.1",
		SSHKeyPath: keyPath,
		MirrorMode: "auto",
	})
	srv.setLastInspect(&workflow.InspectResult{
		Host:     "192.168.5.1",
		Model:    "BE5100",
		Firmware: "V1.0.0.4B8.8000",
		WebOK:    true,
		SSH:      workflow.SSHSection{Open: true, Authenticated: true, User: "Z500_w9bZ"},
		ZTEPlus:  workflow.PluginFact{Installed: true, ConsoleOpen: true, Version: "1.0.0"},
	})
	srv.deps = workflow.Deps{
		OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
			return fakeShell, nil
		},
		DownloadArtifact: func(_ context.Context, rawURL, _ string) ([]byte, error) {
			if strings.HasPrefix(rawURL, "https://github.com/") {
				return nil, fmt.Errorf("simulated direct timeout")
			}
			// Succeed on first mirror fallback.
			return manifestJSON, nil
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": "test-token-extras"}

	// 1) Status exposes gateway, mirror_defaults, and about metadata.
	rec := do(t, h, http.MethodGet, "/api/status", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"192.168.31.1"`) || !strings.Contains(rec.Body.String(), "gh-proxy.org") {
		t.Fatalf("status missing gateway or mirror_defaults: %s", rec.Body.String())
	}
	for _, want := range []string{`"github_url":"https://github.com/MiohalationM/zteplus"`, `"author_url":"https://github.com/MiohalationM"`, `"project_url":"https://github.com/MiohalationM/zteplus#readme"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("status missing about field %s: %s", want, rec.Body.String())
		}
	}

	// Verify auto_check_update preference persists via /api/config.
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"auto_check_update":false}`), hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auto_check_update":false`) {
		t.Fatalf("auto_check_update toggle failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2) Diagnostics JSON + Markdown download.
	rec = do(t, h, http.MethodGet, "/api/diagnostics", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "V1.0.0.4B8.8000") {
		t.Fatalf("diagnostics failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodGet, "/api/diagnostics?download=1", nil, hdrs)
	if rec.Body.Len() == 0 || rec.Header().Get("Content-Length") != fmt.Sprint(rec.Body.Len()) {
		t.Fatal("missing or incorrect Android export size")
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "zteplus-diagnostics-") {
		t.Fatalf("diagnostics download failed: %d", rec.Code)
	}

	// 3) SSH authorized keys list & revoke non-active key & refuse active key.
	rec = do(t, h, http.MethodGet, "/api/ssh/keys", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), kp2.Fingerprint) || !strings.Contains(rec.Body.String(), "IdentitiesOnly=yes") {
		t.Fatalf("ssh keys list failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/ssh/keys/remove", strings.NewReader(`{"fingerprint":"`+kp1.Fingerprint+`"}`), hdrs)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when removing active key, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/ssh/keys/remove", strings.NewReader(`{"fingerprint":"`+kp2.Fingerprint+`"}`), hdrs)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), kp2.Fingerprint) {
		t.Fatalf("remove non-active key failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4) Update check via mirror fallback + Ed25519 signature verification.
	rec = do(t, h, http.MethodGet, "/api/updates/check", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("updates check HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var updResp struct {
		OK   bool                       `json:"ok"`
		Data workflow.UpdateCheckResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updResp); err != nil || !updResp.OK {
		t.Fatalf("updates check parse failed: %v body=%s", err, rec.Body.String())
	}
	if !updResp.Data.ToolUpdateAvailable || !updResp.Data.RouterUpdateAvailable || updResp.Data.LatestVersion != "1.2.0" {
		t.Fatalf("unexpected update result: %+v", updResp.Data)
	}
	wantNotes := "## ZTEPlus v1.2.0\n- **下载进度**：实时速度与进度条"
	if updResp.Data.Notes != wantNotes {
		t.Fatalf("updates check notes = %q, want %q", updResp.Data.Notes, wantNotes)
	}

	// 5) Migration bundle export -> import into another server's workDir.
	rec = do(t, h, http.MethodGet, "/api/migration/export", nil, hdrs)
	if rec.Body.Len() == 0 || rec.Header().Get("Content-Length") != fmt.Sprint(rec.Body.Len()) {
		t.Fatal("missing or incorrect Android export size")
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("migration export failed: %d %s", rec.Code, rec.Body.String())
	}
	exportedZip := rec.Body.Bytes()

	dstWork := t.TempDir()
	srv2 := newServer("test-token-2")
	srv2.baseWorkDir = dstWork
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "zteplus-migration.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(fw, bytes.NewReader(exportedZip)); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/migration/import", &body)
	req.Host = "127.0.0.1:18080"
	req.Header.Set("X-ZTEPlus-Token", "test-token-2")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec2 := httptest.NewRecorder()
	srv2.routes().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "20260417-120000-stock") {
		t.Fatalf("migration import failed: %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestRestorePlanEndpointAndStatusRunningFlag(t *testing.T) {
	srv := newServer("test-token-plan")
	srv.setConfig(serverConfig{
		Host:        "192.168.5.1",
		WebPassword: "admin-secret-password",
	})
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": "test-token-plan"}

	// 1) /api/status reports running=false initially, and running=true when active.
	rec := do(t, h, http.MethodGet, "/api/status", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"running":false`) {
		t.Fatalf("expected running:false in /api/status, got %d %s", rec.Code, rec.Body.String())
	}
	if !srv.setRunning(true) {
		t.Fatal("failed to mark server running")
	}
	rec = do(t, h, http.MethodGet, "/api/status", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"running":true`) {
		t.Fatalf("expected running:true in /api/status, got %d %s", rec.Code, rec.Body.String())
	}
	srv.setRunning(false)

	// 2) Clean stock inspect -> already_clean=true, channel=none, will_reboot=false.
	srv.setLastInspect(&workflow.InspectResult{
		Host:  "192.168.5.1",
		WebOK: true,
	})
	rec = do(t, h, http.MethodPost, "/api/restore/plan", strings.NewReader(`{"tier":"full"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore plan clean stock HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool                 `json:"ok"`
		Data workflow.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("parse restore plan failed: %v %s", err, rec.Body.String())
	}
	if !resp.Data.AlreadyClean || resp.Data.Channel != "none" || resp.Data.WillReboot {
		t.Fatalf("expected clean no-op plan, got %+v", resp.Data)
	}

	// 3) Installed ZTEPlus + open Telnet (no SSH) -> telnet_existing, no reboot.
	srv.setLastInspect(&workflow.InspectResult{
		Host:    "192.168.5.1",
		WebOK:   true,
		Telnet:  workflow.TelnetFact{Enabled: true},
		ZTEPlus: workflow.PluginFact{Installed: true, ConsoleOpen: true},
	})
	rec = do(t, h, http.MethodPost, "/api/restore/plan", strings.NewReader(`{"tier":"full"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore plan telnet_existing HTTP %d: %s", rec.Code, rec.Body.String())
	}
	resp = struct {
		OK   bool                 `json:"ok"`
		Data workflow.RestorePlan `json:"data"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("parse restore plan failed: %v", err)
	}
	if resp.Data.AlreadyClean || resp.Data.Channel != "telnet_existing" || resp.Data.WillReboot {
		t.Fatalf("expected telnet_existing no-reboot plan, got %+v", resp.Data)
	}

	// 4) Installed ZTEPlus + closed Telnet (no SSH, has WebPassword) -> telnet_reboot, will_reboot=true.
	srv.setLastInspect(&workflow.InspectResult{
		Host:    "192.168.5.1",
		WebOK:   true,
		ZTEPlus: workflow.PluginFact{Installed: true, ConsoleOpen: true},
	})
	rec = do(t, h, http.MethodPost, "/api/restore/plan", strings.NewReader(`{"tier":"full"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore plan telnet_reboot HTTP %d: %s", rec.Code, rec.Body.String())
	}
	resp = struct {
		OK   bool                 `json:"ok"`
		Data workflow.RestorePlan `json:"data"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("parse restore plan failed: %v", err)
	}
	if resp.Data.Channel != "telnet_reboot" || !resp.Data.WillReboot {
		t.Fatalf("expected telnet_reboot with reboot, got %+v", resp.Data)
	}
}

func TestToolSelfUpdateEndpointDesktopAndAndroidGuard(t *testing.T) {
	// 1) Android platform WITHOUT InstallAPK hook is rejected cleanly with 501.
	androidSrv := newServer("tok-android")
	androidSrv.platform = "android"
	rec := do(t, androidSrv.routes(), http.MethodPost, "/api/updates/self-update", strings.NewReader(`{}`), map[string]string{"X-ZTEPlus-Token": "tok-android"})
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 on android self-update without InstallAPK hook, got %d: %s", rec.Code, rec.Body.String())
	}

	// 1b) Android platform WITH InstallAPK hook downloads Ed25519+SHA256 verified APK,
	// stages it under <workDir>/updates/, and invokes InstallAPK.
	var apkBuf bytes.Buffer
	aw := zip.NewWriter(&apkBuf)
	mw, _ := aw.Create("AndroidManifest.xml")
	_, _ = mw.Write([]byte("synthetic-android-manifest"))
	_ = aw.Close()
	apkBytes := apkBuf.Bytes()
	apkSum := sha256.Sum256(apkBytes)
	apkSHA := hex.EncodeToString(apkSum[:])

	aPub, aPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aPubB64 := base64.StdEncoding.EncodeToString(aPub)
	apkName := "ZTEPlus-Tool-android-arm64.apk"
	apkURL := "https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/" + apkName
	aPkgSHA := strings.Repeat("c", 64)
	aPkgURL := "https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/zteplus.xz"
	aCanonical := "ZTEPLUS-MANIFEST-V1\n" +
		"version=1.2.0\n" +
		"build=1.2.0+abc1234\n" +
		"published_at=2026-12-18T00:00:00Z\n" +
		"url=" + aPkgURL + "\n" +
		"sha256=" + aPkgSHA + "\n" +
		"size=1024\n" +
		"file=tool-android-arm64|" + apkName + "|" + apkSHA + "|" + apkURL + "\n"
	aSig := base64.StdEncoding.EncodeToString(ed25519.Sign(aPriv, []byte(aCanonical)))
	aManifestJSON, _ := json.Marshal(map[string]any{
		"version":            "1.2.0",
		"build":              "1.2.0+abc1234",
		"published_at":       "2026-12-18T00:00:00Z",
		"url":                aPkgURL,
		"sha256":             aPkgSHA,
		"size":               1024,
		"manifest_signature": aSig,
		"files": []map[string]any{
			{"kind": "tool-android-arm64", "name": apkName, "url": apkURL, "sha256": apkSHA},
		},
	})

	var installedAPKPath string
	androidWorkDir := t.TempDir()
	androidUpdSrv := newServer("tok-android-upd")
	androidUpdSrv.version = "1.0.0"
	androidUpdSrv.platform = "android"
	androidUpdSrv.baseWorkDir = androidWorkDir
	androidUpdSrv.releasePublicKeys = []string{aPubB64}
	androidUpdSrv.hooks.InstallAPK = func(apkPath string) error {
		installedAPKPath = apkPath
		return nil
	}
	androidUpdSrv.deps = workflow.Deps{
		DownloadArtifact: func(_ context.Context, rawURL, _ string) ([]byte, error) {
			if strings.Contains(rawURL, "manifest.json") {
				return aManifestJSON, nil
			}
			if strings.Contains(rawURL, apkName) {
				return apkBytes, nil
			}
			return nil, fmt.Errorf("unexpected android url: %s", rawURL)
		},
	}
	aHdrs := map[string]string{"X-ZTEPlus-Token": "tok-android-upd"}
	aChk := do(t, androidUpdSrv.routes(), http.MethodGet, "/api/updates/check", nil, aHdrs)
	if aChk.Code != http.StatusOK || !strings.Contains(aChk.Body.String(), `"self_update_supported":true`) {
		t.Fatalf("expected android self_update_supported=true with InstallAPK hook, got %d %s", aChk.Code, aChk.Body.String())
	}
	aUpd := do(t, androidUpdSrv.routes(), http.MethodPost, "/api/updates/self-update", strings.NewReader(`{"mirror_mode":"direct"}`), aHdrs)
	if aUpd.Code != http.StatusOK {
		t.Fatalf("android self-update HTTP %d: %s", aUpd.Code, aUpd.Body.String())
	}
	wantAPKPath := filepath.Join(androidWorkDir, "updates", apkName)
	if filepath.Clean(installedAPKPath) != filepath.Clean(wantAPKPath) {
		t.Fatalf("InstallAPK path = %q, want %q", installedAPKPath, wantAPKPath)
	}
	if raw, err := os.ReadFile(installedAPKPath); err != nil || !bytes.Equal(raw, apkBytes) {
		t.Fatalf("staged APK content mismatch: err=%v len=%d", err, len(raw))
	}

	// 2) Desktop signed self-update end-to-end (Linux ELF payload in temp dir).
	tmpDir := t.TempDir()
	fakeExe := filepath.Join(tmpDir, "zteplus-tool")
	oldBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("old-binary-v1.0.0")...)
	if err := os.WriteFile(fakeExe, oldBin, 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("new-binary-v1.2.0-signed")...)
	sum := sha256.Sum256(newBin)
	newSHA := hex.EncodeToString(sum[:])

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	arch := runtime.GOARCH
	toolKind := "tool-linux-" + arch
	toolName := "ZTEPlus-Tool-linux-" + arch
	toolURL := "https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/" + toolName
	pkgSHA := strings.Repeat("b", 64)
	pkgURL := "https://github.com/MiohalationM/zteplus/releases/download/v1.2.0/zteplus.xz"

	canonical := "ZTEPLUS-MANIFEST-V1\n" +
		"version=1.2.0\n" +
		"build=1.2.0+abc1234\n" +
		"published_at=2026-12-18T00:00:00Z\n" +
		"url=" + pkgURL + "\n" +
		"sha256=" + pkgSHA + "\n" +
		"size=1024\n" +
		"file=" + toolKind + "|" + toolName + "|" + newSHA + "|" + toolURL + "\n"
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canonical)))

	manifestJSON, err := json.Marshal(map[string]any{
		"version":            "1.2.0",
		"build":              "1.2.0+abc1234",
		"published_at":       "2026-12-18T00:00:00Z",
		"url":                pkgURL,
		"sha256":             pkgSHA,
		"size":               1024,
		"manifest_signature": sig,
		"files": []map[string]any{
			{
				"kind":   toolKind,
				"name":   toolName,
				"url":    toolURL,
				"sha256": newSHA,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	relaunchedCh := make(chan string, 1)
	srv := newServer("tok-desktop")
	srv.version = "1.0.0"
	srv.platform = "linux"
	srv.releasePublicKeys = []string{pubB64}
	srv.selfUpdateExePath = func() (string, error) { return fakeExe, nil }
	srv.hooks.Relaunch = func(exePath string) error {
		relaunchedCh <- exePath
		return nil
	}
	srv.deps = workflow.Deps{
		DownloadArtifact: func(_ context.Context, rawURL, _ string) ([]byte, error) {
			if strings.Contains(rawURL, "manifest.json") {
				return manifestJSON, nil
			}
			if strings.Contains(rawURL, toolName) {
				return newBin, nil
			}
			return nil, fmt.Errorf("unexpected url: %s", rawURL)
		},
	}

	hdrs := map[string]string{"X-ZTEPlus-Token": "tok-desktop"}
	// First verify /api/updates/check reports self_update_supported=true.
	chkRec := do(t, srv.routes(), http.MethodGet, "/api/updates/check", nil, hdrs)
	if chkRec.Code != http.StatusOK {
		t.Fatalf("updates check HTTP %d: %s", chkRec.Code, chkRec.Body.String())
	}
	var chkResp struct {
		OK   bool                       `json:"ok"`
		Data workflow.UpdateCheckResult `json:"data"`
	}
	if err := json.Unmarshal(chkRec.Body.Bytes(), &chkResp); err != nil || !chkResp.OK {
		t.Fatalf("parse updates check: %v %s", err, chkRec.Body.String())
	}
	if !chkResp.Data.ToolUpdateAvailable || !chkResp.Data.SelfUpdateSupported || chkResp.Data.ToolAssetName != toolName {
		t.Fatalf("expected self_update_supported=true for %s, got %+v", toolName, chkResp.Data)
	}

	// Execute self-update and confirm atomic replacement + Relaunch callback.
	updRec := do(t, srv.routes(), http.MethodPost, "/api/updates/self-update", strings.NewReader(`{"mirror_mode":"direct"}`), hdrs)
	if updRec.Code != http.StatusOK {
		t.Fatalf("self-update HTTP %d: %s", updRec.Code, updRec.Body.String())
	}
	var updResp struct {
		OK   bool                 `json:"ok"`
		Data ToolSelfUpdateResult `json:"data"`
	}
	if err := json.Unmarshal(updRec.Body.Bytes(), &updResp); err != nil || !updResp.OK {
		t.Fatalf("parse self-update: %v %s", err, updRec.Body.String())
	}
	if !updResp.Data.Updated || updResp.Data.Version != "1.2.0" || !updResp.Data.Relaunching {
		t.Fatalf("unexpected self-update response: %+v", updResp.Data)
	}
	gotBytes, err := os.ReadFile(fakeExe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, newBin) {
		t.Fatalf("expected replaced binary, got %q", string(gotBytes))
	}
	select {
	case relaunchedExe := <-relaunchedCh:
		wantExe := filepath.Clean(fakeExe)
		if resolved, err := filepath.EvalSymlinks(fakeExe); err == nil {
			wantExe = filepath.Clean(resolved)
		}
		if filepath.Clean(relaunchedExe) != wantExe && filepath.Clean(relaunchedExe) != filepath.Clean(fakeExe) {
			t.Fatalf("relaunch exe = %q, want %q", relaunchedExe, wantExe)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Relaunch hook")
	}
}
