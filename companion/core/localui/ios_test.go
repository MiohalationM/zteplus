package localui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus-companion/core/workflow"
)

func TestIOSPlatformCapabilitiesUpdatesAndRedaction(t *testing.T) {
	if got := StorageMode("ios"); got != "app_internal" {
		t.Fatalf("StorageMode(ios) = %q, want app_internal", got)
	}

	workDir := t.TempDir()
	profileDir := t.TempDir()
	inst, err := Start(Options{
		WorkDir:    workDir,
		ProfileDir: profileDir,
		ListenAddr: "127.0.0.1:0",
		Version:    "2.3.4",
		Platform:   "ios",
	})
	if err != nil {
		t.Fatalf("Start(ios): %v", err)
	}
	t.Cleanup(func() { _ = inst.Close(context.Background()) })

	hdrs := map[string]string{"X-ZTEPlus-Token": inst.Token()}

	// 1. Capabilities reflect iOS app_internal sandbox without APK installer.
	capRec := do(t, inst.srv.routes(), http.MethodGet, "/api/capabilities", nil, hdrs)
	if capRec.Code != http.StatusOK {
		t.Fatalf("capabilities HTTP %d: %s", capRec.Code, capRec.Body.String())
	}
	var caps struct {
		OK                bool   `json:"ok"`
		Platform          string `json:"platform"`
		StorageMode       string `json:"storage_mode"`
		NativePicker      bool   `json:"native_picker"`
		NativeDirPicker   bool   `json:"native_dir_picker"`
		CanOpenDir        bool   `json:"can_open_dir"`
		CanInstallAPK     bool   `json:"can_install_apk"`
		UploadSupported   bool   `json:"upload_supported"`
		DownloadSupported bool   `json:"download_supported"`
	}
	if err := json.Unmarshal(capRec.Body.Bytes(), &caps); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	if !caps.OK || caps.Platform != "ios" || caps.StorageMode != "app_internal" ||
		caps.NativePicker || caps.NativeDirPicker || caps.CanOpenDir || caps.CanInstallAPK ||
		!caps.UploadSupported || !caps.DownloadSupported {
		t.Fatalf("unexpected ios capabilities: %+v", caps)
	}

	// 2. Discovery stays strictly inside sandbox workDir.
	roots := searchRoots(workDir, "ios")
	wantRoot, _ := filepath.Abs(workDir)
	if len(roots) != 1 || roots[0] != wantRoot {
		t.Fatalf("searchRoots(ios) = %v, want [%s]", roots, wantRoot)
	}

	// 3. Diagnostics report platform=ios, storage=app_internal and redact /var/mobile, /private/var/mobile, and Application Support paths.
	redacted := sanitizeDiagnosticText("failed reading /var/mobile/Containers/Data/Application/1234-ABCD/Library/Application Support/ZTEPlus/config.bin and /private/var/mobile/Library/key")
	if strings.Contains(redacted, "/var/mobile") || strings.Contains(redacted, "1234-ABCD") || strings.Contains(redacted, "Application Support") || strings.Contains(redacted, "config.bin") {
		t.Fatalf("iOS sandbox path leaked in diagnostics: %q", redacted)
	}
	rep := buildDiagnosticReport(diagnosticBuildInput{ToolVersion: "2.3.5", Platform: "ios"})
	if rep.Platform != "ios" || rep.StorageMode != "app_internal" {
		t.Fatalf("diagnostic platform/storage = (%q, %q), want (ios, app_internal)", rep.Platform, rep.StorageMode)
	}

	// 3b. iOS persists relative ssh_key_path and migrates stale container UUID paths on reload.
	liveKey := filepath.Join(workDir, "keys", "zteplus_ed25519")
	if err := os.MkdirAll(filepath.Dir(liveKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inst.srv.rememberSSHKey(liveKey)
	if rec := do(t, inst.srv.routes(), http.MethodPost, "/api/config", strings.NewReader(`{"auto_check_update":false}`), hdrs); rec.Code != http.StatusOK {
		t.Fatalf("save config: %s", rec.Body.String())
	}
	if got := inst.srv.profile.SSHKeyPath; got != "keys/zteplus_ed25519" {
		t.Fatalf("persisted iOS SSHKeyPath = %q, want keys/zteplus_ed25519", got)
	}
	stale := "/var/mobile/Containers/Data/Application/OLD-UUID-9999/Library/Application Support/ZTEPlus/keys/zteplus_ed25519"
	if got := inst.srv.resolveSSHKeyPath(stale); got != liveKey {
		t.Fatalf("resolveSSHKeyPath(stale) = %q, want %q", got, liveKey)
	}
	// 3c. Mobile /api/discover ignores external work_dir overrides.
	discRec := do(t, inst.srv.routes(), http.MethodGet, "/api/discover?work_dir=/tmp", nil, hdrs)
	if discRec.Code != http.StatusOK || !strings.Contains(discRec.Body.String(), "zteplus_ed25519") {
		t.Fatalf("ios discover HTTP %d: %s", discRec.Code, discRec.Body.String())
	}

	// 4. Signed update check finds tool-ios-arm64 IPA asset and marks self_update_supported=false.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ipaSum := sha256.Sum256([]byte("PK\x03\x04fake-ipa"))
	ipaSHA := hex.EncodeToString(ipaSum[:])
	ipaURL := "https://github.com/MiohalationM/zteplus/releases/download/v2.3.5/ZTEPlus-Tool-ios-arm64.ipa"
	pkgSum := sha256.Sum256([]byte("fake-zteplus"))
	pkgSHA := hex.EncodeToString(pkgSum[:])
	pkgURL := "https://github.com/MiohalationM/zteplus/releases/download/v2.3.5/zteplus.xz"
	msgV1 := "ZTEPLUS-MANIFEST-V1\n" +
		"version=2.3.5\n" +
		"build=2.3.5+abc1234\n" +
		"published_at=2026-12-26T00:00:00Z\n" +
		"url=" + pkgURL + "\n" +
		"sha256=" + pkgSHA + "\n" +
		"size=1024\n" +
		"file=tool-ios-arm64|ZTEPlus-Tool-ios-arm64.ipa|" + ipaSHA + "|" + ipaURL + "\n"
	sigV1 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(msgV1)))
	manifestJSON, _ := json.Marshal(map[string]any{
		"version":            "2.3.5",
		"build":              "2.3.5+abc1234",
		"published_at":       "2026-12-26T00:00:00Z",
		"url":                pkgURL,
		"sha256":             pkgSHA,
		"size":               1024,
		"manifest_signature": sigV1,
		"files": []map[string]string{
			{"name": "ZTEPlus-Tool-ios-arm64.ipa", "kind": "tool-ios-arm64", "url": ipaURL, "sha256": ipaSHA},
		},
	})

	inst.srv.releasePublicKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	inst.srv.deps = workflow.Deps{
		DownloadArtifact: func(ctx context.Context, rawURL, _ string) ([]byte, error) {
			return manifestJSON, nil
		},
	}

	chkRec := do(t, inst.srv.routes(), http.MethodGet, "/api/updates/check?mirror_mode=direct", nil, hdrs)
	if chkRec.Code != http.StatusOK {
		t.Fatalf("updates check HTTP %d: %s", chkRec.Code, chkRec.Body.String())
	}
	var chkResp struct {
		OK   bool                       `json:"ok"`
		Data workflow.UpdateCheckResult `json:"data"`
	}
	if err := json.Unmarshal(chkRec.Body.Bytes(), &chkResp); err != nil || !chkResp.OK {
		t.Fatalf("decode updates check: %v %s", err, chkRec.Body.String())
	}
	if !chkResp.Data.ToolUpdateAvailable || chkResp.Data.SelfUpdateSupported || chkResp.Data.ToolAssetName != "ZTEPlus-Tool-ios-arm64.ipa" {
		t.Fatalf("unexpected iOS update check result: %+v", chkResp.Data)
	}

	// 5. Self-update endpoint returns 501 with iOS manual IPA guidance.
	updRec := do(t, inst.srv.routes(), http.MethodPost, "/api/updates/self-update", strings.NewReader(`{}`), hdrs)
	if updRec.Code != http.StatusNotImplemented || !strings.Contains(updRec.Body.String(), "IPA") {
		t.Fatalf("iOS self-update = HTTP %d %s, want 501 mentioning IPA", updRec.Code, updRec.Body.String())
	}

	// 6. Stock tuning authorization on iOS fails closed without external_exported=true.
	authRec := do(t, inst.srv.routes(), http.MethodPost, "/api/stock-tuning/authorize", strings.NewReader(`{}`), hdrs)
	if authRec.Code != http.StatusInternalServerError || !strings.Contains(authRec.Body.String(), "导出到应用外部") {
		t.Fatalf("iOS stock-tuning authorize without external_exported = HTTP %d %s", authRec.Code, authRec.Body.String())
	}
}
