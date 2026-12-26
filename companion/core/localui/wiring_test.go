package localui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func TestHandlersUseServerDeps(t *testing.T) {
	srv := newTestServer(t)
	var probeCalls atomic.Int32
	deps := offlineDeps()
	deps.Probe = func(context.Context, string, int, time.Duration) bool {
		probeCalls.Add(1)
		return false
	}
	srv.deps = deps

	rec := do(t, srv.routes(), http.MethodPost, "/api/inspect", strings.NewReader(`{}`), map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/inspect = %d: %s", rec.Code, rec.Body.String())
	}
	if probeCalls.Load() < 4 {
		t.Fatalf("handleInspect did not pass s.deps (probeCalls=%d, want >= 4)", probeCalls.Load())
	}
}

func TestDiscoverEndpointAndSecurity(t *testing.T) {
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(keysDir, "zteplus_ed25519")
	if err := os.WriteFile(keyFile, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zteplus.xz"), []byte("xz-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t)
	h := srv.routes()

	// Unauthenticated requests must be rejected.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/discover"},
		{http.MethodPost, "/api/pick"},
		{http.MethodPost, "/api/open-dir"},
		{http.MethodPost, "/api/upload"},
	} {
		rec := do(t, h, ep.method, ep.path, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token = %d, want 401", ep.method, ep.path, rec.Code)
		}
	}

	// Authenticated GET /api/discover finds the local key & zteplus.xz.
	rec := do(t, h, http.MethodGet, "/api/discover?work_dir="+dir, nil, map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/discover = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool            `json:"ok"`
		Data discoveryReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal discover: %v", err)
	}
	if !resp.OK || resp.Data.DefaultKey != keyFile {
		t.Fatalf("DefaultKey = %q, want %q", resp.Data.DefaultKey, keyFile)
	}
	if resp.Data.DefaultZte != "" {
		t.Fatalf("DefaultZte = %q, unsigned file must not be preselected", resp.Data.DefaultZte)
	}
}

type fakeConnectWeb struct {
	wantPassword string
	configBlob   []byte
	downloads    int
}

func (w *fakeConnectWeb) Login(_ context.Context, pw string) error {
	if pw != w.wantPassword {
		return context.DeadlineExceeded
	}
	return nil
}
func (w *fakeConnectWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: "SR7100", Serial: "synthetic-board", Firmware: "V1.0.0.4B8.8000"}, nil
}
func (w *fakeConnectWeb) DownloadConfig(context.Context) ([]byte, error) {
	w.downloads++
	return w.configBlob, nil
}
func (w *fakeConnectWeb) UploadConfig(context.Context, []byte) error { return nil }
func (w *fakeConnectWeb) WaitForReboot(context.Context, int, func(string)) error {
	return nil
}
func (w *fakeConnectWeb) CloseIdleConnections() {}

func TestConnectEnforcesPasswordSavesProfileAndAutoBackups(t *testing.T) {
	dir := t.TempDir()
	// Use the golden fixture so BackupStock's real DecodeAuto + RoundTripVerify succeed!
	fixtureBlob, err := os.ReadFile(filepath.Join("..", "ztecfg", "testdata", "stock-fixture.bin"))
	if err != nil {
		t.Fatalf("read stock-fixture.bin: %v", err)
	}

	fw := &fakeConnectWeb{wantPassword: "RouterPass#88", configBlob: fixtureBlob}
	srv := newTestServer(t)
	srv.enableProfileStore(dir)
	deps := offlineDeps()
	deps.NewWeb = func(workflow.Request) workflow.WebAPI { return fw }
	srv.deps = deps
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	// 1) Empty password is rejected (mandatory password).
	rec := do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1"}`), hdrs)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty password = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 2) Wrong password is rejected and must NOT save to disk.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","web_password":"wrong","work_dir":`+mustJSONStr(dir)+`}`), hdrs)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(profileFilePath(dir)); !os.IsNotExist(err) {
		t.Fatal("failed login wrote profile.json")
	}

	// 3) Valid password succeeds, persists encrypted profile, and auto-backups once.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","web_password":"RouterPass#88","remember_password":true,"auto_backup":true,"work_dir":`+mustJSONStr(dir)+`}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid connect = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "RouterPass#88") {
		t.Fatal("connect response echoed password")
	}
	if fw.downloads != 1 {
		t.Fatalf("auto-backup download count = %d, want 1", fw.downloads)
	}

	// 4) GET /api/profile reports has_saved_password=true without echoing password.
	rec = do(t, h, http.MethodGet, "/api/profile", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"has_saved_password":true`) {
		t.Fatalf("profile = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "RouterPass#88") {
		t.Fatal("profile response leaked password")
	}

	// 5) Reconnecting with use_saved_password works and does not duplicate backup.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","use_saved_password":true,"work_dir":`+mustJSONStr(dir)+`}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("saved-password reconnect = %d: %s", rec.Code, rec.Body.String())
	}
	if fw.downloads != 1 {
		t.Fatalf("second connect duplicated backup: downloads=%d", fw.downloads)
	}

	// 6) Forget wipes saved password.
	rec = do(t, h, http.MethodPost, "/api/profile/forget", strings.NewReader(`{}`), hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"has_saved_password":false`) {
		t.Fatalf("forget = %d: %s", rec.Code, rec.Body.String())
	}
	if srv.config().WebPassword != "" {
		t.Fatal("in-memory password was not cleared by forget")
	}
}

func TestPanelPasswordEndpointValidation(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}
	rec := do(t, h, http.MethodPost, "/api/panel-password", strings.NewReader(`{"new_password":"short"}`), hdrs)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short panel password = %d, want 400", rec.Code)
	}
}

func TestLockUpgradeEndpointRequiresAuthAndPost(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	if rec := do(t, h, http.MethodPost, "/api/lock-upgrade", strings.NewReader(`{}`), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /api/lock-upgrade = %d, want 401", rec.Code)
	}
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}
	if rec := do(t, h, http.MethodGet, "/api/lock-upgrade", nil, hdrs); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/lock-upgrade = %d, want 405", rec.Code)
	}
	// Offline deps have no SSH so POST fails cleanly with JSON error.
	rec := do(t, h, http.MethodPost, "/api/lock-upgrade", strings.NewReader(`{}`), hdrs)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "SSH") {
		t.Fatalf("offline POST /api/lock-upgrade = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestArtifactsReturnsWorkDirProfileDirAndDownloadPath(t *testing.T) {
	workDir := t.TempDir()
	profDir := t.TempDir()
	bdir := filepath.Join(workDir, "backups", "20261216-010203-stock")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bdir, "config.bin"), []byte("cfg"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t)
	srv.enableProfileStore(profDir)
	srv.setConfig(serverConfig{WorkDir: workDir})
	h := srv.routes()
	rec := do(t, h, http.MethodGet, "/api/artifacts", nil, map[string]string{"X-ZTEPlus-Token": srv.token})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/artifacts = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK         bool   `json:"ok"`
		WorkDir    string `json:"work_dir"`
		ProfileDir string `json:"profile_dir"`
		Data       []struct {
			Name         string `json:"name"`
			Kind         string `json:"kind"`
			DownloadPath string `json:"download_path"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.WorkDir != workDir || resp.ProfileDir != profDir {
		t.Fatalf("unexpected artifacts dirs: %+v (want work=%q prof=%q)", resp, workDir, profDir)
	}
	if len(resp.Data) != 1 || resp.Data[0].DownloadPath != "20261216-010203-stock" {
		t.Fatalf("expected downloadable backup artifact, got %+v", resp.Data)
	}
}

func mustJSONStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

type fakeInstallShell struct{}

func (fakeInstallShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.4B8.8000\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "0\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k"):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtd7 30720 10240 20480 33% /Plugin\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "echo absent"):
		return "absent\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (fakeInstallShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (fakeInstallShell) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (fakeInstallShell) Close() error                                              { return nil }

func TestHandleInstallDefaultsManifestWhenArtifactMissing(t *testing.T) {
	fixtureBlob, err := os.ReadFile(filepath.Join("..", "ztecfg", "testdata", "stock-fixture.bin"))
	if err != nil {
		t.Fatalf("read stock-fixture.bin: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty body defaults manifest", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seenURL string
			srv := newTestServer(t)
			srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir()})
			deps := offlineDeps()
			deps.NewWeb = func(workflow.Request) workflow.WebAPI {
				return &fakeConnectWeb{wantPassword: "pw", configBlob: fixtureBlob}
			}
			deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
				return fakeInstallShell{}, nil
			}
			deps.DownloadArtifact = func(_ context.Context, url, _ string) ([]byte, error) {
				seenURL = url
				return nil, context.Canceled
			}
			srv.deps = deps

			_ = do(t, srv.routes(), http.MethodPost, "/api/install", strings.NewReader(tc.body), map[string]string{
				"X-ZTEPlus-Token": srv.token,
			})
			wantURL := "https://dl.zteplus.org/latest/manifest.json"
			if seenURL != wantURL {
				t.Fatalf("manifest URL fetched = %q, want %q", seenURL, wantURL)
			}
		})
	}
}

type hostKeyFakeShell struct {
	fakeInstallShell
	fp string
}

func (h hostKeyFakeShell) HostKeyFingerprint() string { return h.fp }

func TestLocalUITOFUCaptureHostKeyMismatchAndReset(t *testing.T) {
	profDir := t.TempDir()
	srv := newTestServer(t)
	srv.enableProfileStore(profDir)
	srv.setConfig(serverConfig{Host: "192.168.5.1", WorkDir: t.TempDir()})

	currentHostKey := "SHA256:first-router-host-key-fp"
	var seenPins []string
	deps := offlineDeps()
	deps.OpenSSH = func(_ context.Context, req workflow.Request) (workflow.Transport, error) {
		seenPins = append(seenPins, req.SSHHostKey)
		if req.SSHHostKey != "" && req.SSHHostKey != currentHostKey {
			return nil, fmt.Errorf("%w: got %s want %s", sshclient.ErrHostKeyChanged, currentHostKey, req.SSHHostKey)
		}
		return hostKeyFakeShell{fp: currentHostKey}, nil
	}
	srv.deps = deps
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	// 1) First inspect has empty pin -> TOFU captures and pins host key to profile.json.
	rec := do(t, h, http.MethodPost, "/api/inspect", strings.NewReader(`{}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("first inspect = %d: %s", rec.Code, rec.Body.String())
	}
	if len(seenPins) != 1 || seenPins[0] != "" {
		t.Fatalf("first inspect pins = %v, want [\"\"]", seenPins)
	}
	if got := srv.hostKeyFor("192.168.5.1"); got != currentHostKey {
		t.Fatalf("pinned host key = %q, want %q", got, currentHostKey)
	}
	// Verify persisted to disk.
	loaded, _ := loadSavedProfile(profDir)
	if loaded.hostKeyFor("192.168.5.1") != currentHostKey {
		t.Fatalf("persisted host key = %q, want %q", loaded.hostKeyFor("192.168.5.1"), currentHostKey)
	}

	// 2) Server host key changes -> next inspect passes the pinned fingerprint and rejects with host_key_changed=true!
	currentHostKey = "SHA256:rotated-router-host-key-fp"
	rec = do(t, h, http.MethodPost, "/api/inspect", strings.NewReader(`{}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("second inspect = %d: %s", rec.Code, rec.Body.String())
	}
	if len(seenPins) != 2 || seenPins[1] != "SHA256:first-router-host-key-fp" {
		t.Fatalf("second inspect pins = %v", seenPins)
	}
	var inspResp struct {
		OK   bool                   `json:"ok"`
		Data workflow.InspectResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inspResp); err != nil {
		t.Fatal(err)
	}
	if inspResp.Data.SSH.Authenticated || !inspResp.Data.SSH.HostKeyChanged {
		t.Fatalf("expected SSH rejected with HostKeyChanged=true, got %+v", inspResp.Data.SSH)
	}

	// 3) Explicit reset via POST /api/ssh/reset-host-key clears pin and next inspect captures new host key.
	rec = do(t, h, http.MethodPost, "/api/ssh/reset-host-key", strings.NewReader(`{"host":"192.168.5.1"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset host key = %d: %s", rec.Code, rec.Body.String())
	}
	if got := srv.hostKeyFor("192.168.5.1"); got != "" {
		t.Fatalf("host key not cleared after reset: %q", got)
	}
	rec = do(t, h, http.MethodPost, "/api/inspect", strings.NewReader(`{}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("third inspect = %d: %s", rec.Code, rec.Body.String())
	}
	if got := srv.hostKeyFor("192.168.5.1"); got != currentHostKey {
		t.Fatalf("new host key not re-pinned: got %q want %q", got, currentHostKey)
	}
}

func TestHandleInstallConfigModeValidationAndUIControls(t *testing.T) {
	srv := newTestServer(t)
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	rec := do(t, h, http.MethodPost, "/api/install", strings.NewReader(`{"config_mode":"invalid"}`), hdrs)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid config_mode = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "重置为默认配置（会清空现有控制台密码、过滤规则与 DNS 设置）") {
		t.Fatal("ui/index.html missing opt-in reset checkbox text")
	}
	if !strings.Contains(string(jsBytes), "保留配置修复 ZTEPlus") {
		t.Fatal("ui/app.js missing preserve-config repair button label")
	}
	if !strings.Contains(string(jsBytes), "config_mode") {
		t.Fatal("ui/app.js does not send config_mode to /api/install")
	}
}

func TestConfigPartialPatchPreservesOmittedFieldsAndAllowsExplicitClear(t *testing.T) {
	profDir := t.TempDir()
	workDir := t.TempDir()
	keyPath := filepath.Join(workDir, "keys", "zteplus_ed25519")
	dropbearDir := filepath.Join(workDir, "dropbear")
	srv := newTestServer(t)
	srv.enableProfileStore(profDir)
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	initBody := fmt.Sprintf(
		`{"host":"192.168.5.1","work_dir":%s,"ssh_key_path":%s,"dropbear":%s,"mirror_mode":"mirror","mirror_prefix":"https://gh-proxy.org/","profile_id":"sr7410","auto_check_update":true}`,
		mustJSONStr(workDir), mustJSONStr(keyPath), mustJSONStr(dropbearDir),
	)
	if rec := do(t, h, http.MethodPost, "/api/config", strings.NewReader(initBody), hdrs); rec.Code != http.StatusOK {
		t.Fatalf("seed POST /api/config = %d: %s", rec.Code, rec.Body.String())
	}

	// Partial PATCH must NOT wipe omitted fields in memory or profile.json.
	rec := do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"auto_check_update":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("partial POST /api/config = %d: %s", rec.Code, rec.Body.String())
	}
	cfg := srv.config()
	if cfg.WorkDir != workDir || cfg.SSHKeyPath != keyPath || cfg.Dropbear != dropbearDir || cfg.MirrorPrefix != "https://gh-proxy.org/" || cfg.MirrorMode != "mirror" || cfg.ProfileID != "sr7410" || !cfg.ProfilePinned {
		t.Fatalf("partial patch wiped in-memory config: %+v", cfg)
	}
	loaded, _ := loadSavedProfile(profDir)
	if loaded.WorkDir != workDir || loaded.SSHKeyPath != keyPath || loaded.Dropbear != dropbearDir || loaded.MirrorPrefix != "https://gh-proxy.org/" || loaded.MirrorMode != "mirror" || loaded.ProfileID != "sr7410" {
		t.Fatalf("partial patch wiped profile.json: %+v", loaded)
	}
	if loaded.AutoCheckUpdate == nil || *loaded.AutoCheckUpdate {
		t.Fatalf("auto_check_update not persisted as false: %+v", loaded.AutoCheckUpdate)
	}

	// Explicit empty string clears only that field while preserving others.
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"ssh_key_path":""}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear ssh_key_path = %d: %s", rec.Code, rec.Body.String())
	}
	cfg = srv.config()
	if cfg.SSHKeyPath != "" {
		t.Fatalf("explicit empty ssh_key_path did not clear field: %+v", cfg)
	}
	if cfg.WorkDir != workDir || cfg.Dropbear != dropbearDir || cfg.MirrorPrefix != "https://gh-proxy.org/" || cfg.ProfileID != "sr7410" {
		t.Fatalf("explicit clear wiped unrelated fields: %+v", cfg)
	}
	loaded, _ = loadSavedProfile(profDir)
	if loaded.SSHKeyPath != "" || loaded.WorkDir != workDir || loaded.Dropbear != dropbearDir || loaded.MirrorPrefix != "https://gh-proxy.org/" {
		t.Fatalf("profile.json mismatch after explicit clear: %+v", loaded)
	}
}

func TestHandleInstallAndSSHPreflightFailuresClearPendingAndEmitErrorCode(t *testing.T) {
	fixtureBlob, err := os.ReadFile(filepath.Join("..", "ztecfg", "testdata", "stock-fixture.bin"))
	if err != nil {
		t.Fatalf("read stock-fixture.bin: %v", err)
	}

	t.Run("install_cloud_download_failed", func(t *testing.T) {
		srv := newTestServer(t)
		srv.enableProfileStore(t.TempDir())
		srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir()})
		deps := offlineDeps()
		deps.NewWeb = func(workflow.Request) workflow.WebAPI {
			return &fakeConnectWeb{wantPassword: "pw", configBlob: fixtureBlob}
		}
		deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
			return fakeInstallShell{}, nil
		}
		deps.DownloadArtifact = func(context.Context, string, string) ([]byte, error) {
			return nil, errors.New("network timeout")
		}
		srv.deps = deps

		rec := do(t, srv.routes(), http.MethodPost, "/api/install", strings.NewReader(`{}`), map[string]string{
			"X-ZTEPlus-Token": srv.token,
		})
		if rec.Code == http.StatusOK {
			t.Fatalf("expected failure, got 200: %s", rec.Body.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp["ok"] != false || resp["error_code"] != "cloud_download_failed" {
			t.Fatalf("unexpected response: %s", rec.Body.String())
		}
		if _, receipt, err := srv.pendingChange(); err != nil || receipt != "" {
			t.Fatalf("pending-change was not cleared on manifest download failure: receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("install_host_key_changed", func(t *testing.T) {
		srv := newTestServer(t)
		srv.enableProfileStore(t.TempDir())
		srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir()})
		deps := offlineDeps()
		deps.NewWeb = func(workflow.Request) workflow.WebAPI {
			return &fakeConnectWeb{wantPassword: "pw", configBlob: fixtureBlob}
		}
		deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
			return nil, fmt.Errorf("%w: changed", sshclient.ErrHostKeyChanged)
		}
		srv.deps = deps

		rec := do(t, srv.routes(), http.MethodPost, "/api/install", strings.NewReader(`{}`), map[string]string{
			"X-ZTEPlus-Token": srv.token,
		})
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp["ok"] != false || resp["error_code"] != "host_key_changed" {
			t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body.String())
		}
		if _, receipt, err := srv.pendingChange(); err != nil || receipt != "" {
			t.Fatalf("pending-change was not cleared on host_key_changed: receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("ssh_host_key_changed", func(t *testing.T) {
		srv := newTestServer(t)
		srv.enableProfileStore(t.TempDir())
		srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir()})
		deps := offlineDeps()
		deps.NewWeb = func(workflow.Request) workflow.WebAPI {
			return &fakeConnectWeb{wantPassword: "pw", configBlob: fixtureBlob}
		}
		deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
			return nil, fmt.Errorf("%w: changed", sshclient.ErrHostKeyChanged)
		}
		srv.deps = deps

		rec := do(t, srv.routes(), http.MethodPost, "/api/ssh", strings.NewReader(`{}`), map[string]string{
			"X-ZTEPlus-Token": srv.token,
		})
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp["ok"] != false || resp["error_code"] != "host_key_changed" {
			t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body.String())
		}
		if _, receipt, err := srv.pendingChange(); err != nil || receipt != "" {
			t.Fatalf("pending-change was not cleared on ssh host_key_changed: receipt=%q err=%v", receipt, err)
		}
	})
}

type errMsgWeb struct {
	fakeConnectWeb
	loginErr error
}

func (w *errMsgWeb) Login(context.Context, string) error { return w.loginErr }

func TestHandleConnectPreservesRealWebLoginError(t *testing.T) {
	srv := newTestServer(t)
	deps := offlineDeps()
	deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == workflow.WebPort
	}
	deps.NewWeb = func(workflow.Request) workflow.WebAPI {
		return &errMsgWeb{loginErr: errors.New("路由器登录已锁定，请 60 秒后重试")}
	}
	srv.deps = deps

	rec := do(t, srv.routes(), http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","web_password":"wrong"}`), map[string]string{
		"X-ZTEPlus-Token": srv.token,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "路由器登录已锁定，请 60 秒后重试") {
		t.Fatalf("401 response swallowed real Web login error: %s", rec.Body.String())
	}
}

func TestPluginRescueConnectGateOverrideAndAuthBoundary(t *testing.T) {
	srv := newTestServer(t)
	srv.setConfig(serverConfig{Host: "192.168.5.1", SSHHostKey: "SHA256:default-router-key"})
	var seenReq workflow.Request
	srv.deps.OpenSSH = func(_ context.Context, req workflow.Request) (workflow.Transport, error) {
		seenReq = req
		return nil, errors.New("offline")
	}
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}

	// Unauthenticated Connect-Gate rescue allows a non-default private LAN IP
	// and does not leak the default host's pinned host key.
	rec := do(t, h, http.MethodPost, "/api/plugins/rescue",
		strings.NewReader(`{"action":"status","host":"192.168.1.1","ssh_key_path":"/tmp/test_key","profile_id":"sr7410"}`), hdrs)
	if rec.Code == http.StatusConflict {
		t.Fatalf("unauthenticated rescue on private LAN IP got 409: %s", rec.Body.String())
	}
	if seenReq.Host != "192.168.1.1" || seenReq.SSHHostKey != "" || seenReq.SSHKeyPath != "/tmp/test_key" || seenReq.ProfileID != "sr7410" {
		t.Fatalf("unexpected rescued request projection: %+v", seenReq)
	}

	// Once authenticated to a router, targeting a different IP returns 409.
	srv.setLastInspect(&workflow.InspectResult{Host: "192.168.5.1", WebOK: true})
	seenReq = workflow.Request{}
	rec = do(t, h, http.MethodPost, "/api/plugins/rescue",
		strings.NewReader(`{"action":"status","host":"192.168.1.1"}`), hdrs)
	if rec.Code != http.StatusConflict || seenReq.Host != "" {
		t.Fatalf("authenticated mismatch must return 409 without dialing: code=%d req=%+v", rec.Code, seenReq)
	}
}

func TestArtifactsBackupsSortedNewestFirst(t *testing.T) {
	workDir := t.TempDir()
	oldDir := filepath.Join(workDir, "backups", "20261215-080000-stock")
	newDir := filepath.Join(workDir, "backups", "20261216-103000-stock")
	for _, d := range []struct {
		path string
		ts   time.Time
	}{
		{oldDir, time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)},
		{newDir, time.Date(2026, 12, 16, 10, 30, 0, 0, time.UTC)},
	} {
		if err := os.MkdirAll(d.path, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(d.path, "config.bin")
		if err := os.WriteFile(cfg, []byte("cfg"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(cfg, d.ts, d.ts); err != nil {
			t.Fatal(err)
		}
	}

	srv := newTestServer(t)
	srv.setConfig(serverConfig{WorkDir: workDir})
	rec := do(t, srv.routes(), http.MethodGet, "/api/artifacts", nil, map[string]string{"X-ZTEPlus-Token": srv.token})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/artifacts = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool `json:"ok"`
		Data []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || len(resp.Data) != 2 {
		t.Fatalf("unexpected artifacts: %+v", resp)
	}
	if resp.Data[0].Name != "20261216-103000-stock" || resp.Data[1].Name != "20261215-080000-stock" {
		t.Fatalf("backups not sorted newest-first: %+v", resp.Data)
	}
}

type stockUUConflictFakeShell struct {
	fakeInstallShell
	files map[string][]byte
	cmds  []string
}

func (s *stockUUConflictFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "/proc/mounts && sync && echo READY") {
		return "/Plugin rw\nREADY", "", 0, nil
	}
	s.cmds = append(s.cmds, cmd)
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.2B4.8000\n", "", 0, nil
	case strings.Contains(cmd, "boardtype"):
		return "type : SR7011\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "0 11\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k "):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtdblock10 30720 4160 26560 14% /Plugin\n", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p QDCfg"):
		return `<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>` + "\n", "", 0, nil
	case strings.Contains(cmd, "echo zteplus; else echo foreign"):
		data, ok := s.files[workflow.QDUUPluginPath]
		if !ok {
			return "absent\n", "", 0, nil
		}
		if strings.Contains(cmd, "echo zteplus_v2") && strings.Contains(string(data), workflow.QDUUHookChainVersion) {
			return "zteplus_v2\n", "", 0, nil
		}
		if strings.Contains(string(data), workflow.QDUUHookMarker) {
			return "zteplus\n", "", 0, nil
		}
		return "foreign\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "then echo exists; elif [ -e "):
		idx := strings.IndexByte(cmd, '\'')
		if idx >= 0 {
			rest := cmd[idx+1:]
			if end := strings.IndexByte(rest, '\''); end >= 0 {
				p := rest[:end]
				if d, ok := s.files[p]; ok {
					if len(d) > 0 {
						return "exists\n", "", 0, nil
					}
					return "empty\n", "", 0, nil
				}
			}
		}
		return "absent\n", "", 0, nil
	case strings.HasPrefix(cmd, "mv '") && strings.Contains(cmd, "' '"):
		parts := strings.Split(cmd, "'")
		if len(parts) >= 4 {
			src, dst := parts[1], parts[3]
			if d, ok := s.files[src]; ok {
				s.files[dst] = append([]byte(nil), d...)
				delete(s.files, src)
				return "", "", 0, nil
			}
		}
		return "", "no such file", 1, nil
	case strings.HasPrefix(cmd, "test -d "):
		return "no\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func (s *stockUUConflictFakeShell) UploadBytes(_ context.Context, p string, data []byte, _ uint32) error {
	s.files[p] = append([]byte(nil), data...)
	return nil
}

func (s *stockUUConflictFakeShell) DownloadBytes(_ context.Context, p string) ([]byte, error) {
	if d, ok := s.files[p]; ok {
		return append([]byte(nil), d...), nil
	}
	return nil, os.ErrNotExist
}

type sr7011FakeWeb struct {
	fakeConnectWeb
}

func (sr7011FakeWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}, nil
}

type sr7011TelnetUnlockWeb struct {
	sr7011FakeWeb
	onUpload func()
}

func (w *sr7011TelnetUnlockWeb) UploadConfig(ctx context.Context, blob []byte) error {
	if w.onUpload != nil {
		w.onUpload()
	}
	return w.sr7011FakeWeb.UploadConfig(ctx, blob)
}

func TestHandleSSHAndInstallStockUUConflictAndChainWiring(t *testing.T) {
	sr, ok := ztecfg.ProfileByID("sr7011")
	if !ok {
		t.Fatal("sr7011 profile missing")
	}
	srXML := []byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE3600 Pro"/></Row></Tbl><Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="QdUUplugindEnable" val="1"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl></DB>`)
	srBlob, err := ztecfg.Encode(srXML, sr.Keys[0], sr.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	stockBin := []byte("\x7fELF-stock-uu")

	for _, ep := range []struct {
		name string
		path string
		body string
	}{
		{"ssh_conflict", "/api/ssh", `{}`},
		{"install_conflict", "/api/install", `{}`},
	} {
		t.Run(ep.name, func(t *testing.T) {
			srv := newTestServer(t)
			srv.enableProfileStore(t.TempDir())
			srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011", ProfilePinned: true})
			sh := &stockUUConflictFakeShell{files: map[string][]byte{workflow.QDUUPluginPath: stockBin}}
			deps := offlineDeps()
			deps.NewWeb = func(workflow.Request) workflow.WebAPI {
				return &sr7011FakeWeb{fakeConnectWeb: fakeConnectWeb{wantPassword: "pw", configBlob: srBlob}}
			}
			deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil }
			srv.deps = deps

			rec := do(t, srv.routes(), http.MethodPost, ep.path, strings.NewReader(ep.body), map[string]string{
				"X-ZTEPlus-Token": srv.token,
			})
			var resp map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp["ok"] != false || resp["error_code"] != "stock_uu_conflict" {
				t.Fatalf("%s response = %d %s, want stock_uu_conflict", ep.path, rec.Code, rec.Body.String())
			}
			if _, receipt, err := srv.pendingChange(); err != nil || receipt != "" {
				t.Fatalf("pending-change was not cleared on stock_uu_conflict: receipt=%q err=%v", receipt, err)
			}
		})
	}

	// Verify chain_stock_uu=true passes past the stock_uu_conflict gate on both /api/ssh and /api/install.
	t.Run("ssh_chain_stock_uu_forwards_option", func(t *testing.T) {
		srv := newTestServer(t)
		srv.enableProfileStore(t.TempDir())
		srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011", ProfilePinned: true})
		sh := &stockUUConflictFakeShell{files: map[string][]byte{workflow.QDUUPluginPath: stockBin}}
		deps := offlineDeps()
		deps.NewWeb = func(workflow.Request) workflow.WebAPI {
			return &sr7011FakeWeb{fakeConnectWeb: fakeConnectWeb{wantPassword: "pw", configBlob: srBlob}}
		}
		deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil }
		srv.deps = deps

		rec := do(t, srv.routes(), http.MethodPost, "/api/ssh", strings.NewReader(`{"chain_stock_uu":true}`), map[string]string{
			"X-ZTEPlus-Token": srv.token,
		})
		if strings.Contains(rec.Body.String(), `"stock_uu_conflict"`) {
			t.Fatalf("/api/ssh with chain_stock_uu=true still returned stock_uu_conflict: %s", rec.Body.String())
		}
	})

	t.Run("install_chain_stock_uu_forwards_option", func(t *testing.T) {
		srv := newTestServer(t)
		srv.enableProfileStore(t.TempDir())
		srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011", ProfilePinned: true})
		sh := &stockUUConflictFakeShell{files: map[string][]byte{workflow.QDUUPluginPath: stockBin}}
		deps := offlineDeps()
		deps.NewWeb = func(workflow.Request) workflow.WebAPI {
			return &sr7011FakeWeb{fakeConnectWeb: fakeConnectWeb{wantPassword: "pw", configBlob: srBlob}}
		}
		deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil }
		deps.DownloadArtifact = func(context.Context, string, string) ([]byte, error) {
			return nil, errors.New("network timeout")
		}
		srv.deps = deps

		rec := do(t, srv.routes(), http.MethodPost, "/api/install", strings.NewReader(`{"chain_stock_uu":true}`), map[string]string{
			"X-ZTEPlus-Token": srv.token,
		})
		// Preflight passes foreign UU check and reaches manifest download (confirming chain_stock_uu was forwarded).
		if !strings.Contains(rec.Body.String(), `"cloud_download_failed"`) {
			t.Fatalf("/api/install with chain_stock_uu=true did not pass UU check to manifest download: %s", rec.Body.String())
		}
	})

	t.Run("stock_uu_conflict_with_newly_opened_telnet_stuck_keeps_receipt", func(t *testing.T) {
		pkgData := []byte("\xfd7zXZ\x00synthetic-zteplus-xz")
		pkgPath := filepath.Join(t.TempDir(), "zteplus.xz")
		if err := os.WriteFile(pkgPath, pkgData, 0o600); err != nil {
			t.Fatal(err)
		}
		installBody := fmt.Sprintf(`{"zteplus_xz":%s,"reviewed_sha256":%q,"accept_custom_package":true}`,
			mustJSONStr(pkgPath), workflow.AssetDigest(pkgData))
		for _, ep := range []struct {
			name string
			path string
			body string
		}{
			{"ssh", "/api/ssh", `{}`},
			{"install", "/api/install", installBody},
		} {
			t.Run(ep.name, func(t *testing.T) {
				srv := newTestServer(t)
				srv.enableProfileStore(t.TempDir())
				srv.setConfig(serverConfig{Host: "192.168.5.1", WebPassword: "pw", WorkDir: t.TempDir(), ProfileID: "sr7011", ProfilePinned: true})
				sh := &stockUUConflictFakeShell{files: map[string][]byte{workflow.QDUUPluginPath: stockBin}}
				telnetOpen := false
				deps := offlineDeps()
				deps.NewWeb = func(workflow.Request) workflow.WebAPI {
					return &sr7011TelnetUnlockWeb{
						sr7011FakeWeb: sr7011FakeWeb{fakeConnectWeb: fakeConnectWeb{wantPassword: "pw", configBlob: srBlob}},
						onUpload:      func() { telnetOpen = true },
					}
				}
				deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) { return nil, errors.New("no ssh") }
				deps.OpenTelnet = func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil }
				deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
					return port == workflow.TelnetPort && telnetOpen
				}
				srv.deps = deps

				rec := do(t, srv.routes(), http.MethodPost, ep.path, strings.NewReader(ep.body), map[string]string{
					"X-ZTEPlus-Token": srv.token,
				})
				var resp map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatal(err)
				}
				if resp["ok"] != false || resp["error_code"] != "stock_uu_conflict" || resp["telnet_left_open"] != true {
					t.Fatalf("%s response = %d %s, want stock_uu_conflict + telnet_left_open=true", ep.path, rec.Code, rec.Body.String())
				}
				if _, receipt, err := srv.pendingChange(); err != nil || receipt == "" {
					t.Fatalf("pending-change MUST be preserved when newly opened Telnet remains open: receipt=%q err=%v", receipt, err)
				}
			})
		}
	})

	t.Run("diagnostics_classifies_stock_uu_conflict", func(t *testing.T) {
		if got := classifyDiagnosticError(workflow.ErrStockUUConflict); got != "stock_uu_conflict" {
			t.Fatalf("classifyDiagnosticError(ErrStockUUConflict) = %q, want stock_uu_conflict", got)
		}
	})

	t.Run("ui_contains_opt_in_chain_stock_uu_controls_without_innerhtml", func(t *testing.T) {
		htmlBytes, err := uiFiles.ReadFile("ui/index.html")
		if err != nil {
			t.Fatal(err)
		}
		jsBytes, err := uiFiles.ReadFile("ui/app.js")
		if err != nil {
			t.Fatal(err)
		}
		html, js := string(htmlBytes), string(jsBytes)
		for _, want := range []string{`id="qduu-chain-banner"`, `id="quickChainStockUU"`, `id="qduu-chain-adv-wrap"`, `id="chainStockUU"`} {
			if !strings.Contains(html, want) {
				t.Fatalf("ui/index.html missing %s", want)
			}
		}
		for _, want := range []string{`stock_uu_detected`, `stock_uu_conflict`, `chain_stock_uu`, `isChainStockUUEnabled`} {
			if !strings.Contains(js, want) {
				t.Fatalf("ui/app.js missing %s", want)
			}
		}
		if strings.Contains(js, "innerHTML") {
			t.Fatal("ui/app.js must never use innerHTML")
		}
	})
}
