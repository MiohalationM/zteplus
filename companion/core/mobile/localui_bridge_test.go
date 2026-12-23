package mobile

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type activityCall struct {
	busy    bool
	summary string
}

type recordingActivityListener struct {
	mu    sync.Mutex
	calls []activityCall
}

func (l *recordingActivityListener) OnActivity(busy bool, summary string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, activityCall{busy: busy, summary: summary})
}

func (l *recordingActivityListener) snapshot() []activityCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]activityCall(nil), l.calls...)
}

func TestStartLocalUIReachableAndCapabilities(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "work")
	profileDir := filepath.Join(t.TempDir(), "profile")

	listener := &recordingActivityListener{}
	srv, err := StartLocalUI(workDir, profileDir, "0.5.0-test", listener)
	if err != nil {
		t.Fatalf("StartLocalUI: %v", err)
	}
	defer func() {
		if stopErr := srv.Stop(); stopErr != nil {
			t.Errorf("Stop: %v", stopErr)
		}
	}()

	rawURL := srv.URL()
	baseURL := srv.BaseURL()
	token := srv.Token()
	gotWorkDir := srv.WorkDir()

	if !strings.HasPrefix(baseURL, "http://127.0.0.1:") {
		t.Fatalf("BaseURL = %q, want loopback http://127.0.0.1:<port>", baseURL)
	}
	if token == "" {
		t.Fatal("Token() is empty")
	}
	if !strings.HasPrefix(rawURL, baseURL+"/?token=") {
		t.Fatalf("URL = %q, want prefix %q", rawURL, baseURL+"/?token=")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", rawURL, err)
	}
	if parsed.Query().Get("token") != token {
		t.Fatalf("URL token query = %q, want %q", parsed.Query().Get("token"), token)
	}
	if filepath.Clean(gotWorkDir) != filepath.Clean(workDir) {
		t.Fatalf("WorkDir() = %q, want %q", gotWorkDir, workDir)
	}

	// 1) Bootstrap HTML page via authenticated URL() (no redirects expected or 200 OK).
	client := &http.Client{}
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read index body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET URL() status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "ZTEPlus") {
		t.Fatalf("index HTML missing ZTEPlus marker")
	}

	// 2) Verify /api/capabilities reports Android platform + upload/download flags.
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/capabilities", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	capResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/capabilities: %v", err)
	}
	capBody, err := io.ReadAll(capResp.Body)
	capResp.Body.Close()
	if err != nil {
		t.Fatalf("read capabilities body: %v", err)
	}
	if capResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/capabilities status = %d, want 200 (body=%s)", capResp.StatusCode, string(capBody))
	}
	var capEnv struct {
		OK                bool   `json:"ok"`
		Platform          string `json:"platform"`
		NativePicker      bool   `json:"native_picker"`
		NativeDirPicker   bool   `json:"native_dir_picker"`
		CanOpenDir        bool   `json:"can_open_dir"`
		UploadSupported   bool   `json:"upload_supported"`
		DownloadSupported bool   `json:"download_supported"`
	}
	if err := json.Unmarshal(capBody, &capEnv); err != nil {
		t.Fatalf("unmarshal capabilities: %v (raw=%s)", err, string(capBody))
	}
	if !capEnv.OK || capEnv.Platform != "android" {
		t.Fatalf("unexpected capabilities payload: %s", string(capBody))
	}
	if capEnv.NativePicker || capEnv.NativeDirPicker || capEnv.CanOpenDir {
		t.Fatalf("android host should not report desktop native pickers: %+v", capEnv)
	}
	if !capEnv.UploadSupported || !capEnv.DownloadSupported {
		t.Fatalf("android host must support upload and download: %+v", capEnv)
	}

	// 3) Verify /api/backups/download works with Bearer auth (mirrors Android SAF DownloadListener).
	backupDir := filepath.Join(workDir, "backups", "20261216-000000")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantPayload := []byte("zteplus-test-backup-bytes")
	if err := os.WriteFile(filepath.Join(backupDir, "config.bin"), wantPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	dlReq, err := http.NewRequest(
		http.MethodGet,
		baseURL+"/api/backups/download?path="+url.QueryEscape("20261216-000000/config.bin"),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	dlReq.Header.Set("Authorization", "Bearer "+token)
	dlResp, err := client.Do(dlReq)
	if err != nil {
		t.Fatalf("GET /api/backups/download: %v", err)
	}
	dlBody, err := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	if err != nil {
		t.Fatalf("read backup download: %v", err)
	}
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d, want 200 (body=%s)", dlResp.StatusCode, string(dlBody))
	}
	if string(dlBody) != string(wantPayload) {
		t.Fatalf("downloaded bytes = %q, want %q", string(dlBody), string(wantPayload))
	}
	if cd := dlResp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment", cd)
	}
}

func TestStartLocalUIActivityListenerDelivery(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "work")
	profileDir := filepath.Join(t.TempDir(), "profile")

	listener := &recordingActivityListener{}
	srv, err := StartLocalUI(workDir, profileDir, "", listener)
	if err != nil {
		t.Fatalf("StartLocalUI: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	// POST /api/restore with tier=full and confirm_full=false enters startWorkflow
	// and fails fast locally without touching any network, exercising both
	// busy=true and busy=false transitions on ActivityListener.
	req, err := http.NewRequest(
		http.MethodPost,
		srv.BaseURL()+"/api/restore",
		strings.NewReader(`{"tier":"full","confirm_full":false}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("POST /api/restore: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	calls := listener.snapshot()
	if len(calls) < 2 {
		t.Fatalf("expected >= 2 activity callbacks (busy=true then busy=false), got %+v", calls)
	}
	if !calls[0].busy || strings.TrimSpace(calls[0].summary) == "" {
		t.Fatalf("first activity call = %+v, want busy=true with non-empty summary", calls[0])
	}
	last := calls[len(calls)-1]
	if last.busy {
		t.Fatalf("final activity call = %+v, want busy=false", last)
	}
}

func TestStartLocalUINilListenerAndCleanStop(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "work")
	profileDir := filepath.Join(t.TempDir(), "profile")

	srv, err := StartLocalUI(workDir, profileDir, "", nil)
	if err != nil {
		t.Fatalf("StartLocalUI(nil listener): %v", err)
	}

	baseURL := srv.BaseURL()
	token := srv.Token()

	// Exercise a workflow with a nil ActivityListener to ensure nil-safety.
	req, err := http.NewRequest(
		http.MethodPost,
		baseURL+"/api/restore",
		strings.NewReader(`{"tier":"full","confirm_full":false}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("POST /api/restore with nil listener: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	if err := srv.Stop(); err != nil {
		t.Fatalf("first Stop(): %v", err)
	}
	// Second Stop() must be a safe no-op.
	if err := srv.Stop(); err != nil {
		t.Fatalf("second Stop(): %v", err)
	}

	if srv.URL() != "" || srv.BaseURL() != "" || srv.Token() != "" || srv.WorkDir() != "" {
		t.Fatalf("accessors after Stop() must be empty: url=%q base=%q token=%q workDir=%q",
			srv.URL(), srv.BaseURL(), srv.Token(), srv.WorkDir())
	}

	// Verify the HTTP listener is actually closed.
	if resp, err := (&http.Client{}).Get(baseURL + "/"); err == nil {
		resp.Body.Close()
		t.Fatalf("server still accepted connection after Stop() (status=%d)", resp.StatusCode)
	}

	// Nil receiver safety.
	var nilSrv *LocalServer
	if nilSrv.URL() != "" || nilSrv.BaseURL() != "" || nilSrv.Token() != "" || nilSrv.WorkDir() != "" {
		t.Fatal("nil LocalServer accessors must return empty strings")
	}
	if err := nilSrv.Stop(); err != nil {
		t.Fatalf("nil LocalServer Stop(): %v", err)
	}
}

type recordingAPKInstaller struct {
	mu    sync.Mutex
	paths []string
}

func (r *recordingAPKInstaller) InstallAPK(apkPath string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = append(r.paths, apkPath)
	return nil
}

func TestStartLocalUIWithInstallerReportsCapabilityAndCleansStaleAPKs(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "work")
	profileDir := filepath.Join(t.TempDir(), "profile")
	staleDir := filepath.Join(workDir, "updates")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleAPK := filepath.Join(staleDir, "old.apk")
	if err := os.WriteFile(staleAPK, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	installer := &recordingAPKInstaller{}
	srv, err := StartLocalUIWithInstaller(workDir, profileDir, "1.0.0", nil, installer)
	if err != nil {
		t.Fatalf("StartLocalUIWithInstaller: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	if _, err := os.Stat(staleAPK); !os.IsNotExist(err) {
		t.Fatalf("expected stale APK to be cleaned on startup, err=%v", err)
	}

	req, err := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/capabilities", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET /api/capabilities: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"can_install_apk":true`) {
		t.Fatalf("expected can_install_apk:true, got %d %s", resp.StatusCode, string(body))
	}
}

func TestStartLocalUIWithInstallerRepairsUnwritableTMPDIR(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "work")
	profileDir := filepath.Join(t.TempDir(), "profile")
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "does-not-exist", "android-tmp"))

	srv, err := StartLocalUIWithInstaller(workDir, profileDir, "2.0.0", nil, nil)
	if err != nil {
		t.Fatalf("StartLocalUIWithInstaller: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	gotTmp := os.Getenv("TMPDIR")
	wantTmp := filepath.Join(profileDir, "tmp")
	if gotTmp != wantTmp {
		t.Fatalf("expected TMPDIR=%q, got %q", wantTmp, gotTmp)
	}
	f, err := os.CreateTemp("", "probe-*")
	if err != nil {
		t.Fatalf("os.CreateTemp failed after TMPDIR repair: %v", err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
}
