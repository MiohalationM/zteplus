package localui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func seedBackupDir(t *testing.T, workDir, name string, payload []byte, m workflow.Manifest, writeManifest bool) string {
	t.Helper()
	bdir := filepath.Join(workDir, "backups", name)
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(bdir, "config.bin")
	if err := os.WriteFile(cfgPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if writeManifest {
		sum, sz, err := workflow.FileDigest(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		m.Files = []workflow.ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}}
		if err := workflow.WriteManifest(bdir, m); err != nil {
			t.Fatal(err)
		}
	}
	return bdir
}

func TestPlatformAndStorageModeExposedAcrossEndpoints(t *testing.T) {
	for _, tc := range []struct {
		platform string
		wantMode string
	}{
		{"android", "app_internal"},
		{"windows", "user_dir"},
		{"darwin", "user_dir"},
		{"linux", "user_dir"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			srv := newTestServer(t)
			srv.platform = tc.platform
			srv.baseWorkDir = t.TempDir()
			h := srv.routes()
			hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

			for _, ep := range []string{"/api/status", "/api/capabilities", "/api/backups", "/api/artifacts"} {
				rec := do(t, h, http.MethodGet, ep, nil, hdrs)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d: %s", ep, rec.Code, rec.Body.String())
				}
				var obj map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil {
					t.Fatalf("unmarshal %s: %v", ep, err)
				}
				if obj["platform"] != tc.platform || obj["storage_mode"] != tc.wantMode {
					t.Fatalf("%s platform=%v storage_mode=%v, want %q/%q", ep, obj["platform"], obj["storage_mode"], tc.platform, tc.wantMode)
				}
			}

			for _, ep := range []string{"/api/profile", "/api/discover"} {
				rec := do(t, h, http.MethodGet, ep, nil, hdrs)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d: %s", ep, rec.Code, rec.Body.String())
				}
				var env struct {
					OK   bool           `json:"ok"`
					Data map[string]any `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
					t.Fatalf("unmarshal %s: %v", ep, err)
				}
				if env.Data["platform"] != tc.platform || env.Data["storage_mode"] != tc.wantMode {
					t.Fatalf("%s data platform=%v storage_mode=%v, want %q/%q", ep, env.Data["platform"], env.Data["storage_mode"], tc.platform, tc.wantMode)
				}
			}
		})
	}
}

func TestBackupsListAndDeleteEndpoints(t *testing.T) {
	wd := t.TempDir()
	profDir := t.TempDir()

	olderTime := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	newerTime := time.Date(2026, 12, 16, 10, 30, 0, 0, time.UTC)

	seedBackupDir(t, wd, "20261215-080000-stock", []byte("OLDER-CONFIG-BIN"), workflow.Manifest{
		CreatedAt: olderTime,
		Host:      "192.168.5.1",
		ProfileID: "be5100",
		Firmware:  "V1.0.0.4B8.8000",
	}, true)
	newerDir := seedBackupDir(t, wd, "20261216-103000-stock", []byte("NEWER-CONFIG-BIN-PAYLOAD"), workflow.Manifest{
		CreatedAt: newerTime,
		Host:      "192.168.5.1",
		ProfileID: "be5100",
		Model:     "ZXSLC SR7100",
		Firmware:  "V1.0.0.4B8.8001",
	}, true)
	// Also seed an unverified backup (no manifest.json) with older modtime.
	unverDir := seedBackupDir(t, wd, "20261214-010203-manual", []byte("RAW-CONFIG"), workflow.Manifest{}, false)
	oldMod := time.Date(2026, 12, 14, 1, 2, 3, 0, time.UTC)
	_ = os.Chtimes(filepath.Join(unverDir, "config.bin"), oldMod, oldMod)

	outsideSecret := filepath.Join(wd, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("DO-NOT-DELETE"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t)
	srv.platform = "android"
	srv.baseWorkDir = wd
	srv.enableProfileStore(profDir)
	srv.mu.Lock()
	srv.profile.LastBackupDir = newerDir
	srv.mu.Unlock()
	h := srv.routes()
	tok := srv.token
	hdrs := map[string]string{"X-ZTEPlus-Token": tok}

	// 1. Auth required on GET & DELETE /api/backups.
	if rec := do(t, h, http.MethodGet, "/api/backups", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/backups = %d, want 401", rec.Code)
	}
	if rec := do(t, h, http.MethodDelete, "/api/backups?path=20261216-103000-stock", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth DELETE /api/backups = %d, want 401", rec.Code)
	}
	// Disallowed method -> 405.
	if rec := do(t, h, http.MethodPost, "/api/backups", strings.NewReader(`{}`), hdrs); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/backups = %d, want 405", rec.Code)
	}

	// 2. GET /api/backups returns newest first with full structured fields.
	rec := do(t, h, http.MethodGet, "/api/backups", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/backups = %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		OK          bool          `json:"ok"`
		Platform    string        `json:"platform"`
		StorageMode string        `json:"storage_mode"`
		Data        []BackupEntry `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal backups: %v", err)
	}
	if !listResp.OK || listResp.Platform != "android" || listResp.StorageMode != "app_internal" {
		t.Fatalf("unexpected header fields: %+v", listResp)
	}
	if len(listResp.Data) != 3 {
		t.Fatalf("len(data) = %d, want 3: %+v", len(listResp.Data), listResp.Data)
	}
	first := listResp.Data[0]
	if first.ID != "20261216-103000-stock" || first.RelPath != "20261216-103000-stock" || first.DirName != "20261216-103000-stock" {
		t.Fatalf("first backup = %+v", first)
	}
	if !first.Verified || first.Model != "ZXSLC SR7100" || first.Firmware != "V1.0.0.4B8.8001" || first.SizeBytes != int64(len("NEWER-CONFIG-BIN-PAYLOAD")) {
		t.Fatalf("first backup metadata mismatch: %+v", first)
	}
	if first.DownloadURL != "/api/backups/download?path=20261216-103000-stock" {
		t.Fatalf("download_url = %q", first.DownloadURL)
	}
	// Second item had no manifest.Model -> fell back to profile DisplayName.
	second := listResp.Data[1]
	if second.ID != "20261215-080000-stock" || !second.Verified || second.Model == "" {
		t.Fatalf("second backup = %+v", second)
	}
	// Third item had no manifest -> verified=false.
	third := listResp.Data[2]
	if third.ID != "20261214-010203-manual" || third.Verified {
		t.Fatalf("third backup = %+v", third)
	}

	// 3. Download URL works via Cookie alone, Bearer alone, and Cookie+Bearer (Android WebView).
	dlReq := httptest.NewRequest(http.MethodGet, first.DownloadURL, nil)
	dlReq.Host = "127.0.0.1:12345"
	dlReq.AddCookie(&http.Cookie{Name: tokenCookie, Value: tok})
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || !bytes.Equal(dlRec.Body.Bytes(), []byte("NEWER-CONFIG-BIN-PAYLOAD")) {
		t.Fatalf("cookie download = %d (%q)", dlRec.Code, dlRec.Body.String())
	}

	dlReq2 := httptest.NewRequest(http.MethodGet, first.DownloadURL, nil)
	dlReq2.Host = "127.0.0.1:12345"
	dlReq2.AddCookie(&http.Cookie{Name: tokenCookie, Value: tok})
	dlReq2.Header.Set("Authorization", "Bearer "+tok)
	dlRec2 := httptest.NewRecorder()
	h.ServeHTTP(dlRec2, dlReq2)
	if dlRec2.Code != http.StatusOK || !bytes.Equal(dlRec2.Body.Bytes(), []byte("NEWER-CONFIG-BIN-PAYLOAD")) {
		t.Fatalf("cookie+bearer download = %d", dlRec2.Code)
	}

	// 4. DELETE rejects traversal, absolute paths, and symlink escapes.
	for _, bad := range []string{
		"../secret.txt",
		"..\\secret.txt",
		"20261216-103000-stock/../../secret.txt",
		"/etc/passwd",
		"C:\\Windows\\win.ini",
		".",
	} {
		r := do(t, h, http.MethodDelete, "/api/backups?path="+url.QueryEscape(bad), nil, hdrs)
		if r.Code != http.StatusForbidden {
			t.Fatalf("DELETE traversal %q = %d, want 403: %s", bad, r.Code, r.Body.String())
		}
	}
	escapeLink := filepath.Join(wd, "backups", "escape-link")
	if err := os.Symlink(outsideSecret, escapeLink); err == nil {
		r := do(t, h, http.MethodDelete, "/api/backups?path=escape-link", nil, hdrs)
		if r.Code != http.StatusForbidden {
			t.Fatalf("DELETE symlink = %d, want 403: %s", r.Code, r.Body.String())
		}
		if _, statErr := os.Stat(outsideSecret); statErr != nil {
			t.Fatalf("outsideSecret was unexpectedly removed: %v", statErr)
		}
	}
	if r := do(t, h, http.MethodDelete, "/api/backups?path=nonexistent", nil, hdrs); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE nonexistent = %d, want 404", r.Code)
	}

	// 5. DELETE valid backup folder removes it cleanly and updates list + profile.
	rec = do(t, h, http.MethodDelete, "/api/backups?path=20261216-103000-stock", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE valid backup = %d: %s", rec.Code, rec.Body.String())
	}
	if _, statErr := os.Stat(newerDir); !os.IsNotExist(statErr) {
		t.Fatalf("deleted backup dir still exists: %v", statErr)
	}
	rec = do(t, h, http.MethodGet, "/api/backups", nil, hdrs)
	var afterResp struct {
		Data []BackupEntry `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &afterResp); err != nil {
		t.Fatal(err)
	}
	if len(afterResp.Data) != 2 || afterResp.Data[0].ID != "20261215-080000-stock" {
		t.Fatalf("unexpected backups after delete: %+v", afterResp.Data)
	}
}

func TestUIContainsColdBackupVaultAndEmbeddedDropbearCopy(t *testing.T) {
	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, want := range []string{
		"card-backup-vault",
		"本机已保存的配置备份",
		"vault-storage-notice",
		"已内置 Dropbear 2026.94（留空自动使用，无需配置）",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
	if strings.Contains(html, "回灌") {
		t.Errorf("index.html should not contain jargon word 回灌")
	}

	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		"/api/backups",
		"配置备份保存在软件内部存储中，无需额外权限",
		"备份保存在独立数据目录（软件升级/重装不丢失）",
		"用于恢复配置",
		"纯净原厂",
		"当前快照",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	if strings.Contains(js, "回灌") {
		t.Errorf("app.js should not contain jargon word 回灌")
	}
}

func TestDiscoverSSHKeysOnlyScansManagedWorkDir(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	// Place a personal key in ~/.ssh that must NEVER be scanned automatically.
	homeSSH := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(homeSSH, 0o700); err != nil {
		t.Fatal(err)
	}
	personalKey := filepath.Join(homeSSH, "id_ed25519")
	fakeKeyBody := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
	if err := os.WriteFile(personalKey, fakeKeyBody, 0o600); err != nil {
		t.Fatal(err)
	}

	// Place a managed key inside workDir/keys and another inside workDir/uploads.
	wd := t.TempDir()
	managedKey := filepath.Join(wd, "keys", "zteplus_ed25519")
	uploadedKey := filepath.Join(wd, "uploads", "imported_key")
	if err := os.MkdirAll(filepath.Dir(managedKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(uploadedKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedKey, fakeKeyBody, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uploadedKey, fakeKeyBody, 0o600); err != nil {
		t.Fatal(err)
	}

	rep := discoverLocalResources(wd, "", filepath.Join(wd, "profile"), "", "darwin")
	if rep.DefaultKey != managedKey {
		t.Fatalf("DefaultKey = %q, want %q", rep.DefaultKey, managedKey)
	}
	foundManaged := false
	foundUploaded := false
	for _, k := range rep.SSHKeys {
		if strings.EqualFold(k.Path, personalKey) {
			t.Fatalf("discoverLocalResources leaked personal ~/.ssh key: %+v", rep.SSHKeys)
		}
		if strings.EqualFold(k.Path, managedKey) {
			foundManaged = true
		}
		if strings.EqualFold(k.Path, uploadedKey) {
			foundUploaded = true
		}
	}
	if !foundManaged || !foundUploaded {
		t.Fatalf("expected managed and uploaded keys, got: %+v", rep.SSHKeys)
	}
}

func TestListBackupsAndDiscoverClassifyCleanStockVsSnapshot(t *testing.T) {
	wd := t.TempDir()
	profile, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("default be5100 profile missing")
	}
	kp := profile.Keys[0]

	encode := func(xmlStr string) []byte {
		blob, err := ztecfg.Encode([]byte(xmlStr), kp, 65536)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		return blob
	}

	cleanXML := `<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl><Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="ID" val="uu"/></Row></Tbl></DB>`
	dirtyXML := `<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl><Tbl name="PluginInfo" RowCount="2"><Row No="0"><DM name="ID" val="uu"/></Row><Row No="1"><DM name="ID" val="zteplus"/></Row></Tbl></DB>`

	cleanDir := filepath.Join(wd, "backups", "20261218-010000-stock")
	dirtyDir := filepath.Join(wd, "backups", "20261218-020000-snapshot")
	legacyDirtyDir := filepath.Join(wd, "backups", "20261218-015000-stock")
	for _, d := range []string{cleanDir, dirtyDir, legacyDirtyDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	writeEntry := func(dir string, blob []byte, cleanPtr *bool, flags []string, ts time.Time) {
		cfgPath := filepath.Join(dir, "config.bin")
		if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		sum, sz, err := workflow.FileDigest(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := workflow.WriteManifest(dir, workflow.Manifest{
			CreatedAt:   ts,
			Host:        "192.168.5.1",
			ProfileID:   "be5100",
			CleanStock:  cleanPtr,
			ConfigFlags: flags,
			Files:       []workflow.ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	tTrue, tFalse := true, false
	writeEntry(cleanDir, encode(cleanXML), &tTrue, nil, time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC))
	writeEntry(dirtyDir, encode(dirtyXML), &tFalse, []string{"zteplus"}, time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC))
	// Legacy manifest without CleanStock field: ListBackups must inspect XML on demand.
	writeEntry(legacyDirtyDir, encode(dirtyXML), nil, nil, time.Date(2026, 12, 18, 1, 50, 0, 0, time.UTC))

	items, err := ListBackups(wd)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("len(items) = %d, want 3", len(items))
	}
	byID := map[string]BackupEntry{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if got := byID["20261218-010000-stock"]; got.CleanStock == nil || !*got.CleanStock {
		t.Fatalf("clean stock backup misclassified: %+v", got)
	}
	if got := byID["20261218-020000-snapshot"]; got.CleanStock == nil || *got.CleanStock || len(got.ConfigFlags) == 0 {
		t.Fatalf("snapshot backup misclassified: %+v", got)
	}
	if got := byID["20261218-015000-stock"]; got.CleanStock == nil || *got.CleanStock || len(got.ConfigFlags) == 0 {
		t.Fatalf("legacy dirty backup was not lazily classified as non-clean: %+v", got)
	}

	// discoverLocalResources must exclude manifest-marked snapshots from restore chips.
	rep := discoverLocalResources(wd, "", filepath.Join(wd, "profile"), "", "darwin")
	for _, cb := range rep.ConfigBins {
		if strings.Contains(cb.Path, "20261218-020000-snapshot") {
			t.Fatalf("non-clean snapshot should not appear in restore ConfigBins chips: %+v", rep.ConfigBins)
		}
	}
}
