package localui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
		"已内置 Dropbear 2026.94，无需手动配置",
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

func syntheticConfigBlob(t *testing.T, kp ztecfg.KeyPair, devInfoDMs string) []byte {
	t.Helper()
	devInfo := ""
	if devInfoDMs != "" {
		devInfo = `<Tbl name="DevInfo" RowCount="1"><Row No="0">` + devInfoDMs + `</Row></Tbl>`
	}
	xmlStr := `<DB>` + devInfo + `<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl><Tbl name="PluginInfo" RowCount="0"/></DB>`
	blob, err := ztecfg.Encode([]byte(xmlStr), kp, 65536)
	if err != nil {
		t.Fatalf("Encode synthetic config: %v", err)
	}
	return blob
}

func TestListBackupsSharedKeyAndStaleManifests(t *testing.T) {
	wd := t.TempDir()
	beProf, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("be5100 profile missing")
	}
	sr73Prof, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	sr74Prof, ok := ztecfg.ProfileByID("sr7410")
	if !ok {
		t.Fatal("sr7410 profile missing")
	}
	sr10Prof, ok := ztecfg.ProfileByID("sr1010")
	if !ok {
		t.Fatal("sr1010 profile missing")
	}
	sr61Prof, ok := ztecfg.ProfileByID("sr6110")
	if !ok {
		t.Fatal("sr6110 profile missing")
	}
	sr6001tProf, ok := ztecfg.ProfileByID("sr6001t")
	if !ok {
		t.Fatal("sr6001t profile missing")
	}
	e2631tProf, ok := ztecfg.ProfileByID("e2631t")
	if !ok {
		t.Fatal("e2631t profile missing")
	}

	base := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	cases := []struct {
		dir         string
		manifestID  string
		manifestMod string
		blob        []byte
		wantID      string
		wantModel   string
	}{
		{
			dir:        "20261220-010001-sr7310-xml",
			manifestID: "sr7310",
			blob:       syntheticConfigBlob(t, sr73Prof.Keys[0], `<DM name="HostName" val="ZXSLC SR7310-000000"/>`),
			wantID:     "sr7310",
			wantModel:  sr73Prof.DisplayName,
		},
		{
			dir:        "20261220-010002-sr7310-no-devinfo",
			manifestID: "sr7310",
			blob:       syntheticConfigBlob(t, sr73Prof.Keys[0], ""),
			wantID:     "sr7310",
			wantModel:  sr73Prof.DisplayName,
		},
		{
			dir:         "20261220-010003-sr7310-stale-be5100",
			manifestID:  "be5100",
			manifestMod: beProf.DisplayName,
			blob:        syntheticConfigBlob(t, sr73Prof.Keys[0], `<DM name="ModelName" val="ZXSLC SR7310"/>`),
			wantID:      "sr7310",
			wantModel:   sr73Prof.DisplayName,
		},
		{
			dir:        "20261220-010004-sr7310-auto-productclass",
			manifestID: "auto",
			blob:       syntheticConfigBlob(t, sr73Prof.Keys[0], `<DM name="ProductClass" val="BE6800 Pro+"/>`),
			wantID:     "sr7310",
			wantModel:  sr73Prof.DisplayName,
		},
		{
			dir:         "20261220-010005-sr7410-stale-be5100",
			manifestID:  "be5100",
			manifestMod: beProf.DisplayName,
			blob:        syntheticConfigBlob(t, sr74Prof.Keys[0], ""),
			wantID:      "sr7410",
			wantModel:   sr74Prof.DisplayName,
		},
		{
			dir:        "20261220-010006-be5100-no-devinfo",
			manifestID: "be5100",
			blob:       syntheticConfigBlob(t, beProf.Keys[0], ""),
			wantID:     "be5100",
			wantModel:  beProf.DisplayName,
		},
		{
			dir:         "20261220-010007-sr7420-stale-sr7410",
			manifestID:  "sr7410",
			manifestMod: sr74Prof.DisplayName,
			blob:        syntheticConfigBlob(t, sr74Prof.Keys[0], `<DM name="HostName" val="ZXSLC SR7420-test"/>`),
			wantID:      "sr7420",
			wantModel:   "中兴问天 BE7200 Max（ZXSLC SR7420）",
		},
		{
			dir:         "20261220-010008-sr1010-stale-be5100",
			manifestID:  "be5100",
			manifestMod: beProf.DisplayName,
			blob:        syntheticConfigBlob(t, sr10Prof.Keys[0], ""),
			wantID:      "sr1010",
			wantModel:   sr10Prof.DisplayName,
		},
		{
			dir:        "20261220-010009-sr1010-xml",
			manifestID: "auto",
			blob:       syntheticConfigBlob(t, sr10Prof.Keys[0], `<DM name="HostName" val="ZXSLC SR1010-test"/>`),
			wantID:     "sr1010",
			wantModel:  sr10Prof.DisplayName,
		},
		{
			dir:         "20261220-010010-sr6110-stale-be5100",
			manifestID:  "be5100",
			manifestMod: beProf.DisplayName,
			blob:        syntheticConfigBlob(t, sr61Prof.Keys[0], ""),
			wantID:      "sr6110",
			wantModel:   sr61Prof.DisplayName,
		},
		{
			dir:        "20261220-010011-sr6110-xml",
			manifestID: "auto",
			blob:       syntheticConfigBlob(t, sr61Prof.Keys[0], `<DM name="ModelName" val="ZXSLC SR6110"/>`),
			wantID:     "sr6110",
			wantModel:  sr61Prof.DisplayName,
		},
		{
			dir:         "20261220-010012-sr6001t-stale-be5100",
			manifestID:  "be5100",
			manifestMod: beProf.DisplayName,
			blob:        syntheticConfigBlob(t, sr6001tProf.Keys[0], ""),
			wantID:      "sr6001t",
			wantModel:   sr6001tProf.DisplayName,
		},
		{
			dir:        "20261220-010013-sr6001t-xml",
			manifestID: "auto",
			blob:       syntheticConfigBlob(t, sr6001tProf.Keys[0], `<DM name="ModelName" val="ZXSLC SR6001_T"/>`),
			wantID:     "sr6001t",
			wantModel:  sr6001tProf.DisplayName,
		},
		{
			dir:         "20261220-010014-e2631t-stale-be5100",
			manifestID:  "be5100",
			manifestMod: beProf.DisplayName,
			blob:        syntheticConfigBlob(t, e2631tProf.Keys[0], ""),
			wantID:      "e2631t",
			wantModel:   e2631tProf.DisplayName,
		},
		{
			dir:        "20261220-010015-e2631t-xml",
			manifestID: "auto",
			blob:       syntheticConfigBlob(t, e2631tProf.Keys[0], `<DM name="ModelName" val="ZXHN E2631_T"/>`),
			wantID:     "e2631t",
			wantModel:  e2631tProf.DisplayName,
		},
	}

	for i, tc := range cases {
		seedBackupDir(t, wd, tc.dir, tc.blob, workflow.Manifest{
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
			Host:      "192.168.5.1",
			ProfileID: tc.manifestID,
			Model:     tc.manifestMod,
		}, true)
	}

	items, err := ListBackups(wd)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	byID := map[string]BackupEntry{}
	for _, it := range items {
		byID[it.ID] = it
	}
	for _, tc := range cases {
		got, ok := byID[tc.dir]
		if !ok {
			t.Fatalf("missing backup entry %q", tc.dir)
		}
		if got.ProfileID != tc.wantID || got.Model != tc.wantModel {
			t.Errorf("%s: got profile_id=%q model=%q, want profile_id=%q model=%q",
				tc.dir, got.ProfileID, got.Model, tc.wantID, tc.wantModel)
		}
	}
}

func TestFindExistingVerifiedBackupForProfileIsolatesSharedKeySiblings(t *testing.T) {
	sr73Prof, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	sr74Prof, ok := ztecfg.ProfileByID("sr7410")
	if !ok {
		t.Fatal("sr7410 profile missing")
	}
	sr10Prof, ok := ztecfg.ProfileByID("sr1010")
	if !ok {
		t.Fatal("sr1010 profile missing")
	}
	sr61Prof, ok := ztecfg.ProfileByID("sr6110")
	if !ok {
		t.Fatal("sr6110 profile missing")
	}
	sr6001tProf, ok := ztecfg.ProfileByID("sr6001t")
	if !ok {
		t.Fatal("sr6001t profile missing")
	}
	e2631tProf, ok := ztecfg.ProfileByID("e2631t")
	if !ok {
		t.Fatal("e2631t profile missing")
	}
	sharedKP := sr73Prof.Keys[0]
	const host = "192.168.5.1"

	t.Run("both siblings at same host stay isolated", func(t *testing.T) {
		wd := t.TempDir()
		beDir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sharedKP, ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		sr73Dir := seedBackupDir(t, wd, "20261220-020000-stock", syntheticConfigBlob(t, sharedKP, ""), workflow.Manifest{
			Host:      host,
			ProfileID: "sr7310",
		}, true)

		gotSR73, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr7310")
		if !ok || gotSR73 != sr73Dir {
			t.Fatalf("sr7310 lookup = (%q, %v), want (%q, true)", gotSR73, ok, sr73Dir)
		}
		gotBE, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100")
		if !ok || gotBE != beDir {
			t.Fatalf("be5100 lookup = (%q, %v), want (%q, true)", gotBE, ok, beDir)
		}
		if _, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr7410"); ok {
			t.Fatal("sr7410 lookup unexpectedly matched shared-key backup")
		}
	})

	t.Run("only be5100 backup does not satisfy sr7310", func(t *testing.T) {
		wd := t.TempDir()
		seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sharedKP, ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr7310"); ok {
			t.Fatalf("sr7310 lookup unexpectedly returned be5100 backup %q", got)
		}
	})

	t.Run("only sr7310 backup does not satisfy be5100", func(t *testing.T) {
		wd := t.TempDir()
		sr73Dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sharedKP, ""), workflow.Manifest{
			Host:      host,
			ProfileID: "sr7310",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly returned sr7310 backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr7310")
		if !ok || got != sr73Dir {
			t.Fatalf("sr7310 lookup = (%q, %v), want (%q, true)", got, ok, sr73Dir)
		}
	})

	t.Run("stale be5100 manifest with sr7310 xml hint isolates to sr7310", func(t *testing.T) {
		wd := t.TempDir()
		dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sharedKP, `<DM name="HostName" val="ZXSLC SR7310-000000"/>`), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly matched sr7310 XML backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr7310")
		if !ok || got != dir {
			t.Fatalf("sr7310 lookup = (%q, %v), want (%q, true)", got, ok, dir)
		}
	})

	t.Run("stale be5100 manifest with sr7410 key isolates to sr7410", func(t *testing.T) {
		wd := t.TempDir()
		dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sr74Prof.Keys[0], ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly matched sr7410-key backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr7410")
		if !ok || got != dir {
			t.Fatalf("sr7410 lookup = (%q, %v), want (%q, true)", got, ok, dir)
		}
	})

	t.Run("stale be5100 manifest with sr1010 key isolates to sr1010", func(t *testing.T) {
		wd := t.TempDir()
		dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sr10Prof.Keys[0], ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly matched sr1010-key backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr1010")
		if !ok || got != dir {
			t.Fatalf("sr1010 lookup = (%q, %v), want (%q, true)", got, ok, dir)
		}
	})

	t.Run("stale be5100 manifest with sr6110 key isolates to sr6110", func(t *testing.T) {
		wd := t.TempDir()
		dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sr61Prof.Keys[0], ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly matched sr6110-key backup %q", got)
		}
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "e2631"); ok {
			t.Fatalf("e2631 lookup unexpectedly matched sr6110-key backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr6110")
		if !ok || got != dir {
			t.Fatalf("sr6110 lookup = (%q, %v), want (%q, true)", got, ok, dir)
		}
	})

	t.Run("stale be5100 manifest with sr6001t key isolates to sr6001t", func(t *testing.T) {
		wd := t.TempDir()
		dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sr6001tProf.Keys[0], ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly matched sr6001t-key backup %q", got)
		}
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr6110"); ok {
			t.Fatalf("sr6110 lookup unexpectedly matched sr6001t-key backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr6001t")
		if !ok || got != dir {
			t.Fatalf("sr6001t lookup = (%q, %v), want (%q, true)", got, ok, dir)
		}
	})

	t.Run("stale be5100 manifest with e2631t key isolates to e2631t", func(t *testing.T) {
		wd := t.TempDir()
		dir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, e2631tProf.Keys[0], ""), workflow.Manifest{
			Host:      host,
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "be5100"); ok {
			t.Fatalf("be5100 lookup unexpectedly matched e2631t-key backup %q", got)
		}
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "e2631"); ok {
			t.Fatalf("e2631 lookup unexpectedly matched e2631t-key backup %q", got)
		}
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "sr6001t"); ok {
			t.Fatalf("sr6001t lookup unexpectedly matched e2631t-key backup %q", got)
		}
		got, _, ok := findExistingVerifiedBackupForProfile(wd, host, "e2631t")
		if !ok || got != dir {
			t.Fatalf("e2631t lookup = (%q, %v), want (%q, true)", got, ok, dir)
		}
	})
}

func TestConnectRejectsPinnedProPlusOnMaxWithoutAutoBackup(t *testing.T) {
	srv := newTestServer(t)
	srv.baseWorkDir = t.TempDir()
	srv.enableProfileStore(t.TempDir())
	web := &sr7410ConnectFakeWeb{wantPassword: "test-pw", model: "ZXSLC SR7420", firmware: "V1.0.0.2B4.8000"}
	srv.deps = offlineDeps()
	srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }
	headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
	req := strings.NewReader(`{"profile_id":"sr7410","web_password":"test-pw","auto_backup":false}`)
	rec := do(t, srv.routes(), http.MethodPost, "/api/connect", req, headers)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "sr7420") {
		t.Fatalf("expected Max profile conflict, got %d: %s", rec.Code, rec.Body.String())
	}
	if srv.config().ProfilePinned || srv.config().WebPassword != "" {
		t.Fatal("a conflicting connection must not persist a profile or password")
	}
}

func TestUIContainsSR7310FallbackProfileOptions(t *testing.T) {
	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	const wantOpt7310 = `<option value="sr7310">中兴问天 BE6800 Pro+（ZXSLC SR7310）</option>`
	if got := strings.Count(html, wantOpt7310); got != 1 {
		t.Fatalf("expected 1 sr7310 fallback option in index.html, got %d", got)
	}
	const wantOpt7110 = `<option value="sr7110">中兴巡天 BE5100 Pro+（ZXSLC SR7110）</option>`
	if got := strings.Count(html, wantOpt7110); got != 1 {
		t.Fatalf("expected 1 sr7110 fallback option in index.html, got %d", got)
	}
	const wantOpt7115 = `<option value="sr7115">中兴晴天 BE5100 Pro+（ZXSLC SR7115）</option>`
	if got := strings.Count(html, wantOpt7115); got != 1 {
		t.Fatalf("expected 1 sr7115 fallback option in index.html, got %d", got)
	}
	const wantOptE2631 = `<option value="e2631">中兴巡天 AX3000（ZXHN E2631 · Beta 轻量增强）</option>`
	if got := strings.Count(html, wantOptE2631); got != 1 {
		t.Fatalf("expected 1 e2631 fallback option in index.html, got %d", got)
	}
	const wantOpt7011 = `<option value="sr7011">中兴巡天 BE3600 Pro（ZXSLC SR7011）</option>`
	if got := strings.Count(html, wantOpt7011); got != 1 {
		t.Fatalf("expected 1 sr7011 fallback option in index.html, got %d", got)
	}
	const wantOpt7420 = `<option value="sr7420">中兴问天 BE7200 Max（ZXSLC SR7420）</option>`
	if got := strings.Count(html, wantOpt7420); got != 1 {
		t.Fatalf("expected 1 sr7420 fallback option in index.html, got %d", got)
	}
	const wantOpt1010 = `<option value="sr1010">中兴星云 MAX（ZXSLC SR1010）</option>`
	if got := strings.Count(html, wantOpt1010); got != 1 {
		t.Fatalf("expected 1 sr1010 fallback option in index.html, got %d", got)
	}
	const wantOpt6110 = `<option value="sr6110">中兴巡天 AX3000 Pro+（ZXSLC SR6110 · Beta 轻量增强）</option>`
	if got := strings.Count(html, wantOpt6110); got != 1 {
		t.Fatalf("expected 1 sr6110 fallback option in index.html, got %d", got)
	}
	const wantOpt6211 = `<option value="sr6211">中兴 AX5400 Pro+（ZXSLC SR6211 · Beta 轻量增强）</option>`
	if got := strings.Count(html, wantOpt6211); got != 1 {
		t.Fatalf("expected 1 sr6211 fallback option in index.html, got %d", got)
	}
	const wantOpt6001T = `<option value="sr6001t">中兴巡天青春版 AX1500（ZXSLC SR6001_T · 仅基础工具箱）</option>`
	if got := strings.Count(html, wantOpt6001T); got != 1 {
		t.Fatalf("expected 1 sr6001t fallback option in index.html, got %d", got)
	}
	const wantOptE2631T = `<option value="e2631t">中兴巡天 AX3000T（ZXHN E2631_T · 仅基础工具箱）</option>`
	if got := strings.Count(html, wantOptE2631T); got != 1 {
		t.Fatalf("expected 1 e2631t fallback option in index.html, got %d", got)
	}
	const wantOptE2633 = `<option value="e2633">中兴巡天 AX3000（ZXHN E2633 · Beta 轻量增强）</option>`
	if got := strings.Count(html, wantOptE2633); got != 1 {
		t.Fatalf("expected 1 e2633 fallback option in index.html, got %d", got)
	}
	const wantOptSR6105 = `<option value="sr6105">中兴晴天墙面路由 AX3000（ZXSLC SR6105 · Beta 轻量增强）</option>`
	if got := strings.Count(html, wantOptSR6105); got != 1 {
		t.Fatalf("expected 1 sr6105 fallback option in index.html, got %d", got)
	}
	const wantAuto = `<option value="auto">自动识别（推荐 · 支持 BE3600 Pro / BE5100 / BE5100 Pro+ / 晴天 BE5100 Pro+ / BE6800 Pro+ / BE7200 Pro+ / BE7200 Max / 星云 MAX / AX3000 / AX3000 (E2633) / 晴天 AX3000 / AX3000 Pro+ / AX5400 Pro+ / 巡天青春版 AX1500 / 巡天 AX3000T）</option>`
	if got := strings.Count(html, wantAuto); got != 1 {
		t.Fatalf("expected 1 updated auto option in index.html, got %d", got)
	}
	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jsBytes), "BE5100 Pro+") {
		t.Fatal("app.js auto option fallback missing BE5100 Pro+")
	}
	if !strings.Contains(string(jsBytes), "BE7200 Max") {
		t.Fatal("app.js auto option fallback missing BE7200 Max")
	}
	if !strings.Contains(string(jsBytes), "星云 MAX") {
		t.Fatal("app.js auto option fallback missing 星云 MAX")
	}
	if !strings.Contains(string(jsBytes), "AX3000 Pro+") {
		t.Fatal("app.js auto option fallback missing AX3000 Pro+")
	}
	if !strings.Contains(string(jsBytes), "巡天青春版 AX1500") {
		t.Fatal("app.js auto option fallback missing 巡天青春版 AX1500")
	}
	if !strings.Contains(string(jsBytes), "巡天 AX3000T") {
		t.Fatal("app.js auto option fallback missing 巡天 AX3000T")
	}
	if !strings.Contains(string(jsBytes), "晴天 AX3000") {
		t.Fatal("app.js auto option fallback missing 晴天 AX3000")
	}
	if !strings.Contains(string(jsBytes), `rawSel === "sr6001t" || rawSel === "e2631t"`) {
		t.Fatal("app.js resolveEffectiveCapabilities missing explicit sr6001t/e2631t branch")
	}
}

func TestLocalUILooseBinDeviceJSONFailClosedAndDeleteIsolation(t *testing.T) {
	sr73Prof, _ := ztecfg.ProfileByID("sr7310")
	sr74Prof, _ := ztecfg.ProfileByID("sr7410")
	sharedKP := sr73Prof.Keys[0]

	t.Run("ListBackups decodes loose .bin and reads device.json when manifest absent", func(t *testing.T) {
		wd := t.TempDir()
		backupsRoot := filepath.Join(wd, "backups")
		if err := os.MkdirAll(backupsRoot, 0o700); err != nil {
			t.Fatal(err)
		}

		// 1. Loose SR7310 .bin with reversed DevInfo attribute order.
		looseSR73 := syntheticConfigBlob(t, sharedKP, `<DM val="ZXSLC SR7310" name="ModelName"/>`)
		if err := os.WriteFile(filepath.Join(backupsRoot, "loose-sr7310.bin"), looseSR73, 0o600); err != nil {
			t.Fatal(err)
		}
		// 2. Loose SR7410 .bin (key only).
		looseSR74 := syntheticConfigBlob(t, sr74Prof.Keys[0], "")
		if err := os.WriteFile(filepath.Join(backupsRoot, "loose-sr7410.bin"), looseSR74, 0o600); err != nil {
			t.Fatal(err)
		}
		// 3. Directory without manifest.json and without DevInfo, classified via device.json boardtype.
		devDir := seedBackupDir(t, wd, "20261220-030000-manual", syntheticConfigBlob(t, sharedKP, ""), workflow.Manifest{}, false)
		if err := os.WriteFile(filepath.Join(devDir, "device.json"), []byte(`{"boardtype":"SR7310","firmware":"V1.0.0.4B8.8000"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		items, err := ListBackups(wd)
		if err != nil {
			t.Fatalf("ListBackups: %v", err)
		}
		byID := map[string]BackupEntry{}
		for _, it := range items {
			byID[it.ID] = it
		}
		if got := byID["loose-sr7310.bin"]; got.ProfileID != "sr7310" || got.CleanStock == nil || !*got.CleanStock {
			t.Fatalf("loose-sr7310.bin = %+v, want profile sr7310 clean=true", got)
		}
		if got := byID["loose-sr7410.bin"]; got.ProfileID != "sr7410" || got.CleanStock == nil || !*got.CleanStock {
			t.Fatalf("loose-sr7410.bin = %+v, want profile sr7410 clean=true", got)
		}
		if got := byID["20261220-030000-manual"]; got.ProfileID != "sr7310" || got.Firmware != "V1.0.0.4B8.8000" {
			t.Fatalf("device.json fallback dir = %+v, want profile sr7310 + firmware", got)
		}
	})

	t.Run("findExistingVerifiedBackupForProfile fail-closed on empty ProfileID but keeps explicit non-Type4 fixtures", func(t *testing.T) {
		wd := t.TempDir()
		// Non-Type4 backup with empty ProfileID must NOT match a filtered profile.
		seedBackupDir(t, wd, "20261220-010000-empty", []byte("RAW-NO-PROFILE"), workflow.Manifest{
			Host:      "192.168.5.1",
			ProfileID: "",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.5.1", "sr7310"); ok {
			t.Fatalf("empty ProfileID backup matched sr7310: %q", got)
		}
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.5.1", "be5100"); ok {
			t.Fatalf("empty ProfileID backup matched be5100: %q", got)
		}
		// Unknown cross-family container key (SR7420) with stale be5100 manifest must also fail closed.
		unknownKP := ztecfg.KeyPair{Key: "SR7420Key80748010", IV: "SR7420Iv80748010"}
		seedBackupDir(t, wd, "20261220-015000-sr7420", syntheticConfigBlob(t, unknownKP, ""), workflow.Manifest{
			Host:      "192.168.5.1",
			ProfileID: "be5100",
		}, true)
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.5.1", "be5100"); ok {
			t.Fatalf("unknown-key SR7420 backup matched be5100: %q", got)
		}

		// Non-Type4 fixture with explicit manifest.ProfileID remains compatible.
		explicitDir := seedBackupDir(t, wd, "20261220-020000-explicit", []byte("FAKE-FIXTURE-BYTES"), workflow.Manifest{
			Host:      "192.168.5.1",
			ProfileID: "be5100",
		}, true)
		got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.5.1", "be5100")
		if !ok || got != explicitDir {
			t.Fatalf("explicit non-Type4 fixture = (%q, %v), want (%q, true)", got, ok, explicitDir)
		}
		if gotSR73, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.5.1", "sr7310"); ok {
			t.Fatalf("explicit be5100 fixture matched sr7310: %q", gotSR73)
		}
	})

	t.Run("handleBackupDelete and profileSnapshot never leak cross-profile LastBackupDir", func(t *testing.T) {
		wd := t.TempDir()
		profDir := t.TempDir()
		beDir := seedBackupDir(t, wd, "20261220-010000-stock", syntheticConfigBlob(t, sharedKP, `<DM name="ModelName" val="ZXSLC SR7100"/>`), workflow.Manifest{
			CreatedAt: time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC),
			Host:      "192.168.5.1",
			ProfileID: "be5100",
		}, true)
		sr73Dir := seedBackupDir(t, wd, "20261220-020000-stock", syntheticConfigBlob(t, sharedKP, `<DM name="ModelName" val="ZXSLC SR7310"/>`), workflow.Manifest{
			CreatedAt: time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC),
			Host:      "192.168.5.1",
			ProfileID: "sr7310",
		}, true)

		srv := newTestServer(t)
		srv.baseWorkDir = wd
		srv.enableProfileStore(profDir)
		srv.mu.Lock()
		srv.cfg.Host = "192.168.5.1"
		srv.cfg.ProfileID = "sr7310"
		srv.cfg.ProfilePinned = true
		srv.profile.LastBackupDir = sr73Dir
		srv.profile.LastBackupAt = "2026-12-20T02:00:00Z"
		srv.mu.Unlock()

		// Deleting SR7310 backup must clear LastBackupDir instead of falling back to BE5100's backup.
		h := srv.routes()
		hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}
		rec := do(t, h, http.MethodDelete, "/api/backups?path=20261220-020000-stock", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE sr7310 backup = %d: %s", rec.Code, rec.Body.String())
		}
		snap := srv.profileSnapshot()
		if snap.LastBackupDir != "" || snap.LastBackupAt != "" {
			t.Fatalf("after deleting sr7310 backup, profileSnapshot leaked LastBackupDir=%q LastBackupAt=%q (beDir=%q)",
				snap.LastBackupDir, snap.LastBackupAt, beDir)
		}

		// Even if savedProfile still cached BE5100's LastBackupDir, profileSnapshot for active sr7310 clears it.
		srv.mu.Lock()
		srv.profile.LastBackupDir = beDir
		srv.profile.LastBackupAt = "2026-12-20T01:00:00Z"
		srv.mu.Unlock()
		snap2 := srv.profileSnapshot()
		if snap2.LastBackupDir != "" || snap2.LastBackupAt != "" {
			t.Fatalf("profileSnapshot leaked cross-profile cached LastBackupDir=%q LastBackupAt=%q",
				snap2.LastBackupDir, snap2.LastBackupAt)
		}
	})

	t.Run("handleInspect fails closed on unclassified empty-ProfileID backup", func(t *testing.T) {
		wd := t.TempDir()
		// Seed a backup with an unknown cross-family key (SR7420) and empty manifest ProfileID
		// whose XML has Telnet open & zteplus installed. handleInspect must NOT use it for sr7310.
		unknownKP := ztecfg.KeyPair{Key: "SR7420Key80748010", IV: "SR7420Iv80748010"}
		dirtyXML := `<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="1"/><DM name="Lan_Enable" val="1"/><DM name="Wan_Enable" val="0"/></Row></Tbl><Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="ID" val="zteplus"/></Row></Tbl></DB>`
		unknownBlob, err := ztecfg.Encode([]byte(dirtyXML), unknownKP, 65536)
		if err != nil {
			t.Fatal(err)
		}
		seedBackupDir(t, wd, "20261220-040000-unknown", unknownBlob, workflow.Manifest{
			CreatedAt: time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC),
			Host:      "192.168.5.1",
			ProfileID: "",
		}, true)

		srv := newTestServer(t)
		srv.baseWorkDir = wd
		srv.deps = workflow.Deps{
			NewWeb: func(workflow.Request) workflow.WebAPI {
				return &sr7410ConnectFakeWeb{
					wantPassword: "pw",
					model:        "ZXSLC SR7310",
					firmware:     "V1.0.0.4B8.8000",
				}
			},
			OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
				return nil, errors.New("ssh closed")
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		srv.mu.Lock()
		srv.cfg.Host = "192.168.5.1"
		srv.cfg.WebPassword = "pw"
		srv.mu.Unlock()

		h := srv.routes()
		hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}
		rec := do(t, h, http.MethodPost, "/api/inspect", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/inspect = %d: %s", rec.Code, rec.Body.String())
		}
		var env struct {
			OK   bool                   `json:"ok"`
			Data workflow.InspectResult `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal inspect response: %v", err)
		}
		if env.Data.ProfileID != "sr7310" {
			t.Fatalf("inspect profile_id = %q, want sr7310", env.Data.ProfileID)
		}
		if env.Data.ZTEPlus.Installed || env.Data.Telnet.Known {
			t.Fatalf("handleInspect leaked facts from empty-ProfileID backup: zteplus=%+v telnet=%+v",
				env.Data.ZTEPlus, env.Data.Telnet)
		}
	})
}

func TestTier1ConfigOnlyUIAndAPIContract(t *testing.T) {
	// 1. workflow.ProfileOptions() exposes capabilities and support_tier as the single source of truth.
	profiles := workflow.ProfileOptions()
	foundE2631 := false
	foundBE5100 := false
	foundSR6001T := false
	foundE2631T := false
	for _, p := range profiles {
		if p.ID == "e2631" {
			foundE2631 = true
			if p.SupportTier != "lite_beta" || p.BoardType != "E1630" || p.Capabilities.InstallProduct != "zteplus-lite" || !p.Capabilities.CanManageSSHKeys || p.Capabilities.CanStockTuning || p.Capabilities.CanResetPanelPassword {
				t.Fatalf("e2631 profile option = %+v", p)
			}
		}
		if p.ID == "be5100" {
			foundBE5100 = true
			if p.SupportTier != "full" || p.Capabilities.InstallProduct != "zteplus" || !p.Capabilities.CanManageSSHKeys || !p.Capabilities.CanStockTuning || !p.Capabilities.CanResetPanelPassword {
				t.Fatalf("be5100 profile option = %+v", p)
			}
		}
		if p.ID == "sr6001t" {
			foundSR6001T = true
			if p.SupportTier != "tier1_config" || p.BoardType != "SR6001T" || p.AutostartMode != "none" ||
				p.Capabilities.Tier != "tier1_config" || p.Capabilities.CanSSH || p.Capabilities.CanManageSSHKeys ||
				p.Capabilities.CanInstall || p.Capabilities.InstallProduct != "" ||
				p.Capabilities.CanLockUpgrade || p.Capabilities.CanRestoreStandard ||
				p.Capabilities.CanStockTuning || p.Capabilities.CanResetPanelPassword {
				t.Fatalf("sr6001t profile option = %+v", p)
			}
		}
		if p.ID == "e2631t" {
			foundE2631T = true
			if p.SupportTier != "tier1_config" || p.BoardType != "E2631T" || p.AutostartMode != "none" ||
				p.Capabilities.Tier != "tier1_config" || p.Capabilities.CanSSH || p.Capabilities.CanManageSSHKeys ||
				p.Capabilities.CanInstall || p.Capabilities.InstallProduct != "" ||
				p.Capabilities.CanLockUpgrade || p.Capabilities.CanRestoreStandard ||
				p.Capabilities.CanStockTuning || p.Capabilities.CanResetPanelPassword {
				t.Fatalf("e2631t profile option = %+v", p)
			}
		}
	}
	if !foundE2631 || !foundBE5100 || !foundSR6001T || !foundE2631T {
		t.Fatalf("missing expected profiles: foundE2631=%v foundBE5100=%v foundSR6001T=%v foundE2631T=%v", foundE2631, foundBE5100, foundSR6001T, foundE2631T)
	}

	// 2. app.js wires capability-driven gating, isLiteBeta, isTier1ConfigOnly, and applyTier1ControlState in setBusy(false).
	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	setBusyStart := strings.Index(js, "function setBusy(busy)")
	if setBusyStart < 0 {
		t.Fatal("setBusy not found in app.js")
	}
	setBusyEnd := strings.Index(js[setBusyStart:], "function appendLog")
	if setBusyEnd < 0 {
		t.Fatal("appendLog marker not found after setBusy")
	}
	setBusyBody := js[setBusyStart : setBusyStart+setBusyEnd]
	if !strings.Contains(setBusyBody, "applyTier1ControlState()") {
		t.Fatalf("setBusy must call applyTier1ControlState() when busy=false; got:\n%s", setBusyBody)
	}
	for _, needle := range []string{
		"function resolveEffectiveCapabilities(data)",
		"function isLiteBeta(data)",
		"function isTier1ConfigOnly(data)",
		"function applyTier1ControlState(data)",
		"CAPABILITY_CONTROLS",
		"ACTION_CAPABILITY",
		"Beta · 轻量增强",
		"安装轻量增强版（Beta）",
		"安装 ZTEPlus-Lite（Beta）",
		"仅开启 SSH（Beta）",
		"Beta 轻量增强",
		"#btn-quick-full",
		"#btn-quick-ssh",
		"#btn-install",
		`[data-action="ssh"]`,
		"#btn-lock-upgrade",
		"#btn-stock-tuning-rollback",
		`[data-action="restore-standard"]`,
		"请选择纯净原厂 config.bin 备份（该机型必填）",
		"effCaps.tier === \"tier1_config\"",
	} {
		if !strings.Contains(js, needle) {
			t.Fatalf("app.js missing Tier-1/Lite-Beta guard/control token %q", needle)
		}
	}

	// 3. index.html assigns id="btn-ssh" to the SSH action button.
	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), `id="btn-ssh" type="button" data-action="ssh"`) {
		t.Fatal("index.html missing id=\"btn-ssh\" on [data-action=\"ssh\"]")
	}

	// 4. ErrPluginPlatformUnsupported maps to HTTP 400 (not 500).
	if got := workflowErrorStatus(workflow.ErrPluginPlatformUnsupported); got != http.StatusBadRequest {
		t.Fatalf("workflowErrorStatus(ErrPluginPlatformUnsupported) = %d, want 400", got)
	}
	srv := newTestServer(t)
	srv.baseWorkDir = t.TempDir()
	srv.mu.Lock()
	srv.cfg.Host = "192.168.5.1"
	srv.cfg.ProfileID = "e2631"
	srv.cfg.ProfilePinned = true
	srv.mu.Unlock()
	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}
	// Stock tuning remains strictly blocked (HTTP 400) on Lite-Beta e2631/sr6110/sr6211 and tier1_config sr6001t/e2631t.
	for _, blockedID := range []string{"e2631", "sr6110", "sr6211", "sr6001t", "e2631t"} {
		srv.mu.Lock()
		srv.cfg.ProfileID = blockedID
		srv.mu.Unlock()
		recAuth := do(t, h, http.MethodPost, "/api/stock-tuning/authorize", strings.NewReader(`{}`), hdrs)
		if recAuth.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/stock-tuning/authorize on %s = %d (%s), want 400", blockedID, recAuth.Code, recAuth.Body.String())
		}
		recRB := do(t, h, http.MethodPost, "/api/stock-tuning/rollback", strings.NewReader(`{"dry_run":true}`), hdrs)
		if recRB.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/stock-tuning/rollback on %s = %d (%s), want 400", blockedID, recRB.Code, recRB.Body.String())
		}
	}
	// sr6001t and e2631t (tier1_config) also block SSH/install/lock-upgrade/restore-standard with HTTP 400.
	for _, tier1ID := range []string{"sr6001t", "e2631t"} {
		srv.mu.Lock()
		srv.cfg.ProfileID = tier1ID
		srv.mu.Unlock()
		for _, ep := range []struct {
			path string
			body string
		}{
			{"/api/ssh", `{}`},
			{"/api/install", `{}`},
			{"/api/lock-upgrade", `{}`},
			{"/api/restore", `{"tier":"standard"}`},
		} {
			rec := do(t, h, http.MethodPost, ep.path, strings.NewReader(ep.body), hdrs)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST %s on %s = %d (%s), want 400", ep.path, tier1ID, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestSR7310SharedBaseSR7110ConnectAutoBackupAndListIsolation(t *testing.T) {
	sr73Prof, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	sharedKP := sr73Prof.Keys[0]
	sharedBlob := syntheticConfigBlob(t, sharedKP, `<DM name="ModelName" val="ZXSLC SR7110"/>`)

	wd := t.TempDir()
	srv := newTestServer(t)
	srv.baseWorkDir = wd
	srv.enableProfileStore(t.TempDir())
	web := &sr7410ConnectFakeWeb{
		wantPassword: "test-pw",
		model:        "ZXSLC SR7310",
		firmware:     "V1.0.0.4B8.8000",
		configBlob:   sharedBlob,
	}
	srv.deps = offlineDeps()
	srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }

	headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
	rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.0.1","profile_id":"auto","web_password":"test-pw","auto_backup":true}`),
		headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
	}
	if srv.config().ProfileID != "sr7310" {
		t.Fatalf("connected active profile = %q, want sr7310", srv.config().ProfileID)
	}
	if web.downloads != 1 {
		t.Fatalf("expected 1 auto-backup download, got %d", web.downloads)
	}

	items, err := ListBackups(wd)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("ListBackups returned %d entries, want 1", len(items))
	}
	if items[0].ProfileID != "sr7310" || items[0].Model != sr73Prof.DisplayName {
		t.Fatalf("ListBackups[0] = (profile=%q, model=%q), want (sr7310, %q)",
			items[0].ProfileID, items[0].Model, sr73Prof.DisplayName)
	}

	if got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.0.1", "sr7310"); !ok || got == "" {
		t.Fatalf("findExistingVerifiedBackupForProfile(sr7310) = (%q, %v), want verified hit", got, ok)
	}
	for _, other := range []string{"sr7110", "be5100"} {
		if got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.0.1", other); ok {
			t.Fatalf("findExistingVerifiedBackupForProfile(%s) unexpectedly matched sr7310 backup %q", other, got)
		}
	}

	// A genuine SR7110 backup at the same host must remain isolated from sr7310.
	seedBackupDir(t, wd, "20261229-010000-stock", sharedBlob, workflow.Manifest{
		Host:      "192.168.0.1",
		ProfileID: "sr7110",
		Firmware:  "V1.0.0.4B8.8000",
	}, true)
	gotSR71, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.0.1", "sr7110")
	if !ok || !strings.HasSuffix(gotSR71, "20261229-010000-stock") {
		t.Fatalf("findExistingVerifiedBackupForProfile(sr7110) = (%q, %v), want sr7110 dir", gotSR71, ok)
	}
}

func TestSR7110AutoConnectWithEmptyOrUnrecognizedWebModelDoesNotMislabelBE5100(t *testing.T) {
	sr71Prof, ok := ztecfg.ProfileByID("sr7110")
	if !ok {
		t.Fatal("sr7110 profile missing")
	}
	sr71Blob := syntheticConfigBlob(t, sr71Prof.Keys[0], `<DM name="HostName" val="ZXSLC SR7110-000000"/>`)

	for _, tc := range []struct {
		name     string
		webModel string
	}{
		{"empty web model", ""},
		{"unrecognized web model", "ZTE Router"},
		{"compact BE5100Pro+ web model", "BE5100Pro+"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wd := t.TempDir()
			srv := newTestServer(t)
			srv.baseWorkDir = wd
			srv.enableProfileStore(t.TempDir())
			web := &sr7410ConnectFakeWeb{
				wantPassword: "test-pw",
				model:        tc.webModel,
				firmware:     "V1.0.0.4B8.8000",
				configBlob:   sr71Blob,
			}
			srv.deps = offlineDeps()
			srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }

			headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
			rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
				strings.NewReader(`{"host":"192.168.0.1","profile_id":"auto","web_password":"test-pw","auto_backup":true}`),
				headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
			}
			if srv.config().ProfileID != "sr7110" {
				t.Fatalf("connected active profile = %q, want sr7110", srv.config().ProfileID)
			}

			items, err := ListBackups(wd)
			if err != nil {
				t.Fatalf("ListBackups: %v", err)
			}
			if len(items) != 1 || items[0].ProfileID != "sr7110" {
				t.Fatalf("ListBackups = %+v, want single sr7110 entry", items)
			}
			if got, _, ok := findExistingVerifiedBackupForProfile(wd, "192.168.0.1", "be5100"); ok {
				t.Fatalf("be5100 unexpectedly matched SR7110 backup %q", got)
			}
		})
	}
}
