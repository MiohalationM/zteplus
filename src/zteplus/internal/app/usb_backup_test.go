package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/usbstore"
)

func setupBoundUSBForBackupTest(t *testing.T, a *App, freeBytes int64) (string, string, func(...usbstore.Volume)) {
	t.Helper()
	volDir := t.TempDir()
	var (
		mu   sync.Mutex
		vols []usbstore.Volume
	)
	setVols := func(v ...usbstore.Volume) {
		mu.Lock()
		vols = append([]usbstore.Volume(nil), v...)
		mu.Unlock()
		a.invalidateUSBCache()
	}
	a.usbProbe.discover = func() ([]usbstore.Volume, error) {
		mu.Lock()
		defer mu.Unlock()
		out := make([]usbstore.Volume, len(vols))
		copy(out, vols)
		return out, nil
	}
	setVols(usbstore.Volume{
		MountPoint:  volDir,
		Device:      "/dev/sda1",
		FSType:      "ext4",
		TotalBytes:  1 << 30,
		FreeBytes:   freeBytes,
		ExecCapable: true,
	})
	st, err := a.BindUSBVolume(volDir)
	if err != nil {
		t.Fatalf("BindUSBVolume: %v", err)
	}
	volID := st.BoundVolumeID
	setVols(usbstore.Volume{
		MountPoint:  volDir,
		Device:      "/dev/sda1",
		FSType:      "ext4",
		TotalBytes:  1 << 30,
		FreeBytes:   freeBytes,
		ExecCapable: true,
		VolumeID:    volID,
		Bound:       true,
	})
	return volDir, volID, setVols
}

func TestUSBBackupAtomicWriteSecretRedactionAndRecipes(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	now := time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC)
	a.opts.Now = func() time.Time { return now }

	// Seed config with portable settings AND sensitive credentials.
	const (
		mac          = "02:00:00:00:00:42"
		aiSecret     = "ai-secret-token-should-never-leak"
		notifySecret = "webhook-secret-should-never-leak"
		pluginSecret = "plugin-api-secret-should-never-leak"
	)
	passHash, err := auth.HashPassword("super-secret-admin-pass")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Auth.PasswordHash = passHash
		c.AI.Token = aiSecret
		c.Notifications.Webhook = config.ChannelConfig{
			Enabled: true,
			URL:     "https://example.invalid/hook",
			Token:   notifySecret,
		}
		c.Devices = map[string]config.DeviceOverride{
			mac: {Role: model.RoleSmart, Alias: "Studio", Known: true},
		}
		c.Adblock.Blacklist = []string{"tracker.example.net"}
		c.SideStore.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	haSecret := a.store.Get().Auth.HAToken

	// Install a signed-host plugin with both non-secret and secret fields to verify recipe parity.
	m := attachTestRPKGHost(t, a)
	pkg := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "demo-usb-recipe",
		Name:    "Demo USB Recipe",
		Version: "1.2.3",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindPage,
		WebUI:   &rpkg.WebUISpec{StaticDir: "web"},
	}, &rpkg.UISchema{
		Fields: []rpkg.UIField{
			{Key: "mode", Label: "Mode", Type: "text"},
			{Key: "api_token", Label: "API Token", Type: "secret", Secret: true},
		},
	}, map[string]string{
		"web/index.html": "<html>ok</html>",
	})
	installed, err := m.Install(ctx, bytes.NewReader(pkg), int64(len(pkg)), nil, "owner/demo-usb-recipe", 1)
	if err != nil {
		t.Fatalf("Install plugin: %v", err)
	}
	if _, err := m.Configure(ctx, installed.ID, rpkghost.ConfigPatch{
		Values: map[string]any{
			"mode":      "fast",
			"api_token": pluginSecret,
		},
	}); err != nil {
		t.Fatalf("Configure plugin: %v", err)
	}

	volDir, _, _ := setupBoundUSBForBackupTest(t, a, 512<<20)

	// Before any sync, .zteplus/backups does not exist yet and ListUSBBackups returns empty slice.
	items, err := a.ListUSBBackups()
	if err != nil || len(items) != 0 {
		t.Fatalf("initial ListUSBBackups = (%+v, %v), want ([], nil)", items, err)
	}
	if _, err := os.Stat(filepath.Join(volDir, usbstore.MetaDir, "backups")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ListUSBBackups must not create .zteplus/backups: %v", err)
	}

	// includeSecrets=true must fail closed without writing any file.
	if _, err := a.SyncBackupToUSB(ctx, true); !errors.Is(err, server.ErrUSBBackupSecretsUnsupported) {
		t.Fatalf("SyncBackupToUSB(includeSecrets=true) err = %v, want ErrUSBBackupSecretsUnsupported", err)
	}
	if _, err := os.Stat(filepath.Join(volDir, usbstore.MetaDir, "backups")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected includeSecrets=true must not create .zteplus/backups: %v", err)
	}

	// includeSecrets=false writes atomically to zteplus-backup-20261225-133000.zteplus.
	entry, err := a.SyncBackupToUSB(ctx, false)
	if err != nil {
		t.Fatalf("SyncBackupToUSB(false): %v", err)
	}
	wantName := "zteplus-backup-20261225-133000.zteplus"
	if entry.Name != wantName || entry.SizeBytes <= 0 {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if _, err := time.Parse(time.RFC3339, entry.ModTime); err != nil {
		t.Fatalf("ModTime %q not RFC3339: %v", entry.ModTime, err)
	}

	// Verify no leftover temp files exist in .zteplus/backups.
	dirEntries, err := os.ReadDir(filepath.Join(volDir, usbstore.MetaDir, "backups"))
	if err != nil || len(dirEntries) != 1 || dirEntries[0].Name() != wantName {
		t.Fatalf("unexpected backups dir entries: %+v err=%v", dirEntries, err)
	}

	// Read back and verify schema, plugin recipes, and zero secret leakage.
	raw, err := a.ReadUSBBackup(wantName)
	if err != nil {
		t.Fatalf("ReadUSBBackup: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("USB backup is not valid base64 .zteplus text: %v", err)
	}
	for _, secret := range []string{passHash, haSecret, aiSecret, notifySecret, pluginSecret, "super-secret-admin-pass"} {
		if secret != "" && (bytes.Contains(raw, []byte(secret)) || bytes.Contains(decoded, []byte(secret))) {
			t.Fatalf("USB backup leaked secret %q", secret)
		}
	}
	var parsed portableSettings
	if err := (server.BackupRequest{Data: decoded}).Open(&parsed); err != nil {
		t.Fatalf("USB backup failed to open: %v", err)
	}
	if parsed.Devices[mac].Alias != "Studio" || parsed.SideStoreEnabled == nil || !*parsed.SideStoreEnabled {
		t.Fatalf("portable settings mismatch: %+v", parsed)
	}
	if len(parsed.PluginRecipes) != 1 || parsed.PluginRecipes[0].ID != "demo-usb-recipe" {
		t.Fatalf("plugin recipes missing: %+v", parsed.PluginRecipes)
	}
	if parsed.PluginRecipes[0].Values["mode"] != "fast" {
		t.Fatalf("non-secret plugin recipe value missing: %+v", parsed.PluginRecipes[0].Values)
	}
	if _, leaked := parsed.PluginRecipes[0].Values["api_token"]; leaked {
		t.Fatalf("plugin secret key leaked in recipe: %+v", parsed.PluginRecipes[0].Values)
	}

	// Same-second collision produces -2.zteplus.
	entry2, err := a.SyncBackupToUSB(ctx, false)
	if err != nil {
		t.Fatalf("second same-second SyncBackupToUSB: %v", err)
	}
	if entry2.Name != "zteplus-backup-20261225-133000-2.zteplus" {
		t.Fatalf("collision name = %q, want zteplus-backup-20261225-133000-2.zteplus", entry2.Name)
	}
}

func TestUSBBackupRetentionPruningAndUnrelatedFiles(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	volDir, _, _ := setupBoundUSBForBackupTest(t, a, 512<<20)

	// Freeze clock so all 13 calls test monotonic collision suffixing + pruning.
	fixed := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	a.opts.Now = func() time.Time { return fixed }

	backupsDir := filepath.Join(volDir, usbstore.MetaDir, "backups")
	if err := os.MkdirAll(backupsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Plant an unrelated file that must never be listed or pruned.
	unrelated := filepath.Join(backupsDir, "keep-me.txt")
	if err := os.WriteFile(unrelated, []byte("do not touch"), 0o644); err != nil {
		t.Fatal(err)
	}

	var created []string
	for i := 0; i < 13; i++ {
		e, err := a.SyncBackupToUSB(ctx, false)
		if err != nil {
			t.Fatalf("SyncBackupToUSB #%d: %v", i+1, err)
		}
		created = append(created, e.Name)
	}
	if created[0] != "zteplus-backup-20261225-140000.zteplus" || created[12] != "zteplus-backup-20261225-140000-13.zteplus" {
		t.Fatalf("unexpected generated names: first=%q last=%q", created[0], created[12])
	}

	items, err := a.ListUSBBackups()
	if err != nil {
		t.Fatalf("ListUSBBackups: %v", err)
	}
	if len(items) != maxUSBBackupsRetain {
		t.Fatalf("retained count = %d, want %d: %+v", len(items), maxUSBBackupsRetain, items)
	}
	// Newest 10 (-13 down to -4) must remain, sorted newest first.
	if items[0].Name != "zteplus-backup-20261225-140000-13.zteplus" || items[9].Name != "zteplus-backup-20261225-140000-4.zteplus" {
		t.Fatalf("retention order mismatch: first=%q last=%q", items[0].Name, items[9].Name)
	}
	for _, pruned := range created[:3] {
		if _, err := os.Stat(filepath.Join(backupsDir, pruned)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q to be pruned, stat err=%v", pruned, err)
		}
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "do not touch" {
		t.Fatalf("unrelated file was modified or removed: %q %v", raw, err)
	}
}

func TestUSBBackupSpaceEjectUnboundAndSymlinkRejection(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	// 1. Unbound USB: List/Sync/Read/Delete return ErrUSBUnavailable; Status reports available=false.
	if _, err := a.ListUSBBackups(); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("unbound ListUSBBackups err=%v, want ErrUSBUnavailable", err)
	}
	if _, err := a.SyncBackupToUSB(ctx, false); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("unbound SyncBackupToUSB err=%v, want ErrUSBUnavailable", err)
	}
	if _, err := a.ReadUSBBackup("zteplus-backup-20261225-000000.zteplus"); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("unbound ReadUSBBackup err=%v, want ErrUSBUnavailable", err)
	}
	if err := a.DeleteUSBBackup("zteplus-backup-20261225-000000.zteplus"); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("unbound DeleteUSBBackup err=%v, want ErrUSBUnavailable", err)
	}
	if st, err := a.USBBackupStatus(); err != nil || st.Available || len(st.Items) != 0 {
		t.Fatalf("unbound USBBackupStatus = (%+v, %v), want available=false", st, err)
	}

	// Wire rpkghost manager via signedHostOptions so EjectUSBVolume tracks ejected volume IDs.
	opts := a.signedHostOptions()
	opts.Floor = 0
	opts.DisableCgroup = true
	m, err := rpkghost.New(opts)
	if err != nil {
		t.Fatalf("rpkghost.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	a.pluginHost.signed.Store(m)

	volDir, volID, setVols := setupBoundUSBForBackupTest(t, a, 512<<20)

	// 2. MinBindBytes space floor rejection (below 64 MiB and exact 64 MiB leaving < 64 MiB after write).
	for _, free := range []int64{usbstore.MinBindBytes - 1, usbstore.MinBindBytes} {
		setVols(usbstore.Volume{
			MountPoint:  volDir,
			Device:      "/dev/sda1",
			FSType:      "ext4",
			TotalBytes:  1 << 30,
			FreeBytes:   free,
			ExecCapable: true,
			VolumeID:    volID,
			Bound:       true,
		})
		if _, err := a.SyncBackupToUSB(ctx, false); !errors.Is(err, usbstore.ErrInsufficientSpace) {
			t.Fatalf("free=%d SyncBackupToUSB err=%v, want ErrInsufficientSpace", free, err)
		}
	}

	// Restore ample free space.
	setVols(usbstore.Volume{
		MountPoint:  volDir,
		Device:      "/dev/sda1",
		FSType:      "ext4",
		TotalBytes:  1 << 30,
		FreeBytes:   512 << 20,
		ExecCapable: true,
		VolumeID:    volID,
		Bound:       true,
	})

	// 3. Symlink at .zteplus/backups must be rejected by List, Sync, Read, and Delete.
	outsideDir := t.TempDir()
	backupsPath := filepath.Join(volDir, usbstore.MetaDir, "backups")
	if err := os.Symlink(outsideDir, backupsPath); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ListUSBBackups(); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("symlink backups dir ListUSBBackups err=%v, want ErrUSBIntegrity", err)
	}
	if _, err := a.SyncBackupToUSB(ctx, false); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("symlink backups dir SyncBackupToUSB err=%v, want ErrUSBIntegrity", err)
	}
	if _, err := a.ReadUSBBackup("zteplus-backup-20261225-000000.zteplus"); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("symlink backups dir ReadUSBBackup err=%v, want ErrUSBIntegrity", err)
	}
	if err := a.DeleteUSBBackup("zteplus-backup-20261225-000000.zteplus"); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("symlink backups dir DeleteUSBBackup err=%v, want ErrUSBIntegrity", err)
	}
	if outsideEntries, err := os.ReadDir(outsideDir); err != nil || len(outsideEntries) != 0 {
		t.Fatalf("symlink target outsideDir was written: %+v %v", outsideEntries, err)
	}
	if err := os.Remove(backupsPath); err != nil {
		t.Fatal(err)
	}

	// 3b. Non-directory regular file at .zteplus/backups must also be rejected.
	if err := os.WriteFile(backupsPath, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SyncBackupToUSB(ctx, false); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("non-dir backups SyncBackupToUSB err=%v, want ErrUSBIntegrity", err)
	}
	if err := os.Remove(backupsPath); err != nil {
		t.Fatal(err)
	}

	// 3c. Read-only volume must be rejected.
	setVols(usbstore.Volume{
		MountPoint:  volDir,
		Device:      "/dev/sda1",
		FSType:      "ext4",
		TotalBytes:  1 << 30,
		FreeBytes:   512 << 20,
		ReadOnly:    true,
		ExecCapable: false,
		VolumeID:    volID,
		Bound:       true,
	})
	if _, err := a.SyncBackupToUSB(ctx, false); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("read-only SyncBackupToUSB err=%v, want ErrUSBUnavailable", err)
	}
	setVols(usbstore.Volume{
		MountPoint:  volDir,
		Device:      "/dev/sda1",
		FSType:      "ext4",
		TotalBytes:  1 << 30,
		FreeBytes:   512 << 20,
		ExecCapable: true,
		VolumeID:    volID,
		Bound:       true,
	})

	// 4. Symlink file and oversized file inside .zteplus/backups.
	if err := os.MkdirAll(backupsPath, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.json")
	if err := os.WriteFile(outsideFile, []byte(`{"secret":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symName := "zteplus-backup-20261225-000001.zteplus"
	if err := os.Symlink(outsideFile, filepath.Join(backupsPath, symName)); err != nil {
		t.Fatal(err)
	}
	hugeName := "zteplus-backup-20261225-000002.zteplus"
	hf, err := os.Create(filepath.Join(backupsPath, hugeName))
	if err != nil {
		t.Fatal(err)
	}
	if err := hf.Truncate(maxUSBBackupBytes + 1); err != nil {
		_ = hf.Close()
		t.Fatal(err)
	}
	_ = hf.Close()

	list, err := a.ListUSBBackups()
	if err != nil {
		t.Fatalf("ListUSBBackups: %v", err)
	}
	for _, it := range list {
		if it.Name == symName {
			t.Fatalf("symlink file %q must not appear in ListUSBBackups", symName)
		}
	}
	if _, err := a.ReadUSBBackup(symName); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("ReadUSBBackup(symlink) err=%v, want ErrUSBIntegrity", err)
	}
	if err := a.DeleteUSBBackup(symName); !errors.Is(err, rpkghost.ErrUSBIntegrity) {
		t.Fatalf("DeleteUSBBackup(symlink) err=%v, want ErrUSBIntegrity", err)
	}
	if _, err := a.ReadUSBBackup(hugeName); !errors.Is(err, server.ErrUSBBackupTooLarge) {
		t.Fatalf("ReadUSBBackup(oversized) err=%v, want ErrUSBBackupTooLarge", err)
	}

	// 5. Filename traversal rejection.
	badNames := []string{
		"",
		"../volume-id",
		"zteplus-backup-../x.zteplus",
		"zteplus-backup-a/b.zteplus",
		`zteplus-backup-a\b.zteplus`,
		"zteplus-backup-a..b.zteplus",
		"zteplus-backup-.zteplus",
		"other.zteplus",
		"zteplus-backup-20261225-000000.json",
		"zteplus-backup-" + strings.Repeat("a", 120) + ".zteplus",
	}
	for _, bad := range badNames {
		if _, err := a.ReadUSBBackup(bad); !errors.Is(err, server.ErrUSBBackupInvalidName) {
			t.Fatalf("ReadUSBBackup(%q) err=%v, want ErrUSBBackupInvalidName", bad, err)
		}
		if err := a.DeleteUSBBackup(bad); !errors.Is(err, server.ErrUSBBackupInvalidName) {
			t.Fatalf("DeleteUSBBackup(%q) err=%v, want ErrUSBBackupInvalidName", bad, err)
		}
	}

	// 6. Ejected USB must fail closed even though volume stays mounted and writable.
	m.Tick(ctx)
	if err := a.EjectUSBVolume(ctx); err != nil {
		t.Fatalf("EjectUSBVolume: %v", err)
	}
	if _, err := a.SyncBackupToUSB(ctx, false); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("ejected SyncBackupToUSB err=%v, want ErrUSBUnavailable", err)
	}
	if _, err := a.ListUSBBackups(); !errors.Is(err, rpkghost.ErrUSBUnavailable) {
		t.Fatalf("ejected ListUSBBackups err=%v, want ErrUSBUnavailable", err)
	}
	if st, err := a.USBBackupStatus(); err != nil || st.Available {
		t.Fatalf("ejected USBBackupStatus = (%+v, %v), want available=false", st, err)
	}
}

func TestUSBBackupHTTPRoundtripWithRealApp(t *testing.T) {
	a := newTestApp(t)
	hash, err := auth.HashPassword("usb-http-test-pass")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	volDir, _, _ := setupBoundUSBForBackupTest(t, a, 512<<20)

	srv := server.New(a, server.Config{Listen: "127.0.0.1:0"})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	hc := &http.Client{Timeout: 5 * time.Second}
	loginBody, _ := json.Marshal(map[string]string{"password": "usb-http-test-pass"})
	resp, err := hc.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", resp, err)
	}
	cookies := resp.Cookies()
	var loginRes struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	_ = resp.Body.Close()

	doReq := func(method, path string, body []byte, csrf bool) *http.Response {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		if csrf {
			req.Header.Set(auth.CSRFHeader, loginRes.CSRFToken)
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 1. GET status reports available=true & mount_point.
	r1 := doReq(http.MethodGet, "/api/v1/system/backup/usb", nil, false)
	defer r1.Body.Close()
	if r1.StatusCode != http.StatusOK || r1.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/v1/system/backup/usb = %d cc=%q", r1.StatusCode, r1.Header.Get("Cache-Control"))
	}
	var st server.USBBackupStatus
	if err := json.NewDecoder(r1.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if !st.Available || st.MountPoint != volDir || len(st.Items) != 0 {
		t.Fatalf("unexpected USB backup status: %+v", st)
	}

	// 2. POST sync with include_secrets=false succeeds.
	r2 := doReq(http.MethodPost, "/api/v1/system/backup/usb", []byte(`{"include_secrets":false}`), true)
	defer r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/system/backup/usb = %d, want 200", r2.StatusCode)
	}
	var syncRes struct {
		Item  server.USBBackupEntry   `json:"item"`
		Items []server.USBBackupEntry `json:"items"`
	}
	if err := json.NewDecoder(r2.Body).Decode(&syncRes); err != nil {
		t.Fatal(err)
	}
	if syncRes.Item.Name == "" || len(syncRes.Items) != 1 {
		t.Fatalf("unexpected sync response: %+v", syncRes)
	}

	// 3. GET download returns the base64-encoded .zteplus attachment, matching
	// the exact browser restore path (file.text().trim() -> POST /system/backup).
	r3 := doReq(http.MethodGet, "/api/v1/system/backup/usb/"+syncRes.Item.Name, nil, false)
	defer r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("GET download = %d, want 200", r3.StatusCode)
	}
	if cd := r3.Header.Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="`+syncRes.Item.Name+`"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if nosniff := r3.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	if ct := r3.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("download MIME = %q, want application/octet-stream", ct)
	}
	downloaded, err := io.ReadAll(r3.Body)
	if err != nil {
		t.Fatalf("read download: %v", err)
	}
	rawSealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(downloaded)))
	if err != nil || !bytes.HasPrefix(rawSealed, []byte("ZTEP0")) {
		t.Fatalf("invalid base64 ZTEP0 backup envelope: %v", err)
	}
	// Mimic web/src/system.tsx: JSON string data = (await file.text()).trim()
	body, err := json.Marshal(map[string]any{
		"action": "preview",
		"data":   strings.TrimSpace(string(downloaded)),
	})
	if err != nil {
		t.Fatal(err)
	}
	preview := doReq(http.MethodPost, "/api/v1/system/backup", body, true)
	defer preview.Body.Close()
	var result server.BackupResult
	if err := json.NewDecoder(preview.Body).Decode(&result); err != nil || preview.StatusCode != http.StatusOK || result.Confirm == "" {
		t.Fatalf("preview status=%d err=%v, expected confirmation token", preview.StatusCode, err)
	}

	// 4. DELETE removes snapshot and returns remaining items=[].
	r4 := doReq(http.MethodDelete, "/api/v1/system/backup/usb/"+syncRes.Item.Name, nil, true)
	defer r4.Body.Close()
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("DELETE = %d, want 200", r4.StatusCode)
	}
	var delRes struct {
		OK    bool                    `json:"ok"`
		Items []server.USBBackupEntry `json:"items"`
	}
	if err := json.NewDecoder(r4.Body).Decode(&delRes); err != nil {
		t.Fatal(err)
	}
	if !delRes.OK || len(delRes.Items) != 0 {
		t.Fatalf("unexpected delete response: %+v", delRes)
	}
}
