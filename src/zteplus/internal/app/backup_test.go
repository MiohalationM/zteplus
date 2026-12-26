package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

func TestBackupRoundtrip(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	const mac = "02:00:00:00:00:01"
	if err := a.store.Update(func(c *config.Config) error {
		c.Devices = map[string]config.DeviceOverride{mac: {Role: model.RoleSmart, Alias: "TV", Known: true}}
		c.Adblock.Blacklist = []string{"manual.example.net"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.commitAd(2, &snapshot{Text: "ads.example.net"}, true, false); err != nil {
		t.Fatal(err)
	}
	req := server.BackupRequest{Action: "export", Password: "private test password"}
	file, err := a.Backup(ctx, req)
	if err != nil {
		t.Fatal("encrypted export", err)
	}
	req.Data = file.Data
	var plain json.RawMessage
	if err = req.Open(&plain); err != nil || bytes.Contains(plain, []byte(a.store.Get().Auth.HAToken)) {
		t.Fatal("backup scope", err)
	}
	b := newTestApp(t)
	old := b.store.Get()
	req.Action = "preview"
	bad := req
	bad.Password = "incorrect password"
	if _, err = b.Backup(ctx, bad); err == nil {
		t.Fatal("incorrect key accepted")
	}
	preview, err := b.Backup(ctx, req)
	if err != nil || preview.Devices != 1 || preview.Lists != 1 || preview.Rules != 1 || len(b.store.Get().Devices) != 0 {
		t.Fatal(preview, err)
	}
	req.Action = "restore"
	if _, err = b.Backup(ctx, req); err == nil {
		t.Fatal("missing confirmation accepted")
	}
	req.Confirm = preview.Confirm
	if _, err = b.Backup(ctx, req); err != nil {
		t.Fatal(err)
	}
	reopened, err := config.Open(b.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	cfg := reopened.Get()
	if cfg.Devices[mac].Alias != "TV" || cfg.Auth.HAToken != old.Auth.HAToken || cfg.RuntimeDir != old.RuntimeDir {
		t.Fatal("wrong settings after restart")
	}
	b.restoreFeeds(cfg)
	decision, err := b.lookupAd("ads.example.net")
	if err != nil || decision.Decision != "blocked" {
		t.Fatal("adblock feed not restored", decision, err)
	}

	// Downgrade resilience: a backup containing an unknown future device icon
	// previews and restores cleanly with the unknown icon reset to "".
	var future portableSettings
	if err := (server.BackupRequest{Data: file.Data, Password: "private test password"}).Open(&future); err != nil {
		t.Fatalf("open backup for future-icon mutation: %v", err)
	}
	dev := future.Devices[mac]
	dev.Icon = "car"
	future.Devices[mac] = dev
	sealed, err := (server.BackupRequest{Password: "private test password"}).Seal(future)
	if err != nil {
		t.Fatalf("seal future-icon backup: %v", err)
	}
	cApp := newTestApp(t)
	prevFuture, err := cApp.Backup(ctx, server.BackupRequest{Action: "preview", Password: "private test password", Data: sealed.Data})
	if err != nil || prevFuture.Devices != 1 {
		t.Fatalf("preview future-icon backup failed: (%+v, %v)", prevFuture, err)
	}
	if _, err := cApp.Backup(ctx, server.BackupRequest{Action: "restore", Password: "private test password", Data: sealed.Data, Confirm: prevFuture.Confirm}); err != nil {
		t.Fatalf("restore future-icon backup failed: %v", err)
	}
	if got := cApp.store.Get().Devices[mac]; got.Alias != "TV" || got.Icon != "" {
		t.Fatalf("restored future-icon device = %+v, want alias=TV icon=''", got)
	}
}

func TestInterruptedBackupRestore(t *testing.T) {
	a := newTestApp(t)
	dir := a.restoreDir()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	j := restoreJournal{ID: "pending", Changed: true, Existed: true}
	raw, _ := json.Marshal(j)
	for file, data := range map[string][]byte{
		filepath.Join(dir, "journal"):     raw,
		filepath.Join(dir, "adblock.old"): []byte("original"),
		a.feedPath("adblock"):             []byte("replacement"),
	} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.recoverRestore(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(a.feedPath("adblock")); string(got) != "original" {
		t.Fatal("original file lost")
	}
}

func TestBackupZTEP0PlaintextAndShortPassword(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	plainRes, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: ""})
	if err != nil {
		t.Fatalf("plaintext export failed: %v", err)
	}
	if plainRes.Encrypted {
		t.Fatal("expected Encrypted=false for empty password export")
	}
	if !bytes.HasPrefix(plainRes.Data, []byte("ZTEP0")) || len(plainRes.Data) < 37 {
		t.Fatalf("expected ZTEP0 header, got prefix=%q len=%d", plainRes.Data[:min(5, len(plainRes.Data))], len(plainRes.Data))
	}

	var p1, p2 portableSettings
	if err := (server.BackupRequest{Data: plainRes.Data}).Open(&p1); err != nil {
		t.Fatalf("ZTEP0 open with empty password failed: %v", err)
	}
	if err := (server.BackupRequest{Data: plainRes.Data, Password: "ignored-password"}).Open(&p2); err != nil {
		t.Fatalf("ZTEP0 open with non-empty password failed: %v", err)
	}

	tampered := append([]byte(nil), plainRes.Data...)
	tampered[len(tampered)-1] ^= 0xff
	if err := (server.BackupRequest{Data: tampered}).Open(&p1); err == nil {
		t.Fatal("tampered ZTEP0 accepted")
	}
	if err := (server.BackupRequest{Data: plainRes.Data[:20]}).Open(&p1); err == nil {
		t.Fatal("truncated ZTEP0 accepted")
	}
	if err := (server.BackupRequest{Data: []byte("ZTEP9" + string(make([]byte, 64)))}).Open(&p1); err == nil {
		t.Fatal("unknown backup header accepted")
	}

	shortRes, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: "abc"})
	if err != nil {
		t.Fatalf("short password export failed: %v", err)
	}
	if !shortRes.Encrypted || !bytes.HasPrefix(shortRes.Data, []byte("ZTEP1")) {
		t.Fatalf("expected ZTEP1 encrypted export, got encrypted=%v", shortRes.Encrypted)
	}
	if err := (server.BackupRequest{Data: shortRes.Data, Password: ""}).Open(&p1); err == nil || err.Error() != "该备份已加密，请输入备份口令" {
		t.Fatalf("empty password on ZTEP1 err=%v want 该备份已加密，请输入备份口令", err)
	}
	if err := (server.BackupRequest{Data: shortRes.Data, Password: "abc"}).Open(&p1); err != nil {
		t.Fatalf("short password open failed: %v", err)
	}

	tooLong := string(bytes.Repeat([]byte("x"), 513))
	if _, err := a.Backup(ctx, server.BackupRequest{Action: "export", Password: tooLong}); err == nil || err.Error() != "备份口令不能超过 512 字节" {
		t.Fatalf("oversized password err=%v want 备份口令不能超过 512 字节", err)
	}
}

func packBackupTestPlugin(t *testing.T, m rpkg.Manifest, schema *rpkg.UISchema, files map[string]string) []byte {
	t.Helper()
	src := t.TempDir()
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	if schema != nil {
		sb, err := json.Marshal(schema)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "ui-schema.json"), sb, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range files {
		full := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(rel, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("Pack(%s): %v", m.ID, err)
	}
	return buf.Bytes()
}

func attachTestRPKGHost(t *testing.T, a *App) *rpkghost.Manager {
	t.Helper()
	cfg := a.store.Get()
	m, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(cfg.Plugins.Dir, "rpkg-v1"),
		Runtime:       filepath.Join(cfg.RuntimeDir, "rpkg-v1"),
		Floor:         0,
		HostVersion:   model.Version,
		HostVendor:    "zte",
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatalf("rpkghost.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	a.pluginHost.signed.Store(m)
	return m
}

func demoServicePkg(t *testing.T) []byte {
	t.Helper()
	return packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "zeta-service",
		Name:    "Zeta Service",
		Version: "1.2.3",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		Requires: &rpkg.Requirements{
			Storage: rpkg.StorageUSBPreferred,
		},
		Network: &rpkg.NetworkSpec{
			DNSPort: 15353,
		},
		MCP: &rpkg.MCPSpec{
			ExposeStatus: true,
		},
	}, &rpkg.UISchema{
		Fields: []rpkg.UIField{
			{Key: "mode", Label: "Mode", Type: "select", Default: "balanced", Options: []rpkg.UIOption{{Value: "balanced", Label: "Balanced"}, {Value: "fast", Label: "Fast"}}},
			{Key: "port", Label: "Port", Type: "port", Default: 8080},
			{Key: "api_token", Label: "API Token", Type: "secret", Secret: true},
			{Key: "admin_pass", Label: "Admin Password", Type: "password"},
		},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\necho UNIQUE_BINARY_SENTINEL_9911\n",
	})
}

func demoRuntimePkg(t *testing.T) []byte {
	t.Helper()
	return packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "alpha-runtime",
		Name:    "Alpha Runtime",
		Version: "2.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindRuntime,
		Entry:   "bin/rt.sh",
	}, nil, map[string]string{
		"bin/rt.sh": "#!/bin/sh\necho RUNTIME_SENTINEL_7733\n",
	})
}

func hasAlertMessage(a *App, substr string) bool {
	for _, al := range a.alerts.Snapshot() {
		if strings.Contains(al.Message, substr) {
			return true
		}
	}
	return false
}

func TestBackupPluginRecipesRoundtripAndSecretIsolation(t *testing.T) {
	const (
		sourceSecret   = "super-secret-api-token-12345"
		sourcePassword = "super-secret-password-67890"
		targetSecret   = "target-router-secret-abcde"
		targetPassword = "target-router-password-fghij"
	)
	ctx := t.Context()
	src := newTestApp(t)
	srcMgr := attachTestRPKGHost(t, src)

	svcBytes := demoServicePkg(t)
	rtBytes := demoRuntimePkg(t)
	if _, err := srcMgr.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := srcMgr.Install(ctx, bytes.NewReader(rtBytes), int64(len(rtBytes)), nil, "example/alpha-runtime", 2); err != nil {
		t.Fatal(err)
	}
	autostart := true
	mcpEnabled := true
	netCfg := rpkghost.NetworkConfig{DNSScope: "devices", Devices: []string{"192.0.2.10"}}
	if _, err := srcMgr.Configure(ctx, "zeta-service", rpkghost.ConfigPatch{
		Autostart:  &autostart,
		MCPEnabled: &mcpEnabled,
		Network:    &netCfg,
		Values: map[string]any{
			"mode":       "fast",
			"port":       18080,
			"api_token":  sourceSecret,
			"admin_pass": sourcePassword,
		},
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		password string
		prefix   string
	}{
		{name: "ZTEP0", password: "", prefix: "ZTEP0"},
		{name: "ZTEP1", password: "recipe-backup-password", prefix: "ZTEP1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := src.Backup(ctx, server.BackupRequest{Action: "export", Password: tc.password})
			if err != nil {
				t.Fatalf("export failed: %v", err)
			}
			if !bytes.HasPrefix(exp.Data, []byte(tc.prefix)) {
				t.Fatalf("expected prefix %s", tc.prefix)
			}
			if tc.prefix == "ZTEP0" {
				for _, forbidden := range []string{sourceSecret, sourcePassword, "UNIQUE_BINARY_SENTINEL_9911", "RUNTIME_SENTINEL_7733"} {
					if bytes.Contains(exp.Data, []byte(forbidden)) {
						t.Fatalf("ZTEP0 leaked forbidden value %q", forbidden)
					}
				}
			}
			var rawJSON json.RawMessage
			if err := (server.BackupRequest{Data: exp.Data, Password: tc.password}).Open(&rawJSON); err != nil {
				t.Fatalf("open raw json: %v", err)
			}
			for _, forbidden := range []string{sourceSecret, sourcePassword, "UNIQUE_BINARY_SENTINEL_9911", "RUNTIME_SENTINEL_7733"} {
				if bytes.Contains(rawJSON, []byte(forbidden)) {
					t.Fatalf("opened backup JSON leaked forbidden value %q", forbidden)
				}
			}

			dst := newTestApp(t)
			dstMgr := attachTestRPKGHost(t, dst)
			req := server.BackupRequest{Action: "preview", Password: tc.password, Data: exp.Data}
			preview, err := dst.Backup(ctx, req)
			if err != nil {
				t.Fatalf("preview failed: %v", err)
			}
			if preview.PluginRecipes != 2 {
				t.Fatalf("preview.PluginRecipes = %d, want 2", preview.PluginRecipes)
			}
			req.Action = "restore"
			req.Confirm = preview.Confirm
			if _, err := dst.Backup(ctx, req); err != nil {
				t.Fatalf("restore failed: %v", err)
			}
			wantWarn := "备份包含 2 个插件配置配方，未自动联网下载，请在插件中心按需一键恢复"
			if !hasAlertMessage(dst, wantWarn) {
				t.Fatalf("expected recipe restore alert %q, got %+v", wantWarn, dst.alerts.Snapshot())
			}

			// Verify sorted recipes and defensive copy semantics.
			pending := dst.PendingPluginRecipes()
			if len(pending) != 2 || pending[0].ID != "alpha-runtime" || pending[1].ID != "zeta-service" {
				t.Fatalf("unexpected pending recipes: %+v", pending)
			}
			if pending[0].Kind != rpkg.KindRuntime || pending[0].MarketRepo != "example/alpha-runtime" {
				t.Fatalf("runtime recipe mismatch: %+v", pending[0])
			}
			svc := pending[1]
			if svc.Kind != rpkg.KindService || svc.StorageLocation != rpkghost.StorageInternal ||
				!svc.Autostart || !svc.MCPEnabled || svc.Network.DNSScope != "devices" ||
				!reflect.DeepEqual(svc.Network.Devices, []string{"192.0.2.10"}) {
				t.Fatalf("service recipe mismatch: %+v", svc)
			}
			if svc.Values["mode"] != "fast" || svc.Values["port"] != float64(18080) {
				t.Fatalf("service recipe values mismatch: %#v", svc.Values)
			}
			if _, leaked := svc.Values["api_token"]; leaked {
				t.Fatalf("secret key api_token present in recipe values: %#v", svc.Values)
			}
			if _, leaked := svc.Values["admin_pass"]; leaked {
				t.Fatalf("secret key admin_pass present in recipe values: %#v", svc.Values)
			}
			pending[1].Values["mode"] = "mutated"
			if dst.PendingPluginRecipes()[1].Values["mode"] != "fast" {
				t.Fatal("PendingPluginRecipes did not return a deep copy")
			}

			// Applying before reinstall fails cleanly and keeps recipe pending.
			if _, err := dst.ApplyPluginRecipeConfig(ctx, "zeta-service"); !errors.Is(err, rpkghost.ErrNotFound) {
				t.Fatalf("expected ErrNotFound before install, got %v", err)
			}
			if len(dst.PendingPluginRecipes()) != 2 {
				t.Fatal("failed ApplyPluginRecipeConfig dropped pending recipes")
			}

			// Reinstall on destination with different target secrets, then apply recipe.
			if _, err := dstMgr.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
				t.Fatal(err)
			}
			if _, err := dstMgr.Configure(ctx, "zeta-service", rpkghost.ConfigPatch{
				Values: map[string]any{
					"mode":       "balanced",
					"port":       9000,
					"api_token":  targetSecret,
					"admin_pass": targetPassword,
				},
			}); err != nil {
				t.Fatal(err)
			}

			applied, err := dst.ApplyPluginRecipeConfig(ctx, "zeta-service")
			if err != nil {
				t.Fatalf("ApplyPluginRecipeConfig failed: %v", err)
			}
			if !applied.Autostart || !applied.MCPEnabled || applied.NetworkConfig.DNSScope != "devices" ||
				!reflect.DeepEqual(applied.NetworkConfig.Devices, []string{"192.0.2.10"}) ||
				applied.Config["mode"] != "fast" || applied.Config["port"] != int64(18080) {
				t.Fatalf("unexpected applied item: %+v", applied)
			}
			// Verify target router secrets were preserved byte-for-byte on disk.
			valRaw, err := os.ReadFile(filepath.Join(dst.store.Get().Plugins.Dir, "rpkg-v1", "zeta-service", "values.json"))
			if err != nil {
				t.Fatalf("read target values.json: %v", err)
			}
			if !bytes.Contains(valRaw, []byte(targetSecret)) || !bytes.Contains(valRaw, []byte(targetPassword)) {
				t.Fatalf("target secrets were not preserved: %s", valRaw)
			}

			// Only the unapplied runtime recipe remains pending.
			remaining := dst.PendingPluginRecipes()
			if len(remaining) != 1 || remaining[0].ID != "alpha-runtime" {
				t.Fatalf("unexpected remaining pending recipes: %+v", remaining)
			}
			dst.ClearPendingPluginRecipes()
			if len(dst.PendingPluginRecipes()) != 0 {
				t.Fatal("ClearPendingPluginRecipes did not clear pending recipes")
			}
		})
	}
}

func TestBackupLegacyWithoutPluginRecipes(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	// Construct a legacy payload with no plugin_recipes field at all.
	legacy := map[string]any{
		"Created": "2026-01-01T00:00:00Z",
		"Devices": map[string]any{},
		"WOL":     []any{},
		"Allow":   []string{},
		"Block":   []string{"legacy.example.net"},
		"Lists":   []any{},
	}
	res, err := (server.BackupRequest{Action: "export"}).Seal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	req := server.BackupRequest{Action: "preview", Data: res.Data}
	prev, err := a.Backup(ctx, req)
	if err != nil {
		t.Fatalf("legacy preview failed: %v", err)
	}
	req.Action = "restore"
	req.Confirm = prev.Confirm
	if _, err := a.Backup(ctx, req); err != nil {
		t.Fatalf("legacy restore failed: %v", err)
	}
	if len(a.PendingPluginRecipes()) != 0 {
		t.Fatalf("expected no pending recipes for legacy backup, got %+v", a.PendingPluginRecipes())
	}
	if hasAlertMessage(a, "插件配置配方") {
		t.Fatalf("unexpected recipe alert for legacy backup: %+v", a.alerts.Snapshot())
	}
}

func TestApplyPluginRecipeStripsInjectedSecretKeys(t *testing.T) {
	const existingSecret = "keep-me-intact-999"
	ctx := t.Context()
	a := newTestApp(t)
	m := attachTestRPKGHost(t, a)
	svcBytes := demoServicePkg(t)
	if _, err := m.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(ctx, "zeta-service", rpkghost.ConfigPatch{
		Values: map[string]any{"mode": "balanced", "port": 8080, "api_token": existingSecret},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate a crafted backup trying to overwrite api_token through Values.
	a.setPendingPluginRecipes([]PluginRecipe{{
		ID:      "zeta-service",
		Name:    "Zeta Service",
		Version: "1.2.3",
		Kind:    rpkg.KindService,
		Values: map[string]any{
			"mode":      "fast",
			"port":      18888,
			"api_token": "evil-injected-token",
		},
	}})
	if _, err := a.ApplyPluginRecipeConfig(ctx, "zeta-service"); err != nil {
		t.Fatalf("ApplyPluginRecipeConfig failed: %v", err)
	}
	valRaw, err := os.ReadFile(filepath.Join(a.store.Get().Plugins.Dir, "rpkg-v1", "zeta-service", "values.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(valRaw, []byte(existingSecret)) || bytes.Contains(valRaw, []byte("evil-injected-token")) {
		t.Fatalf("crafted recipe overwrote secret field: %s", valRaw)
	}
}

func TestBackupPluginRecipeValidationAndWarnings(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	m := attachTestRPKGHost(t, a)
	svcBytes := demoServicePkg(t)
	if _, err := m.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}

	// Mixed warning: one installed, one missing.
	mixedWarn := a.pluginRecipeWarning([]PluginRecipe{
		{ID: "zeta-service", Name: "Zeta", Version: "1.2.3", Kind: rpkg.KindService},
		{ID: "alpha-runtime", Name: "Alpha", Version: "2.0.0", Kind: rpkg.KindRuntime},
	})
	if !strings.Contains(mixedWarn, "1 个未安装") || !strings.Contains(mixedWarn, "1 个已安装") {
		t.Fatalf("unexpected mixed warning: %q", mixedWarn)
	}
	presentWarn := a.pluginRecipeWarning([]PluginRecipe{
		{ID: "zeta-service", Name: "Zeta", Version: "1.2.3", Kind: rpkg.KindService},
	})
	if !strings.Contains(presentWarn, "未自动覆盖当前插件设置") {
		t.Fatalf("unexpected present-only warning: %q", presentWarn)
	}

	tooMany := make([]PluginRecipe, maxBackupPluginRecipes+1)
	for i := range tooMany {
		tooMany[i] = PluginRecipe{ID: fmt.Sprintf("plug-%03d", i), Name: "P", Version: "1.0.0", Kind: rpkg.KindTask}
	}
	for _, tc := range []struct {
		name    string
		recipes []PluginRecipe
	}{
		{name: "invalid-id", recipes: []PluginRecipe{{ID: "../evil", Name: "Evil", Version: "1.0.0", Kind: rpkg.KindService}}},
		{name: "duplicate-id", recipes: []PluginRecipe{{ID: "dup-plug", Name: "A", Version: "1.0.0", Kind: rpkg.KindTask}, {ID: "dup-plug", Name: "B", Version: "1.0.0", Kind: rpkg.KindTask}}},
		{name: "bad-scope", recipes: []PluginRecipe{{ID: "scope-plug", Name: "S", Version: "1.0.0", Kind: rpkg.KindService, Network: PluginRecipeNetwork{DNSScope: "wan"}}}},
		{name: "too-many", recipes: tooMany},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validatePluginRecipes(tc.recipes); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Failed restore must not replace existing pending recipes.
	a.setPendingPluginRecipes([]PluginRecipe{{ID: "keep-me", Name: "Keep", Version: "1.0.0", Kind: rpkg.KindTask}})
	badBackup, err := (server.BackupRequest{Action: "export"}).Seal(map[string]any{
		"Created":        "2026-01-01T00:00:00Z",
		"plugin_recipes": []PluginRecipe{{ID: "../bad", Name: "Bad", Version: "1.0.0", Kind: rpkg.KindTask}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Backup(ctx, server.BackupRequest{Action: "preview", Data: badBackup.Data}); err == nil {
		t.Fatal("expected invalid plugin_recipes preview failure")
	}
	if got := a.PendingPluginRecipes(); len(got) != 1 || got[0].ID != "keep-me" {
		t.Fatalf("failed preview mutated pending recipes: %+v", got)
	}
}

func TestPendingPluginRecipesConcurrency(t *testing.T) {
	a := newTestApp(t)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 40 {
				a.setPendingPluginRecipes([]PluginRecipe{{
					ID:     fmt.Sprintf("plug-%d-%d", id, j%3),
					Name:   "Concurrent",
					Kind:   rpkg.KindTask,
					Values: map[string]any{"k": j},
				}})
				_ = a.PendingPluginRecipes()
				if j%5 == 0 {
					a.ClearPendingPluginRecipes()
				}
			}
		}(i)
	}
	wg.Wait()
}

type slowModeNetHook struct {
	a *App
}

func (h slowModeNetHook) AttachPluginDNS(id string, port int, scope string, devs []string) error {
	h.a.modeMu.Lock()
	time.Sleep(2 * time.Millisecond)
	h.a.modeMu.Unlock()
	return nil
}
func (h slowModeNetHook) DetachPluginDNS(string) {
	h.a.modeMu.Lock()
	time.Sleep(2 * time.Millisecond)
	h.a.modeMu.Unlock()
}
func (h slowModeNetHook) PluginDNSStats(string) (bool, uint64, uint64) { return false, 0, 0 }
func (h slowModeNetHook) AttachPluginRedirect(context.Context, string, int, int, string, []string, []string) (string, bool, error) {
	return "", false, nil
}
func (h slowModeNetHook) DetachPluginRedirect(context.Context, string) error { return nil }
func (h slowModeNetHook) PluginRedirectState(string) (bool, string, bool)    { return false, "", false }

func TestPreviewAndRestoreSnapshotConcurrentWithRPKGStopNoDeadlock(t *testing.T) {
	ctx := t.Context()
	a := newTestApp(t)
	cfg := a.store.Get()
	m, err := rpkghost.New(rpkghost.Options{
		Root:          filepath.Join(cfg.Plugins.Dir, "rpkg-v1"),
		Runtime:       filepath.Join(cfg.RuntimeDir, "rpkg-v1"),
		Floor:         0,
		HostVersion:   model.Version,
		HostVendor:    "zte",
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
		Network:       slowModeNetHook{a: a},
	})
	if err != nil {
		t.Fatalf("rpkghost.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	a.pluginHost.signed.Store(m)

	svcBytes := demoServicePkg(t)
	if _, err := m.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	netCfg := rpkghost.NetworkConfig{DNSScope: "lan"}
	if _, err := m.Configure(ctx, "zeta-service", rpkghost.ConfigPatch{Network: &netCfg}); err != nil {
		t.Fatal(err)
	}
	snap, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "concurrent-test"})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			for range 25 {
				if _, err := a.PreviewSnapshot(ctx, snap.ID, ""); err != nil {
					t.Errorf("PreviewSnapshot: %v", err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 25 {
				if _, err := a.RPKGStop(ctx, "zeta-service"); err != nil {
					t.Errorf("RPKGStop: %v", err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 10 {
				if _, err := a.RestoreSnapshot(ctx, snap.ID, ""); err != nil {
					t.Errorf("RestoreSnapshot: %v", err)
					return
				}
			}
		}()
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock detected between PreviewSnapshot/RestoreSnapshot and RPKGStop")
	}
}

func TestBackupRestorePersistsPendingPluginRecipesAcrossExec(t *testing.T) {
	ctx := t.Context()
	src := newTestApp(t)
	srcMgr := attachTestRPKGHost(t, src)
	svcBytes := demoServicePkg(t)
	rtBytes := demoRuntimePkg(t)
	if _, err := srcMgr.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := srcMgr.Install(ctx, bytes.NewReader(rtBytes), int64(len(rtBytes)), nil, "example/alpha-runtime", 2); err != nil {
		t.Fatal(err)
	}
	exp, err := src.Backup(ctx, server.BackupRequest{Action: "export", Password: "exec-test-password"})
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config", "config.json")
	runDir := filepath.Join(dir, "run")
	newAtSameDir := func() *App {
		t.Helper()
		appInst, err := New(Options{
			DataDir:    dir,
			ConfigPath: cfgPath,
			RuntimeDir: runDir,
			Plane:      &fakePlane{},
			FreeSpace:  func(string) (int64, error) { return 64 << 20, nil },
		})
		if err != nil {
			t.Fatalf("New at same dataDir: %v", err)
		}
		t.Cleanup(func() { _ = appInst.Close(context.Background()) })
		return appInst
	}

	dst1 := newAtSameDir()
	prev, err := dst1.Backup(ctx, server.BackupRequest{Action: "preview", Password: "exec-test-password", Data: exp.Data})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if _, err := dst1.Backup(ctx, server.BackupRequest{Action: "restore", Password: "exec-test-password", Data: exp.Data, Confirm: prev.Confirm}); err != nil {
		t.Fatalf("restore: %v", err)
	}

	recipePath := filepath.Join(filepath.Dir(dst1.store.Path()), "pending-plugin-recipes.json")
	fi, err := os.Stat(recipePath)
	if err != nil {
		t.Fatalf("pending-plugin-recipes.json missing after restore: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("pending-plugin-recipes.json mode=%o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(recipePath)
	if err != nil {
		t.Fatal(err)
	}
	var disk persistedPluginRecipes
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("invalid persisted JSON: %v", err)
	}
	if disk.RestoreID == "" || disk.RestoreID != dst1.store.Get().RestoreID || len(disk.Recipes) != 2 {
		t.Fatalf("unexpected persisted payload: %+v (config RestoreID=%q)", disk, dst1.store.Get().RestoreID)
	}

	// Simulate syscall.Exec restart with a brand new App pointing at the same dataDir.
	dst2 := newAtSameDir()
	dst2Mgr := attachTestRPKGHost(t, dst2)
	got := dst2.PendingPluginRecipes()
	if len(got) != 2 || got[0].ID != "alpha-runtime" || got[1].ID != "zeta-service" {
		t.Fatalf("brand new App lost pending recipes across exec: %+v", got)
	}

	// Applying one recipe updates the persisted file atomically to the remaining recipe.
	if _, err := dst2Mgr.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := dst2.ApplyPluginRecipeConfig(ctx, "zeta-service"); err != nil {
		t.Fatalf("ApplyPluginRecipeConfig: %v", err)
	}
	raw2, err := os.ReadFile(recipePath)
	if err != nil {
		t.Fatalf("recipe file missing after partial apply: %v", err)
	}
	var disk2 persistedPluginRecipes
	if err := json.Unmarshal(raw2, &disk2); err != nil || len(disk2.Recipes) != 1 || disk2.Recipes[0].ID != "alpha-runtime" {
		t.Fatalf("unexpected persisted recipes after partial apply: err=%v payload=%+v", err, disk2)
	}

	// ClearPendingPluginRecipes removes the persisted file.
	dst2.ClearPendingPluginRecipes()
	if _, err := os.Stat(recipePath); !os.IsNotExist(err) {
		t.Fatalf("expected persisted file removed after ClearPendingPluginRecipes, err=%v", err)
	}

	// Corrupt file is quarantined cleanly without failing App startup.
	if err := os.WriteFile(recipePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst3 := newAtSameDir()
	if len(dst3.PendingPluginRecipes()) != 0 {
		t.Fatalf("expected empty pending recipes after corrupt file quarantine, got %+v", dst3.PendingPluginRecipes())
	}
	if _, err := os.Stat(recipePath + ".corrupt"); err != nil {
		t.Fatalf("expected corrupt file quarantined to .corrupt: %v", err)
	}
}

func TestApplyPluginRecipeAtomicUpgradeAndMissingSchema(t *testing.T) {
	ctx := t.Context()
	a := newTestApp(t)
	m := attachTestRPKGHost(t, a)

	// Target plugin upgraded field "note" from text to secret.
	upgradedPkg := packBackupTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "upgrade-plug",
		Name:    "Upgrade Plug",
		Version: "2.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
	}, &rpkg.UISchema{
		Fields: []rpkg.UIField{
			{Key: "mode", Label: "Mode", Type: "text", Default: "normal"},
			{Key: "note", Label: "Note", Type: "secret", Secret: true},
		},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nexit 0\n"})
	if _, err := m.Install(ctx, bytes.NewReader(upgradedPkg), int64(len(upgradedPkg)), nil, "example/upgrade", 1); err != nil {
		t.Fatal(err)
	}
	const targetSecret = "target-upgraded-secret-xyz"
	if _, err := m.Configure(ctx, "upgrade-plug", rpkghost.ConfigPatch{
		Values: map[string]any{"mode": "normal", "note": targetSecret},
	}); err != nil {
		t.Fatal(err)
	}

	// Schema-less runtime plugin.
	rtBytes := demoRuntimePkg(t)
	if _, err := m.Install(ctx, bytes.NewReader(rtBytes), int64(len(rtBytes)), nil, "example/alpha-runtime", 2); err != nil {
		t.Fatal(err)
	}

	a.setPendingPluginRecipes([]PluginRecipe{
		{
			ID:     "upgrade-plug",
			Name:   "Upgrade Plug",
			Kind:   rpkg.KindService,
			Values: map[string]any{"mode": "fast", "note": "old-plaintext-value"},
		},
		{
			ID:     "alpha-runtime",
			Name:   "Alpha Runtime",
			Kind:   rpkg.KindRuntime,
			Values: map[string]any{"k": "v"},
		},
	})

	if _, err := a.ApplyPluginRecipeConfig(ctx, "upgrade-plug"); err != nil {
		t.Fatalf("ApplyPluginRecipeConfig upgrade-plug: %v", err)
	}
	valRaw, err := os.ReadFile(filepath.Join(a.store.Get().Plugins.Dir, "rpkg-v1", "upgrade-plug", "values.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(valRaw, []byte(targetSecret)) || bytes.Contains(valRaw, []byte("old-plaintext-value")) || !bytes.Contains(valRaw, []byte("fast")) {
		t.Fatalf("upgraded secret field was not preserved: %s", valRaw)
	}

	// Missing schema with non-empty recipe values must fail and keep recipe pending.
	if _, err := a.ApplyPluginRecipeConfig(ctx, "alpha-runtime"); err == nil {
		t.Fatal("expected error applying recipe values to schema-less plugin")
	}
	rem := a.PendingPluginRecipes()
	if len(rem) != 1 || rem[0].ID != "alpha-runtime" {
		t.Fatalf("failed missing-schema apply dropped pending recipe: %+v", rem)
	}
}

func TestCaptureSettingsWithRecipesValidatesAtExport(t *testing.T) {
	a := newTestApp(t)
	if _, err := a.captureSettingsWithRecipes(a.store.Get(), []PluginRecipe{{ID: "../bad-id"}}); err == nil {
		t.Fatal("expected export-time validation error for invalid plugin recipe ID")
	}
}

func TestBackupRestoreRecipesAtomicBeforeConfigAndHeadroom(t *testing.T) {
	ctx := t.Context()
	src := newTestApp(t)
	srcMgr := attachTestRPKGHost(t, src)
	svcBytes := demoServicePkg(t)
	if _, err := srcMgr.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	if err := src.store.Update(func(c *config.Config) error {
		c.Adblock.Blacklist = []string{"recipe-atomic.example.net"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exp, err := src.Backup(ctx, server.BackupRequest{Action: "export"})
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	// (a) Unconditional flash headroom check when recipes exist even if adblock lists didn't change.
	lowSpace := newTestApp(t)
	lowSpace.freeFunc = func(string) (int64, error) { return 5 << 20, nil }
	prevLow, err := lowSpace.Backup(ctx, server.BackupRequest{Action: "preview", Data: exp.Data})
	if err != nil {
		t.Fatalf("low-space preview: %v", err)
	}
	if _, err := lowSpace.Backup(ctx, server.BackupRequest{Action: "restore", Data: exp.Data, Confirm: prevLow.Confirm}); err == nil || !strings.Contains(err.Error(), "闪存可用空间不足") {
		t.Fatalf("expected flash headroom error with unchanged adblock and plugin recipes, got %v", err)
	}
	if lowSpace.store.Get().RestoreID != "" || len(lowSpace.PendingPluginRecipes()) != 0 {
		t.Fatalf("low-space restore mutated state: restoreID=%q pending=%v", lowSpace.store.Get().RestoreID, lowSpace.PendingPluginRecipes())
	}

	// (b) Failed recipe write leaves config uncommitted and returns error cleanly.
	failWrite := newTestApp(t)
	recipePath := failWrite.pendingPluginRecipesPath()
	if err := os.Mkdir(recipePath, 0o700); err != nil {
		t.Fatal(err)
	}
	prevFail, err := failWrite.Backup(ctx, server.BackupRequest{Action: "preview", Data: exp.Data})
	if err != nil {
		t.Fatalf("fail-write preview: %v", err)
	}
	if _, err := failWrite.Backup(ctx, server.BackupRequest{Action: "restore", Data: exp.Data, Confirm: prevFail.Confirm}); err == nil {
		t.Fatal("expected restore failure when pending-plugin-recipes.json cannot be written")
	}
	if failWrite.store.Get().RestoreID != "" || len(failWrite.store.Get().Adblock.Blacklist) != 0 {
		t.Fatalf("config committed despite recipe write failure: restoreID=%q blacklist=%v",
			failWrite.store.Get().RestoreID, failWrite.store.Get().Adblock.Blacklist)
	}

	// (c) Failed store.Update rolls back staged pending-plugin-recipes.json (both new and pre-existing).
	rollbackApp := newTestApp(t)
	if err := rollbackApp.store.Update(func(c *config.Config) error {
		c.RestoreID = "committed-before-fail"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	oldPayload, _ := json.Marshal(persistedPluginRecipes{
		RestoreID: "committed-before-fail",
		Recipes:   []PluginRecipe{{ID: "keep-old", Name: "Keep Old", Version: "1.0.0", Kind: rpkg.KindTask}},
	})
	if err := os.WriteFile(rollbackApp.pendingPluginRecipesPath(), oldPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	rollbackApp.loadPendingPluginRecipes("")
	// store.Update refuses further writes once RestoreID changed (restarting state).
	prevRb, err := rollbackApp.Backup(ctx, server.BackupRequest{Action: "preview", Data: exp.Data})
	if err != nil {
		t.Fatalf("rollback preview: %v", err)
	}
	if _, err := rollbackApp.Backup(ctx, server.BackupRequest{Action: "restore", Data: exp.Data, Confirm: prevRb.Confirm}); err == nil {
		t.Fatal("expected store.Update failure in restarting state")
	}
	gotDisk, err := os.ReadFile(rollbackApp.pendingPluginRecipesPath())
	if err != nil {
		t.Fatalf("old pending recipes file was lost on failed store.Update: %v", err)
	}
	var rbDisk persistedPluginRecipes
	if err := json.Unmarshal(gotDisk, &rbDisk); err != nil || rbDisk.RestoreID != "committed-before-fail" || len(rbDisk.Recipes) != 1 || rbDisk.Recipes[0].ID != "keep-old" {
		t.Fatalf("pending recipes file was not rolled back: err=%v disk=%+v", err, rbDisk)
	}
	if gotMem := rollbackApp.PendingPluginRecipes(); len(gotMem) != 1 || gotMem[0].ID != "keep-old" {
		t.Fatalf("in-memory pending recipes mutated on failed store.Update: %+v", gotMem)
	}

	// (d) Stale RestoreID reconciliation in recoverRestore().
	reconcileApp := newTestApp(t)
	staleRaw, _ := json.Marshal(persistedPluginRecipes{
		RestoreID: "stale-aborted-restore",
		Recipes:   []PluginRecipe{{ID: "stale-plug", Name: "Stale", Version: "1.0.0", Kind: rpkg.KindTask}},
	})
	if err := os.WriteFile(reconcileApp.pendingPluginRecipesPath(), staleRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileApp.recoverRestore(); err != nil {
		t.Fatalf("recoverRestore stale: %v", err)
	}
	if _, err := os.Stat(reconcileApp.pendingPluginRecipesPath()); !os.IsNotExist(err) {
		t.Fatalf("expected stale pending-plugin-recipes.json removed, err=%v", err)
	}
	if len(reconcileApp.PendingPluginRecipes()) != 0 {
		t.Fatalf("stale recipes were loaded: %+v", reconcileApp.PendingPluginRecipes())
	}

	if err := reconcileApp.store.Update(func(c *config.Config) error {
		c.RestoreID = "committed-id-1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	goodRaw, _ := json.Marshal(persistedPluginRecipes{
		RestoreID: "committed-id-1",
		Recipes:   []PluginRecipe{{ID: "good-plug", Name: "Good", Version: "1.0.0", Kind: rpkg.KindTask}},
	})
	if err := os.WriteFile(reconcileApp.pendingPluginRecipesPath(), goodRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileApp.recoverRestore(); err != nil {
		t.Fatalf("recoverRestore matching: %v", err)
	}
	if got := reconcileApp.PendingPluginRecipes(); len(got) != 1 || got[0].ID != "good-plug" {
		t.Fatalf("matching recipes not loaded: %+v", got)
	}
	// Mismatched RestoreID when another restore committed must discard file without replacing memory.
	otherRaw, _ := json.Marshal(persistedPluginRecipes{
		RestoreID: "other-restore-id",
		Recipes:   []PluginRecipe{{ID: "other-plug", Name: "Other", Version: "1.0.0", Kind: rpkg.KindTask}},
	})
	if err := os.WriteFile(reconcileApp.pendingPluginRecipesPath(), otherRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileApp.recoverRestore(); err != nil {
		t.Fatalf("recoverRestore mismatched: %v", err)
	}
	if _, err := os.Stat(reconcileApp.pendingPluginRecipesPath()); !os.IsNotExist(err) {
		t.Fatalf("expected mismatched pending-plugin-recipes.json removed, err=%v", err)
	}
	if got := reconcileApp.PendingPluginRecipes(); len(got) != 1 || got[0].ID != "good-plug" {
		t.Fatalf("mismatched file overwrote valid in-memory recipes: %+v", got)
	}
}

func TestApplyPluginRecipeConfigGenerationGuard(t *testing.T) {
	ctx := t.Context()
	a := newTestApp(t)
	m := attachTestRPKGHost(t, a)
	svcBytes := demoServicePkg(t)
	if _, err := m.Install(ctx, bytes.NewReader(svcBytes), int64(len(svcBytes)), nil, "example/zeta-service", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(ctx, "zeta-service", rpkghost.ConfigPatch{
		Values: map[string]any{"mode": "balanced", "port": 9000},
	}); err != nil {
		t.Fatal(err)
	}

	a.setPendingPluginRecipes([]PluginRecipe{{
		ID:     "zeta-service",
		Name:   "Zeta Service",
		Kind:   rpkg.KindService,
		Values: map[string]any{"mode": "fast", "port": 18080},
	}})

	// Hold pluginHost.mu so ApplyPluginRecipeConfig captures (recipe, oldGen) and waits.
	a.pluginHost.mu.Lock()
	errCh := make(chan error, 1)
	go func() {
		_, err := a.ApplyPluginRecipeConfig(ctx, "zeta-service")
		errCh <- err
	}()
	// Wait briefly for the goroutine to capture the snapshot and block on pluginHost.mu.
	time.Sleep(30 * time.Millisecond)

	// Simulate a concurrent restore replacing pending recipes.
	a.setPendingPluginRecipes([]PluginRecipe{
		{ID: "alpha-runtime", Name: "Alpha Runtime", Kind: rpkg.KindRuntime},
		{ID: "zeta-service", Name: "Zeta Service", Kind: rpkg.KindService, Values: map[string]any{"mode": "balanced", "port": 19090}},
	})
	a.pluginHost.mu.Unlock()

	if err := <-errCh; err == nil {
		t.Fatal("expected ApplyPluginRecipeConfig to abort on generation mismatch")
	}
	// Stale values must NOT have been applied.
	inv := m.List()
	if len(inv.Items) != 1 || inv.Items[0].Config["mode"] != "balanced" || inv.Items[0].Config["port"] != int64(9000) {
		t.Fatalf("stale recipe applied despite concurrent restore: %+v", inv.Items)
	}
	// Newly restored recipe set must remain intact.
	rem := a.PendingPluginRecipes()
	if len(rem) != 2 || rem[0].ID != "alpha-runtime" || rem[1].ID != "zeta-service" || rem[1].Values["port"] != float64(19090) {
		t.Fatalf("concurrently restored recipes were clobbered: %+v", rem)
	}

	// Verify removePendingPluginRecipeIfGen ignores stale gen even across Clear + re-restore (no ABA).
	_, staleGen, ok := a.lookupPendingPluginRecipe("zeta-service")
	if !ok {
		t.Fatal("expected zeta-service recipe present")
	}
	a.ClearPendingPluginRecipes()
	a.setPendingPluginRecipes([]PluginRecipe{
		{ID: "zeta-service", Name: "Zeta Service", Kind: rpkg.KindService, Values: map[string]any{"mode": "fast", "port": 19999}},
	})
	if a.removePendingPluginRecipeIfGen("zeta-service", staleGen) {
		t.Fatal("removePendingPluginRecipeIfGen deleted recipe with stale generation")
	}
	if got := a.PendingPluginRecipes(); len(got) != 1 || got[0].Values["port"] != float64(19999) {
		t.Fatalf("freshly restored recipe lost after stale removal: %+v", got)
	}
}

func TestExportSnapshotValidatesPluginRecipes(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	snap, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "oversized-recipes"})
	if err != nil {
		t.Fatal(err)
	}
	tooMany := make([]PluginRecipe, maxBackupPluginRecipes+1)
	for i := range tooMany {
		tooMany[i] = PluginRecipe{ID: fmt.Sprintf("plug-%03d", i), Name: "P", Version: "1.0.0", Kind: rpkg.KindTask}
	}
	p := portableSettings{
		Created:       time.Now().UTC(),
		PluginRecipes: tooMany,
	}
	gz, err := gzipPortableSettings(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.snapshotFilePath(snap.ID), gz, 0o600); err != nil {
		t.Fatal(err)
	}
	a.snapMu.Lock()
	idx, err := a.loadSnapshotIndexLocked()
	if err != nil {
		a.snapMu.Unlock()
		t.Fatal(err)
	}
	for i := range idx.Snapshots {
		if idx.Snapshots[i].ID == snap.ID {
			idx.Snapshots[i].SizeBytes = int64(len(gz))
			idx.Snapshots[i].SHA256 = ""
		}
	}
	err = a.saveSnapshotIndexLocked(idx)
	a.snapMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := a.ExportSnapshot(snap.ID, ""); err == nil {
		t.Fatal("expected ExportSnapshot to reject snapshot with oversized plugin_recipes")
	}
}

func TestBackupRestoreHeadroomIncludesOldRecipes(t *testing.T) {
	ctx := t.Context()
	src := newTestApp(t)
	newRecipes := []PluginRecipe{{
		ID:      "new-plug",
		Name:    "New Plug",
		Version: "1.0.0",
		Kind:    rpkg.KindTask,
		Values:  map[string]any{"note": strings.Repeat("n", 2048)},
	}}
	p, err := src.captureSettingsWithRecipes(src.store.Get(), newRecipes)
	if err != nil {
		t.Fatalf("captureSettingsWithRecipes: %v", err)
	}
	exp, err := (server.BackupRequest{Action: "export"}).Seal(p)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	target := newTestApp(t)
	if err := target.store.UpdateHotRestore(func(c *config.Config) error {
		c.RestoreID = "prev-restore-id"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	oldRecipes := make([]PluginRecipe, 0, 20)
	for i := range 20 {
		oldRecipes = append(oldRecipes, PluginRecipe{
			ID:      fmt.Sprintf("old-plug-%02d", i),
			Name:    "Old Plug",
			Version: "1.0.0",
			Kind:    rpkg.KindTask,
			Values:  map[string]any{"blob": strings.Repeat("x", 4096)},
		})
	}
	oldPayload, err := json.Marshal(persistedPluginRecipes{
		RestoreID: "prev-restore-id",
		Recipes:   oldRecipes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target.pendingPluginRecipesPath(), oldPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := target.store.Get()
	p.apply(&cfg)
	cfg.DNS.CacheSize = target.clampDNSCacheSize(cfg.DNS.CacheSize)
	configData, err := util.EncodeJSON(cfg)
	if err != nil {
		t.Fatal(err)
	}
	newPayload, err := json.Marshal(persistedPluginRecipes{
		RestoreID: strings.Repeat("a", 36), // util.RandomToken(18) -> 36 hex chars
		Recipes:   newRecipes,
	})
	if err != nil {
		t.Fatal(err)
	}
	floorWithoutOld := max(5<<20, cfg.Plugins.FlashFloorBytes) + int64(len(configData)) + int64(len(newPayload)) + 65536
	adData, err := json.Marshal(adStore{Version: 1, Lists: p.Lists})
	if err != nil {
		t.Fatal(err)
	}
	adNeed := int64(len(adData))
	freeOnlyNewFits := floorWithoutOld + adNeed + int64(len(oldPayload))/2
	freeBothFit := floorWithoutOld + adNeed + int64(len(oldPayload)) + 1

	// When free space fits new recipes but NOT oldRecipes + newRecipes, restore must fail.
	target.freeFunc = func(string) (int64, error) { return freeOnlyNewFits, nil }
	prev, err := target.Backup(ctx, server.BackupRequest{Action: "preview", Data: exp.Data})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if _, err := target.Backup(ctx, server.BackupRequest{Action: "restore", Data: exp.Data, Confirm: prev.Confirm}); err == nil || !strings.Contains(err.Error(), "闪存可用空间不足") {
		t.Fatalf("expected flash headroom error covering recipes.old + new recipes, got %v", err)
	}
	if target.store.Get().RestoreID != "prev-restore-id" {
		t.Fatalf("restore committed despite insufficient peak headroom: restoreID=%q", target.store.Get().RestoreID)
	}
	gotDisk, err := os.ReadFile(target.pendingPluginRecipesPath())
	if err != nil || !bytes.Equal(gotDisk, oldPayload) {
		t.Fatalf("old pending-plugin-recipes.json was modified on rejected restore: err=%v len=%d", err, len(gotDisk))
	}

	// Restoring with enough free space for both recipes.old and newPayload succeeds.
	target.freeFunc = func(string) (int64, error) { return freeBothFit, nil }
	prev2, err := target.Backup(ctx, server.BackupRequest{Action: "preview", Data: exp.Data})
	if err != nil {
		t.Fatalf("preview2: %v", err)
	}
	if _, err := target.Backup(ctx, server.BackupRequest{Action: "restore", Data: exp.Data, Confirm: prev2.Confirm}); err != nil {
		t.Fatalf("restore with sufficient peak headroom failed: %v", err)
	}
}

func TestBackupPluginRecipesRuntimeFirstSorting(t *testing.T) {
	ctx := t.Context()
	src := newTestApp(t)
	srcMgr := attachTestRPKGHost(t, src)

	packSimple := func(id, kind string) []byte {
		t.Helper()
		dir := t.TempDir()
		manifest := rpkg.Manifest{
			Format:  1,
			ID:      id,
			Name:    id,
			Version: "1.0.0",
			Arch:    rpkg.ArchAny,
			Kind:    kind,
			Entry:   "bin/run.sh",
		}
		mb, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o644)
		_ = os.WriteFile(filepath.Join(dir, "bin", "run.sh"), []byte("#!/bin/sh\n"), 0o755)
		var buf bytes.Buffer
		if _, err := rpkg.Pack(ctx, dir, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	for _, p := range []struct{ id, kind string }{
		{"alpha-service", rpkg.KindService},
		{"zteplus-box", rpkg.KindRuntime},
		{"beta-task", rpkg.KindTask},
		{"aardvark-rt", rpkg.KindRuntime},
	} {
		raw := packSimple(p.id, p.kind)
		if _, err := srcMgr.Install(ctx, bytes.NewReader(raw), int64(len(raw)), nil, "example/"+p.id, 1); err != nil {
			t.Fatal(err)
		}
	}

	exported := src.capturePluginRecipes()
	wantIDs := []string{"aardvark-rt", "zteplus-box", "alpha-service", "beta-task"}
	if len(exported) != len(wantIDs) {
		t.Fatalf("exported len=%d want %d: %+v", len(exported), len(wantIDs), exported)
	}
	for i, want := range wantIDs {
		if exported[i].ID != want {
			t.Fatalf("exported[%d]=%q want %q (all=%+v)", i, exported[i].ID, want, exported)
		}
	}

	// Simulate loading a legacy v2.1.0 persisted file sorted alphabetically (alpha-service before zteplus-box).
	dst := newTestApp(t)
	legacyRaw, err := json.Marshal(persistedPluginRecipes{
		RestoreID: dst.store.Get().RestoreID,
		Recipes: []PluginRecipe{
			{ID: "alpha-service", Name: "Alpha", Version: "1.0.0", Kind: rpkg.KindService},
			{ID: "beta-task", Name: "Beta", Version: "1.0.0", Kind: rpkg.KindTask},
			{ID: "zteplus-box", Name: "ZTEPlus Box", Version: "1.2.0", Kind: rpkg.KindRuntime},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst.pendingPluginRecipesPath(), legacyRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	dst.loadPendingPluginRecipes("")
	pending := dst.PendingPluginRecipes()
	if len(pending) != 3 || pending[0].ID != "zteplus-box" || pending[1].ID != "alpha-service" || pending[2].ID != "beta-task" {
		t.Fatalf("loaded legacy pending recipes not runtime-first: %+v", pending)
	}
}
