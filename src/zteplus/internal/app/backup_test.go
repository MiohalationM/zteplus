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

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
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
