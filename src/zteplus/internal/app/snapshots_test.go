package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dataplane"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

func TestSnapshotsCRUDPinAndExport(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	// Empty state.
	list, err := a.ListSnapshots()
	if err != nil {
		t.Fatalf("ListSnapshots: %v", err)
	}
	if list.Count != 0 || list.MaxCount != MaxSnapshots || list.MaxBytes != MaxSnapshotsBytes || list.TotalBytes != 0 || list.HasBaseline {
		t.Fatalf("unexpected empty list: %+v", list)
	}

	// Create normal manual snapshot -> has_baseline remains false.
	s1, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "daily-check", Note: "before tweaks", Source: "manual",
	})
	if err != nil {
		t.Fatalf("CreateSnapshot s1: %v", err)
	}
	if s1.ID == "" || s1.Name != "daily-check" || s1.Source != "manual" || s1.Pinned || s1.SizeBytes <= 0 || s1.SHA256 == "" {
		t.Fatalf("unexpected s1: %+v", s1)
	}
	// Verify file layout: <dir>/snapshots/index.json & <id>.snap.gz.
	snapDir := filepath.Join(filepath.Dir(a.store.Path()), "snapshots")
	if _, err := os.Stat(filepath.Join(snapDir, "index.json")); err != nil {
		t.Fatalf("index.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snapDir, s1.ID+".snap.gz")); err != nil {
		t.Fatalf(".snap.gz missing: %v", err)
	}
	list, err = a.ListSnapshots()
	if err != nil || list.Count != 1 || list.HasBaseline {
		t.Fatalf("list after s1: %+v err=%v", list, err)
	}

	// Create pinned baseline snapshot -> has_baseline becomes true.
	s2, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "baseline", Note: "known good", Source: "ai", Pinned: true,
	})
	if err != nil {
		t.Fatalf("CreateSnapshot baseline: %v", err)
	}
	if !s2.Pinned || s2.Source != "ai" {
		t.Fatalf("unexpected s2: %+v", s2)
	}
	list, err = a.ListSnapshots()
	if err != nil || list.Count != 2 || !list.HasBaseline || list.TotalBytes != s1.SizeBytes+s2.SizeBytes {
		t.Fatalf("list after baseline: %+v err=%v", list, err)
	}

	// Deleting a pinned snapshot without force must be refused.
	if err := a.DeleteSnapshot(s2.ID, false); err == nil {
		t.Fatal("expected deleting pinned snapshot without force to fail")
	}

	// Unpin then pin again.
	unpinned, err := a.PinSnapshot(s2.ID, false)
	if err != nil || unpinned.Pinned {
		t.Fatalf("PinSnapshot(false): %+v err=%v", unpinned, err)
	}
	repinned, err := a.PinSnapshot(s2.ID, true)
	if err != nil || !repinned.Pinned {
		t.Fatalf("PinSnapshot(true): %+v err=%v", repinned, err)
	}

	// Export as ZTEP0 (empty password) and ZTEP1 (with password).
	exp0, meta0, err := a.ExportSnapshot(s2.ID, "")
	if err != nil || exp0.Encrypted || !bytes.HasPrefix(exp0.Data, []byte("ZTEP0")) || meta0.ID != s2.ID {
		t.Fatalf("ExportSnapshot ZTEP0: enc=%v meta=%+v err=%v", exp0.Encrypted, meta0, err)
	}
	var decoded portableSettings
	if err := (server.BackupRequest{Data: exp0.Data}).Open(&decoded); err != nil {
		t.Fatalf("open exported ZTEP0: %v", err)
	}
	exp1, _, err := a.ExportSnapshot(s2.ID, "pin99")
	if err != nil || !exp1.Encrypted || !bytes.HasPrefix(exp1.Data, []byte("ZTEP1")) {
		t.Fatalf("ExportSnapshot ZTEP1: enc=%v err=%v", exp1.Encrypted, err)
	}
	if err := (server.BackupRequest{Data: exp1.Data, Password: "pin99"}).Open(&decoded); err != nil {
		t.Fatalf("open exported ZTEP1: %v", err)
	}

	// Invalid IDs are rejected cleanly (path traversal guard).
	for _, bad := range []string{"", "../config", "a/b", "snap with spaces"} {
		if _, err := a.PreviewSnapshot(ctx, bad, ""); err == nil {
			t.Fatalf("PreviewSnapshot accepted invalid id %q", bad)
		}
		if err := a.DeleteSnapshot(bad, true); err == nil {
			t.Fatalf("DeleteSnapshot accepted invalid id %q", bad)
		}
	}
	if err := a.DeleteSnapshot("nonexistent-id", false); !errors.Is(err, server.ErrSnapshotNotFound) {
		t.Fatalf("missing snapshot err=%v want ErrSnapshotNotFound", err)
	}

	// Force-deleting pinned snapshot succeeds and removes its .snap.gz file.
	if err := a.DeleteSnapshot(s2.ID, true); err != nil {
		t.Fatalf("DeleteSnapshot force: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snapDir, s2.ID+".snap.gz")); !os.IsNotExist(err) {
		t.Fatalf("deleted snapshot file still exists: %v", err)
	}
}

func TestSnapshotsEvictionRollingAutoAndFlashFloor(t *testing.T) {
	freeBytes := &atomic.Int64{}
	freeBytes.Store(16 << 20) // 16 MiB free

	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		FreeSpace:          func(string) (int64, error) { return freeBytes.Load(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, a.store.Get().Dataplane.BrIface)
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	ctx := t.Context()

	// 1. Create 1 pinned baseline + 3 manual snapshots + 1 auto-before-push = 5 slots.
	pinned, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "baseline", Source: "manual", Pinned: true})
	if err != nil {
		t.Fatal(err)
	}
	u1, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "u1", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "u2", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	u3, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "u3", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	auto1, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "auto-before-push", Source: "auto"})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Repeated rolling auto-before-push MUST replace auto1 in place without evicting u1..u3 or pinned!
	auto2, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "auto-before-push", Source: "auto"})
	if err != nil {
		t.Fatalf("rolling auto-before-push replace failed: %v", err)
	}
	if auto2.ID == auto1.ID {
		t.Fatal("expected new rolling auto snapshot ID")
	}
	list, err := a.ListSnapshots()
	if err != nil || list.Count != MaxSnapshots {
		t.Fatalf("count=%d want %d (err=%v)", list.Count, MaxSnapshots, err)
	}
	ids := map[string]bool{}
	for _, s := range list.Snapshots {
		ids[s.ID] = true
	}
	if ids[auto1.ID] || !ids[auto2.ID] || !ids[pinned.ID] || !ids[u1.ID] || !ids[u2.ID] || !ids[u3.ID] {
		t.Fatalf("rolling auto replacement evicted wrong snapshot: ids=%v", ids)
	}
	if _, err := os.Stat(a.snapshotFilePath(auto1.ID)); !os.IsNotExist(err) {
		t.Fatalf("old rolling auto file %s was not cleaned up", auto1.ID)
	}

	// 3. Adding a 6th manual snapshot evicts oldest NON-pinned (u1), NEVER evicting pinned baseline!
	u4, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "u4", Source: "manual"})
	if err != nil {
		t.Fatalf("6th snapshot failed: %v", err)
	}
	list, _ = a.ListSnapshots()
	ids = map[string]bool{}
	for _, s := range list.Snapshots {
		ids[s.ID] = true
	}
	if list.Count != MaxSnapshots || ids[u1.ID] || !ids[pinned.ID] || !ids[u4.ID] {
		t.Fatalf("eviction failed to evict oldest non-pinned u1 while preserving pinned: %v", ids)
	}

	// 4. Pin all remaining 5 snapshots -> creating another MUST fail with exact Chinese error!
	for _, s := range list.Snapshots {
		if _, err := a.PinSnapshot(s.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "overflow", Source: "manual"}); err == nil ||
		err.Error() != "快照数量或空间已达上限，且现有快照均已锁定或受保护，请先解锁或删除旧快照" {
		t.Fatalf("all-pinned overflow err=%v", err)
	}

	// 5. Unpin one slot, then drop free space below 2.5 MiB JFFS2 floor -> MUST refuse!
	if _, err := a.PinSnapshot(u4.ID, false); err != nil {
		t.Fatal(err)
	}
	freeBytes.Store(config.DefaultFlashFloorBytes + 1024) // below floor + gz + 65536
	if _, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "low-flash", Source: "manual"}); err == nil || !strings.Contains(err.Error(), "闪存") {
		t.Fatalf("low flash space should fail cleanly, got err=%v", err)
	}
}

func TestSnapshotSkipsIPv6WhenEngineBlocked(t *testing.T) {
	app := newTestApp(t)
	runner := &fakeCmdRunner{}
	app.ip6 = stewards.NewIPv6Guard(runner)
	if err := app.store.Update(func(cfg *config.Config) error {
		cfg.IPv6 = []config.IPv6Rule{{ID: "test", Suffix: "::2", Proto: "tcp", Ports: []int{443}, Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := app.CreateSnapshot(t.Context(), server.SnapshotCreateRequest{Name: "v6", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	if err := app.store.Update(func(cfg *config.Config) error {
		cfg.IPv6 = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.setDPEngineFailed(errors.New("unsupported ip6tables"))
	result, err := app.RestoreSnapshot(t.Context(), snapshot.ID, "")
	if err != nil || !result.Restored || len(app.IPv6Rules()) != 1 {
		t.Fatalf("restore failed: %+v, %v", result, err)
	}
	if len(runner.calls) != 0 || !strings.Contains(strings.Join(result.Warnings, "\n"), "IPv6 规则热加载已跳过") {
		t.Fatalf("commands=%v, warnings=%v", runner.calls, result.Warnings)
	}
}

func TestSnapshotPreviewAndHotRestoreInProcess(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	// Seed rich baseline config.
	const mac = "02:aa:bb:cc:dd:11"
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "race"
		c.DNS.AntiPollution = true
		c.DNS.Hosts = []config.DNSHost{{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true}}
		c.Adblock.Enabled = true
		c.Adblock.Whitelist = []string{"allow-base.example"}
		c.Adblock.Blacklist = []string{"block-base.example"}
		c.Devices = map[string]config.DeviceOverride{
			mac: {Alias: "Baseline-PC", Role: model.RoleDirectClean},
		}
		c.WOL = []config.WOLDevice{{ID: "wol-nas", Name: "NAS", MAC: mac, Port: 9}}
		c.IPv6 = []config.IPv6Rule{{ID: "v6-base", Name: "BaseNAS", Suffix: "::1111", Ports: []int{443}, Proto: "tcp", Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.SetManualRules([]string{"allow-base.example"}, []string{"block-base.example"})
	a.devs.ReplaceOverrides(a.store.Get().Devices)
	if err := a.commitAd(0, &snapshot{Text: "base-ad.example"}, true, false); err != nil {
		t.Fatal(err)
	}

	baseline, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "baseline", Note: "clean baseline", Source: "ai", Pinned: true,
	})
	if err != nil {
		t.Fatalf("create baseline: %v", err)
	}

	// Mutate live configuration substantially after baseline.
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "failover"
		c.DNS.AntiPollution = false
		c.DNS.Hosts = []config.DNSHost{
			{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true},
			{Domain: "dev.lan", IP: "192.168.5.20", Enabled: true},
		}
		c.Adblock.Enabled = false
		c.Adblock.Whitelist = []string{"allow-new.example"}
		c.Adblock.Blacklist = nil
		c.Devices = map[string]config.DeviceOverride{
			mac: {Alias: "Mutated-PC", Role: model.RoleGlobal},
		}
		c.WOL = nil
		c.IPv6 = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.SetFiltering(false)
	a.dns.SetManualRules([]string{"allow-new.example"}, nil)
	a.devs.ReplaceOverrides(a.store.Get().Devices)
	if err := a.commitAd(0, &snapshot{Text: "new-ad.example"}, true, false); err != nil {
		t.Fatal(err)
	}

	// Preview shows clear diffs without mutating live config.
	prev, err := a.PreviewSnapshot(ctx, baseline.ID, "")
	if err != nil {
		t.Fatalf("PreviewSnapshot: %v", err)
	}
	if !prev.Valid || len(prev.Changes) < 5 {
		t.Fatalf("expected valid preview with multiple diffs, got %+v", prev)
	}
	joinedDiff := strings.Join(prev.Changes, "\n")
	for _, want := range []string{"dns.strategy", "adblock.enabled", "ipv6_rules", "devices"} {
		if !strings.Contains(joinedDiff, want) {
			t.Fatalf("preview diff missing %q:\n%s", want, joinedDiff)
		}
	}
	if a.store.Get().DNS.Strategy != "failover" {
		t.Fatal("PreviewSnapshot mutated live config")
	}

	// Hot-restore in-process!
	res, err := a.RestoreSnapshot(ctx, baseline.ID, "")
	if err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if !res.Restored || res.Restarted {
		t.Fatalf("expected Restored=true Restarted=false, got %+v", res)
	}

	// Verify persisted AND in-memory state hot-reloaded cleanly!
	cfg := a.store.Get()
	if cfg.DNS.Strategy != "race" || !cfg.DNS.AntiPollution || len(cfg.DNS.Hosts) != 1 || cfg.DNS.Hosts[0].Domain != "nas.lan" {
		t.Fatalf("DNS config not restored: %+v", cfg.DNS)
	}
	if !cfg.Adblock.Enabled || !a.dns.Filtering() || len(cfg.IPv6) != 1 || cfg.IPv6[0].ID != "v6-base" || len(cfg.WOL) != 1 {
		t.Fatalf("adblock/ipv6/wol not restored: ad=%v filtering=%v ipv6=%+v wol=%+v", cfg.Adblock.Enabled, a.dns.Filtering(), cfg.IPv6, cfg.WOL)
	}
	wl, bl := a.ManualRules()
	if len(wl) != 1 || wl[0] != "allow-base.example" || len(bl) != 1 || bl[0] != "block-base.example" {
		t.Fatalf("live dnsguard manual rules not hot-reloaded: wl=%v bl=%v", wl, bl)
	}
	if dec, err := a.lookupAd("base-ad.example"); err != nil || dec.Decision != "blocked" {
		t.Fatalf("live adblock feed not hot-reloaded: dec=%+v err=%v", dec, err)
	}
	if dec, err := a.lookupAd("new-ad.example"); err != nil || dec.Decision != "allowed" {
		t.Fatalf("stale mutated adblock rule survived hot-reload: dec=%+v err=%v", dec, err)
	}
	if dev, ok := a.devs.Get(mac); !ok || dev.Alias != "Baseline-PC" || dev.Role != model.RoleDirectClean {
		t.Fatalf("live DeviceRegistry not hot-reloaded: ok=%v dev=%+v", ok, dev)
	}
	if activeV6 := a.ip6.ActiveRules(); len(activeV6) != 1 || activeV6[0].ID != "v6-base" {
		t.Fatalf("live IPv6Guard not hot-reloaded: %+v", activeV6)
	}

	// CRITICAL: Store MUST remain writable in-process after hot-restore (NOT locked in "服务正在重启")!
	if err := a.store.Update(func(c *config.Config) error {
		c.QuietHours = true
		return nil
	}); err != nil {
		t.Fatalf("store became read-only/restarting after hot snapshot restore: %v", err)
	}
}

func TestSnapshotsHTTPEndpointsFullFlow(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "fastest"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := server.New(a, server.Config{Listen: "127.0.0.1:0"})
	handler := srv.Handler()

	// Setup admin session + CSRF token.
	setupReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", strings.NewReader(`{"password":"snap-http-password"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupW := httptest.NewRecorder()
	handler.ServeHTTP(setupW, setupReq)
	if setupW.Code != http.StatusCreated {
		t.Fatalf("setup=%d %s", setupW.Code, setupW.Body.String())
	}
	cookies := setupW.Result().Cookies()
	var sess struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(setupW.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}

	do := func(method, target, body string, withAuth, withCSRF bool) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		} else {
			rdr = strings.NewReader("")
		}
		req := httptest.NewRequest(method, target, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withAuth {
			for _, ck := range cookies {
				req.AddCookie(ck)
			}
		}
		if withCSRF {
			req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	// 1. Unauthenticated GET -> 401; missing CSRF POST -> 403.
	if w := do(http.MethodGet, "/api/v1/system/snapshots", "", false, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET snapshots=%d want 401", w.Code)
	}
	if w := do(http.MethodPost, "/api/v1/system/snapshots", `{"name":"x"}`, true, false); w.Code != http.StatusForbidden {
		t.Fatalf("no-CSRF POST snapshots=%d want 403", w.Code)
	}

	// 2. POST create snapshot.
	w := do(http.MethodPost, "/api/v1/system/snapshots", `{"name":"baseline","note":"initial","pin":true}`, true, true)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST create snapshot=%d %s", w.Code, w.Body.String())
	}
	var created server.ConfigSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == "" || !created.Pinned {
		t.Fatalf("created=%+v err=%v", created, err)
	}

	// 3. GET list.
	w = do(http.MethodGet, "/api/v1/system/snapshots", "", true, false)
	if w.Code != http.StatusOK {
		t.Fatalf("GET list=%d %s", w.Code, w.Body.String())
	}
	var list server.SnapshotListResult
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Count != 1 || !list.HasBaseline {
		t.Fatalf("list=%+v err=%v", list, err)
	}

	// 4. GET download -> base64 ZTEP0 file matching POST /api/v1/system/backup format!
	w = do(http.MethodGet, "/api/v1/system/snapshots/"+created.ID+"/download", "", true, false)
	if w.Code != http.StatusOK {
		t.Fatalf("GET download=%d %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("Content-Type=%q want application/octet-stream", ct)
	}
	wantDisp := `attachment; filename="zteplus-snapshot-` + created.ID + `.zteplus"`
	if cd := w.Header().Get("Content-Disposition"); cd != wantDisp {
		t.Fatalf("Content-Disposition=%q want %q", cd, wantDisp)
	}
	rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(w.Body.String()))
	if err != nil || !bytes.HasPrefix(rawBytes, []byte("ZTEP0")) {
		t.Fatalf("download payload is not base64 ZTEP0: err=%v len=%d", err, len(rawBytes))
	}
	// Feed downloaded file directly into POST /api/v1/system/backup (preview with empty password)!
	previewBody, _ := json.Marshal(map[string]any{
		"action":   "preview",
		"password": "",
		"data":     strings.TrimSpace(w.Body.String()),
	})
	w = do(http.MethodPost, "/api/v1/system/backup", string(previewBody), true, true)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/system/backup preview of downloaded snapshot=%d %s", w.Code, w.Body.String())
	}

	// 5. Mutate config, preview snapshot, hot-restore snapshot.
	if err := a.store.Update(func(c *config.Config) error { c.DNS.Strategy = "failover"; return nil }); err != nil {
		t.Fatal(err)
	}
	w = do(http.MethodPost, "/api/v1/system/snapshots/"+created.ID+"/preview", "", true, true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "dns.strategy") {
		t.Fatalf("POST preview=%d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodPost, "/api/v1/system/snapshots/"+created.ID+"/restore", "", true, true)
	if w.Code != http.StatusOK {
		t.Fatalf("POST restore=%d %s", w.Code, w.Body.String())
	}
	var restoreRes server.SnapshotRestoreResult
	if err := json.Unmarshal(w.Body.Bytes(), &restoreRes); err != nil || !restoreRes.Restored || restoreRes.Restarted {
		t.Fatalf("restore=%+v err=%v", restoreRes, err)
	}
	if a.store.Get().DNS.Strategy != "fastest" {
		t.Fatalf("DNS strategy not hot-restored via HTTP: %s", a.store.Get().DNS.Strategy)
	}

	// 6. Pin toggle + DELETE guard + force DELETE.
	w = do(http.MethodPost, "/api/v1/system/snapshots/"+created.ID+"/pin", `{"pinned":true}`, true, true)
	if w.Code != http.StatusOK {
		t.Fatalf("POST pin=%d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodDelete, "/api/v1/system/snapshots/"+created.ID, "", true, true)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("DELETE pinned without force=%d want 400", w.Code)
	}
	w = do(http.MethodDelete, "/api/v1/system/snapshots/"+created.ID+"?force=1", "", true, true)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE pinned with force=1 -> %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodDelete, "/api/v1/system/snapshots/"+created.ID, "", true, true)
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing=%d want 404", w.Code)
	}
}

func TestRestoreSnapshotAutoProtectRollingAndSelfRestore(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()

	// Seed baseline config (strategy=race) and create a pinned baseline snapshot.
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "race"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	baseline, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "baseline", Source: "manual", Pinned: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Also create an auto-before-push snapshot to prove auto-before-restore never clobbers it.
	pushSnap, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "auto-before-push", Source: "auto",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Mutate live config to failover, then restore baseline.
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "failover"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RestoreSnapshot(ctx, baseline.ID, ""); err != nil {
		t.Fatalf("first RestoreSnapshot: %v", err)
	}
	if got := a.store.Get().DNS.Strategy; got != "race" {
		t.Fatalf("strategy=%q want race", got)
	}

	// Verify rolling "auto-before-restore" was created with pre-restore state, alongside auto-before-push.
	list, err := a.ListSnapshots()
	if err != nil {
		t.Fatal(err)
	}
	var auto1 server.ConfigSnapshot
	hasPush := false
	for _, s := range list.Snapshots {
		if s.Name == "auto-before-restore" && s.Source == "auto" {
			auto1 = s
		}
		if s.ID == pushSnap.ID {
			hasPush = true
		}
	}
	if auto1.ID == "" || auto1.Note != "恢复快照前自动保护" {
		t.Fatalf("auto-before-restore missing or wrong metadata: %+v (list=%+v)", auto1, list.Snapshots)
	}
	if !hasPush {
		t.Fatal("auto-before-restore clobbered auto-before-push")
	}

	// Restore "auto-before-restore" itself: live config returns to failover, and
	// the rolling "auto-before-restore" slot updates cleanly to the pre-restore state (race)!
	if _, err := a.RestoreSnapshot(ctx, auto1.ID, ""); err != nil {
		t.Fatalf("self-restore of auto-before-restore failed: %v", err)
	}
	if got := a.store.Get().DNS.Strategy; got != "failover" {
		t.Fatalf("strategy after restoring auto-before-restore = %q want failover", got)
	}
	list2, err := a.ListSnapshots()
	if err != nil {
		t.Fatal(err)
	}
	var auto2 server.ConfigSnapshot
	autoCount := 0
	for _, s := range list2.Snapshots {
		if s.Name == "auto-before-restore" {
			auto2 = s
			autoCount++
		}
	}
	if autoCount != 1 || auto2.ID == "" || auto2.ID == auto1.ID {
		t.Fatalf("expected rolling replacement of auto-before-restore: count=%d old=%q new=%q", autoCount, auto1.ID, auto2.ID)
	}
	if _, err := os.Stat(a.snapshotFilePath(auto1.ID)); !os.IsNotExist(err) {
		t.Fatalf("superseded auto-before-restore file %s was not removed", auto1.ID)
	}

	// Restoring auto2 brings us right back to race (proving auto2 captured the pre-restore state!).
	if _, err := a.RestoreSnapshot(ctx, auto2.ID, ""); err != nil {
		t.Fatalf("second self-restore failed: %v", err)
	}
	if got := a.store.Get().DNS.Strategy; got != "race" {
		t.Fatalf("strategy after second self-restore = %q want race", got)
	}

	// All 5 slots pinned: RestoreSnapshot STILL succeeds (records warning, never locks out recovery).
	for len(list2.Snapshots) < MaxSnapshots {
		if _, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{Name: "extra", Source: "manual"}); err != nil {
			t.Fatal(err)
		}
		list2, _ = a.ListSnapshots()
	}
	for _, s := range list2.Snapshots {
		if _, err := a.PinSnapshot(s.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	resAllPinned, err := a.RestoreSnapshot(ctx, baseline.ID, "")
	if err != nil || !resAllPinned.Restored {
		t.Fatalf("restore with all 5 slots pinned failed: res=%+v err=%v", resAllPinned, err)
	}
	if len(resAllPinned.Warnings) == 0 {
		t.Fatalf("expected warning when auto-before-restore could not allocate a slot among 5 pinned snapshots")
	}
}

func newRealDataplaneSnapshotApp(t *testing.T, ssRunner stewards.CmdRunner) (*App, *memIPTablesRunner) {
	t.Helper()
	dir := t.TempDir()
	runner := newMemIPTablesRunner()
	dpOpts := dataplane.DefaultOptions()
	dpOpts.StateFile = filepath.Join(dir, "run", "ipforward-owned")
	dp := dataplane.New(runner, noopSysctl{}, dpOpts)
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              dp,
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		FreeSpace:          func(string) (int64, error) { return 32 << 20, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	if ssRunner == nil {
		ssRunner = &fakeCmdRunner{}
	}
	a.sidestore = stewards.NewSideStoreReflector(ssRunner, a.store.Get().Dataplane.BrIface)
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a, runner
}

func TestRestoreSnapshotClearsLastPausedDeviceAndRetriesOnFailure(t *testing.T) {
	ctx := t.Context()
	a, runner := newRealDataplaneSnapshotApp(t, nil)

	const mac = "02:aa:bb:cc:dd:22"
	if err := a.store.Update(func(c *config.Config) error {
		c.Adblock.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := a.UpdateDevice(mac, server.DevicePatch{Known: &on}); err != nil {
		t.Fatalf("register device: %v", err)
	}

	// Snapshot with 0 paused devices.
	cleanSnap, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "baseline-unpaused", Source: "manual", Pinned: true,
	})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	// Permanently pause the single device (no temporary pauses).
	if _, err := a.UpdateDevice(mac, server.DevicePatch{Paused: &on}); err != nil {
		t.Fatalf("UpdateDevice pause: %v", err)
	}
	if !runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatal("expected ZTEPLUS_PAUSED chain after pausing device")
	}
	if len(a.temporary) != 0 {
		t.Fatalf("expected zero temporary pauses, got %v", a.temporary)
	}

	// 1. Hot-restore cleanSnap: SyncAccess MUST be called with empty list BEFORE
	//    syncLocalDNSLocked/dp.Apply so ZTEPLUS_PAUSED is completely cleared.
	res, err := a.RestoreSnapshot(ctx, cleanSnap.ID, "")
	if err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings on clean restore: %v", res.Warnings)
	}
	if !a.automation.drain("")["snapshot_restore"] {
		t.Fatal("missing clean restore trigger")
	}
	if runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatalf("ZTEPLUS_PAUSED survived snapshot restore: rules=%v", runner.chainRules("filter", "ZTEPLUS_PAUSED"))
	}
	for _, parent := range []string{"FORWARD", "INPUT"} {
		for _, rule := range runner.chainRules("filter", parent) {
			if strings.Contains(rule, "ZTEPLUS_PAUSED") {
				t.Fatalf("stale %s jump to ZTEPLUS_PAUSED survived restore: %s", parent, rule)
			}
		}
	}
	if a.store.Get().Devices[mac].Paused {
		t.Fatal("store still marks device paused after restore")
	}
	if a.accessDirty {
		t.Fatal("accessDirty should be false after clean restore")
	}

	// 2. Pause again, then fail SyncAccess during restore -> warning emitted +
	//    accessDirty=true, and subsequent syncAccess(ctx, false) retries & clears it.
	if _, err := a.UpdateDevice(mac, server.DevicePatch{Paused: &on}); err != nil {
		t.Fatalf("re-pause device: %v", err)
	}
	if !runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatal("expected ZTEPLUS_PAUSED chain after re-pause")
	}
	runner.mu.Lock()
	runner.failHook = func(name string, args []string) error {
		cmd := strings.Join(args, " ")
		if name == "iptables" && strings.Contains(cmd, "ZTEPLUS_PAUSED") &&
			(strings.Contains(cmd, "-D ") || strings.Contains(cmd, "-X ")) {
			return errors.New("injected ZTEPLUS_PAUSED failure")
		}
		return nil
	}
	runner.mu.Unlock()

	resWarn, err := a.RestoreSnapshot(ctx, cleanSnap.ID, "")
	if err != nil {
		t.Fatalf("RestoreSnapshot with SyncAccess failure: %v", err)
	}
	if a.automation.drain("")["snapshot_restore"] {
		t.Fatal("partial restore must not trigger success")
	}
	page, pageErr := a.TimelinePage(2, "")
	if pageErr != nil || len(page.Events) != 2 || page.Events[0].Result != "partial" || page.Events[1].Result != "pending" || page.Events[0].ParentSeq != page.Events[1].Seq {
		t.Fatal("missing partial restore event pair")
	}
	foundWarn := false
	for _, w := range resWarn.Warnings {
		if strings.Contains(w, "设备上网暂停规则同步失败") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected SyncAccess failure warning, got warnings=%v", resWarn.Warnings)
	}
	if !a.accessDirty {
		t.Fatal("expected accessDirty=true after SyncAccess failure in RestoreSnapshot")
	}
	if !runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatal("ZTEPLUS_PAUSED unexpectedly gone despite injected failure")
	}

	// Recover runner and run normal reconcile syncAccess(ctx, false): MUST retry
	// even though permanent paused and temporary maps are both empty!
	runner.mu.Lock()
	runner.failHook = nil
	runner.mu.Unlock()
	a.syncAccess(ctx, false)

	if runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatalf("syncAccess(false) did not retry and clear ZTEPLUS_PAUSED: rules=%v", runner.chainRules("filter", "ZTEPLUS_PAUSED"))
	}
	if a.accessDirty {
		t.Fatal("accessDirty not cleared after successful syncAccess retry")
	}
}

type failingSideStoreRunner struct{}

func (failingSideStoreRunner) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	return nil, []byte("simulated sidestore failure"), errors.New("simulated sidestore failure")
}

func TestMCPConfigPushRollbackSyncsPausedDeviceAndReportsWarnings(t *testing.T) {
	ctx := t.Context()
	a, runner := newRealDataplaneSnapshotApp(t, failingSideStoreRunner{})

	const mac = "02:aa:bb:cc:dd:33"
	arp := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.33 0x1 0x2 "+mac+" * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.devs = stewards.NewDeviceRegistry(arp, "", a.store.Get().Devices, time.Now)
	a.devs.Refresh()

	on := true
	aiSt, err := a.UpdateAI(server.AIPatch{Enabled: &on, AllowWrite: &on})
	if err != nil || aiSt.Token == "" {
		t.Fatalf("enable AI MCP: st=%+v err=%v", aiSt, err)
	}

	srv := server.New(a, server.Config{Listen: "127.0.0.1:0"})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	callConfigPush := func() (map[string]any, bool, string) {
		t.Helper()
		reqBody, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "config_push",
				"arguments": map[string]any{
					"dry_run": false,
					"devices": []map[string]any{
						{"mac": mac, "internet_paused": true},
					},
					"sidestore": map[string]any{"enabled": true},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/mcp", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+aiSt.Token)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP HTTP %d: %s", resp.StatusCode, raw)
		}
		var env struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("unmarshal MCP response: %v (%s)", err, raw)
		}
		var payload map[string]any
		if len(env.Result.Content) > 0 {
			_ = json.Unmarshal([]byte(env.Result.Content[0].Text), &payload)
		}
		return payload, env.Result.IsError, string(raw)
	}

	// 1. Partial failure (devices pause succeeds, sidestore fails) -> auto-rollback
	//    MUST remove ZTEPLUS_PAUSED and report rolled_back_cleanly=true.
	payload, isErr, raw := callConfigPush()
	if !isErr || payload["failed_step"] != "sidestore" {
		t.Fatalf("expected sidestore partial failure: isErr=%v raw=%s", isErr, raw)
	}
	if payload["rolled_back"] != true || payload["rolled_back_cleanly"] != true {
		t.Fatalf("expected clean rollback: %s", raw)
	}
	if runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatalf("MCP rollback left ZTEPLUS_PAUSED active: %v", runner.chainRules("filter", "ZTEPLUS_PAUSED"))
	}
	for _, d := range a.Devices() {
		if d.MAC == mac && d.Paused {
			t.Fatalf("device %s still marked paused after MCP rollback", mac)
		}
	}

	// 2. If SyncAccess fails during MCP auto-rollback, RestoreSnapshot MUST emit a
	//    warning so MCP reports rolled_back_cleanly=false (never a false clean claim).
	runner.mu.Lock()
	runner.failHook = func(name string, args []string) error {
		cmd := strings.Join(args, " ")
		if name == "iptables" && strings.Contains(cmd, "ZTEPLUS_PAUSED") &&
			(strings.Contains(cmd, "-D ") || strings.Contains(cmd, "-X ")) {
			return errors.New("injected rollback unpause failure")
		}
		return nil
	}
	runner.mu.Unlock()

	payload, isErr, raw = callConfigPush()
	if !isErr || payload["failed_step"] != "sidestore" {
		t.Fatalf("expected sidestore partial failure: isErr=%v raw=%s", isErr, raw)
	}
	if payload["rolled_back"] != true || payload["rolled_back_cleanly"] != false {
		t.Fatalf("expected rolled_back=true and rolled_back_cleanly=false when SyncAccess fails: %s", raw)
	}
	warns, _ := payload["rollback_warnings"].([]any)
	foundAccessWarn := false
	for _, w := range warns {
		if s, ok := w.(string); ok && strings.Contains(s, "设备上网暂停规则同步失败") {
			foundAccessWarn = true
			break
		}
	}
	if !foundAccessWarn {
		t.Fatalf("expected SyncAccess warning in rollback_warnings: %s", raw)
	}

	// Subsequent reconcile tick recovers and clears ZTEPLUS_PAUSED.
	runner.mu.Lock()
	runner.failHook = nil
	runner.mu.Unlock()
	a.syncAccess(ctx, false)
	if runner.hasChain("filter", "ZTEPLUS_PAUSED") {
		t.Fatalf("syncAccess retry did not clear ZTEPLUS_PAUSED after failed MCP rollback")
	}
}

// TestRestoreRollingSnapshotRetainsTargetOnCommitFailure verifies R2 P0·#3:
// restoring an unpinned rolling snapshot (e.g. auto-before-restore) retains the
// target snapshot file & index entry when the restore commit fails.
func TestRestoreRollingSnapshotRetainsTargetOnCommitFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod read-only test requires POSIX permissions")
	}
	a := newTestApp(t)
	ctx := t.Context()

	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "race"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	target, err := a.CreateSnapshot(ctx, server.SnapshotCreateRequest{
		Name: "auto-before-restore", Source: "auto", Pinned: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.DNS.Strategy = "failover"
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Ensure snapshots dir exists and is writable, then make config dir read-only
	// so commitRestoreHot fails to atomically replace config.json AFTER staging
	// the new protection snapshot.
	snapDir := filepath.Join(filepath.Dir(a.store.Path()), "snapshots")
	if err := os.Chmod(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Dir(a.store.Path())
	if err := os.Chmod(cfgDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfgDir, 0o700) })

	if _, err := a.RestoreSnapshot(ctx, target.ID, ""); err == nil {
		t.Fatal("expected RestoreSnapshot to fail when config dir is read-only")
	}
	_ = os.Chmod(cfgDir, 0o700)

	// Target rolling snapshot file & index entry MUST still exist intact!
	if _, err := os.Stat(a.snapshotFilePath(target.ID)); err != nil {
		t.Fatalf("target rolling snapshot file deleted on failed restore: %v", err)
	}
	list, err := a.ListSnapshots()
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Snapshots) != 1 || list.Snapshots[0].ID != target.ID {
		t.Fatalf("snapshot index corrupted after failed restore: %+v", list.Snapshots)
	}
	if got := a.store.Get().DNS.Strategy; got != "failover" {
		t.Fatalf("live strategy mutated on failed restore: %q", got)
	}
}
