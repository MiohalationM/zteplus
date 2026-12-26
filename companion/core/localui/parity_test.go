package localui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func TestDiscoverSplitsARM64AndLitePackages(t *testing.T) {
	wd := t.TempDir()
	distDir := filepath.Join(wd, "dist")
	uploadsDir := filepath.Join(wd, "uploads")
	if err := os.MkdirAll(distDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(uploadsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	writeDummy := func(path string) string {
		if err := os.WriteFile(path, []byte("xz-synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		abs, _ := filepath.Abs(path)
		return abs
	}

	arm64Dist := writeDummy(filepath.Join(distDir, "zteplus.xz"))
	liteDist := writeDummy(filepath.Join(distDir, "zteplus-lite-arm5.xz"))
	liteUpload := writeDummy(filepath.Join(uploadsDir, "20261220-010101-abcd1234-zteplus-lite-v1.2.xz"))
	arm64Upload := writeDummy(filepath.Join(uploadsDir, "20261220-010102-abcd1234-zteplus.xz"))

	rep := discoverLocalResources(wd, "", filepath.Join(wd, "profile"), "", "darwin")
	if rep.DefaultZte != "" {
		t.Fatalf("DefaultZte = %q, unsigned file must not be preselected", rep.DefaultZte)
	}
	if rep.DefaultZteLite != "" {
		t.Fatalf("DefaultZteLite = %q, unsigned file must not be preselected", rep.DefaultZteLite)
	}

	for _, it := range rep.ZteplusXZ {
		low := strings.ToLower(filepath.Base(it.Path))
		if strings.Contains(low, "lite") {
			t.Fatalf("zteplus-lite package leaked into ZteplusXZ: %+v", rep.ZteplusXZ)
		}
	}
	for _, it := range rep.ZteplusLiteXZs {
		low := strings.ToLower(filepath.Base(it.Path))
		if !strings.Contains(low, "lite") {
			t.Fatalf("non-lite package leaked into ZteplusLiteXZs: %+v", rep.ZteplusLiteXZs)
		}
	}
	checkContains := func(name string, items []discoveredItem, want string) {
		t.Helper()
		for _, it := range items {
			if filepath.Clean(it.Path) == filepath.Clean(want) {
				return
			}
		}
		t.Fatalf("%s missing %q in %+v", name, want, items)
	}
	checkContains("ZteplusXZ", rep.ZteplusXZ, arm64Upload)
	checkContains("ZteplusLiteXZs", rep.ZteplusLiteXZs, liteUpload)

	// Verify /api/discover JSON exposes the split fields verbatim.
	srv := newTestServer(t)
	srv.baseWorkDir = wd
	rec := do(t, srv.routes(), http.MethodGet, "/api/discover", nil, map[string]string{"X-ZTEPlus-Token": srv.token})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/discover = %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			ZteplusXZ      []discoveredItem `json:"zteplus_xz"`
			ZteplusLiteXZs []discoveredItem `json:"zteplus_lite_xzs"`
			DefaultZte     string           `json:"default_zteplus_xz"`
			DefaultZteLite string           `json:"default_zteplus_lite_xz"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.OK {
		t.Fatalf("unmarshal /api/discover failed: err=%v body=%s", err, rec.Body.String())
	}
	if env.Data.DefaultZte != "" || env.Data.DefaultZteLite != "" {
		t.Fatalf("discover JSON defaults = (zte=%q lite=%q), want (%q, %q)",
			env.Data.DefaultZte, env.Data.DefaultZteLite, arm64Dist, liteDist)
	}
	if len(env.Data.ZteplusLiteXZs) < 2 || len(env.Data.ZteplusXZ) < 2 {
		t.Fatalf("expected >=2 items in both split lists, got zte=%d lite=%d",
			len(env.Data.ZteplusXZ), len(env.Data.ZteplusLiteXZs))
	}

	// Lite-only folder must leave DefaultZte empty; ARM64-only folder must leave DefaultZteLite empty.
	liteOnly := t.TempDir()
	liteOnlyPkg := writeDummy(filepath.Join(liteOnly, "zteplus-lite-arm5.xz"))
	repLite := discoverLocalResources(liteOnly, "", filepath.Join(liteOnly, "profile"), "", "android")
	if repLite.DefaultZte != "" || repLite.DefaultZteLite != "" {
		t.Fatalf("lite-only discover = (zte=%q lite=%q), want ('', %q)", repLite.DefaultZte, repLite.DefaultZteLite, liteOnlyPkg)
	}

	armOnly := t.TempDir()
	armOnlyPkg := writeDummy(filepath.Join(armOnly, "zteplus.xz"))
	repARM := discoverLocalResources(armOnly, "", filepath.Join(armOnly, "profile"), "", "android")
	if repARM.DefaultZte != "" || repARM.DefaultZteLite != "" {
		t.Fatalf("arm64-only discover = (zte=%q lite=%q), want (%q, '')", repARM.DefaultZte, repARM.DefaultZteLite, armOnlyPkg)
	}
}

func TestStatusExposesWorkflowProfileOptionsWithCapabilities(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv.routes(), http.MethodGet, "/api/status", nil, map[string]string{"X-ZTEPlus-Token": srv.token})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK       bool                     `json:"ok"`
		Profiles []workflow.ProfileOption `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("unmarshal /api/status failed: err=%v body=%s", err, rec.Body.String())
	}
	want := workflow.ProfileOptions()
	if len(resp.Profiles) != len(want) || len(resp.Profiles) < 5 {
		t.Fatalf("profiles len = %d, want %d", len(resp.Profiles), len(want))
	}
	if resp.Profiles[0].ID != "be5100" || resp.Profiles[0].Capabilities.Tier != "full" ||
		resp.Profiles[0].Capabilities.InstallProduct != "zteplus" ||
		!resp.Profiles[0].Capabilities.CanManageSSHKeys ||
		!resp.Profiles[0].Capabilities.CanResetPanelPassword ||
		!resp.Profiles[0].Capabilities.CanStockTuning {
		t.Fatalf("unexpected be5100 profile option: %+v", resp.Profiles[0])
	}
	var (
		foundLite   bool
		foundSR6110 bool
		foundSR6211 bool
		foundSR7011 bool
	)
	for _, p := range resp.Profiles {
		if p.ID == "e2631" {
			foundLite = true
			c := p.Capabilities
			if c.Tier != "lite_beta" || c.InstallProduct != "zteplus-lite" || c.LiteArtifactName != "zteplus-lite-arm5.xz" ||
				!c.CanSSH || !c.CanManageSSHKeys || !c.CanInstall || !c.CanLockUpgrade || !c.CanRestoreStandard ||
				c.CanResetPanelPassword || c.CanStockTuning {
				t.Fatalf("unexpected e2631 capabilities: %+v", p)
			}
		}
		if p.ID == "sr6110" {
			foundSR6110 = true
			c := p.Capabilities
			if c.Tier != "lite_beta" || c.InstallProduct != "zteplus-lite-arm64" || c.LiteArtifactName != "zteplus-lite-arm64.xz" ||
				p.LiteArtifactName != "zteplus-lite-arm64.xz" ||
				!c.CanSSH || !c.CanManageSSHKeys || !c.CanInstall || !c.CanLockUpgrade || !c.CanRestoreStandard ||
				c.CanResetPanelPassword || c.CanStockTuning ||
				c.SSHAuthorizedKeysPath != "/status/zteplus-lite/ssh/authorized_keys" {
				t.Fatalf("unexpected sr6110 capabilities: %+v", p)
			}
		}
		if p.ID == "sr6211" {
			foundSR6211 = true
			c := p.Capabilities
			if c.Tier != "lite_beta" || c.InstallProduct != "zteplus-lite-arm64" || c.LiteArtifactName != "zteplus-lite-arm64.xz" ||
				p.LiteArtifactName != "zteplus-lite-arm64.xz" ||
				!c.CanSSH || !c.CanManageSSHKeys || !c.CanInstall || !c.CanLockUpgrade || !c.CanRestoreStandard ||
				c.CanResetPanelPassword || c.CanStockTuning ||
				c.SSHAuthorizedKeysPath != "/status/zteplus-lite/ssh/authorized_keys" {
				t.Fatalf("unexpected sr6211 capabilities: %+v", p)
			}
		}
		if p.ID == "sr7011" {
			foundSR7011 = true
			c := p.Capabilities
			if c.Tier != "full" || c.InstallProduct != "zteplus" ||
				!c.CanSSH || !c.CanManageSSHKeys || !c.CanInstall ||
				!c.CanResetPanelPassword || !c.CanStockTuning || !c.CanLockUpgrade || !c.CanRestoreStandard ||
				c.SSHAuthorizedKeysPath != "/Plugin/ssh32/dbd/authorized_keys" {
				t.Fatalf("unexpected sr7011 capabilities: %+v", p)
			}
		}
	}
	if !foundLite {
		t.Fatalf("e2631 missing from /api/status profiles: %+v", resp.Profiles)
	}
	if !foundSR6110 {
		t.Fatalf("sr6110 missing from /api/status profiles: %+v", resp.Profiles)
	}
	if !foundSR6211 {
		t.Fatalf("sr6211 missing from /api/status profiles: %+v", resp.Profiles)
	}
	if !foundSR7011 {
		t.Fatalf("sr7011 missing from /api/status profiles: %+v", resp.Profiles)
	}
	raw := rec.Body.String()
	for _, key := range []string{`"capabilities"`, `"can_manage_ssh_keys"`, `"install_product"`, `"can_reset_panel_password"`, `"can_stock_tuning"`, `"can_restore_standard"`} {
		if !strings.Contains(raw, key) {
			t.Fatalf("/api/status missing JSON field %s", key)
		}
	}
}

func TestUpdatesCheckPassesRouterProductForLiteAndFull(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	signManifest := func(includeLite bool, liteVer, entryVer string) []byte {
		t.Helper()
		fakeSHA := strings.Repeat("d", 64)
		pkgURL := "https://github.com/MiohalationM/zteplus/releases/download/v1.3.0/zteplus.xz"
		canonical := "ZTEPLUS-MANIFEST-V1\nversion=1.3.0\nbuild=1.3.0+test\npublished_at=2026-12-20T00:00:00Z\nurl=" + pkgURL + "\nsha256=" + fakeSHA + "\nsize=1024\n"
		canonicalV2 := "ZTEPLUS-MANIFEST-V2\nversion=1.3.0\nlite_version=" + liteVer + "\nbuild=1.3.0+test\npublished_at=2026-12-20T00:00:00Z\nurl=" + pkgURL + "\nsha256=" + fakeSHA + "\nsize=1024\n"
		body := map[string]any{
			"version":      "1.3.0",
			"build":        "1.3.0+test",
			"published_at": "2026-12-20T00:00:00Z",
			"url":          pkgURL,
			"sha256":       fakeSHA,
			"size":         1024,
		}
		if liteVer != "" {
			body["lite_version"] = liteVer
		}
		if includeLite {
			liteSHA := strings.Repeat("e", 64)
			liteURL := "https://github.com/MiohalationM/zteplus/releases/download/v1.3.0/zteplus-lite-arm5.xz"
			canonical += "file=zteplus-lite|zteplus-lite-arm5.xz|" + liteSHA + "|" + liteURL + "\n"
			canonicalV2 += "file=zteplus-lite|zteplus-lite-arm5.xz|" + entryVer + "|" + liteSHA + "|" + liteURL + "\n"
			entry := map[string]any{"kind": "zteplus-lite", "name": "zteplus-lite-arm5.xz", "url": liteURL, "sha256": liteSHA}
			if entryVer != "" {
				entry["version"] = entryVer
			}
			body["files"] = []map[string]any{entry}
		}
		body["manifest_signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canonical)))
		if liteVer != "" || entryVer != "" {
			body["manifest_signature_v2"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canonicalV2)))
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	check := func(manifest []byte, last *workflow.InspectResult, cfgProf string, pinned bool) workflow.UpdateCheckResult {
		t.Helper()
		srv := newServer("tok-upd-product")
		srv.version = "1.1.0"
		srv.releasePublicKeys = []string{pubB64}
		srv.setConfig(serverConfig{Host: "192.168.5.1", ProfileID: cfgProf, ProfilePinned: pinned, MirrorMode: "direct"})
		srv.setLastInspect(last)
		srv.deps = workflow.Deps{
			DownloadArtifact: func(_ context.Context, _ string, _ string) ([]byte, error) {
				return manifest, nil
			},
		}
		rec := do(t, srv.routes(), http.MethodGet, "/api/updates/check?mirror_mode=direct", nil, map[string]string{"X-ZTEPlus-Token": "tok-upd-product"})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/updates/check = %d: %s", rec.Code, rec.Body.String())
		}
		var env struct {
			OK   bool                       `json:"ok"`
			Data workflow.UpdateCheckResult `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.OK {
			t.Fatalf("parse /api/updates/check: err=%v body=%s", err, rec.Body.String())
		}
		return env.Data
	}

	noLiteManifest := signManifest(false, "", "")
	withLiteManifest := signManifest(true, "", "")
	reusedLiteManifest := signManifest(true, "0.1.0-beta", "0.1.0-beta")
	bumpedLiteManifest := signManifest(true, "0.2.0-beta", "0.2.0-beta")

	// 1. lite_beta via lastInspect.SupportTier with no Lite asset -> must NOT report router update.
	res := check(noLiteManifest, &workflow.InspectResult{
		SupportTier: "lite_beta",
		ZTEPlus:     workflow.PluginFact{Installed: true, Version: "1.1.0"},
	}, "", false)
	if !res.ToolUpdateAvailable || res.RouterUpdateAvailable {
		t.Fatalf("lite_beta without lite manifest asset = %+v, want tool=true router=false", res)
	}

	// 2. lite_beta via pinned profile_id with nil lastInspect -> resolves model-specific artifact kind.
	if got := (&server{cfg: serverConfig{ProfileID: "e2631", ProfilePinned: true}}).activeRouterProduct(nil); got != "zteplus-lite" {
		t.Fatalf("activeRouterProduct(nil, cfg=e2631) = %q, want zteplus-lite", got)
	}
	if got := (&server{cfg: serverConfig{ProfileID: "sr6110", ProfilePinned: true}}).activeRouterProduct(nil); got != "zteplus-lite-arm64" {
		t.Fatalf("activeRouterProduct(nil, cfg=sr6110) = %q, want zteplus-lite-arm64", got)
	}
	if got := (&server{}).activeRouterProduct(&workflow.InspectResult{ProfileID: "sr6110", SupportTier: "lite_beta"}); got != "zteplus-lite-arm64" {
		t.Fatalf("activeRouterProduct(last=sr6110) = %q, want zteplus-lite-arm64", got)
	}
	if got := (&server{cfg: serverConfig{ProfileID: "sr6211", ProfilePinned: true}}).activeRouterProduct(nil); got != "zteplus-lite-arm64" {
		t.Fatalf("activeRouterProduct(nil, cfg=sr6211) = %q, want zteplus-lite-arm64", got)
	}
	if got := (&server{}).activeRouterProduct(&workflow.InspectResult{ProfileID: "sr6211", SupportTier: "lite_beta"}); got != "zteplus-lite-arm64" {
		t.Fatalf("activeRouterProduct(last=sr6211) = %q, want zteplus-lite-arm64", got)
	}
	// sr6110 and sr6211 with arm5-only manifest must NOT falsely report a router update.
	for _, arm64LiteID := range []string{"sr6110", "sr6211"} {
		res = check(bumpedLiteManifest, &workflow.InspectResult{
			ProfileID:   arm64LiteID,
			SupportTier: "lite_beta",
			ZTEPlus:     workflow.PluginFact{Installed: true, Version: "0.1.0-beta"},
		}, arm64LiteID, true)
		if res.RouterUpdateAvailable {
			t.Fatalf("%s with arm5-only manifest = %+v, want router_update_available=false", arm64LiteID, res)
		}
	}

	// 3. lite_beta with Lite asset present (legacy manifest) -> reports router_update_available=true.
	res = check(withLiteManifest, &workflow.InspectResult{
		ProfileID:   "e2631",
		SupportTier: "lite_beta",
		ZTEPlus:     workflow.PluginFact{Installed: true, Version: "1.1.0"},
	}, "e2631", true)
	if !res.RouterUpdateAvailable || res.LatestRouterVersion != "1.3.0" {
		t.Fatalf("lite_beta with lite manifest asset = %+v, want router=true latest_router=1.3.0", res)
	}

	// 3b. lite_beta with decoupled lite_version reused at 0.1.0-beta -> must NOT falsely report router update.
	res = check(reusedLiteManifest, &workflow.InspectResult{
		ProfileID:   "e2631",
		SupportTier: "lite_beta",
		ZTEPlus:     workflow.PluginFact{Installed: true, Version: "0.1.0-beta"},
	}, "e2631", true)
	if !res.ToolUpdateAvailable || res.RouterUpdateAvailable || res.LatestRouterVersion != "0.1.0-beta" {
		t.Fatalf("lite_beta reused 0.1.0-beta = %+v, want tool=true router=false latest_router=0.1.0-beta", res)
	}

	// 3c. lite_beta with decoupled lite_version bumped to 0.2.0-beta -> reports router_update_available=true.
	res = check(bumpedLiteManifest, &workflow.InspectResult{
		ProfileID:   "e2631",
		SupportTier: "lite_beta",
		ZTEPlus:     workflow.PluginFact{Installed: true, Version: "0.1.0-beta"},
	}, "e2631", true)
	if !res.RouterUpdateAvailable || res.LatestRouterVersion != "0.2.0-beta" {
		t.Fatalf("lite_beta bumped 0.2.0-beta = %+v, want router=true latest_router=0.2.0-beta", res)
	}

	// 4. full (be5100) with ARM64-only manifest -> reports router_update_available=true.
	res = check(noLiteManifest, &workflow.InspectResult{
		ProfileID:   "be5100",
		SupportTier: "full",
		ZTEPlus:     workflow.PluginFact{Installed: true, Version: "1.1.0"},
	}, "be5100", true)
	if !res.RouterUpdateAvailable || res.LatestRouterVersion != "1.3.0" {
		t.Fatalf("full profile with ARM64 manifest = %+v, want router=true latest_router=1.3.0", res)
	}
}

func TestUnsupportedPlatformEndpointsReturnHTTP400(t *testing.T) {
	const synthID = "tier1-localui-synth"
	if _, ok := ztecfg.ProfileByID(synthID); !ok {
		err := ztecfg.RegisterProfile(ztecfg.DeviceProfile{
			ID:               synthID,
			DisplayName:      "Synthetic Tier1 Router",
			Model:            "SYNTH-T1",
			BoardType:        "SYNTHT1",
			Keys:             []ztecfg.KeyPair{{Key: "SynthKey00000001", IV: "SynthIv000000001"}},
			NoPluginPlatform: true,
		})
		if err != nil {
			t.Fatalf("RegisterProfile(%s): %v", synthID, err)
		}
	}

	srv := newTestServer(t)
	srv.baseWorkDir = t.TempDir()
	srv.mu.Lock()
	srv.cfg.Host = "192.168.5.1"
	srv.cfg.ProfileID = synthID
	srv.cfg.ProfilePinned = true
	srv.mu.Unlock()
	srv.deps = workflow.Deps{
		OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
			return nil, fmt.Errorf("should not dial SSH on unsupported platform")
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/panel-password", `{"new_password":"Password123!"}`},
		{http.MethodGet, "/api/ssh/keys", ""},
		{http.MethodPost, "/api/ssh/keys/remove", `{"fingerprint":"SHA256:synthetic"}`},
		{http.MethodPost, "/api/lock-upgrade", `{}`},
		{http.MethodPost, "/api/stock-tuning/authorize", `{}`},
		{http.MethodPost, "/api/stock-tuning/rollback", `{"dry_run":true}`},
		{http.MethodPost, "/api/install", `{}`},
		{http.MethodPost, "/api/ssh", `{}`},
		{http.MethodPost, "/api/restore", `{"tier":"standard"}`},
	}
	for _, tc := range cases {
		var r *strings.Reader
		if tc.body != "" {
			r = strings.NewReader(tc.body)
		}
		var recCode int
		var recBody string
		if r != nil {
			rec := do(t, h, tc.method, tc.path, r, hdrs)
			recCode, recBody = rec.Code, rec.Body.String()
		} else {
			rec := do(t, h, tc.method, tc.path, nil, hdrs)
			recCode, recBody = rec.Code, rec.Body.String()
		}
		if recCode != http.StatusBadRequest {
			t.Errorf("%s %s on tier1 profile = %d (%s), want 400", tc.method, tc.path, recCode, recBody)
		}
	}

	// Lite (e2631, sr6110, sr6211) also maps panel-password to HTTP 400.
	for _, liteID := range []string{"e2631", "sr6110", "sr6211"} {
		srv.mu.Lock()
		srv.cfg.ProfileID = liteID
		srv.mu.Unlock()
		rec := do(t, h, http.MethodPost, "/api/panel-password", strings.NewReader(`{"new_password":"Password123!"}`), hdrs)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/panel-password on %s = %d (%s), want 400", liteID, rec.Code, rec.Body.String())
		}
	}
}

func TestAppJSCapabilityDrivenAndCrossArchGuards(t *testing.T) {
	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	for _, name := range []struct {
		file    string
		content string
	}{
		{"index.html", html},
		{"app.js", js},
	} {
		if strings.Contains(name.content, "伴侣") {
			t.Fatalf("%s must not contain banned term 伴侣", name.file)
		}
	}

	for _, want := range []string{
		`id="install-card-desc"`,
		`id="zteplusXz"`,
		`id="btn-wizard-pick-pkg"`,
		`value="sr7011"`,
		`value="sr6110"`,
		`value="sr6211"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %s", want)
		}
	}
	for _, removed := range []string{
		`id="zteplusXzRow"`,
		`id="zteplusXzLabel"`,
		`id="btn-pick-zteplus-xz"`,
		`id="card-panel-pw"`,
		`id="mirrorMode"`,
		`id="mirrorPrefix"`,
		`id="dropbear"`,
		`id="profileId"`,
		`id="workDir"`,
		`id="backups"`,
	} {
		if strings.Contains(html, removed) {
			t.Fatalf("index.html should not contain removed duplicate/dev control %s", removed)
		}
	}

	for _, want := range []string{
		"function resolveEffectiveCapabilities(data)",
		"function syncPackageInputsForCapabilities(caps, forceAutoFill)",
		"function isLitePackagePath(p)",
		"function buildInstallPayload(cfgMode, forceOnline)",
		"default_zteplus_lite_xz",
		"default_zteplus_lite_arm64_xz",
		"zteplus_lite_xz",
		"zteplus_lite_arm64_xz",
		"/status/zteplus-lite",
		"zteplus-lite-arm5.xz",
		"zteplus-lite-arm64.xz",
		"can_manage_ssh_keys",
		"can_reset_panel_password",
		"can_stock_tuning",
		"can_lock_upgrade",
		"can_restore_standard",
		"ssh-authkeys-details",
		"info.latest_router_version || info.latest_version",
		`runAction("upgrade-router")`,
		`buildInstallPayload("preserve", true)`,
		`unknownOutcome`,
		`source_unreachable`,
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %q", want)
		}
	}

	if strings.Contains(js, "已适配 SR6110 轻量版") {
		t.Fatal("app.js must not hardcode SR6110 in shared ARM64 Lite banner copy")
	}
	if !strings.Contains(js, "已适配 ARM64 轻量版") {
		t.Fatal("app.js missing model-neutral ARM64 Lite banner copy")
	}

	if nodeBin, lookErr := exec.LookPath("node"); lookErr == nil {
		// Verify shortModelLabel renders clean short names for Lite models.
		startIdx := strings.Index(js, "function shortModelLabel(p)")
		endIdx := strings.Index(js, "function populateProfileSelect(")
		if startIdx < 0 || endIdx <= startIdx {
			t.Fatal("cannot locate shortModelLabel in app.js")
		}
		script := js[startIdx:endIdx] + `
const got = shortModelLabel({ id: "sr6110", display_name: "中兴巡天 AX3000 Pro+（ZXSLC SR6110）", board_type: "SR6110" });
if (got !== "AX3000 Pro+") { console.error("got:", got); process.exit(1); }
const got6211 = shortModelLabel({ id: "sr6211", display_name: "中兴 AX5400 Pro+（ZXSLC SR6211）", board_type: "SR6211" });
if (got6211 !== "AX5400 Pro+") { console.error("got6211:", got6211); process.exit(1); }
const gotE = shortModelLabel({ id: "e2631", display_name: "中兴巡天 AX3000（ZXHN E2631）", board_type: "E1630" });
if (gotE !== "AX3000") { console.error("gotE:", gotE); process.exit(1); }
`
		cmd := exec.Command(nodeBin, "-e", script)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			t.Fatalf("node shortModelLabel check failed: %v (%s)", runErr, string(out))
		}
	}
}
