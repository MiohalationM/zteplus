package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

func buildLiteTestRPKG(t *testing.T, id, version, script string, signed bool, format string) ([]byte, string) {
	t.Helper()
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	manifest := `{"format":1,"id":"` + id + `","name":"Lite ` + id + `","version":"` + version + `","arch":"any","kind":"service","entry":"bin/run.sh","memory_mb":8}`
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifest), 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin", "run.sh"), []byte(script), 0o755)
	opts := rpkg.PackOptions{Format: format}
	var pubStr string
	if signed {
		pub, priv, err := rpkg.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		opts.PrivateKey = priv
		pubStr = strings.TrimSpace(rpkg.FormatPublicKey(pub))
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, opts); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), pubStr
}

func TestLiteSlotInstallLifecycleRollbackAndRescue(t *testing.T) {
	dir := t.TempDir()
	h := &slotHost{
		root:     filepath.Join(dir, "rpkg-v1"),
		tmp:      filepath.Join(dir, "tmp"),
		etag:     slotNonce(),
		state:    "stopped",
		hostArch: "arm",
	}

	// 1. Install unsigned tar.gz directly.
	pkg1 := buildLiteManifestRPKG(t, `{"format":1,"id":"lite-demo","name":"Demo","version":"1.0.0","arch":"armv5","kind":"task","entry":"bin/v1.sh","args":["one","two words"],"memory_mb":12}`, map[string]string{
		"bin/v1.sh": "#!/bin/sh\necho lite-v1-ok\nwhile true; do sleep 1; done\n",
	})
	if err := h.installLocked(pkg1, ""); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	if h.meta == nil || h.meta.sigStatus != "unsigned" {
		t.Fatalf("unexpected meta: %+v", h.meta)
	}

	v1 := *h.meta
	if v1.pkgSHA != rpkg.Digest(pkg1) {
		t.Fatalf("v1 digest: %s", v1.pkgSHA)
	}
	// 2. Start & capture stdout logs.
	if err := h.startLocked(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if h.proc == nil || !h.proc.alive() {
		t.Fatal("expected running process")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(h.logs.String(), "lite-v1-ok") {
		time.Sleep(25 * time.Millisecond)
	}
	if logs := h.logs.String(); !strings.Contains(logs, "lite-v1-ok") {
		t.Fatalf("expected logs to contain lite-v1-ok, got %q", logs)
	}

	// 3. Upgrade with signed tar package (verifies signature) then rollback to v1.
	pkg2, pub2 := buildLiteTestRPKG(t, "lite-demo", "2.0.0", "#!/bin/sh\necho lite-v2-ok\nwhile true; do sleep 1; done\n", true, "tar")
	if err := h.installLocked(pkg2, pub2); err != nil {
		t.Fatalf("install signed v2: %v", err)
	}
	if h.meta.sigStatus != "verified" || h.meta.publisher == "" || h.meta.prevVersion != "1.0.0" {
		t.Fatalf("unexpected v2 meta: %+v", h.meta)
	}
	// Reopen before rollback to exercise the durable snapshot, then verify
	// both the in-memory registration and the record read on the next boot.
	h = &slotHost{root: h.root, tmp: h.tmp}
	if err := h.loadLocked(); err != nil {
		t.Fatal(err)
	}
	if err := h.rollbackLocked(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	for i := 0; i < 2; i++ {
		if i == 1 {
			if err := h.loadLocked(); err != nil {
				t.Fatal(err)
			}
		}
		if !reflect.DeepEqual(h.meta, &v1) {
			t.Fatalf("rollback metadata = %+v, want %+v", h.meta, v1)
		}
		if _, err := os.Stat(filepath.Join(h.pkgDir(), v1.entry)); err != nil {
			t.Fatal(err)
		}
	}

	// 4. Companion rescue control contract: inventory -> disable -> recover -> remove.
	marker := filepath.Join(dir, "config.json.plugins-disabled")
	out, err := h.control(context.Background(), marker, []string{"inventory"})
	if err != nil || !strings.Contains(string(out), `"id":"lite-demo"`) {
		t.Fatalf("inventory: %s %v", out, err)
	}
	out, err = h.control(context.Background(), marker, []string{"disable"})
	if err != nil || !strings.Contains(string(out), `"disabled":true`) {
		t.Fatalf("disable: %s %v", out, err)
	}
	out, err = h.control(context.Background(), marker, []string{"recover"})
	if err != nil || !strings.Contains(string(out), `"disabled":false`) {
		t.Fatalf("recover: %s %v", out, err)
	}
	out, err = h.control(context.Background(), marker, []string{"remove", "lite-demo", h.etag})
	if err != nil || strings.Contains(string(out), `"lite-demo"`) {
		t.Fatalf("remove: %s %v", out, err)
	}
}

func buildLiteManifestRPKG(t *testing.T, manifest string, files map[string]string) []byte {
	t.Helper()
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifest), 0o644)
	for rel, content := range files {
		dst := filepath.Join(src, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		_ = os.WriteFile(dst, []byte(content), 0o644)
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func slotHTTPJSON(t *testing.T, a *App, method, path string, body []byte) (string, map[string]jVal) {
	t.Helper()
	var buf bytes.Buffer
	a.slotHTTP(&buf, httpReq{method: method, path: path, body: body}, "")
	raw := buf.String()
	parts := strings.SplitN(raw, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatalf("malformed HTTP response: %q", raw)
	}
	obj, err := parseJSONObject([]byte(parts[1]))
	if err != nil {
		t.Fatalf("parse response JSON %q: %v", parts[1], err)
	}
	return parts[0], obj
}

func TestLiteCrashCleanupAndRollbackFields(t *testing.T) {
	h := &slotHost{root: t.TempDir(), tmp: t.TempDir(), state: "stopped"}
	defer h.stopLocked()
	const manifest = "{\"format\":1,\"id\":\"worker\",\"name\":\"worker\",\"version\":\"1\",\"entry\":\"bin/run.sh\",\"arch\":\"any\",\"args\":[\"test\"],\"memory_mb\":12,\"config_file\":\"worker.conf\",\"stop\":\"bin/stop.sh\"}"
	pkg := buildLiteManifestRPKG(t, manifest, map[string]string{
		"bin/run.sh":  "#!/bin/sh\nexec sleep 60\n",
		"bin/stop.sh": "#!/bin/sh\necho stopped > \"$RPKG_DATA_DIR/cleanup\"\n",
	})
	if err := h.installLocked(pkg, ""); err != nil {
		t.Fatal(err)
	}
	if err := h.startLocked(); err != nil {
		t.Fatal(err)
	}
	h.proc.stop()
	h.tickLocked()
	if _, err := os.Stat(filepath.Join(h.dataDir(), "cleanup")); err != nil || h.state != "backoff" {
		t.Fatal("crash cleanup", err, h.state)
	}
	next, _ := buildLiteTestRPKG(t, "worker", "2", "#!/bin/sh\nexit 1\n", false, "tar")
	if err := h.installLocked(next, ""); err != nil {
		t.Fatal(err)
	}
	if err := h.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if h.meta.memMB != 12 || strings.Join(h.meta.args, ",") != "test" || h.meta.configFile != "worker.conf" || h.meta.stopScript != "bin/stop.sh" {
		t.Fatalf("rollback: %+v", h.meta)
	}
}

func TestLiteSlotStopHookConfigFileAndCRLF(t *testing.T) {
	dir := t.TempDir()
	stopMarker := filepath.Join(dir, "stopped.flag")
	app := &App{
		slot: slotHost{
			root:  filepath.Join(dir, "rpkg-v1"),
			tmp:   filepath.Join(dir, "tmp"),
			etag:  slotNonce(),
			state: "stopped",
		},
	}
	manifest := `{"format":1,"id":"hook-demo","name":"Hook Demo","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","stop":"bin/stop.sh","config_file":"app.conf","memory_mb":8}`
	runSh := "#!/bin/sh\r\necho hook-run-ok\r\nwhile true; do sleep 1; done\r\n"
	stopSh := "#!/bin/sh\r\necho \"stopped:$RPKG_ID\" > \"$RPKG_DATA_DIR/stop.mark\"\r\necho \"stopped:$RPKG_ID\" > \"" + stopMarker + "\"\r\necho hook-stop-ok\r\n"
	pkg := buildLiteManifestRPKG(t, manifest, map[string]string{
		"bin/run.sh":  runSh,
		"bin/stop.sh": stopSh,
	})

	hdr, _ := slotHTTPJSON(t, app, "POST", "/api/slot/install", pkg)
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("install failed: %s", hdr)
	}
	// Verify CRLF stripped on extracted scripts and status exposes metadata + editable scripts.
	gotRun, err := os.ReadFile(filepath.Join(app.slot.pkgDir(), "bin", "run.sh"))
	if err != nil || bytes.Contains(gotRun, []byte("\r\n")) {
		t.Fatalf("expected LF-normalized run.sh, got %q err=%v", gotRun, err)
	}
	fiStop, err := os.Stat(filepath.Join(app.slot.pkgDir(), "bin", "stop.sh"))
	if err != nil || fiStop.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable stop.sh, stat=%v err=%v", fiStop, err)
	}

	// Non-JSON plain-text config save & read (with CRLF normalization).
	hdr, st := slotHTTPJSON(t, app, "POST", "/api/slot/config", []byte(`{"config_raw":"key1=val1\r\nkey2=val2\r\n","autostart":true}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("config save failed: %s", hdr)
	}
	item := st["item"].o
	if cf, _, _ := jStr(item, "config_file"); cf != "app.conf" {
		t.Fatalf("expected config_file=app.conf, got %q", cf)
	}
	if cr, _, _ := jStr(item, "config_raw"); cr != "key1=val1\nkey2=val2\n" {
		t.Fatalf("expected LF-normalized config_raw, got %q", cr)
	}
	if sp, _, _ := jStr(item, "stop"); sp != "bin/stop.sh" {
		t.Fatalf("expected stop=bin/stop.sh, got %q", sp)
	}
	if rs, _, _ := jStr(item, "run_script"); !strings.HasPrefix(rs, "#!/bin/sh\n") {
		t.Fatalf("expected run_script in status, got %q", rs)
	}
	if ss, _, _ := jStr(item, "stop_script"); !strings.HasPrefix(ss, "#!/bin/sh\n") {
		t.Fatalf("expected stop_script in status, got %q", ss)
	}

	// Reject oversized plain-text config (> 64 KiB).
	bigCfg := `{"config_raw":"` + strings.Repeat("a", slotMaxConfig+1) + `"}`
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/config", []byte(bigCfg))
	if strings.Contains(hdr, "200 OK") {
		t.Fatal("expected oversized plain-text config to fail")
	}

	// Start, stop (verify stop hook marker + RPKG_DATA_DIR + logs).
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/start", []byte(`{}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("start failed: %s", hdr)
	}
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/stop", []byte(`{}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("stop failed: %s", hdr)
	}
	dataMark, err := os.ReadFile(filepath.Join(app.slot.dataDir(), "stop.mark"))
	if err != nil || strings.TrimSpace(string(dataMark)) != "stopped:hook-demo" {
		t.Fatalf("expected stop hook RPKG_DATA_DIR marker, got %q err=%v", dataMark, err)
	}
	if !strings.Contains(app.slot.logs.String(), "hook-stop-ok") {
		t.Fatalf("expected stop hook log output, got %q", app.slot.logs.String())
	}

	// Remove also runs stop hook before deleting root dir.
	_ = os.Remove(stopMarker)
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/remove", []byte(`{}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("remove failed: %s", hdr)
	}
	gotExt, err := os.ReadFile(stopMarker)
	if err != nil || strings.TrimSpace(string(gotExt)) != "stopped:hook-demo" {
		t.Fatalf("expected stop hook to run on remove, got %q err=%v", gotExt, err)
	}
}

func TestLiteSlotInlineScriptCRUDAndRollback(t *testing.T) {
	dir := t.TempDir()
	stopMarker := filepath.Join(dir, "inline-stop.mark")
	app := &App{
		slot: slotHost{
			root:  filepath.Join(dir, "rpkg-v1"),
			tmp:   filepath.Join(dir, "tmp"),
			etag:  slotNonce(),
			state: "stopped",
		},
	}

	// 1. Create inline script without shebang and with CRLF.
	req1 := `{"name":"我的脚本","run_script":"echo inline-v1\r\nwhile true; do sleep 1; done\r\n","stop_script":"echo bye:$RPKG_ID > \"` + stopMarker + `\"\r\necho inline-stop-v1\r\n","config_raw":"mode=fast\r\n","autostart":true}`
	hdr, st := slotHTTPJSON(t, app, "POST", "/api/slot/script", []byte(req1))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("create inline script failed: %s", hdr)
	}
	item := st["item"].o
	if id, _, _ := jStr(item, "id"); id != "custom-script" {
		t.Fatalf("expected default id custom-script, got %q", id)
	}
	if cf, _, _ := jStr(item, "config_file"); cf != "config.conf" {
		t.Fatalf("expected default config_file config.conf, got %q", cf)
	}
	if rs, _, _ := jStr(item, "run_script"); !strings.HasPrefix(rs, "#!/bin/sh\necho inline-v1\n") || strings.Contains(rs, "\r") {
		t.Fatalf("unexpected run_script: %q", rs)
	}
	if ss, _, _ := jStr(item, "stop_script"); !strings.HasPrefix(ss, "#!/bin/sh\n") || strings.Contains(ss, "\r") {
		t.Fatalf("unexpected stop_script: %q", ss)
	}
	if cr, _, _ := jStr(item, "config_raw"); cr != "mode=fast\n" {
		t.Fatalf("unexpected config_raw: %q", cr)
	}
	if auto, _, _ := jBool(item, "autostart"); !auto {
		t.Fatal("expected autostart=true")
	}

	// 2. Start, verify logs, stop and verify stop hook ran.
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/start", []byte(`{}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("start inline script failed: %s", hdr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(app.slot.logs.String(), "inline-v1") {
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(app.slot.logs.String(), "inline-v1") {
		t.Fatalf("expected inline-v1 in logs, got %q", app.slot.logs.String())
	}
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/stop", []byte(`{}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("stop inline script failed: %s", hdr)
	}
	if b, err := os.ReadFile(stopMarker); err != nil || strings.TrimSpace(string(b)) != "bye:custom-script" {
		t.Fatalf("expected inline stop marker, got %q err=%v", b, err)
	}

	// 3. Edit script (remove stop hook, change config_file) and then rollback to v1.
	req2 := `{"id":"custom-script","name":"脚本二版","run_script":"#!/bin/sh\necho inline-v2\n","config_file":"v2.ini","config_raw":"k=2\n","autostart":false}`
	hdr, st = slotHTTPJSON(t, app, "POST", "/api/slot/script", []byte(req2))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("update inline script failed: %s", hdr)
	}
	item = st["item"].o
	if sp, _, _ := jStr(item, "stop"); sp != "" {
		t.Fatalf("expected empty stop after update, got %q", sp)
	}
	if rb, _, _ := jBool(item, "rollback_available"); !rb {
		t.Fatal("expected rollback_available=true after edit")
	}

	hdr, st = slotHTTPJSON(t, app, "POST", "/api/slot/rollback", []byte(`{}`))
	if !strings.Contains(hdr, "200 OK") {
		t.Fatalf("rollback failed: %s", hdr)
	}
	item = st["item"].o
	if sp, _, _ := jStr(item, "stop"); sp != "bin/stop.sh" {
		t.Fatalf("expected rollback to restore stop=bin/stop.sh, got %q", sp)
	}
	if cf, _, _ := jStr(item, "config_file"); cf != "config.conf" {
		t.Fatalf("expected rollback to restore config_file=config.conf, got %q", cf)
	}

	// 4. Reject invalid inline script requests without clobbering slot.
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/script", []byte(`{"id":"BAD_ID","run_script":"echo x"}`))
	if strings.Contains(hdr, "200 OK") {
		t.Fatal("expected invalid id to fail")
	}
	hdr, _ = slotHTTPJSON(t, app, "POST", "/api/slot/script", []byte(`{"run_script":"   "}`))
	if strings.Contains(hdr, "200 OK") {
		t.Fatal("expected empty run_script to fail")
	}

	// 5. Remove cleanly via Companion ctl contract.
	marker := filepath.Join(dir, "config.json.plugins-disabled")
	out, err := app.slot.control(context.Background(), marker, []string{"remove", "custom-script", app.slot.etag})
	if err != nil || strings.Contains(string(out), `"custom-script"`) {
		t.Fatalf("ctl remove failed: %s %v", out, err)
	}
}

func TestLiteSlotCommitFlashFloor(t *testing.T) {
	h := &slotHost{root: t.TempDir(), tmp: t.TempDir()}
	install := func(version string) error {
		pkg, _ := buildLiteTestRPKG(t, "flash-test", version, "#!/bin/sh\necho "+version+"\n", false, "tar")
		return h.installLocked(pkg, "")
	}
	for _, v := range []string{"1", "2", "3"} {
		if err := install(v); err != nil {
			t.Fatal(err)
		}
	}
	orig := statFreeBytesFn
	defer func() { statFreeBytesFn = orig }()
	// Exhaust space after staging the new metadata but before its rename.
	statFreeBytesFn = func(dir string) (int64, error) {
		if files, _ := filepath.Glob(filepath.Join(dir, ".slot.tmp.*")); len(files) > 0 {
			return FlashFloorBytes, nil
		}
		return 32 << 20, nil
	}
	for _, op := range []func() error{func() error { return install("4") }, h.rollbackLocked} {
		if err := op(); !errors.Is(err, errSlotSpace) {
			t.Fatalf("commit error = %v", err)
		}
		if err := h.loadLocked(); err != nil {
			t.Fatal(err)
		}
		if h.meta.version != "3" || h.meta.prevVersion != "2" {
			t.Fatalf("lost current or previous: %+v", h.meta)
		}
		for path, v := range map[string]string{h.pkgDir(): "3", h.prevDir(): "2"} {
			raw, err := os.ReadFile(filepath.Join(path, h.meta.entry))
			if err != nil || !strings.Contains(string(raw), "echo "+v+"\n") {
				t.Fatalf("changed %q: %q, %v", path, raw, err)
			}
		}
	}
	statFreeBytesFn = orig
	if err := h.rollbackLocked(); err != nil || h.meta.version != "2" || h.meta.previous != nil || h.meta.prevVersion != "" {
		t.Fatalf("retry rollback: %+v, %v", h.meta, err)
	}
}

func TestLiteSlotRejectsUnsupportedV11Features(t *testing.T) {
	h := &slotHost{root: t.TempDir(), tmp: t.TempDir(), etag: slotNonce(), state: "stopped"}
	cases := []struct {
		name     string
		manifest string
		wantSub  string
	}{
		{
			name:     "kind_runtime",
			manifest: `{"format":1,"id":"rt-box","name":"RT","version":"1.0.0","arch":"any","kind":"runtime","entry":"bin/run.sh"}`,
			wantSub:  "runtime",
		},
		{
			name:     "required_requires_pkg",
			manifest: `{"format":1,"id":"dep-req","name":"Dep","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","requires_pkg":{"id":"zteplus-box"}}`,
			wantSub:  "requires_pkg",
		},
		{
			name:     "schedule",
			manifest: `{"format":1,"id":"sched-p","name":"Sched","version":"1.0.0","arch":"any","kind":"task","entry":"bin/run.sh","schedule":"@every 5m"}`,
			wantSub:  "schedule",
		},
		{
			name:     "xz_runtime",
			manifest: `{"format":1,"id":"xz-p","name":"XZ","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","entry_mode":"xz_runtime"}`,
			wantSub:  "xz_runtime",
		},
		{
			name:     "webui_unix_socket",
			manifest: `{"format":1,"id":"ui-sock","name":"UI","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","web_ui":{"unix_socket":true}}`,
			wantSub:  "Unix Socket",
		},
		{
			name:     "webui_auto_port",
			manifest: `{"format":1,"id":"ui-auto","name":"UI","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","web_ui":{"auto_port":true}}`,
			wantSub:  "动态分配 Web 端口",
		},
		{
			name:     "network_auto_dns",
			manifest: `{"format":1,"id":"net-dns","name":"Net","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","network":{"auto_dns_port":true}}`,
			wantSub:  "自动分配 DNS",
		},
		{
			name:     "network_auto_tcp",
			manifest: `{"format":1,"id":"net-tcp","name":"Net","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","network":{"auto_redirect_tcp":true}}`,
			wantSub:  "自动分配 DNS",
		},
		{
			name:     "network_auto_udp",
			manifest: `{"format":1,"id":"net-udp","name":"Net","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","network":{"auto_redirect_udp":true}}`,
			wantSub:  "自动分配 DNS",
		},
		{
			name:     "usb_required",
			manifest: `{"format":1,"id":"usb-only","name":"USB","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","requires":{"storage":"usb_required"}}`,
			wantSub:  "usb_required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"bin/run.sh": "#!/bin/sh\necho ok\n",
			}
			if tc.name == "xz_runtime" {
				files = map[string]string{
					"bin/run.sh.xz": "fake-xz-payload",
				}
			}
			pkg := buildLiteManifestRPKG(t, tc.manifest, files)
			err := h.installLocked(pkg, "")
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("installLocked(%s) err = %v, want substring %q", tc.name, err, tc.wantSub)
			}
			if h.meta != nil {
				t.Fatalf("expected rejected package %s not to populate slot meta", tc.name)
			}
			if _, statErr := os.Stat(filepath.Join(h.root, ".stage")); !os.IsNotExist(statErr) {
				t.Fatalf("expected rejected package %s not to leave .stage dir", tc.name)
			}
		})
	}
	// Optional requires_pkg remains accepted on Lite.
	optPkg := buildLiteManifestRPKG(t, `{"format":1,"id":"dep-opt","name":"Opt","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","requires_pkg":{"id":"zteplus-box","optional":true}}`, map[string]string{
		"bin/run.sh": "#!/bin/sh\necho ok\n",
	})
	if err := h.installLocked(optPkg, ""); err != nil {
		t.Fatalf("expected optional requires_pkg to be accepted on Lite, got %v", err)
	}
}

func TestLiteSlotArchValidation(t *testing.T) {
	if got := slotNativeArchFor("arm64"); got != "arm64" {
		t.Fatalf("slotNativeArchFor(arm64) = %q, want arm64", got)
	}
	if got := slotNativeArchFor("arm"); got != "armv5" {
		t.Fatalf("slotNativeArchFor(arm) = %q, want armv5", got)
	}

	// Unit matrix for normalizeSlotArch across both arm64 (SR6110) and arm (E2631).
	for _, tc := range []struct {
		hostArch string
		rawArch  string
		want     string
		wantErr  string
	}{
		{"arm64", "arm64", "arm64", ""},
		{"arm64", "aarch64", "arm64", ""},
		{"arm64", "linux-arm64", "arm64", ""},
		{"arm64", "ARM64", "arm64", ""},
		{"arm64", "any", "any", ""},
		{"arm64", "all", "any", ""},
		{"arm64", "noarch", "any", ""},
		{"arm64", "armv5", "", "arm64"},
		{"arm64", "arm5", "", "arm64"},
		{"arm64", "arm", "", "arm64"},
		{"arm64", "linux-armv5-soft", "", "arm64"},
		{"arm64", "amd64", "", "arm64"},
		{"arm64", "", "", "arm64"},
		{"arm", "armv5", "armv5", ""},
		{"arm", "arm5", "armv5", ""},
		{"arm", "arm", "armv5", ""},
		{"arm", "linux-armv5-soft", "armv5", ""},
		{"arm", "any", "any", ""},
		{"arm", "all", "any", ""},
		{"arm", "noarch", "any", ""},
		{"arm", "arm64", "", "armv5"},
		{"arm", "aarch64", "", "armv5"},
		{"arm", "linux-arm64", "", "armv5"},
		{"arm", "amd64", "", "armv5"},
	} {
		got, err := normalizeSlotArch(tc.rawArch, tc.hostArch)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("normalizeSlotArch(%q, %q) = (%q, %v), want error containing %q", tc.rawArch, tc.hostArch, got, err, tc.wantErr)
			}
		} else if err != nil || got != tc.want {
			t.Errorf("normalizeSlotArch(%q, %q) = (%q, %v), want (%q, nil)", tc.rawArch, tc.hostArch, got, err, tc.want)
		}
	}

	// End-to-end arm64 host (SR6110): rejects armv5, accepts aarch64/arm64 and any.
	h64 := &slotHost{root: t.TempDir(), tmp: t.TempDir(), etag: slotNonce(), state: "stopped", hostArch: "arm64"}
	if status := string(h64.statusJSONLocked()); !strings.Contains(status, `"arch":"arm64"`) {
		t.Fatalf("arm64 slot status missing arch: %s", status)
	}
	pkgArm5 := buildLiteManifestRPKG(t, `{"format":1,"id":"p-arm5","name":"ARM5","version":"1.0.0","arch":"armv5","kind":"service","entry":"bin/run.sh"}`, map[string]string{
		"bin/run.sh": "#!/bin/sh\necho arm5\n",
	})
	if err := h64.installLocked(pkgArm5, ""); err == nil || !strings.Contains(err.Error(), "arm64") {
		t.Fatalf("arm64 host accepted armv5 pkg or wrong err: %v", err)
	}
	if h64.meta != nil {
		t.Fatalf("rejected armv5 pkg populated arm64 slot meta: %+v", h64.meta)
	}
	if _, err := os.Stat(filepath.Join(h64.root, ".stage")); !os.IsNotExist(err) {
		t.Fatalf("rejected armv5 pkg left .stage dir: %v", err)
	}

	pkgArm64 := buildLiteManifestRPKG(t, `{"format":1,"id":"p-arm64","name":"ARM64","version":"1.0.0","arch":"aarch64","kind":"service","entry":"bin/run.sh"}`, map[string]string{
		"bin/run.sh": "#!/bin/sh\necho arm64\n",
	})
	if err := h64.installLocked(pkgArm64, ""); err != nil {
		t.Fatalf("arm64 host rejected aarch64 pkg: %v", err)
	}
	if h64.meta == nil || h64.meta.arch != "arm64" {
		t.Fatalf("expected normalized arch=arm64, got %+v", h64.meta)
	}

	// End-to-end arm host (E2631): rejects arm64, accepts armv5.
	h32 := &slotHost{root: t.TempDir(), tmp: t.TempDir(), etag: slotNonce(), state: "stopped", hostArch: "arm"}
	if status := string(h32.statusJSONLocked()); !strings.Contains(status, `"arch":"armv5"`) {
		t.Fatalf("arm slot status missing arch: %s", status)
	}
	if err := h32.installLocked(pkgArm64, ""); err == nil || !strings.Contains(err.Error(), "armv5") {
		t.Fatalf("arm host accepted arm64 pkg or wrong err: %v", err)
	}
	if h32.meta != nil {
		t.Fatalf("rejected arm64 pkg populated arm slot meta: %+v", h32.meta)
	}
	if err := h32.installLocked(pkgArm5, ""); err != nil {
		t.Fatalf("arm host rejected armv5 pkg: %v", err)
	}
	if h32.meta == nil || h32.meta.arch != "armv5" {
		t.Fatalf("expected normalized arch=armv5, got %+v", h32.meta)
	}
}
