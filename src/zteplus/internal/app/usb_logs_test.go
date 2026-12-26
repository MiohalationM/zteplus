package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/usbstore"
)

func TestUSBArchiveIncrementalDedupAndNoFallback(t *testing.T) {
	a := newTestApp(t)
	drive, vid, set := setupBoundUSBForBackupTest(t, a, 512<<20)
	opts := a.signedHostOptions()
	opts.DisableCgroup = true
	m, err := rpkghost.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	a.pluginHost.signed.Store(m)
	defer m.Close()
	ctx := t.Context()
	it, err := m.InstallScript(ctx, rpkghost.ScriptSpec{ID: "log-demo", RunScript: "printf 'hello\\npassword=not-a-real-secret\\nhello\\n'; exec sleep 300"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Start(ctx, it.ID); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll(ctx)
	dir := filepath.Join(drive, ".zteplus", "logs")
	a.flushUSBLogs(m)
	if _, err = os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("wrote logs without consent")
	}
	if err = a.SetUSBLogs(vid, true, true); err != nil {
		t.Fatal(err)
	}
	a.recordEvent("dns.switch", "success")
	a.flushUSBLogs(m)
	list, err := os.ReadDir(dir)
	if err != nil || len(list) != 1 {
		t.Fatalf("first batch: %v %v", list, err)
	}
	name := filepath.Join(dir, list[0].Name())
	before, _ := os.Stat(name)
	b, err := os.ReadFile(name)
	if err != nil || bytes.Count(b, []byte("hello")) != 1 || bytes.Contains(b, []byte("not-a-real-secret")) || !bytes.Contains(b, []byte(`"count":2`)) || !bytes.Contains(b, []byte("dns.switch")) {
		t.Fatalf("bad dedup or privacy: %s %v", b, err)
	}
	for range 10 {
		a.flushUSBLogs(m)
	}
	after, _ := os.Stat(name)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("idle ticks rewrote the USB log")
	}
	set()
	a.recordEvent("dns.switch", "success")
	a.flushUSBLogs(m)
	if b2, _ := os.ReadFile(name); !bytes.Equal(b, b2) {
		t.Fatal("wrote after disconnect")
	}
	v := usbstore.Volume{MountPoint: drive, VolumeID: vid, FreeBytes: usbstore.MinBindBytes, Bound: true}
	set(v)
	a.flushUSBLogs(m)
	if a.USBStorageStatus().LogError == "" {
		t.Fatal("did not report full drive")
	}
	v.FreeBytes = 512 << 20
	set(v)
	a.flushUSBLogs(m)
	if b2, _ := os.ReadFile(name); bytes.Count(b2, []byte("dns.switch")) != 2 || bytes.Count(b2, []byte("hello")) != 1 {
		t.Fatalf("replayed old lines or missed offline event: %s", b2)
	}
	if err = a.EjectUSBVolume(ctx); err != nil {
		t.Fatal(err)
	}
	a.recordEvent("dns.switch", "success")
	a.flushUSBLogs(m)
	if b2, _ := os.ReadFile(name); bytes.Count(b2, []byte("dns.switch")) != 2 {
		t.Fatal("wrote after eject")
	}
}

func TestUSBLogAndMigrationHTTP(t *testing.T) {
	a := newTestApp(t)
	hash, _ := auth.HashPassword("offline-usb-test")
	if err := a.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	_, vid, _ := setupBoundUSBForBackupTest(t, a, 512<<20)
	m, err := rpkghost.New(a.signedHostOptions())
	if err != nil {
		t.Fatal(err)
	}
	a.pluginHost.signed.Store(m)
	it, err := m.InstallScript(t.Context(), rpkghost.ScriptSpec{ID: "local-script", RunScript: "exit 0"})
	if err != nil {
		t.Fatal(err)
	}
	handler := server.New(a, server.Config{}).Handler()
	var cookies []*http.Cookie
	var csrf string
	call := func(method, path string, body any, token string, want int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, "/api/v1/"+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(auth.CSRFHeader, token)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s got %d, want %d: %s", path, w.Code, want, w.Body.String())
		}
		if method == "POST" {
			cookies = w.Result().Cookies()
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	logs := map[string]any{"volume_id": vid, "events": true, "plugin_logs": false}
	call("PUT", "rpkg/usb/logs", logs, "", 401)
	csrf = call("POST", "auth/login", map[string]string{"password": "offline-usb-test"}, "", 200)["csrf_token"].(string)
	call("PUT", "rpkg/usb/logs", logs, "", 403)
	call("PUT", "rpkg/usb/logs", logs, csrf, 200)
	if st := call("GET", "rpkg/usb", nil, "", 200); st["events"] != true || st["plugin_logs"] != false {
		t.Fatal(st)
	}
	move := map[string]string{"etag": it.ETag, "storage": "usb", "volume_id": vid}
	call("PUT", "rpkg/local-script/storage", move, "", 403)
	move["volume_id"] = "incorrect"
	call("PUT", "rpkg/local-script/storage", move, csrf, 409)
	move["volume_id"] = vid
	if r := call("PUT", "rpkg/local-script/storage", move, csrf, 200); r["storage_location"] != "usb" {
		t.Fatal(r)
	}
	call("PUT", "rpkg/local-script/storage", move, csrf, 409)
	move["path"] = "/tmp"
	call("PUT", "rpkg/local-script/storage", move, csrf, 400)
}

func TestUSBEjectCollectsStopHookBeforeRelease(t *testing.T) {
	a := newTestApp(t)
	drive, id, _ := setupBoundUSBForBackupTest(t, a, 512<<20)
	opts := a.signedHostOptions()
	opts.DisableCgroup = true
	m, err := rpkghost.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	a.pluginHost.signed.Store(m)
	ctx := t.Context()
	if err = a.SetUSBLogs(id, false, true); err != nil {
		t.Fatal(err)
	}
	item, err := m.InstallScript(ctx, rpkghost.ScriptSpec{ID: "usb-exit", RunScript: "echo first; exec sleep 300", StopScript: "echo last-hook"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.MoveStorage(ctx, item.ID, item.ETag, "usb"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Start(ctx, item.ID); err != nil {
		t.Fatal(err)
	}
	if err = a.EjectUSBVolume(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(drive, ".zteplus/logs/log-0000000000000001.json"))
	if err != nil || !bytes.Contains(raw, []byte("last-hook")) {
		t.Fatalf("last output not captured: %s %v", raw, err)
	}
}

func BenchmarkUSBIdleArchive(b *testing.B) {
	a := newTestApp(b)
	m, err := rpkghost.New(a.signedHostOptions())
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()
	if err = a.store.Update(func(c *config.Config) error {
		c.Plugins.USBVolumeID = "0123456789abcdef0123456789abcdef"
		c.Plugins.USBEvents = true
		c.Plugins.USBPluginLogs = true
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	if _, err = m.InstallScript(b.Context(), rpkghost.ScriptSpec{ID: "idle", RunScript: "exit 0"}); err != nil {
		b.Fatal(err)
	}
	a.usbLog.seq = a.events.Export().NewestSeq
	b.ReportAllocs()
	for b.Loop() {
		a.scheduleUSBLogs(m)
	}
}

func TestUSBDrainMultipleBatches(t *testing.T) {
	a := newTestApp(t)
	_, vid, _ := setupBoundUSBForBackupTest(t, a, 512<<20)
	opts := a.signedHostOptions()
	opts.DisableCgroup = true
	m, err := rpkghost.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	a.pluginHost.signed.Store(m)
	if err = a.SetUSBLogs(vid, true, true); err != nil {
		t.Fatal(err)
	}
	it, err := m.InstallScript(t.Context(), rpkghost.ScriptSpec{ID: "drain-demo", RunScript: "i=0; while [ $i -lt 600 ]; do echo backlog; i=$((i+1)); done; echo ready; exec sleep 300"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.StopAll(t.Context())
	for _, eject := range []bool{false, true} {
		if _, err = m.Start(t.Context(), it.ID); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(4 * time.Second)
		for {
			pending := m.PendingLogs()
			if len(pending) > 0 && len(pending[0].Lines) == 256 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("plugin did not produce backlog")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err = m.Stop(t.Context(), it.ID, true); err != nil {
			t.Fatal(err)
		}
		before := a.usbLog.archived
		for range 130 {
			a.recordEvent("dns.switch", "success")
		}
		if eject {
			if err = a.EjectUSBVolume(t.Context()); err != nil {
				t.Fatal(err)
			}
		} else {
			a.flushUSBLogs(m)
		}
		if len(m.PendingLogs()) != 0 {
			t.Fatal("plugin backlog still pending")
		}
		if got := a.usbLog.archived - before; got < 130+256 {
			t.Fatalf("eject=%v drained only %d", eject, got)
		}
	}
}
