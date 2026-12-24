package localui

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
)

const replayHost = "192.168.5.1"
const replayFirmware = "V1.0.0.4B8.8000"
const replayLogin = "offline-login-only"

type reconnectWeb struct {
	fakeConnectWeb
	info workflow.WebDeviceInfo
}

func (w *reconnectWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return w.info, nil
}

func reconnectServer(t *testing.T, dir, wd string) (*server, *reconnectWeb) {
	t.Helper()
	s := newTestServer(t)
	s.enableProfileStore(dir)
	s.baseWorkDir = wd
	s.setConfig(serverConfig{Host: replayHost, WorkDir: wd, WebPassword: replayLogin})
	web := &reconnectWeb{fakeConnectWeb: fakeConnectWeb{wantPassword: replayLogin}, info: workflow.WebDeviceInfo{Model: "SR7100", Firmware: replayFirmware, Serial: "synthetic-router-A"}}
	s.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }
	return s, web
}

func changePost(t *testing.T, s *server, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, s.routes(), http.MethodPost, path, strings.NewReader(body), map[string]string{"X-ZTEPlus-Token": s.token})
}

func readReview(t *testing.T, s *server, connect bool) *reconnectView {
	t.Helper()
	path, body := "/api/inspect", "{}"
	if connect {
		path = "/api/connect"
		body = `{"host":"192.168.5.1","use_saved_password":true,"remember_password":false,"auto_backup":true}`
	}
	rec := changePost(t, s, path, body)
	var data struct{ Reconnect *reconnectView }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &data) != nil {
		t.Fatalf("%s: status=%d", path, rec.Code)
	}
	return data.Reconnect
}

func TestReconnectRestartAndStaleAcknowledgement(t *testing.T) {
	dir, wd := t.TempDir(), t.TempDir()
	before, _ := reconnectServer(t, dir, wd)
	before.setLastInspect(&workflow.InspectResult{WebOK: true, Host: replayHost, ProfileID: "be5100", Firmware: replayFirmware, Serial: "synthetic-router-A", SSH: workflow.SSHSection{Authenticated: true, HostKeyFingerprint: "synthetic-host-key"}})
	req := before.requestFromConfig()
	receipt, ok := before.beginChange(httptest.NewRecorder(), req, "install")
	if !ok || receipt == "" {
		t.Fatal("no marker before mutation")
	}
	raw, err := os.ReadFile(before.changePath())
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(before.changePath()); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		t.Fatalf("marker permissions: %v", err)
	}
	for _, secret := range []string{wd, replayHost, replayFirmware, "synthetic-router-A", "synthetic-host-key", replayLogin, receipt} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("marker contains raw input or receipt")
		}
	}

	// Simulate process death leaving pending-operation.json on disk.
	// Active running task guard must still return 409.
	after, web := reconnectServer(t, dir, wd)
	if !after.setRunning(true) {
		t.Fatal("unexpected active task")
	}
	if resp := changePost(t, after, "/api/install", "{}"); resp.Code != http.StatusConflict {
		t.Fatalf("actively running task status=%d, want 409", resp.Code)
	}
	after.setRunning(false)

	// Leftover marker must NOT lock out new actions with HTTP 409; beginChange overwrites atomically.
	second, ok := after.beginChange(httptest.NewRecorder(), req, "install")
	if !ok || second == "" || second == receipt {
		t.Fatalf("beginChange failed to replace stale marker: ok=%v second=%q", ok, second)
	}
	if _, cur, err := after.pendingChange(); err != nil || cur != second {
		t.Fatalf("replaced marker mismatch: cur=%q want=%q err=%v", cur, second, err)
	}
	for _, tc := range []struct{ path, body string }{
		{"/api/ssh", "{}"}, {"/api/install", "{}"}, {"/api/lock-upgrade", "{}"}, {"/api/telnet", "{}"},
		{"/api/restore", `{"tier":"standard"}`}, {"/api/restore", `{"tier":"full","confirm_full":true}`},
		{"/api/stock-tuning/authorize", "{}"}, {"/api/stock-tuning/rollback", `{"dry_run":false}`},
	} {
		resp := changePost(t, after, tc.path, tc.body)
		if resp.Code == http.StatusConflict {
			t.Fatalf("%s unexpectedly locked out by stale marker (409): %s", tc.path, resp.Body.String())
		}
	}

	// Same-device, same-firmware reconnect/inspect silently clears the leftover marker and returns nil.
	for _, connect := range []bool{true, false} {
		web.downloads = 0
		if _, ok := after.beginChange(httptest.NewRecorder(), req, "install"); !ok {
			t.Fatal("seed leftover marker")
		}
		v := readReview(t, after, connect)
		wantDownloads := 0
		if connect {
			wantDownloads = 1 // auto_backup=true proceeds once no baseline backup exists
		}
		if v != nil || web.downloads != wantDownloads {
			t.Fatalf("connect=%v reconnect=%+v, downloads=%d want=%d", connect, v, web.downloads, wantDownloads)
		}
		if _, err := os.Lstat(after.changePath()); !os.IsNotExist(err) {
			t.Fatalf("connect=%v leftover marker not cleared: err=%v", connect, err)
		}
	}

	// Volatile (no profileDir) mode also overwrites rather than returning 409.
	mem := newTestServer(t)
	r1, ok1 := mem.beginChange(httptest.NewRecorder(), mem.requestFromConfig(), "install")
	r2, ok2 := mem.beginChange(httptest.NewRecorder(), mem.requestFromConfig(), "ssh")
	if !ok1 || !ok2 || r1 == "" || r2 == "" || r1 == r2 {
		t.Fatalf("volatile overwrite failed: ok1=%v ok2=%v r1=%q r2=%q", ok1, ok2, r1, r2)
	}

	// POST /api/reconnect/close still enforces auth, active-task 409, receipt match, and dismisses cleanly.
	activeReceipt, ok := after.beginChange(httptest.NewRecorder(), req, "install")
	if !ok || activeReceipt == "" {
		t.Fatal("seed active marker")
	}
	closePath := "/api/reconnect/close"
	body := `{"receipt":"` + activeReceipt + `"}`
	if r := do(t, after.routes(), http.MethodPost, closePath, strings.NewReader(body), nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: %d", r.Code)
	}
	if !after.setRunning(true) {
		t.Fatal("unexpected active task")
	}
	if r := changePost(t, after, closePath, body); r.Code != http.StatusConflict {
		t.Fatalf("closed running task: %d", r.Code)
	}
	after.setRunning(false)
	if r := changePost(t, after, closePath, `{"receipt":"`+second+`"}`); r.Code != http.StatusConflict {
		t.Fatalf("stale receipt closed a new task: %d", r.Code)
	}
	if r := changePost(t, after, closePath, body); r.Code != http.StatusOK {
		t.Fatalf("ack: %d %s", r.Code, r.Body.String())
	}
	if _, err := os.Lstat(after.changePath()); !os.IsNotExist(err) {
		t.Fatal("marker not removed by /api/reconnect/close")
	}
}

func TestReconnectUsesLiveEvidenceOnly(t *testing.T) {
	current := workflow.InspectResult{Host: replayHost, WebOK: true, Serial: "synthetic-A", ProfileID: "be5100", Firmware: replayFirmware,
		SSH:     workflow.SSHSection{Authenticated: true, HostKeyFingerprint: "synthetic-host-key"},
		Ports:   []workflow.PortState{{Port: workflow.TelnetPort, Open: false}},
		Telnet:  workflow.TelnetFact{Enabled: true}, // historical configuration does not prove a live port
		ZTEPlus: workflow.PluginFact{PluginInfoKnown: true, PluginInfoRow: -1}}

	newSeeded := func(t *testing.T) *server {
		t.Helper()
		s, _ := reconnectServer(t, t.TempDir(), t.TempDir())
		seed := current
		s.setLastInspect(&seed)
		if _, ok := s.beginChange(httptest.NewRecorder(), s.requestFromConfig(), "install"); !ok {
			t.Fatal("begin")
		}
		return s
	}

	// Same device and firmware silently clears leftover marker and returns nil.
	for _, tc := range []struct {
		name   string
		change func(*workflow.InspectResult)
	}{
		{"same_device_and_firmware", func(*workflow.InspectResult) {}},
		{"already_installed", func(r *workflow.InspectResult) {
			r.ZTEPlus.Installed = true
			r.ZTEPlus.ConsoleOpen = true
			r.ZTEPlus.PluginInfoRow = 0
		}},
		{"unknown_registration", func(r *workflow.InspectResult) { r.ZTEPlus.PluginInfoKnown = false }},
		{"masked_serial", func(r *workflow.InspectResult) { r.Serial = "***"; r.SSH.HostKeyFingerprint = "" }},
		{"firmware_missing", func(r *workflow.InspectResult) { r.Firmware = "" }},
	} {
		t.Run("silent_"+tc.name, func(t *testing.T) {
			s := newSeeded(t)
			live := current
			tc.change(&live)
			if v := s.reviewChange(&live, nil, false); v != nil {
				t.Fatalf("expected nil review for same device/firmware, got %+v", v)
			}
			if _, receipt, err := s.pendingChange(); err != nil || receipt != "" {
				t.Fatalf("expected leftover marker cleared, receipt=%q err=%v", receipt, err)
			}
		})
	}

	// Unauthenticated inspection returns nil and leaves marker untouched until login.
	t.Run("unauthenticated_returns_nil", func(t *testing.T) {
		s := newSeeded(t)
		if v := s.reviewChange(&workflow.InspectResult{}, nil, false); v != nil {
			t.Fatalf("expected nil review before login, got %+v", v)
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt == "" {
			t.Fatalf("marker should remain until authenticated probe, receipt=%q err=%v", receipt, err)
		}
	})

	// Genuine mismatches return calm "检测到设备变化" banner.
	for _, tc := range []struct {
		name   string
		change func(*workflow.InspectResult)
	}{
		{"different_router", func(r *workflow.InspectResult) { r.Serial = "synthetic-B" }},
		{"different_key", func(r *workflow.InspectResult) { r.SSH.HostKeyChanged = true }},
		{"different_profile", func(r *workflow.InspectResult) { r.ProfileID = "sr7410" }},
		{"different_host", func(r *workflow.InspectResult) { r.Host = "192.168.5.2" }},
	} {
		t.Run("mismatch_"+tc.name, func(t *testing.T) {
			s := newSeeded(t)
			live := current
			tc.change(&live)
			v := s.reviewChange(&live, nil, false)
			if v == nil || !v.Pending || v.Receipt == "" || v.Title != "检测到设备变化" ||
				!strings.Contains(v.Identity, "不一致") || v.Next != "" ||
				v.Advice != "当前连接的路由器与上次记录不一致，请确认没有连错设备后再继续操作。" {
				t.Fatalf("unexpected mismatch review: %+v", v)
			}
			if strings.Contains(strings.Join(v.Steps, " "), "Telnet 端口当前已开启") {
				t.Fatalf("historical Telnet config leaked into live steps: %+v", v.Steps)
			}
		})
	}

	// Host-key mismatch without a pending marker still warns calmly.
	t.Run("mismatch_host_key_without_marker", func(t *testing.T) {
		s, _ := reconnectServer(t, t.TempDir(), t.TempDir())
		live := current
		live.SSH.HostKeyChanged = true
		v := s.reviewChange(&live, nil, false)
		if v == nil || v.Pending || v.Receipt != "" || v.Title != "检测到设备变化" {
			t.Fatalf("unexpected host-key-only review: %+v", v)
		}
	})

	// Firmware change returns calm "检测到固件版本已更新" banner.
	t.Run("firmware_change_suggests_backup", func(t *testing.T) {
		s := newSeeded(t)
		live := current
		live.Firmware = "synthetic-next"
		v := s.reviewChange(&live, nil, false)
		if v == nil || !v.Pending || v.Title != "检测到固件版本已更新" || v.Next != "backup" ||
			v.Advice != "路由器固件与此前备份不同，建议先保存一份新固件配置备份（旧备份会保留）。" {
			t.Fatalf("unexpected firmware change review: %+v", v)
		}
	})

	t.Run("firmware_change_with_existing_backup_skips_next", func(t *testing.T) {
		s := newSeeded(t)
		live := current
		live.Firmware = "V1.0.0.4B8.8001"
		v := s.reviewChange(&live, &BackupEntry{Verified: true, Firmware: live.Firmware}, false)
		if v == nil || v.Title != "检测到固件版本已更新" || v.Next != "" || strings.Contains(v.Advice, "建议先保存") {
			t.Fatalf("duplicate backup offered after establishing a current baseline: %+v", v)
		}
	})
}

func TestReconnectFirmwareChangePreservesOriginal(t *testing.T) {
	dir, wd := t.TempDir(), t.TempDir()
	s, web := reconnectServer(t, dir, wd)
	m := workflow.Manifest{Host: replayHost, ProfileID: "be5100", Firmware: "synthetic-old"}
	m.WebBinding = changeDigest("zteplus-backup-v1\x00" + changeDigest("synthetic-offline-data") + "\x00web\x00synthetic-router-A")
	old := seedBackupDir(t, wd, "01-stock", []byte("synthetic-offline-data"), m, true)
	v := readReview(t, s, true)
	if v == nil || v.Pending || v.Next != "backup" || !strings.Contains(v.Advice, "新固件") || web.downloads != 0 || s.profileSnapshot().LastBackupDir != "" {
		t.Fatalf("old backup mistaken for current: %+v", v)
	}
	if err := workflow.VerifyManifest(old); err != nil {
		t.Fatal("old backup damaged")
	}
	m.Firmware = replayFirmware
	now := seedBackupDir(t, wd, "02-stock", []byte("synthetic-offline-data"), m, true)
	if v = readReview(t, s, false); v != nil || s.profileSnapshot().LastBackupDir != now {
		t.Fatalf("current backup not recognized: %+v", v)
	}
	if err := os.WriteFile(filepath.Join(now, "config.bin"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if v = readReview(t, s, false); v == nil || v.Next != "backup" {
		t.Fatal("tampered backup accepted")
	}
}

func TestReconnectNoContactDoesNotGuessModelOrBlamePassword(t *testing.T) {
	s, _ := reconnectServer(t, t.TempDir(), t.TempDir())
	s.deps = offlineDeps()
	cfg := s.config()
	cfg.ProfileID = "e2631"
	s.setConfig(cfg)
	res := changePost(t, s, "/api/connect", `{"host":"192.168.5.1","use_saved_password":true}`)
	if res.Code != http.StatusUnauthorized || !strings.Contains(res.Body.String(), "设备暂未连通") {
		t.Fatalf("unexpected offline login response: %d", res.Code)
	}
	if review := readReview(t, s, false); review != nil {
		t.Fatal("unexpected pending operation")
	}
	last := s.getLastInspect()
	if last == nil || last.ProfileID != "" || last.Model != "" || s.config().ProfileID != "e2631" {
		t.Fatal("offline probe promoted the default profile as a live observation")
	}
}

func TestReconnectFailedActionAndPartialMarker(t *testing.T) {
	s, _ := reconnectServer(t, t.TempDir(), t.TempDir())
	if resp := changePost(t, s, "/api/lock-upgrade", "{}"); resp.Code == 200 {
		t.Fatal("offline request unexpectedly succeeded")
	}
	// A failed previous action must NOT block a retry with HTTP 409.
	if resp := changePost(t, s, "/api/lock-upgrade", "{}"); resp.Code == http.StatusConflict {
		t.Fatalf("failed previous action locked out retry with 409: %s", resp.Body.String())
	}
	// Same-device inspect silently clears the leftover marker without nagging.
	if v := readReview(t, s, false); v != nil {
		t.Fatalf("expected nil review after same-device inspect, got %+v", v)
	}
	if _, err := os.Lstat(s.changePath()); !os.IsNotExist(err) {
		t.Fatalf("expected leftover marker cleared, err=%v", err)
	}
	// Corrupt marker is silently removed and returns nil unless previous firmware changed.
	if err := os.WriteFile(s.changePath(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if v := readReview(t, s, false); v != nil {
		t.Fatalf("corrupt marker should be ignored silently, got %+v", v)
	}
	if _, err := os.Lstat(s.changePath()); !os.IsNotExist(err) {
		t.Fatalf("expected corrupt marker removed, err=%v", err)
	}
	// Corrupt marker with firmware change still removes marker and reports firmware update.
	if err := os.WriteFile(s.changePath(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	live := &workflow.InspectResult{Host: replayHost, WebOK: true, ProfileID: "be5100", Firmware: replayFirmware}
	v := s.reviewChange(live, nil, true)
	if v == nil || v.Pending || v.Receipt != "" || v.Title != "检测到固件版本已更新" || v.Next != "backup" {
		t.Fatalf("corrupt marker + firmware change review=%+v", v)
	}
	if _, err := os.Lstat(s.changePath()); !os.IsNotExist(err) {
		t.Fatalf("expected corrupt marker removed even when firmware changed, err=%v", err)
	}
}

func TestReconnectAutoClearsCompletedRestoreFull(t *testing.T) {
	closedPorts := []workflow.PortState{
		{Port: 80, Open: true},
		{Port: 22, Open: false},
		{Port: 23, Open: false},
		{Port: 9099, Open: false},
	}
	baseLive := workflow.InspectResult{
		Host:      replayHost,
		WebOK:     true,
		ProfileID: "be5100",
		Firmware:  replayFirmware,
		Serial:    "synthetic-router-A",
		Ports:     closedPorts,
	}
	newRestoreServer := func(t *testing.T) *server {
		t.Helper()
		s, _ := reconnectServer(t, t.TempDir(), t.TempDir())
		seed := baseLive
		s.setLastInspect(&seed)
		if _, ok := s.beginChange(httptest.NewRecorder(), s.requestFromConfig(), "restore-full"); !ok {
			t.Fatal("begin restore-full")
		}
		return s
	}

	t.Run("clears_on_clean_stock_same_device_and_firmware", func(t *testing.T) {
		s := newRestoreServer(t)
		live := baseLive
		if !s.autoClearCompletedChange(&live) {
			t.Fatal("expected clean restore-full to auto-clear")
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt != "" {
			t.Fatalf("expected marker removed, receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("keeps_marker_when_ssh_port_still_open", func(t *testing.T) {
		s := newRestoreServer(t)
		live := baseLive
		live.Ports = []workflow.PortState{
			{Port: 80, Open: true},
			{Port: 22, Open: true},
			{Port: 23, Open: false},
			{Port: 9099, Open: false},
		}
		if s.autoClearCompletedChange(&live) {
			t.Fatal("must not auto-clear while :22 is still open")
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt == "" {
			t.Fatalf("marker should remain pending, receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("keeps_marker_when_serial_or_firmware_differs", func(t *testing.T) {
		s := newRestoreServer(t)
		diffSerial := baseLive
		diffSerial.Serial = "synthetic-router-B"
		if s.autoClearCompletedChange(&diffSerial) {
			t.Fatal("must not auto-clear on different serial")
		}
		diffFW := baseLive
		diffFW.Firmware = "V1.0.0.4B8.9999"
		if s.autoClearCompletedChange(&diffFW) {
			t.Fatal("must not auto-clear on different firmware")
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt == "" {
			t.Fatalf("marker should remain pending, receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("clears_when_live_serial_masked_or_omitted_without_mismatch", func(t *testing.T) {
		s := newRestoreServer(t)
		masked := baseLive
		masked.Serial = "***"
		if !s.autoClearCompletedChange(&masked) {
			t.Fatal("expected clean restore-full with masked live serial to auto-clear")
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt != "" {
			t.Fatalf("expected marker removed, receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("clears_when_recorded_serial_omitted_without_mismatch", func(t *testing.T) {
		s, _ := reconnectServer(t, t.TempDir(), t.TempDir())
		seed := baseLive
		seed.Serial = ""
		s.setLastInspect(&seed)
		if _, ok := s.beginChange(httptest.NewRecorder(), s.requestFromConfig(), "restore-full"); !ok {
			t.Fatal("begin restore-full")
		}
		live := baseLive
		if !s.autoClearCompletedChange(&live) {
			t.Fatal("expected clean restore-full with omitted recorded serial to auto-clear")
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt != "" {
			t.Fatalf("expected marker removed, receipt=%q err=%v", receipt, err)
		}
	})

	t.Run("keeps_marker_when_host_profile_or_hostkey_differs_without_serial", func(t *testing.T) {
		s := newRestoreServer(t)
		diffHost := baseLive
		diffHost.Serial = ""
		diffHost.Host = "192.168.5.2"
		if s.autoClearCompletedChange(&diffHost) {
			t.Fatal("must not auto-clear on different host")
		}
		diffProfile := baseLive
		diffProfile.Serial = ""
		diffProfile.ProfileID = "sr7410"
		if s.autoClearCompletedChange(&diffProfile) {
			t.Fatal("must not auto-clear on different profile")
		}
		diffHostKey := baseLive
		diffHostKey.Serial = ""
		diffHostKey.SSH.HostKeyChanged = true
		if s.autoClearCompletedChange(&diffHostKey) {
			t.Fatal("must not auto-clear when SSH host key changed")
		}
		if _, receipt, err := s.pendingChange(); err != nil || receipt == "" {
			t.Fatalf("marker should remain pending, receipt=%q err=%v", receipt, err)
		}
	})
}

type postInstallFailShell struct {
	fakeInstallShell
	shaHex         string
	started        *bool
	pluginRowAdded *bool
	pluginID       *string
}

func (s postInstallFailShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.4B8.8000\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "0\n", "", 0, nil
	case strings.Contains(cmd, "sha256sum"):
		return s.shaHex + "  /Plugin/zteplus/bin/zteplus.xz.new\n", "", 0, nil
	case strings.Contains(cmd, "test -d "):
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "echo existed"):
		return "new\n", "", 0, nil
	case strings.Contains(cmd, `echo "$existed $sexisted"`):
		return "0 0\n", "", 0, nil
	case strings.Contains(cmd, "ps "):
		return "", "", 0, nil
	case strings.Contains(cmd, "start.sh"):
		if s.started != nil {
			*s.started = true
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "ip -o -4 addr show dev br0"):
		return "2: br0    inet 192.168.5.1/24 brd 192.168.5.255 scope global br0\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k"):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtd7 30720 10240 20480 33% /Plugin\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "echo absent"):
		return "absent\n", "", 0, nil
	case strings.Contains(cmd, "DB p CloudServer "):
		return `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/></Row></Tbl>`, "", 0, nil
	case strings.Contains(cmd, "DB p TimeUpgrade "):
		return `<Tbl name="TimeUpgrade"><Row No="0"><DM name="TimerSwitch" val="0"/></Row></Tbl>`, "", 0, nil
	case strings.Contains(cmd, "DB p Upgrade "):
		return `<Tbl name="Upgrade"><Row No="0"><DM name="UpgradeUserCfgEn" val="0"/></Row></Tbl>`, "", 0, nil
	case strings.Contains(cmd, "DB addr PluginInfo"):
		if s.pluginRowAdded != nil {
			*s.pluginRowAdded = true
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "DB set PluginInfo"):
		if s.pluginID != nil && strings.Contains(cmd, "zteplus") {
			*s.pluginID = "zteplus"
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "DB p PluginInfo"):
		if s.pluginRowAdded != nil && *s.pluginRowAdded {
			id := ""
			if s.pluginID != nil {
				id = *s.pluginID
			}
			return fmt.Sprintf(`<Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="ID" val="%s"/><DM name="Name" val="%s"/></Row></Tbl>`+"\n", id, id), "", 0, nil
		}
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func TestPostInstallReadinessFailurePreservesReceipt(t *testing.T) {
	// 1. Predicate checks: only explicit ErrLocalPackageValidation clears the receipt.
	if isLocalPreflightErr(errors.New("workflow: zteplus 控制台 HTTP 就绪校验失败（timeout），请查看 /var/run/zteplus/logs/init.log")) {
		t.Fatal("post-install HTTP readiness failure must not match isLocalPreflightErr")
	}
	if isLocalPreflightErr(errors.New("workflow: 校验失败")) {
		t.Fatal("generic verification error must not match isLocalPreflightErr")
	}
	if !isLocalPreflightErr(fmt.Errorf("%w: 文件不存在", workflow.ErrLocalPackageValidation)) {
		t.Fatal("ErrLocalPackageValidation must match isLocalPreflightErr")
	}

	fixtureBlob, err := os.ReadFile(filepath.Join("..", "ztecfg", "testdata", "stock-fixture.bin"))
	if err != nil {
		t.Fatalf("read stock-fixture.bin: %v", err)
	}
	rawPkg := []byte{0xfd, '7', 'z', 'X', 'Z', 0, 1, 2, 3, 4}
	sum := fmt.Sprintf("%x", sha256.Sum256(rawPkg))
	pkgPath := filepath.Join(t.TempDir(), "zteplus.xz")
	if err := os.WriteFile(pkgPath, rawPkg, 0o600); err != nil {
		t.Fatal(err)
	}

	dir, wd := t.TempDir(), t.TempDir()
	srv, _ := reconnectServer(t, dir, wd)
	srv.setConfig(serverConfig{Host: replayHost, WebPassword: replayLogin, WorkDir: wd})
	deps := offlineDeps()
	deps.NewWeb = func(workflow.Request) workflow.WebAPI {
		return &fakeConnectWeb{wantPassword: replayLogin, configBlob: fixtureBlob}
	}
	started := false
	pluginRowAdded := false
	pluginID := ""
	deps.OpenSSH = func(context.Context, workflow.Request) (workflow.Transport, error) {
		return postInstallFailShell{shaHex: sum, started: &started, pluginRowAdded: &pluginRowAdded, pluginID: &pluginID}, nil
	}
	deps.Probe = func(_ context.Context, _ string, _ int, _ time.Duration) bool {
		return started
	}
	deps.ProbeConsoleHTTP = func(context.Context, string, int, time.Duration) error {
		return errors.New("connection refused")
	}
	deps.Sleep = func(context.Context, time.Duration) error { return nil }
	srv.deps = deps

	// 2. End-to-end post-install HTTP readiness failure keeps pending-operation.json intact.
	body := fmt.Sprintf(`{"zteplus_xz":%q,"reviewed_sha256":%q,"accept_custom_package":true,"auto_ssh":false}`, pkgPath, sum)
	rec := changePost(t, srv, "/api/install", body)
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "HTTP 就绪校验失败") {
		t.Fatalf("expected post-install HTTP readiness error, status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, receipt, err := srv.pendingChange(); err != nil || receipt == "" {
		t.Fatalf("expected pending receipt preserved after post-install readiness failure, receipt=%q err=%v", receipt, err)
	}

	// 3. End-to-end pre-write local package validation failure clears the receipt.
	pluginRowAdded = false
	pluginID = ""
	started = false
	badBody := fmt.Sprintf(`{"zteplus_xz":%q,"reviewed_sha256":"0000","accept_custom_package":true,"auto_ssh":false}`, pkgPath)
	badRec := changePost(t, srv, "/api/install", badBody)
	if badRec.Code == http.StatusOK || !strings.Contains(badRec.Body.String(), "安装包或签名清单已变化") {
		t.Fatalf("expected pre-write local validation error, status=%d body=%s", badRec.Code, badRec.Body.String())
	}
	if _, receipt, err := srv.pendingChange(); err != nil || receipt != "" {
		t.Fatalf("expected pending receipt cleared after pre-write local validation failure, code=%d body=%s receipt=%q err=%v", badRec.Code, badRec.Body.String(), receipt, err)
	}
}

func TestBeginChangeFailurePreservesLastFailure(t *testing.T) {
	// 1. Profile-capability rejection inside beginChange must not erase lastFailure.
	srv, _ := reconnectServer(t, t.TempDir(), t.TempDir())
	cfg := srv.config()
	cfg.ProfileID = "e2631"
	cfg.ProfilePinned = true
	srv.setConfig(cfg)
	srv.lastFailure = &DiagnosticOperationSummary{
		Action:       "stock-authorize",
		Outcome:      "error",
		ErrorCode:    "other",
		ErrorSummary: "prior failure",
	}
	rec := changePost(t, srv, "/api/stock-tuning/authorize", "{}")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unsupported profile authorize status=%d, want 400 body=%s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	lastOp, lastFailure := srv.lastOp, srv.lastFailure
	srv.mu.Unlock()
	if lastOp == nil || lastOp.Outcome != "error" || lastFailure == nil || lastFailure.Action != "stock-authorize" || lastFailure.Outcome != "error" {
		t.Fatalf("beginChange capability rejection cleared or misrecorded failure: lastOp=%+v lastFailure=%+v", lastOp, lastFailure)
	}

	// 2. Local marker persistence failure inside beginChange must not erase lastFailure.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv2, _ := reconnectServer(t, filepath.Join(blocker, "profile"), t.TempDir())
	srv2.lastFailure = &DiagnosticOperationSummary{
		Action:       "install",
		Outcome:      "error",
		ErrorCode:    "cloud_download_failed",
		ErrorSummary: "prior install failure",
	}
	rec2 := changePost(t, srv2, "/api/install", "{}")
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("unwritable profileDir install status=%d, want 500 body=%s", rec2.Code, rec2.Body.String())
	}
	srv2.mu.Lock()
	lastOp2, lastFailure2 := srv2.lastOp, srv2.lastFailure
	srv2.mu.Unlock()
	if lastOp2 == nil || lastOp2.Outcome != "error" || lastFailure2 == nil || lastFailure2.Action != "install" || lastFailure2.Outcome != "error" {
		t.Fatalf("beginChange disk failure cleared or misrecorded failure: lastOp=%+v lastFailure=%+v", lastOp2, lastFailure2)
	}
}
