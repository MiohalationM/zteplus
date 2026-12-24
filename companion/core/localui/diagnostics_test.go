package localui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
)

func TestBuildDiagnosticReportRedactsSensitiveFields(t *testing.T) {
	ins := &workflow.InspectResult{
		Host: "private-host", ProfileID: "be5100", SupportTier: "full", WebOK: true,
		Model: "private-model", Firmware: "V1.0.0.4B8.8000", Serial: "private-serial", Hardware: "private-hw",
		NetworkHints: []string{"private-address"}, SSH: workflow.SSHSection{Open: true, Authenticated: true, HostKeyFingerprint: "private-pin"},
		ZTEPlus: workflow.PluginFact{Installed: true, Version: "private-payload"},
	}
	rep := buildDiagnosticReport(diagnosticBuildInput{ToolVersion: "1.0.0", Platform: "darwin", LastInspect: ins})
	if rep.Inspect == nil || !rep.Inspect.SSHHostKeyPinned || !strings.Contains(rep.Markdown, "`full`") || !strings.Contains(rep.Markdown, ins.Firmware) {
		t.Fatal("missing approved diagnostic fields")
	}
	for i := 0; i < 2; i++ {
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"private-", "network_hints", "recent_events", "detected_gateway", "work_dir", "backups"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("diagnostic report includes forbidden value %s", forbidden)
			}
		}
		ins.Firmware = "private-firmware"
		ins.ProfileID = "private-profile"
		rep = buildDiagnosticReport(diagnosticBuildInput{LastInspect: ins})
	}
}

func TestSanitizeDiagnosticTextAndErrorClassification(t *testing.T) {
	raw := "telnet login failed on 192.168.5.1:23 (fe80::1a2b:3c4d) mac AA:BB:CC:DD:EE:FF password=SuperSecret123 token=tok_xyz " +
		"fp=SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz012345 key=/Users/alice/Documents/ZTEPlus/keys/zteplus_ed25519 " +
		"win=C:\\Users\\alice\\ZTEPlus\\cfg.bin android=/data/user/0/io.zteplus.companion/files/k fw=V1.0.0.4B8.8000 remote=/Plugin/ssh32"
	clean := sanitizeDiagnosticText(raw)
	for _, leak := range []string{
		"192.168.5.1", "fe80::1a2b:3c4d", "AA:BB:CC:DD:EE:FF",
		"SuperSecret123", "tok_xyz", "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
		"/Users/alice", `C:\Users\alice`, "/data/user/0/io.zteplus.companion",
	} {
		if strings.Contains(clean, leak) {
			t.Fatalf("sanitizeDiagnosticText leaked %q in %q", leak, clean)
		}
	}
	// Router firmware version and router-side system path remain readable for triage.
	if !strings.Contains(clean, "V1.0.0.4B8.8000") || !strings.Contains(clean, "/Plugin/ssh32") {
		t.Fatalf("sanitizeDiagnosticText over-redacted useful context: %q", clean)
	}

	urlAndSpaceRaw := `Get "https://user:pass@example.com/pkg/zteplus.xz?key=SECRETKEY&sig=abc123&jwt=eyJ.abc.def#fragsecret": ` +
		`frag=https://example.com/release#access_token=toksecret ` +
		`win="C:\Users\Alice Smith\Downloads\file.bin" ` +
		`mac='/Users/alice smith/my router/cfg' ` +
		"lin=`/home/bob jones/backup dir/a.bin`"
	urlAndSpaceClean := sanitizeDiagnosticText(urlAndSpaceRaw)
	for _, leak := range []string{
		"user:pass", "SECRETKEY", "abc123", "eyJ.abc.def", "fragsecret",
		"access_token", "toksecret",
		"Alice Smith", "Downloads", "file.bin",
		"alice smith", "my router",
		"bob jones", "backup dir",
	} {
		if strings.Contains(urlAndSpaceClean, leak) {
			t.Fatalf("sanitizeDiagnosticText leaked %q in %q", leak, urlAndSpaceClean)
		}
	}
	for _, want := range []string{
		`https://<cred>@example.com/pkg/zteplus.xz?<redacted>`,
		`https://example.com/release#<redacted>`,
		`win="<path>"`,
		`mac='<path>'`,
		"lin=`<path>`",
	} {
		if !strings.Contains(urlAndSpaceClean, want) {
			t.Fatalf("sanitizeDiagnosticText missing %q in %q", want, urlAndSpaceClean)
		}
	}

	cases := []struct {
		err  error
		want string
	}{
		{sshclient.ErrHostKeyChanged, "host_key_changed"},
		{workflow.ErrBackupRequired, "backup_required"},
		{errors.New("telnet: login incorrect password"), "telnet_auth_failed"},
		{errors.New("workflow: 自动固化 SSH 失败: telnet: write failed: write tcp 192.168.5.2:50308->192.168.5.1:23: write: software caused connection abort"), "telnet_connection_aborted"},
		{errors.New("ssh: read tcp 192.168.5.2:50000->192.168.5.1:22: read: connection reset by peer"), "ssh_connection_aborted"},
		{errors.New("write: broken pipe"), "connection_aborted"},
		{errors.New("dial tcp 192.168.5.1:23: i/o timeout (telnet)"), "telnet_unreachable"},
		{errors.New("原厂管理员密码错误或无法连接路由器原厂后台"), "web_auth_failed"},
		{errors.New("下载官方清单失败：context deadline exceeded"), "cloud_download_failed"},
		{errors.New("剩余空间不足，低于 2.5 MiB 底线"), "flash_or_ram_space_low"},
		{errors.New("检测到当前处于 AP/桥接/Slave 模式"), "bridge_or_slave_mode"},
	}
	for _, tc := range cases {
		if got := classifyDiagnosticError(tc.err); got != tc.want {
			t.Fatalf("classifyDiagnosticError(%q) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestDiagnosticReportPreservesLastFailureAcrossInspect(t *testing.T) {
	srv := &server{
		version:     "2.0.3",
		platform:    "android",
		cfg:         serverConfig{Host: "192.168.5.1", MirrorMode: "auto", SSHKeyPath: "/data/user/0/io.zteplus.companion/files/key"},
		profile:     savedProfile{LastBackupDir: "/data/user/0/io.zteplus.companion/files/backups/2026"},
		subscribers: map[chan workflow.Event]struct{}{},
	}

	// 1. Simulate a failed install run with step trail and sensitive strings in the error.
	w1 := httptest.NewRecorder()
	emit, done, ok := srv.startWorkflow(w1, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow install failed")
	}
	workflow.Emit(emit, 1, 7, "校验原厂冷备", "/data/user/0/io.zteplus.companion/files/backups/a", workflow.LevelInfo, 15)
	workflow.Emit(emit, 3, 7, "连接 Telnet 服务", "192.168.5.1:23 登录重试 password=secretpw", workflow.LevelWarn, 40)
	done(errors.New("telnet: login failed on 192.168.5.1:23 password=secretpw"))

	// 2. Simulate a subsequent successful inspect probe (must NOT erase lastFailure!).
	w2 := httptest.NewRecorder()
	emit2, done2, ok := srv.startWorkflow(w2, "inspect", "正在检测路由器状态")
	if !ok {
		t.Fatal("startWorkflow inspect failed")
	}
	workflow.Emit(emit2, 1, 1, "检测完成", "", workflow.LevelDone, 100)
	done2(nil)
	srv.setLastInspect(&workflow.InspectResult{
		Host:         "192.168.5.1",
		ProfileID:    "be5100",
		SupportTier:  "full",
		Firmware:     "V1.0.0.4B8.8000",
		WebOK:        true,
		Telnet:       workflow.TelnetFact{Enabled: true},
		NetworkHints: []string{"检测到活跃的 VPN/TUN 虚拟网卡（utun4）：可能拦截局域网流量"},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil)
	rec := httptest.NewRecorder()
	srv.handleDiagnostics(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	var body struct {
		OK   bool             `json:"ok"`
		Data DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	rep := body.Data
	if rep.Config == nil || !rep.Config.BackupRecorded || !rep.Config.SSHKeyReady || rep.Config.MirrorMode != "auto" {
		t.Fatalf("unexpected config summary: %+v", rep.Config)
	}
	if rep.LastOperation == nil || rep.LastOperation.Action != "inspect" || rep.LastOperation.Outcome != "ok" {
		t.Fatalf("unexpected last_operation: %+v", rep.LastOperation)
	}
	if rep.LastFailure == nil || rep.LastFailure.Action != "install" || rep.LastFailure.ErrorCode != "telnet_auth_failed" {
		t.Fatalf("expected preserved last_failure for install, got: %+v", rep.LastFailure)
	}
	if len(rep.LastFailure.Trail) < 2 {
		t.Fatalf("expected step trail in last_failure, got: %+v", rep.LastFailure.Trail)
	}
	if rep.Inspect == nil || !containsStr(rep.Inspect.EnvironmentFlags, "vpn_tun_active") || !containsStr(rep.Inspect.EnvironmentFlags, "telnet_open_without_ssh") {
		t.Fatalf("expected environment_flags, got: %+v", rep.Inspect)
	}
	for _, leak := range []string{"192.168.5.1", "secretpw", "utun4", "/data/user/0"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("diagnostic response leaked %q: %s", leak, rec.Body.String())
		}
	}
	if !strings.Contains(rep.Markdown, "最近一次失败任务") || !strings.Contains(rep.Markdown, "`telnet_auth_failed`") {
		t.Fatalf("markdown missing failure details:\n%s", rep.Markdown)
	}

	// 3. Once install itself succeeds, lastFailure is cleared cleanly.
	w3 := httptest.NewRecorder()
	_, done3, ok := srv.startWorkflow(w3, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow install retry failed")
	}
	done3(nil)
	rec2 := httptest.NewRecorder()
	srv.handleDiagnostics(rec2, httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil))
	var body2 struct {
		OK   bool             `json:"ok"`
		Data DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &body2); err != nil {
		t.Fatal(err)
	}
	if body2.Data.LastFailure != nil {
		t.Fatalf("expected last_failure to clear after install succeeded, got: %+v", body2.Data.LastFailure)
	}
}

func TestQuietInspectSkipsSSEAndPreservesFailureState(t *testing.T) {
	srv := &server{
		version:     "2.0.3",
		platform:    "android",
		cfg:         serverConfig{Host: "192.168.5.1", MirrorMode: "auto"},
		subscribers: map[chan workflow.Event]struct{}{},
		deps: workflow.Deps{
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		},
	}
	sub := make(chan workflow.Event, 32)
	srv.subscribers[sub] = struct{}{}
	defer delete(srv.subscribers, sub)

	// Record a failed install operation first.
	w1 := httptest.NewRecorder()
	_, done1, ok := srv.startWorkflow(w1, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow install failed")
	}
	done1(errors.New("telnet: write failed: write: software caused connection abort"))
	// Drain any prior events.
	for len(sub) > 0 {
		<-sub
	}

	req := httptest.NewRequest(http.MethodPost, "/api/inspect", strings.NewReader(`{"quiet":true}`))
	rec := httptest.NewRecorder()
	srv.handleInspect(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/inspect quiet = %d: %s", rec.Code, rec.Body.String())
	}
	if len(sub) != 0 {
		t.Fatalf("quiet inspect emitted %d SSE events, want 0", len(sub))
	}
	srv.mu.Lock()
	lastOp := srv.lastOp
	lastFailure := srv.lastFailure
	srv.mu.Unlock()
	if lastOp == nil || lastOp.Action != "install" || lastOp.Outcome != "error" {
		t.Fatalf("quiet inspect clobbered lastOp: %+v", lastOp)
	}
	if lastFailure == nil || lastFailure.ErrorCode != "telnet_connection_aborted" {
		t.Fatalf("quiet inspect clobbered lastFailure: %+v", lastFailure)
	}
	if got := classifyDiagnosticError(errors.New("workflow: 检测到 25 个 NAND 坏块（超过安全阈值 20），拒绝安装")); got != "nand_bad_blocks" {
		t.Fatalf("classifyDiagnosticError(bad_blocks) = %q, want nand_bad_blocks", got)
	}
}

func containsStr(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
