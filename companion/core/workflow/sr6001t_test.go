package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR6001TConfigBlob(t *testing.T, telnetEnabled bool, telnetPass string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr6001t")
	if !ok {
		t.Fatal("missing sr6001t profile")
	}
	en := "0"
	if telnetEnabled {
		en = "1"
	}
	xmlDoc := fmt.Sprintf(`<DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR6001_T"/><DM name="ProductClass" val="ZXSLC SR6001_T"/><DM name="HostName" val="ZXSLC SR6001_T-test"/></Row></Tbl>
<Tbl name="PortControl" RowCount="4">
<Row No="0"><DM name="ServName" val="HTTP"/><DM name="ServIPMode" val="3"/></Row>
<Row No="1"><DM name="ServName" val="HTTPS"/><DM name="ServIPMode" val="3"/></Row>
<Row No="2"><DM name="ServName" val="ICMP"/><DM name="ServIPMode" val="3"/></Row>
<Row No="3"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="%s"/></Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="%s"/><DM name="Lan_Enable" val="%s"/><DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val="%s"/></Row></Tbl>
</DB>`, en, en, en, telnetPass)
	blob, err := ztecfg.Encode([]byte(xmlDoc), p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("encode synthetic SR6001_T config: %v", err)
	}
	return blob
}

// sr6001tFakeTelnet simulates ZXSLC SR6001_T stock LAN Telnet:
//   - non-root uid=500 gid=500 where /dev/null is crw-r--r-- (so `2>/dev/null`
//     fails with Permission denied, rc=1);
//   - `sendcmd 1 DB p/set/save` succeeds over 0777 IPC;
//   - `killall telnetd` cannot terminate uid=0 telnetd.
type sr6001tFakeTelnet struct {
	mu           sync.Mutex
	uid          string
	idUFails     bool
	devNullDeny  bool
	cmds         []string
	closed       bool
	portControlP string
}

func newSR6001TFakeTelnet(uid string, devNullDeny bool) *sr6001tFakeTelnet {
	return &sr6001tFakeTelnet{
		uid:         uid,
		devNullDeny: devNullDeny,
		portControlP: "<Tbl name=\"PortControl\" RowCount=\"4\">\n" +
			"<Row No=\"0\"><DM name=\"ServName\" val=\"HTTP\"/><DM name=\"ServIPMode\" val=\"3\"/></Row>\n" +
			"<Row No=\"3\"><DM name=\"ServName\" val=\"TELNET\"/><DM name=\"ServIPMode\" val=\"1\"/></Row>\n" +
			"</Tbl>\n",
	}
}

func (s *sr6001tFakeTelnet) Run(_ context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)

	if s.devNullDeny && strings.Contains(cmd, "/dev/null") {
		return "/bin/sh: can't create /dev/null: Permission denied\n", "", 1, nil
	}
	switch {
	case cmd == "cat /proc/capability/boardtype" || cmd == "cat /proc/capability/boardtype 2>/dev/null":
		return "type       : SR6001T\nflag       : 1\n", "", 0, nil
	case cmd == "id -u":
		if s.idUFails {
			return "id: unrecognized option '-u'\n", "", 1, nil
		}
		return s.uid + "\n", "", 0, nil
	case cmd == "id":
		return fmt.Sprintf("uid=%s gid=%s\n", s.uid, s.uid), "", 0, nil
	case cmd == "sendcmd 1 DB p PortControl" || cmd == "sendcmd 1 DB p PortControl 2>/dev/null":
		return s.portControlP, "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB set "):
		return "", "", 0, nil
	case cmd == "sendcmd 1 DB save && sync":
		return "", "", 0, nil
	case strings.Contains(cmd, "killall telnetd"):
		if s.uid != "0" {
			return "killall: can't kill pid 123: Operation not permitted\n", "", 1, nil
		}
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func (s *sr6001tFakeTelnet) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (s *sr6001tFakeTelnet) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (s *sr6001tFakeTelnet) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

func (s *sr6001tFakeTelnet) sawCommand(substr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.cmds {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

// sr6001tRebootWeb wraps fakeWeb and flips telnetOpen to false once WaitForReboot executes.
type sr6001tRebootWeb struct {
	*fakeWeb
	telnetOpen *atomic.Bool
}

func (w *sr6001tRebootWeb) WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error {
	if w.telnetOpen != nil {
		w.telnetOpen.Store(false)
	}
	return w.fakeWeb.WaitForReboot(ctx, checkPort, progress)
}

func TestSR6001TInspectAndBackupStock(t *testing.T) {
	p, ok := ztecfg.ProfileByID("sr6001t")
	if !ok {
		t.Fatal("missing sr6001t profile")
	}
	blob := syntheticSR6001TConfigBlob(t, false, "")
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6001_T", Firmware: "V1.0.0.4B3.8000"},
	}
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, context.Canceled },
	}
	req := Request{WorkDir: t.TempDir(), WebPassword: web.password}
	ctx := context.Background()

	report, err := Inspect(ctx, req, deps, nil)
	if err != nil {
		t.Fatalf("Inspect(sr6001t): %v", err)
	}
	if report.ProfileID != "sr6001t" || report.SupportTier != "tier1_config" {
		t.Fatalf("Inspect = (%q, tier=%q), want (sr6001t, tier1_config)", report.ProfileID, report.SupportTier)
	}
	joinedWarn := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joinedWarn, "仅支持 Tier 1 基础工具箱能力") {
		t.Fatalf("expected tier1_config notice in warnings, got %v", report.Warnings)
	}
	if strings.Contains(joinedWarn, "低于支持基线") {
		t.Fatalf("V1.0.0.4B3.8000 must be accepted without baseline warning, got %v", report.Warnings)
	}

	// Older firmware below V1.0.0.4B3.8000 must trigger baseline warning.
	oldWeb := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6001_T", Firmware: "V1.0.0.4B2.8000"},
	}
	oldReport, err := Inspect(ctx, req, Deps{
		NewWeb:  func(Request) WebAPI { return oldWeb },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, context.Canceled },
	}, nil)
	if err != nil {
		t.Fatalf("Inspect(sr6001t old fw): %v", err)
	}
	if !strings.Contains(strings.Join(oldReport.Warnings, "\n"), "低于支持基线 V1.0.0.4B3.8000") {
		t.Fatalf("expected baseline warning for V1.0.0.4B2.8000, got %v", oldReport.Warnings)
	}

	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock(sr6001t): %v", err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "sr6001t" {
		t.Fatalf("backup = (%q, verified=%t, clean=%t), want verified clean sr6001t",
			backup.ProfileID, backup.Verified, backup.CleanStock)
	}
	saved, err := os.ReadFile(backup.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, blob) {
		t.Fatalf("saved backup bytes differ from downloaded blob (%d vs %d)", len(saved), len(blob))
	}
	if err := ztecfg.RoundTripVerify(saved, p.Keys[0]); err != nil {
		t.Fatalf("SR6001_T RoundTripVerify failed: %v", err)
	}

	// Pinned wrong profile must reject SR6001_T backup.
	for _, wrongID := range []string{"be5100", "e2631", "sr6110"} {
		wrongReq := req
		wrongReq.ProfileID = wrongID
		if _, err := BackupStock(ctx, wrongReq, deps, nil); err == nil {
			t.Errorf("pinned %s unexpectedly accepted an SR6001_T backup", wrongID)
		}
	}

	// Cross-model restore must be rejected before upload.
	be, _ := ztecfg.ProfileByID("be5100")
	beXML := []byte(`<DB>
<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR7100"/></Row></Tbl>
<Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>`)
	beBlob, err := ztecfg.Encode(beXML, be.Keys[0], be.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		live   string
		backup []byte
	}{
		{"be5100_backup_on_sr6001t", "ZXSLC SR6001_T", beBlob},
		{"sr6001t_backup_on_be5100", "ZXSLC SR7100", blob},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.bin")
			if err := os.WriteFile(cfgPath, tc.backup, 0o600); err != nil {
				t.Fatal(err)
			}
			w := &fakeWeb{password: "test-pw", deviceInfo: WebDeviceInfo{Model: tc.live}}
			r := Request{WorkDir: dir, WebPassword: w.password}
			d := Deps{NewWeb: func(Request) WebAPI { return w }}
			_, err := RestoreStock(ctx, r, d, RestoreOptions{
				Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cfgPath,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "不一致") || len(w.uploaded) != 0 || w.rebootWaited != 0 {
				t.Fatalf("cross-model restore: err=%v uploads=%d reboots=%d", err, len(w.uploaded), w.rebootWaited)
			}
		})
	}
}

func TestSR6001TSetTelnetDisableNonRootAndNoWebPassword(t *testing.T) {
	ctx := context.Background()

	// (a) With WebPassword in auto mode under uid=500 + /dev/null Permission denied:
	//     retries boardtype without 2>/dev/null, detects SR6001T and uid=500, skips
	//     sendcmd flash writes, falls back to config.bin disable + reboot.
	for _, idUFails := range []bool{false, true} {
		name := "with_web_password_id_u"
		if idUFails {
			name = "with_web_password_id_fallback"
		}
		t.Run(name, func(t *testing.T) {
			telnetOpen := &atomic.Bool{}
			telnetOpen.Store(true)
			telTr := newSR6001TFakeTelnet("500", true)
			telTr.idUFails = idUFails
			baseWeb := &fakeWeb{
				password:   "test-pw",
				configBlob: syntheticSR6001TConfigBlob(t, true, "TempTelPass01"),
				deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6001_T", Firmware: "V1.0.0.4B3.8000"},
			}
			web := &sr6001tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen}
			deps := Deps{
				NewWeb:     func(Request) WebAPI { return web },
				OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
				OpenTelnet: func(context.Context, Request) (Transport, error) { return telTr, nil },
				Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
					if port == TelnetPort {
						return telnetOpen.Load()
					}
					return false
				},
				Sleep: func(context.Context, time.Duration) error { return nil },
			}

			var events []Event
			req := Request{
				Host:        "192.168.5.1",
				WorkDir:     t.TempDir(),
				ProfileID:   "auto",
				WebPassword: "test-pw",
			}
			res, err := SetTelnet(ctx, req, deps, false, func(e Event) { events = append(events, e) })
			if err != nil {
				t.Fatalf("SetTelnet(false) with WebPassword failed: %v", err)
			}
			if res.Path != "config.bin" || !res.Rebooted || !res.Verified {
				t.Fatalf("SetTelnet(false) result = %+v, want Path=config.bin Rebooted=true Verified=true", res)
			}
			if !telTr.sawCommand("cat /proc/capability/boardtype") {
				t.Fatalf("expected boardtype retry without 2>/dev/null; cmds=%v", telTr.cmds)
			}
			if telTr.sawCommand("sendcmd 1 DB set") {
				t.Fatalf("non-root fallback must not waste sendcmd 1 DB set writes; cmds=%v", telTr.cmds)
			}
			if !telTr.closed {
				t.Fatal("expected non-root telnet transport to be closed before fallback")
			}
			if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
				t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
			}
			uploadedContainer, err := ztecfg.DecodeAuto(baseWeb.uploaded[0])
			if err != nil {
				t.Fatalf("DecodeAuto(uploaded): %v", err)
			}
			p, _ := ztecfg.ProfileByID("sr6001t")
			st, err := ztecfg.InspectTelnetProfile(uploadedContainer.XML, p)
			if err != nil || st.Enabled || st.LanEnabled || st.WanEnabled || st.ServIPMode != 0 {
				t.Fatalf("uploaded config did not disable telnet cleanly: %+v, err=%v", st, err)
			}
			sawNotice := false
			for _, e := range events {
				if strings.Contains(e.Detail, "现有 Telnet 为受限权限（非 root），无法直接结束 telnetd，改用原厂 Web 导入关闭配置并重启") {
					sawNotice = true
					break
				}
			}
			if !sawNotice {
				t.Fatalf("expected non-root Chinese notice in events, got %+v", events)
			}
		})
	}

	// (b) Without WebPassword on uid=500: updates both TelnetCfg and PortControl
	//     (retrying PortControl read without 2>/dev/null), saves to flash, returns
	//     Path="telnet", Verified=false gracefully.
	t.Run("without_web_password_saves_flash_and_warns", func(t *testing.T) {
		telTr := newSR6001TFakeTelnet("500", true)
		deps := Deps{
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return telTr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:           "192.168.5.1",
			WorkDir:        t.TempDir(),
			ProfileID:      "auto",
			TelnetPassword: "TempTelPass01",
		}
		res, err := SetTelnet(ctx, req, deps, false, nil)
		if err != nil {
			t.Fatalf("SetTelnet(false) without WebPassword failed: %v", err)
		}
		if res.Path != "telnet" || res.Rebooted || res.Verified {
			t.Fatalf("SetTelnet(false) result = %+v, want Path=telnet Rebooted=false Verified=false", res)
		}
		if !telTr.sawCommand("sendcmd 1 DB p PortControl") {
			t.Fatalf("expected retry of sendcmd 1 DB p PortControl without 2>/dev/null; cmds=%v", telTr.cmds)
		}
		if !telTr.sawCommand("sendcmd 1 DB set PortControl 3 ServIPMode 0") {
			t.Fatalf("expected PortControl row 3 ServIPMode=0 update; cmds=%v", telTr.cmds)
		}
		if !telTr.sawCommand("sendcmd 1 DB save && sync") {
			t.Fatalf("expected sendcmd 1 DB save && sync; cmds=%v", telTr.cmds)
		}
		joinedChanges := strings.Join(res.Changes, ",")
		for _, want := range []string{
			"TelnetCfg.TS_Enable=0",
			"TelnetCfg.Lan_Enable=0",
			"TelnetCfg.Wan_Enable=0",
			"PortControl[TELNET].ServIPMode=0",
		} {
			if !strings.Contains(joinedChanges, want) {
				t.Errorf("res.Changes missing %q: %v", want, res.Changes)
			}
		}
	})

	// (c) tier1_config with uid=0 where :23 remains open after sendcmd + killall:
	//     falls through to config.bin upload + reboot when WebPassword is provided.
	t.Run("uid0_still_listening_falls_back_to_config_bin", func(t *testing.T) {
		telnetOpen := &atomic.Bool{}
		telnetOpen.Store(true)
		telTr := newSR6001TFakeTelnet("0", false)
		baseWeb := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticSR6001TConfigBlob(t, true, "TempTelPass01"),
			deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6001_T", Firmware: "V1.0.0.4B3.8000"},
		}
		web := &sr6001tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return telTr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				if port == TelnetPort {
					return telnetOpen.Load()
				}
				return false
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     t.TempDir(),
			ProfileID:   "sr6001t",
			WebPassword: "test-pw",
		}
		res, err := SetTelnet(ctx, req, deps, false, nil)
		if err != nil {
			t.Fatalf("SetTelnet(false) uid=0 fallback failed: %v", err)
		}
		if res.Path != "config.bin" || !res.Rebooted || !res.Verified {
			t.Fatalf("result = %+v, want Path=config.bin Rebooted=true Verified=true", res)
		}
		if !telTr.sawCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0") {
			t.Fatalf("uid=0 should attempt sendcmd before verifying :23; cmds=%v", telTr.cmds)
		}
		if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
			t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
		}
	})
}

func TestSR6001TBlockedOperationsAndFullConfigRestore(t *testing.T) {
	ctx := context.Background()
	blob := syntheticSR6001TConfigBlob(t, false, "")
	telnetOpen := &atomic.Bool{}
	telnetOpen.Store(true)
	baseWeb := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6001_T", Firmware: "V1.0.0.4B3.8000"},
	}
	web := &sr6001tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen}
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh unavailable") },
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			if port == TelnetPort {
				return telnetOpen.Load()
			}
			return false
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	workDir := t.TempDir()
	for _, profileID := range []string{"sr6001t", "auto"} {
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     workDir,
			ProfileID:   profileID,
			WebPassword: "test-pw",
		}
		if _, err := SetupSSH(ctx, req, deps, SetupSSHOptions{}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
			t.Errorf("SetupSSH(profile=%s) err = %v, want ErrPluginPlatformUnsupported", profileID, err)
		}
		if _, err := InstallZTEPlus(ctx, req, deps, InstallOptions{}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
			t.Errorf("InstallZTEPlus(profile=%s) err = %v, want ErrPluginPlatformUnsupported", profileID, err)
		}
		if _, err := RestoreStock(ctx, req, deps, RestoreOptions{
			Tier:                RestoreStandard,
			AllowTelnetFallback: true,
		}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
			t.Errorf("RestoreStock(Standard, profile=%s) err = %v, want ErrPluginPlatformUnsupported", profileID, err)
		}
		if _, err := RestoreStock(ctx, req, deps, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			RestoreConfigBin:    false,
			AllowTelnetFallback: true,
		}, nil); !errors.Is(err, ErrPluginPlatformUnsupported) {
			t.Errorf("RestoreStock(Full, no config.bin, profile=%s) err = %v, want ErrPluginPlatformUnsupported", profileID, err)
		}
	}

	// Create a verified clean stock backup and verify RestoreFull + RestoreConfigBin succeeds.
	backupReq := Request{
		Host:        "192.168.5.1",
		WorkDir:     workDir,
		ProfileID:   "auto",
		WebPassword: "test-pw",
	}
	backup, err := BackupStock(ctx, backupReq, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock(sr6001t): %v", err)
	}
	res, err := RestoreStock(ctx, backupReq, deps, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    backup.ConfigPath,
	}, nil)
	if err != nil {
		t.Fatalf("RestoreStock(Full + ConfigBin, sr6001t): %v", err)
	}
	if !res.Rebooted || !res.TelnetClosed || res.Partial {
		t.Fatalf("RestoreStock result = %+v, want Rebooted=true TelnetClosed=true Partial=false", res)
	}
	if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
		t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
	}
	if !bytes.Equal(baseWeb.uploaded[0], blob) {
		t.Fatal("uploaded restore config.bin bytes do not match verified backup")
	}
}
