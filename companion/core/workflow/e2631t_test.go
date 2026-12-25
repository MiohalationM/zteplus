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

func syntheticE2631TConfigBlob(t *testing.T, telnetEnabled bool, telnetPass string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("e2631t")
	if !ok {
		t.Fatal("missing e2631t profile")
	}
	en := "0"
	if telnetEnabled {
		en = "1"
	}
	xmlDoc := fmt.Sprintf(`<DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXHN E2631_T"/><DM name="ProductClass" val="ZXHN E2631_T"/><DM name="HostName" val="ZXHN E2631_T-test"/></Row></Tbl>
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
		t.Fatalf("encode synthetic E2631_T config: %v", err)
	}
	return blob
}

// e2631tFakeTelnet simulates ZXHN E2631_T stock LAN Telnet where login lands
// directly as root (uid=0), so sendcmd + detached killall telnetd can close
// :23 immediately without a reboot.
type e2631tFakeTelnet struct {
	mu             sync.Mutex
	uid            string
	cmds           []string
	closed         bool
	portControlP   string
	sendcmdErr     bool
	killClosesPort bool
	telnetOpen     *atomic.Bool
}

func newE2631TFakeTelnet(uid string, telnetOpen *atomic.Bool, killClosesPort bool) *e2631tFakeTelnet {
	return &e2631tFakeTelnet{
		uid:            uid,
		telnetOpen:     telnetOpen,
		killClosesPort: killClosesPort,
		portControlP: "<Tbl name=\"PortControl\" RowCount=\"4\">\n" +
			"<Row No=\"0\"><DM name=\"ServName\" val=\"HTTP\"/><DM name=\"ServIPMode\" val=\"3\"/></Row>\n" +
			"<Row No=\"3\"><DM name=\"ServName\" val=\"TELNET\"/><DM name=\"ServIPMode\" val=\"1\"/></Row>\n" +
			"</Tbl>\n",
	}
}

func (s *e2631tFakeTelnet) Run(_ context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)

	switch {
	case cmd == "cat /proc/capability/boardtype" || cmd == "cat /proc/capability/boardtype 2>/dev/null":
		return "type       : E2631T\nflag       : 1\n", "", 0, nil
	case cmd == "id -u":
		return s.uid + "\n", "", 0, nil
	case cmd == "id":
		return fmt.Sprintf("uid=%s gid=%s\n", s.uid, s.uid), "", 0, nil
	case cmd == "sendcmd 1 DB p PortControl" || cmd == "sendcmd 1 DB p PortControl 2>/dev/null":
		return s.portControlP, "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB set "):
		if s.sendcmdErr {
			return "", "ipc failure", 1, nil
		}
		return "", "", 0, nil
	case cmd == "sendcmd 1 DB save && sync":
		if s.sendcmdErr {
			return "", "save failure", 1, nil
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "killall telnetd"):
		if s.uid == "0" && s.killClosesPort && s.telnetOpen != nil {
			s.telnetOpen.Store(false)
		}
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func (s *e2631tFakeTelnet) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (s *e2631tFakeTelnet) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (s *e2631tFakeTelnet) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

func (s *e2631tFakeTelnet) sawCommand(substr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.cmds {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

// e2631tRebootWeb wraps fakeWeb and updates telnetOpen to targetState once WaitForReboot runs.
type e2631tRebootWeb struct {
	*fakeWeb
	telnetOpen  *atomic.Bool
	targetState bool
}

func (w *e2631tRebootWeb) WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error {
	if w.telnetOpen != nil {
		w.telnetOpen.Store(w.targetState)
	}
	return w.fakeWeb.WaitForReboot(ctx, checkPort, progress)
}

func TestE2631TInspectAndBackupStock(t *testing.T) {
	p, ok := ztecfg.ProfileByID("e2631t")
	if !ok {
		t.Fatal("missing e2631t profile")
	}
	blob := syntheticE2631TConfigBlob(t, false, "")
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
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
		t.Fatalf("Inspect(e2631t): %v", err)
	}
	if report.ProfileID != "e2631t" || report.SupportTier != "tier1_config" {
		t.Fatalf("Inspect = (%q, tier=%q), want (e2631t, tier1_config)", report.ProfileID, report.SupportTier)
	}
	joinedWarn := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joinedWarn, "仅支持 Tier 1 基础工具箱能力") {
		t.Fatalf("expected tier1_config notice in warnings, got %v", report.Warnings)
	}
	if strings.Contains(joinedWarn, "低于支持基线") {
		t.Fatalf("V1.0.0.8B6.8000 must be accepted without baseline warning, got %v", report.Warnings)
	}

	// Older firmware below V1.0.0.8B6.8000 must trigger baseline warning.
	oldWeb := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B5.8000"},
	}
	oldReport, err := Inspect(ctx, req, Deps{
		NewWeb:  func(Request) WebAPI { return oldWeb },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, context.Canceled },
	}, nil)
	if err != nil {
		t.Fatalf("Inspect(e2631t old fw): %v", err)
	}
	if !strings.Contains(strings.Join(oldReport.Warnings, "\n"), "低于支持基线 V1.0.0.8B6.8000") {
		t.Fatalf("expected baseline warning for V1.0.0.8B5.8000, got %v", oldReport.Warnings)
	}

	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock(e2631t): %v", err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "e2631t" {
		t.Fatalf("backup = (%q, verified=%t, clean=%t), want verified clean e2631t",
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
		t.Fatalf("E2631_T RoundTripVerify failed: %v", err)
	}

	// Pinned wrong profiles must reject E2631_T backup (including sibling e2631).
	for _, wrongID := range []string{"be5100", "e2631", "sr6110", "sr6001t"} {
		wrongReq := req
		wrongReq.ProfileID = wrongID
		if _, err := BackupStock(ctx, wrongReq, deps, nil); err == nil {
			t.Errorf("pinned %s unexpectedly accepted an E2631_T backup", wrongID)
		}
	}

	// Cross-model restores must be rejected before upload.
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
	e26, _ := ztecfg.ProfileByID("e2631")
	e26XML := []byte(`<DB>
<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631"/></Row></Tbl>
<Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
</DB>`)
	e26Blob, err := ztecfg.Encode(e26XML, e26.Keys[0], e26.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		live   string
		backup []byte
	}{
		{"be5100_backup_on_e2631t", "ZXHN E2631_T", beBlob},
		{"e2631_backup_on_e2631t", "ZXHN E2631_T", e26Blob},
		{"e2631t_backup_on_e2631", "ZXHN E2631", blob},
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

func TestE2631TSetTelnetEnableInstantRootDisableAndFallbacks(t *testing.T) {
	ctx := context.Background()
	p, _ := ztecfg.ProfileByID("e2631t")

	t.Run("enable_via_config_bin", func(t *testing.T) {
		telnetOpen := &atomic.Bool{}
		telnetOpen.Store(false)
		baseWeb := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticE2631TConfigBlob(t, false, ""),
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
		}
		web := &e2631tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen, targetState: true}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && telnetOpen.Load()
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     t.TempDir(),
			ProfileID:   "auto",
			WebPassword: "test-pw",
		}
		res, err := SetTelnet(ctx, req, deps, true, nil)
		if err != nil {
			t.Fatalf("SetTelnet(true): %v", err)
		}
		if res.Path != "config.bin" || !res.Rebooted || !res.Verified || res.TelnetPassword == "" {
			t.Fatalf("SetTelnet(true) result = %+v", res)
		}
		if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
			t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
		}
		container, err := ztecfg.DecodeAuto(baseWeb.uploaded[0])
		if err != nil {
			t.Fatalf("DecodeAuto(uploaded): %v", err)
		}
		st, err := ztecfg.InspectTelnetProfile(container.XML, p)
		if err != nil || !st.Enabled || !st.LanEnabled || st.WanEnabled || st.ServIPMode != 1 {
			t.Fatalf("uploaded config did not enable LAN-only telnet: %+v, err=%v", st, err)
		}
	})

	t.Run("disable_instant_root_zero_reboot", func(t *testing.T) {
		telnetOpen := &atomic.Bool{}
		telnetOpen.Store(true)
		telTr := newE2631TFakeTelnet("0", telnetOpen, true)
		baseWeb := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticE2631TConfigBlob(t, true, "TempTelPass01"),
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
		}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return baseWeb },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return telTr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && telnetOpen.Load()
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     t.TempDir(),
			ProfileID:   "auto",
			WebPassword: "test-pw",
		}
		res, err := SetTelnet(ctx, req, deps, false, nil)
		if err != nil {
			t.Fatalf("SetTelnet(false) instant root disable failed: %v", err)
		}
		if res.Path != "telnet" || res.Rebooted || !res.Verified {
			t.Fatalf("result = %+v, want Path=telnet Rebooted=false Verified=true", res)
		}
		if !telTr.closed {
			t.Fatal("expected telnet transport to be closed after instant disable")
		}
		if len(baseWeb.uploaded) != 0 || baseWeb.rebootWaited != 0 {
			t.Fatalf("instant root disable must skip config.bin upload/reboot, got uploads=%d reboots=%d",
				len(baseWeb.uploaded), baseWeb.rebootWaited)
		}
		for _, want := range []string{
			"TelnetCfg.TS_Enable=0",
			"TelnetCfg.Lan_Enable=0",
			"TelnetCfg.Wan_Enable=0",
			"PortControl[TELNET].ServIPMode=0",
		} {
			if !strings.Contains(strings.Join(res.Changes, ","), want) {
				t.Errorf("res.Changes missing %q: %v", want, res.Changes)
			}
		}
		if !telTr.sawCommand("sendcmd 1 DB set PortControl 3 ServIPMode 0") ||
			!telTr.sawCommand("sendcmd 1 DB save && sync") ||
			!telTr.sawCommand("killall telnetd") {
			t.Fatalf("unexpected telnet disable commands: %v", telTr.cmds)
		}
	})

	t.Run("disable_fallback_port_still_open", func(t *testing.T) {
		telnetOpen := &atomic.Bool{}
		telnetOpen.Store(true)
		telTr := newE2631TFakeTelnet("0", telnetOpen, false)
		baseWeb := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticE2631TConfigBlob(t, true, "TempTelPass01"),
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
		}
		web := &e2631tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen, targetState: false}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return telTr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && telnetOpen.Load()
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     t.TempDir(),
			ProfileID:   "e2631t",
			WebPassword: "test-pw",
		}
		res, err := SetTelnet(ctx, req, deps, false, nil)
		if err != nil {
			t.Fatalf("SetTelnet(false) fallback failed: %v", err)
		}
		if res.Path != "config.bin" || !res.Rebooted || !res.Verified {
			t.Fatalf("result = %+v, want Path=config.bin Rebooted=true Verified=true", res)
		}
		if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
			t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
		}
	})

	t.Run("disable_fallback_sendcmd_error", func(t *testing.T) {
		telnetOpen := &atomic.Bool{}
		telnetOpen.Store(true)
		telTr := newE2631TFakeTelnet("0", telnetOpen, true)
		telTr.sendcmdErr = true
		baseWeb := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticE2631TConfigBlob(t, true, "TempTelPass01"),
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
		}
		web := &e2631tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen, targetState: false}
		deps := Deps{
			NewWeb:     func(Request) WebAPI { return web },
			OpenSSH:    func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			OpenTelnet: func(context.Context, Request) (Transport, error) { return telTr, nil },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && telnetOpen.Load()
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     t.TempDir(),
			ProfileID:   "e2631t",
			WebPassword: "test-pw",
		}
		res, err := SetTelnet(ctx, req, deps, false, nil)
		if err != nil {
			t.Fatalf("SetTelnet(false) sendcmd-error fallback failed: %v", err)
		}
		if res.Path != "config.bin" || !res.Rebooted || !res.Verified {
			t.Fatalf("result = %+v, want Path=config.bin Rebooted=true Verified=true", res)
		}
		if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
			t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
		}
	})

	t.Run("disable_fallback_telnet_closed", func(t *testing.T) {
		telnetOpen := &atomic.Bool{}
		telnetOpen.Store(false)
		baseWeb := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticE2631TConfigBlob(t, true, "TempTelPass01"),
			deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
		}
		web := &e2631tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen, targetState: false}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
			Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
				return port == TelnetPort && telnetOpen.Load()
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		req := Request{
			Host:        "192.168.5.1",
			WorkDir:     t.TempDir(),
			ProfileID:   "e2631t",
			WebPassword: "test-pw",
		}
		res, err := SetTelnet(ctx, req, deps, false, nil)
		if err != nil {
			t.Fatalf("SetTelnet(false) telnet-closed fallback failed: %v", err)
		}
		if res.Path != "config.bin" || !res.Rebooted || !res.Verified {
			t.Fatalf("result = %+v, want Path=config.bin Rebooted=true Verified=true", res)
		}
		if len(baseWeb.uploaded) != 1 || baseWeb.rebootWaited != 1 {
			t.Fatalf("uploads=%d reboots=%d, want 1/1", len(baseWeb.uploaded), baseWeb.rebootWaited)
		}
	})
}

func TestE2631TBlockedOperationsAndFullConfigRestore(t *testing.T) {
	ctx := context.Background()
	blob := syntheticE2631TConfigBlob(t, false, "")
	telnetOpen := &atomic.Bool{}
	telnetOpen.Store(true)
	baseWeb := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXHN E2631_T", Firmware: "V1.0.0.8B6.8000"},
	}
	web := &e2631tRebootWeb{fakeWeb: baseWeb, telnetOpen: telnetOpen, targetState: false}
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh unavailable") },
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == TelnetPort && telnetOpen.Load()
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	workDir := t.TempDir()
	for _, profileID := range []string{"e2631t", "auto"} {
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
		t.Fatalf("BackupStock(e2631t): %v", err)
	}
	res, err := RestoreStock(ctx, backupReq, deps, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    backup.ConfigPath,
	}, nil)
	if err != nil {
		t.Fatalf("RestoreStock(Full + ConfigBin, e2631t): %v", err)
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
