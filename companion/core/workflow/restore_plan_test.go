package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

func encodeTelnetEnabledConfig(t *testing.T, pw string, extraTables string) []byte {
	t.Helper()
	xmlDoc := `<DB>
<Tbl name="PortControl" RowCount="2">
<Row No="0">
<DM name="ServName" val="HTTP"/>
<DM name="ServIPMode" val="3"/>
</Row>
<Row No="1">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="1"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="1"/>
<DM name="Wan_Enable" val="0"/>
<DM name="Lan_Enable" val="1"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val="` + pw + `"/>
</Row>
</Tbl>` + extraTables + `
</DB>
`
	blob, err := ztecfg.Encode([]byte(xmlDoc), ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode telnet-enabled config: %v", err)
	}
	return blob
}

// =============================================================================
// Task 4: Zero-reboot existing Telnet reuse in openWriteTransport, SetTelnet(false),
// and LockUpgradeSwitches
// =============================================================================

func TestTryReuseOpenTelnetZeroRebootInOpenWriteTransport(t *testing.T) {
	const activePW = "ActiveTelnetPass-99"

	t.Run("reuses_password_from_preBackup_without_reboot_or_extra_web_download", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		env.web.configBlob = encodeTelnetEnabledConfig(t, activePW, "")

		preBackup, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("BackupStock: %v", err)
		}

		// Ensure live web download is NOT needed once preBackup has the active password.
		env.web.downloadErr = errors.New("should not re-download config.bin")

		gotPW := ""
		env.deps.OpenTelnet = func(_ context.Context, r Request) (Transport, error) {
			gotPW = r.TelnetPassword
			if r.TelnetPassword != activePW {
				return nil, errors.New("wrong telnet password")
			}
			return env.shell, nil
		}

		tr, telnetBoot, err := openWriteTransport(context.Background(), env.req(), env.deps, preBackup, env.emit())
		if err != nil {
			t.Fatalf("openWriteTransport: %v", err)
		}
		if tr == nil || !telnetBoot {
			t.Fatalf("got tr=%v telnetBoot=%v, want non-nil / true", tr, telnetBoot)
		}
		if gotPW != activePW {
			t.Fatalf("dialed with unexpected telnet password")
		}
		if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 {
			t.Fatalf("expected zero reboot/upload, got uploads=%d reboots=%d", len(env.web.uploaded), env.web.rebootWaited)
		}
		if !env.hasEvent("已直连现有 LAN Telnet（免重启）") {
			t.Fatalf("missing reuse event: %v", env.eventTitles())
		}
		for _, ev := range env.events {
			if strings.Contains(ev.Title, activePW) || strings.Contains(ev.Detail, activePW) {
				t.Fatalf("event leaked telnet password: %+v", ev)
			}
		}
	})

	t.Run("reuses_password_from_live_config_bin_when_no_preBackup", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		env.web.configBlob = encodeTelnetEnabledConfig(t, activePW, "")

		env.deps.OpenTelnet = func(_ context.Context, r Request) (Transport, error) {
			if r.TelnetPassword != activePW {
				return nil, errors.New("wrong password")
			}
			return env.shell, nil
		}

		tr, telnetBoot, err := openWriteTransport(context.Background(), env.req(), env.deps, nil, env.emit())
		if err != nil {
			t.Fatalf("openWriteTransport: %v", err)
		}
		if tr == nil || !telnetBoot {
			t.Fatalf("got tr=%v telnetBoot=%v", tr, telnetBoot)
		}
		if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 {
			t.Fatalf("expected zero reboot/upload")
		}
	})
}

func TestSetTelnetDisableReusesOpenTelnetWithoutReboot(t *testing.T) {
	const activePW = "CloseMeNow-42"

	t.Run("instant_disable_via_existing_telnet", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		env.web.configBlob = encodeTelnetEnabledConfig(t, activePW, "")
		env.shell.telnetCfg["TS_Enable"] = "1"
		env.shell.telnetCfg["Lan_Enable"] = "1"

		env.deps.OpenTelnet = func(_ context.Context, r Request) (Transport, error) {
			if r.TelnetPassword != activePW {
				return nil, errors.New("bad password")
			}
			return env.shell, nil
		}

		res, err := SetTelnet(context.Background(), env.req(), env.deps, false, env.emit())
		if err != nil {
			t.Fatalf("SetTelnet(false): %v", err)
		}
		if res.Path != "telnet" || res.Rebooted || !res.Verified {
			t.Fatalf("unexpected SetTelnetResult: %+v", res)
		}
		if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 {
			t.Fatalf("expected zero reboot/upload, got uploads=%d reboots=%d", len(env.web.uploaded), env.web.rebootWaited)
		}
		if env.shell.telnetCfg["TS_Enable"] != "0" || env.shell.telnetCfg["Lan_Enable"] != "0" {
			t.Fatalf("telnetCfg not disabled: %+v", env.shell.telnetCfg)
		}
		if !env.shell.wroteCommand("sendcmd 1 DB save && sync") {
			t.Fatalf("missing DB save, seen=%v", env.shell.seen)
		}
		if !env.shell.wroteCommand("setsid /bin/sh -c 'sleep 1;") {
			t.Fatalf("expected detached killall telnetd, seen=%v", env.shell.seen)
		}
		for _, ev := range env.events {
			if strings.Contains(ev.Title, activePW) || strings.Contains(ev.Detail, activePW) {
				t.Fatalf("event leaked password: %+v", ev)
			}
		}
	})

	t.Run("host_key_mismatch_never_falls_back_to_telnet", func(t *testing.T) {
		env := newTestEnv(t)
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		env.web.configBlob = encodeTelnetEnabledConfig(t, activePW, "")
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, sshclient.ErrHostKeyChanged
		}
		dialedTelnet := false
		env.deps.OpenTelnet = func(context.Context, Request) (Transport, error) {
			dialedTelnet = true
			return env.shell, nil
		}
		_, err := SetTelnet(context.Background(), env.req(), env.deps, false, nil)
		if !errors.Is(err, sshclient.ErrHostKeyChanged) {
			t.Fatalf("err = %v, want ErrHostKeyChanged", err)
		}
		if dialedTelnet {
			t.Fatal("SetTelnet dialed Telnet despite ErrHostKeyChanged")
		}
	})
}

func TestLockUpgradeSwitchesReusesOpenTelnet(t *testing.T) {
	const activePW = "LockViaTelnet-77"

	t.Run("succeeds_over_existing_telnet_without_ssh", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		env.web.configBlob = encodeTelnetEnabledConfig(t, activePW, "")
		env.deps.OpenTelnet = func(_ context.Context, r Request) (Transport, error) {
			if r.TelnetPassword != activePW {
				return nil, errors.New("wrong pw")
			}
			return env.shell, nil
		}

		res, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, env.emit())
		if err != nil {
			t.Fatalf("LockUpgradeSwitches over Telnet: %v", err)
		}
		if res.Total != 4 || res.Changed != 4 {
			t.Fatalf("unexpected result: %+v", res)
		}
		for _, sw := range UpgradeSwitches {
			if got := env.shell.switches[sw[0]+"."+sw[2]]; got != "0" {
				t.Fatalf("%s.%s = %q, want 0", sw[0], sw[2], got)
			}
		}
		if !env.hasEvent("已直连现有 LAN Telnet（免重启）") {
			t.Fatalf("missing reuse event: %v", env.eventTitles())
		}
	})

	t.Run("host_key_mismatch_never_downgrades_to_telnet", func(t *testing.T) {
		env := newTestEnv(t)
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		env.web.configBlob = encodeTelnetEnabledConfig(t, activePW, "")
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, sshclient.ErrHostKeyChanged
		}
		dialedTelnet := false
		env.deps.OpenTelnet = func(context.Context, Request) (Transport, error) {
			dialedTelnet = true
			return env.shell, nil
		}
		_, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil)
		if !errors.Is(err, sshclient.ErrHostKeyChanged) {
			t.Fatalf("err = %v, want ErrHostKeyChanged", err)
		}
		if dialedTelnet {
			t.Fatal("LockUpgradeSwitches dialed Telnet despite ErrHostKeyChanged")
		}
	})
}

// =============================================================================
// Task 5: Deduplicate identical non-clean -snapshot backups
// =============================================================================

func TestBackupStockDeduplicatesIdenticalSnapshots(t *testing.T) {
	t.Run("new_ssh_evidence_requires_a_fresh_snapshot", func(t *testing.T) {
		env := newTestEnv(t)
		env.web.configBlob = encodeTelnetEnabledConfig(t, "snap-pw-1", "")
		env.sshOpen = true
		var prev *BackupResult
		for _, fp := range []string{"", "test-host-alpha", "test-host-beta"} {
			env.shell.hostKeyFP = fp
			got, err := BackupStock(context.Background(), env.req(), env.deps, nil)
			if err != nil {
				t.Fatal(err)
			}
			if prev != nil && (prev.Dir == got.Dir || prev.SHA256 != got.SHA256) {
				t.Fatal("must bind identical bytes to the newly observed SSH identity")
			}
			prev = got
		}
	})
	t.Run("unchanged_bytes_on_new_firmware_need_a_new_snapshot", func(t *testing.T) {
		env := newTestEnv(t)
		env.web.configBlob = encodeTelnetEnabledConfig(t, "offline-snapshot", "")
		env.web.deviceInfo.Firmware = "V1.0.0.4B8.8000"
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) { return nil, context.Canceled }
		before, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatal(err)
		}
		env.web.deviceInfo.Firmware = "V1.0.0.4B8.8001"
		after, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatal(err)
		}
		if before.SHA256 != after.SHA256 || before.Dir == after.Dir || after.Firmware != env.web.deviceInfo.Firmware || VerifyManifest(before.Dir) != nil || VerifyManifest(after.Dir) != nil {
			t.Fatal("snapshot reused across firmware versions or original backup changed")
		}
	})
	t.Run("reuses_verified_identical_snapshot_and_still_downloads", func(t *testing.T) {
		env := newTestEnv(t)
		// Non-clean config (Telnet enabled -> -snapshot).
		env.web.configBlob = encodeTelnetEnabledConfig(t, "snap-pw-1", "")

		downloads := 0
		origNewWeb := env.deps.NewWeb
		env.deps.NewWeb = func(req Request) WebAPI {
			return &countingWebAPI{
				inner:      origNewWeb(req),
				onDownload: func() { downloads++ },
			}
		}

		first, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("first BackupStock: %v", err)
		}
		if first.CleanStock || !strings.Contains(filepath.Base(first.Dir), "-snapshot") {
			t.Fatalf("expected non-clean -snapshot dir, got %+v", first)
		}

		second, err := BackupStock(context.Background(), env.req(), env.deps, env.emit())
		if err != nil {
			t.Fatalf("second BackupStock: %v", err)
		}
		if downloads != 2 {
			t.Fatalf("downloads = %d, want 2 (must still download & verify every time)", downloads)
		}
		if second.Dir != first.Dir || second.SHA256 != first.SHA256 {
			t.Fatalf("expected reused snapshot dir %s, got %s", first.Dir, second.Dir)
		}
		foundReuseInfo := false
		for _, ev := range env.events {
			if ev.Title == "已有相同当前配置快照，直接复用" && ev.Level == LevelInfo {
				foundReuseInfo = true
				break
			}
		}
		if !foundReuseInfo {
			t.Fatalf("missing LevelInfo reuse event, events=%+v", env.events)
		}
		entries, err := os.ReadDir(filepath.Join(env.workDir, "backups"))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("expected 1 snapshot directory after dedup, got %d", len(entries))
		}
	})

	t.Run("creates_fresh_snapshot_when_existing_is_tampered_or_config_changes_or_host_differs", func(t *testing.T) {
		env := newTestEnv(t)
		env.web.configBlob = encodeTelnetEnabledConfig(t, "snap-pw-a", "")

		first, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("first: %v", err)
		}

		// Different host -> must NOT reuse.
		reqOtherHost := env.req()
		reqOtherHost.Host = "192.168.10.1"
		otherHostSnap, err := BackupStock(context.Background(), reqOtherHost, env.deps, nil)
		if err != nil {
			t.Fatalf("other host: %v", err)
		}
		if otherHostSnap.Dir == first.Dir {
			t.Fatal("reused snapshot across different hosts")
		}

		// Tamper with first snapshot's config.bin -> VerifyManifest fails -> must create new snapshot.
		if err := os.WriteFile(first.ConfigPath, []byte("corrupted"), 0o600); err != nil {
			t.Fatal(err)
		}
		repaired, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("after tamper: %v", err)
		}
		if repaired.Dir == first.Dir {
			t.Fatal("reused tampered snapshot directory")
		}
		if err := VerifyManifest(repaired.Dir); err != nil {
			t.Fatalf("new snapshot failed VerifyManifest: %v", err)
		}

		// Config content changes -> must create new snapshot.
		env.web.configBlob = encodeTelnetEnabledConfig(t, "snap-pw-b", "")
		changed, err := BackupStock(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("changed config: %v", err)
		}
		if changed.Dir == repaired.Dir {
			t.Fatal("reused snapshot when config.bin SHA-256 changed")
		}
	})
}

// =============================================================================
// Task 6: PlanRestore & RestoreStock clean-stock preflight
// =============================================================================

func TestPlanRestore(t *testing.T) {
	t.Run("standard_already_clean", func(t *testing.T) {
		ins := &InspectResult{
			WebOK:   true,
			SSH:     SSHSection{Open: true, Authenticated: true},
			ZTEPlus: PluginFact{Installed: false, ConsoleOpen: false, PluginInfoRow: -1},
		}
		p := PlanRestore(ins, RestoreOptions{Tier: RestoreStandard}, true)
		if !p.AlreadyClean || p.NothingToDoReason == "" || p.Channel != "none" || p.WillReboot {
			t.Fatalf("unexpected plan: %+v", p)
		}
	})

	t.Run("standard_ssh_ready_no_reboot", func(t *testing.T) {
		ins := &InspectResult{
			WebOK:   true,
			SSH:     SSHSection{Open: true, Authenticated: true},
			ZTEPlus: PluginFact{Installed: true, ConsoleOpen: true, PluginInfoRow: 2},
		}
		p := PlanRestore(ins, RestoreOptions{Tier: RestoreStandard}, false)
		if p.AlreadyClean || p.Channel != "ssh" || p.WillReboot || p.EstimatedDuration != "约 5-15 秒" {
			t.Fatalf("unexpected plan: %+v", p)
		}
	})

	t.Run("standard_reuses_existing_telnet_without_reboot", func(t *testing.T) {
		ins := &InspectResult{
			WebOK:   true,
			Telnet:  TelnetFact{Enabled: true, LanEnabled: true, Known: true},
			ZTEPlus: PluginFact{Installed: true, ConsoleOpen: true, PluginInfoRow: 2},
		}
		p := PlanRestore(ins, RestoreOptions{Tier: RestoreStandard, AllowTelnetFallback: true}, true)
		if p.AlreadyClean || p.Channel != "telnet_existing" || p.WillReboot || p.EstimatedDuration != "约 5-15 秒" {
			t.Fatalf("unexpected plan: %+v", p)
		}
	})

	t.Run("standard_needs_telnet_reboot_when_no_ssh_or_telnet", func(t *testing.T) {
		ins := &InspectResult{
			WebOK:   true,
			SSH:     SSHSection{Open: true, Authenticated: false},
			ZTEPlus: PluginFact{Installed: true, ConsoleOpen: true, PluginInfoRow: 2},
		}
		p := PlanRestore(ins, RestoreOptions{Tier: RestoreStandard, AllowTelnetFallback: true}, true)
		if p.AlreadyClean || p.Channel != "telnet_reboot" || !p.WillReboot || p.EstimatedDuration != "约 2-4 分钟（含重启）" {
			t.Fatalf("unexpected plan: %+v", p)
		}
	})

	t.Run("full_already_clean_only_when_no_plugins_ssh_telnet_or_locked_switches", func(t *testing.T) {
		cleanIns := &InspectResult{
			WebOK: true,
			Switches: []SwitchFact{
				{Table: "CloudServer", Field: "AutoUpgrade", Value: "1", Open: true},
			},
		}
		p := PlanRestore(cleanIns, RestoreOptions{Tier: RestoreFull, ConfirmFull: true, AllowTelnetFallback: true}, true)
		if !p.AlreadyClean || p.Channel != "none" || p.WillReboot {
			t.Fatalf("expected AlreadyClean full plan, got %+v", p)
		}

		// With a locked switch (Open=false), router is NOT clean stock.
		lockedIns := &InspectResult{
			WebOK: true,
			Switches: []SwitchFact{
				{Table: "CloudServer", Field: "AutoUpgrade", Value: "0", Open: false},
			},
		}
		pLocked := PlanRestore(lockedIns, RestoreOptions{Tier: RestoreFull, ConfirmFull: true, AllowTelnetFallback: true}, true)
		if pLocked.AlreadyClean {
			t.Fatalf("locked upgrade switch should NOT be marked AlreadyClean: %+v", pLocked)
		}
		if pLocked.Channel != "telnet_reboot" || !pLocked.WillReboot {
			t.Fatalf("expected telnet_reboot for locked switch without SSH, got %+v", pLocked)
		}

		// With RestoreConfigBin=true, never AlreadyClean even if router looks clean.
		pCfg := PlanRestore(cleanIns, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			RestoreConfigBin:    true,
			ConfigBinPath:       "/tmp/stock.bin",
			AllowTelnetFallback: true,
		}, true)
		if pCfg.AlreadyClean || !pCfg.WillReboot {
			t.Fatalf("RestoreConfigBin=true must not be AlreadyClean and must reboot: %+v", pCfg)
		}
	})

	t.Run("host_key_changed_and_nil_inspect", func(t *testing.T) {
		hkIns := &InspectResult{
			WebOK:   true,
			SSH:     SSHSection{Open: true, HostKeyChanged: true},
			ZTEPlus: PluginFact{Installed: true},
		}
		pHK := PlanRestore(hkIns, RestoreOptions{Tier: RestoreStandard, AllowTelnetFallback: true}, true)
		if pHK.Channel != "none" || pHK.WillReboot {
			t.Fatalf("HostKeyChanged must block fallback, got %+v", pHK)
		}

		pNil := PlanRestore(nil, RestoreOptions{Tier: RestoreFull, ConfirmFull: true, AllowTelnetFallback: true}, true)
		if pNil.AlreadyClean || pNil.Channel != "telnet_reboot" || !pNil.WillReboot {
			t.Fatalf("nil inspect should conservatively plan telnet_reboot, got %+v", pNil)
		}
	})
}

func TestRestoreStockCleanPreflightSkipsRebootAndWrites(t *testing.T) {
	t.Run("skips_reboot_when_all_ports_closed_and_config_bin_clean", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.telnetOK = false
		// All 3 ports (22, 23, 9099) are closed and config.bin is stock clean with open switches.
		env.web.configBlob = encodeSyntheticConfig(t, `<?xml version="1.0"?><DB>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="CloudServer" RowCount="1"><Row No="0"><DM name="AutoUpgrade" val="1"/><DM name="ScheduledUpgrade" val="1"/></Row></Tbl>
<Tbl name="TimeUpgrade" RowCount="1"><Row No="0"><DM name="TimerSwitch" val="1"/></Row></Tbl>
<Tbl name="Upgrade" RowCount="1"><Row No="0"><DM name="UpgradeUserCfgEn" val="1"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="ID" val="uu"/></Row></Tbl>
</DB>`)

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			AllowTelnetFallback: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock clean preflight: %v", err)
		}
		wantExec := []string{"预检确认路由器当前已是纯净原厂状态（跳过重启与写入）"}
		if !reflect.DeepEqual(res.Executed, wantExec) {
			t.Fatalf("Executed = %v, want %v", res.Executed, wantExec)
		}
		if res.SSHKept || !res.TelnetClosed || res.Rebooted {
			t.Fatalf("unexpected flags: SSHKept=%v TelnetClosed=%v Rebooted=%v", res.SSHKept, res.TelnetClosed, res.Rebooted)
		}
		if len(env.web.uploaded) != 0 || env.web.rebootWaited != 0 {
			t.Fatalf("preflight should not upload or reboot: uploads=%d reboots=%d", len(env.web.uploaded), env.web.rebootWaited)
		}
		if len(env.shell.seen) != 0 {
			t.Fatalf("preflight should execute zero shell commands, got %v", env.shell.seen)
		}
	})

	t.Run("does_not_skip_when_upgrade_switch_locked_to_0_in_config_bin", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.telnetOK = true
		env.web.configBlob = encodeSyntheticConfig(t, `<?xml version="1.0"?><DB>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="CloudServer" RowCount="1"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="1"/></Row></Tbl>
</DB>`)
		recBytes, _ := json.Marshal(installRecord{
			SchemaVersion:    1,
			Product:          "zteplus",
			PreExistingSSH:   false,
			OriginalSwitches: map[string]string{"CloudServer.AutoUpgrade": "1"},
		})
		env.shell.files[RemoteRecordPath] = recBytes

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			AllowTelnetFallback: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock with locked switch: %v", err)
		}
		if len(env.web.uploaded) == 0 {
			t.Fatalf("expected Telnet fallback when CloudServer.AutoUpgrade=0 in config.bin, executed=%v", res.Executed)
		}
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" {
			t.Fatalf("expected locked switch restored to 1, got %+v", env.shell.switches)
		}
	})

	t.Run("does_not_skip_when_config_bin_contains_plugin_row", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.telnetOK = true
		env.web.configBlob = encodeSyntheticConfig(t, `<?xml version="1.0"?><DB>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="1"><Row No="0"><DM name="ID" val="zteplus"/><DM name="StartCMD" val="/bin/sh /apps/apps/zteplus/start.sh"/></Row></Tbl>
</DB>`)

		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			AllowTelnetFallback: true,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreStock with plugin row: %v", err)
		}
		if len(env.web.uploaded) == 0 {
			t.Fatal("expected Telnet fallback when config.bin contains zteplus row")
		}
	})
}
