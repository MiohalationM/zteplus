package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

func TestRestoreAutoTelnetFallbackFullAndStandard(t *testing.T) {
	t.Run("standard_uninstall_uses_temp_telnet_and_closes_it", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.telnetOK = true
		env.shell.files[PkgDir] = []byte("dir")
		env.shell.files[AppDir] = []byte("dir")
		env.shell.pluginRows = append(env.shell.pluginRows, PluginInfoRow{
			Row: 2, ID: "zteplus", Name: "zteplus",
			StartCMD: ExpectedStartCMD("zteplus"),
		})

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreStandard,
			AllowTelnetFallback: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock(standard, AllowTelnetFallback): %v", err)
		}
		if !res.TelnetClosed {
			t.Fatalf("expected temporary Telnet to be closed after standard uninstall, got %+v", res)
		}
		if !res.SSHKept {
			t.Fatalf("standard uninstall should keep SSH, got %+v", res)
		}
		if !env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0") {
			t.Fatalf("expected TelnetCfg TS_Enable=0 cleanup command, seen=%v", env.shell.seen)
		}
	})

	t.Run("full_restore_uses_temp_telnet_and_cleans_owned_ssh32", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.telnetOK = true
		env.setOpenPorts(map[int]bool{SSHPort: true, ConsolePort: true})
		env.shell.files[PkgDir] = []byte("dir")
		env.shell.files[AppDir] = []byte("dir")
		env.shell.files[SSH32Dir] = []byte("dir")
		env.shell.files[SSH32AppDir] = []byte("dir")
		recBytes, _ := json.Marshal(installRecord{
			SchemaVersion:  1,
			Product:        "zteplus",
			PreExistingSSH: false,
		})
		env.shell.files[RemoteRecordPath] = recBytes
		env.shell.pluginRows = append(env.shell.pluginRows,
			PluginInfoRow{Row: 2, ID: "ssh32", Name: "ssh32", StartCMD: ExpectedStartCMD("ssh32")},
			PluginInfoRow{Row: 3, ID: "zteplus", Name: "zteplus", StartCMD: ExpectedStartCMD("zteplus")},
		)

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			AllowTelnetFallback: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock(full, AllowTelnetFallback): %v", err)
		}
		if res.SSHKept {
			t.Fatalf("expected owned ssh32 to be removed on full restore")
		}
		if !res.TelnetClosed {
			t.Fatalf("expected Telnet to be closed after full restore")
		}
		if !env.shell.wroteCommand("setsid /bin/sh -c 'sleep 1;") {
			t.Fatalf("expected detached killall telnetd when running over Telnet, seen=%v", env.shell.seen)
		}
		if !env.shell.wroteCommand(`grep -Eq "(^|/)dropbear$"`) || !env.shell.wroteCommand("/var/run/dropbear.pid") {
			t.Fatalf("expected ld-linux.so.3-safe dropbear stop command, seen=%v", env.shell.seen)
		}
		if !env.shell.wroteCommand(BusyBox + " setsid /bin/sh -c 'sleep 1;") {
			t.Fatalf("expected BusyBox setsid for detached telnetd stop, seen=%v", env.shell.seen)
		}
	})

	t.Run("full_restore_reports_partial_warning_if_ports_remain_open_after_teardown", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		env.telnetOK = true
		// Override onRun so ports remain open even after killall (simulating stubborn/respawned daemons).
		env.shell.onRun = nil
		env.setOpenPorts(map[int]bool{SSHPort: true, TelnetPort: true, ConsolePort: true})
		env.shell.files[PkgDir] = []byte("dir")
		env.shell.files[AppDir] = []byte("dir")
		env.shell.files[SSH32Dir] = []byte("dir")
		env.shell.files[SSH32AppDir] = []byte("dir")
		recBytes, _ := json.Marshal(installRecord{
			SchemaVersion:  1,
			Product:        "zteplus",
			PreExistingSSH: false,
		})
		env.shell.files[RemoteRecordPath] = recBytes
		env.shell.pluginRows = append(env.shell.pluginRows,
			PluginInfoRow{Row: 2, ID: "ssh32", Name: "ssh32", StartCMD: ExpectedStartCMD("ssh32")},
			PluginInfoRow{Row: 3, ID: "zteplus", Name: "zteplus", StartCMD: ExpectedStartCMD("zteplus")},
		)

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreFull,
			ConfirmFull:         true,
			AllowTelnetFallback: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.Partial || res.TelnetClosed {
			t.Fatalf("expected Partial=true and TelnetClosed=false when ports remain open, got %+v", res)
		}
		if !containsSubstring(res.Warnings, "SSH 进程仍在监听") || !containsSubstring(res.Warnings, "telnetd 仍监听") {
			t.Fatalf("expected explicit warnings for open SSH and Telnet ports, got %v", res.Warnings)
		}
	})

	t.Run("full_restore_with_reboot_after_reboots_and_waits_for_online", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = true
		env.setOpenPorts(map[int]bool{SSHPort: true, TelnetPort: true, ConsolePort: true})
		env.shell.files[PkgDir] = []byte("dir")
		env.shell.files[AppDir] = []byte("dir")
		env.shell.files[SSH32Dir] = []byte("dir")
		env.shell.files[SSH32AppDir] = []byte("dir")
		recBytes, _ := json.Marshal(installRecord{
			SchemaVersion:  1,
			Product:        "zteplus",
			PreExistingSSH: false,
		})
		env.shell.files[RemoteRecordPath] = recBytes
		env.shell.pluginRows = append(env.shell.pluginRows,
			PluginInfoRow{Row: 2, ID: "ssh32", Name: "ssh32", StartCMD: ExpectedStartCMD("ssh32")},
			PluginInfoRow{Row: 3, ID: "zteplus", Name: "zteplus", StartCMD: ExpectedStartCMD("zteplus")},
		)
		// Simulate reboot closing SSH & Telnet ports cleanly.
		env.shell.onRun = func(command string) {
			if strings.Contains(command, "reboot") {
				env.setOpenPorts(map[int]bool{})
			}
		}

		plan := PlanRestore(&InspectResult{
			Host:    "192.168.5.1",
			WebOK:   true,
			SSH:     SSHSection{Open: true, Authenticated: true},
			ZTEPlus: PluginFact{Installed: true, ConsoleOpen: true},
		}, RestoreOptions{Tier: RestoreFull, RebootAfter: true}, true)
		if !plan.WillReboot {
			t.Fatalf("expected PlanRestore(RebootAfter=true) to set WillReboot=true, got %+v", plan)
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
			RebootAfter: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock(RebootAfter=true): %v", err)
		}
		if !res.Rebooted || !res.TelnetClosed || res.SSHKept || res.Partial {
			t.Fatalf("expected clean rebooted full restore, got %+v", res)
		}
		if !env.shell.wroteCommand("sync; /sbin/reboot") {
			t.Fatalf("expected sync; /sbin/reboot command, seen=%v", env.shell.seen)
		}
	})

	t.Run("host_key_mismatch_never_downgrades_to_telnet", func(t *testing.T) {
		env := newTestEnv(t)
		env.telnetOK = true
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return nil, sshclient.ErrHostKeyChanged
		}
		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                RestoreStandard,
			AllowTelnetFallback: true,
		}, nil)
		if !errors.Is(err, sshclient.ErrHostKeyChanged) {
			t.Fatalf("expected ErrHostKeyChanged fail-closed, got %v", err)
		}
		if len(env.web.uploaded) != 0 {
			t.Fatalf("host key mismatch must never upload config.bin to unlock Telnet")
		}
	})
}

func TestInspectReadsUpgradeSwitchesFromConfigBinWithoutSSH(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	prof, _ := ztecfg.ProfileByID("be5100")
	xmlDoc := `<?xml version="1.0"?><DB>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="CloudServer" RowCount="1"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/></Row></Tbl>
<Tbl name="TimeUpgrade" RowCount="1"><Row No="0"><DM name="TimerSwitch" val="0"/></Row></Tbl>
<Tbl name="Upgrade" RowCount="1"><Row No="0"><DM name="UpgradeUserCfgEn" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="2"><Row No="0"><DM name="ID" val="uu"/></Row><Row No="1"><DM name="ID" val="zteplus"/></Row></Tbl>
</DB>`
	blob, err := ztecfg.Encode([]byte(xmlDoc), prof.Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode xml: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.bin")
	if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Inspect(context.Background(), env.req(), env.deps, env.emit())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if res.SSH.Authenticated {
		t.Fatalf("expected SSH not authenticated")
	}
	if !PopulateInspectFromConfigBin(res, cfgPath, "be5100") {
		t.Fatalf("PopulateInspectFromConfigBin returned false")
	}
	if len(res.Switches) != 4 {
		t.Fatalf("expected 4 upgrade switches from config.bin, got %d: %+v", len(res.Switches), res.Switches)
	}
	for _, sw := range res.Switches {
		if sw.Open {
			t.Fatalf("expected switch %s.%s closed, got open (%s)", sw.Table, sw.Field, sw.Value)
		}
	}
	if !res.ZTEPlus.Installed {
		t.Fatalf("expected ZTEPlus.Installed=true inferred from config.bin PluginInfo")
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "静默升级开关开启") {
			t.Fatalf("unexpected open-upgrade warning when all 4 switches are 0: %v", res.Warnings)
		}
	}
}

func TestInspectSurfacesThirdPartyPluginsReadOnly(t *testing.T) {
	t.Run("via_ssh_plugininfo", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = true
		env.shell.pluginRows = append(env.shell.pluginRows,
			PluginInfoRow{
				Row:      2,
				ID:       "shellcrash",
				Name:     "shellcrash",
				StartCMD: "/bin/sh /Plugin/shellcrash/start.sh",
				Fields:   map[string]string{"ID": "shellcrash", "Name": "shellcrash", "StartCMD": "/bin/sh /Plugin/shellcrash/start.sh"},
			},
			PluginInfoRow{
				Row:      3,
				ID:       "zteplus",
				Name:     "zteplus",
				StartCMD: ExpectedStartCMD("zteplus"),
				Fields:   map[string]string{"ID": "zteplus", "Name": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")},
			},
		)
		res, err := Inspect(context.Background(), env.req(), env.deps, env.emit())
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if len(res.ThirdPartyPlugins) != 1 || res.ThirdPartyPlugins[0] != "shellcrash" {
			t.Fatalf("expected ThirdPartyPlugins=[shellcrash], got %v", res.ThirdPartyPlugins)
		}
		if !containsSubstring(res.Warnings, "检测到其他第三方插件自启项：shellcrash") {
			t.Fatalf("expected third-party plugin warning for shellcrash, got %v", res.Warnings)
		}
		if containsSubstring(res.Warnings, "uu") || containsSubstring(res.Warnings, "wanchen") {
			t.Fatalf("stock plugins uu/wanchen must not be flagged as third-party: %v", res.Warnings)
		}
	})

	t.Run("via_config_bin_without_ssh", func(t *testing.T) {
		env := newTestEnv(t)
		env.sshOpen = false
		prof, _ := ztecfg.ProfileByID("be5100")
		xmlDoc := `<?xml version="1.0"?><DB>
<Tbl name="PluginInfo" RowCount="3">
<Row No="0"><DM name="ID" val="uu"/></Row>
<Row No="1"><DM name="ID" val="wanchen"/></Row>
<Row No="2"><DM name="ID" val="mytool"/></Row>
</Tbl>
</DB>`
		blob, err := ztecfg.Encode([]byte(xmlDoc), prof.Keys[0], 65536)
		if err != nil {
			t.Fatalf("encode xml: %v", err)
		}
		cfgPath := filepath.Join(t.TempDir(), "config.bin")
		if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := Inspect(context.Background(), env.req(), env.deps, env.emit())
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if !PopulateInspectFromConfigBin(res, cfgPath, "be5100") {
			t.Fatal("PopulateInspectFromConfigBin returned false")
		}
		if !containsSubstring(res.Warnings, "检测到其他第三方插件自启项：mytool") {
			t.Fatalf("expected third-party plugin warning for mytool, got %v", res.Warnings)
		}
	})
}
