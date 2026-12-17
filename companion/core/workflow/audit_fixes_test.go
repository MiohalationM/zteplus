package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func seedOwnedSSHMeta(shell *fakeShell) {
	b, _ := json.Marshal(sshCompanionMeta{
		SchemaVersion:  1,
		CreatedAt:      "20261217-000000",
		PreExistingSSH: false,
	})
	shell.files[SSHMetaPath] = b
}

func encodeSyntheticConfig(t *testing.T, xmlBody string) []byte {
	t.Helper()
	blob, err := ztecfg.Encode([]byte(xmlBody), ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode synthetic config: %v", err)
	}
	return blob
}

// =============================================================================
// S1: Three-state SSH ownership determination + shared policy across branches
// =============================================================================

func TestS1ThreeStateSSHOwnershipAndSharedPolicy(t *testing.T) {
	t.Run("owned_in_place_removes_ssh32", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		seedOwnedSSHMeta(env.shell)

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if res.SSHKept {
			t.Fatalf("expected owned ssh32 removed, got SSHKept=true")
		}
		if findPluginRow(env.shell.pluginRows, "ssh32") != nil {
			t.Fatal("owned ssh32 row survived")
		}
		if !env.shell.wroteCommand("killall dropbear") {
			t.Fatal("expected dropbear stopped for owned ssh32")
		}
	})

	t.Run("unknown_all_missing_in_place_preserves_ssh32_and_warns", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		env.shell.files[SSH32Dir+"/dropbear"] = []byte("existing")

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.SSHKept {
			t.Fatal("unknown SSH ownership must preserve ssh32 by default")
		}
		if findPluginRow(env.shell.pluginRows, "ssh32") == nil {
			t.Fatal("ssh32 row was deleted despite unknown ownership")
		}
		if env.shell.wroteCommand("rm -rf "+SSH32Dir) || env.shell.wroteCommand("killall dropbear") {
			t.Fatal("ssh32 directory deleted or dropbear stopped despite unknown ownership")
		}
		if !containsSubstring(res.Warnings, "未找到安装归属记录") {
			t.Fatalf("expected unknown ownership warning, got %v", res.Warnings)
		}
	})

	t.Run("unknown_all_missing_with_config_bin_preserves_ssh32_and_warns", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		env.shell.files[SSH32Dir+"/dropbear"] = []byte("existing")
		binPath := filepath.Join(t.TempDir(), "config.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock(config.bin): %v", err)
		}
		if !res.SSHKept {
			t.Fatal("config.bin branch must also preserve ssh32 when ownership is unknown")
		}
		if env.shell.wroteCommand("rm -rf " + SSH32Dir) {
			t.Fatal("config.bin branch deleted ssh32 despite unknown ownership")
		}
		if !containsSubstring(res.Warnings, "未找到安装归属记录") {
			t.Fatalf("expected unknown ownership warning, got %v", res.Warnings)
		}
	})

	t.Run("unknown_corrupt_and_unreadable_records_preserve_ssh32", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		env.shell.files[RemoteRecordPath] = []byte("{broken json")
		env.shell.files[SSHMetaPath] = []byte("{}") // missing schema_version
		env.shell.failDownloads[SSHMetaPath] = true
		bdir := filepath.Join(env.workDir, "backups", "20261217-010203-stock")
		if err := os.MkdirAll(bdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bdir, RecordName), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.SSHKept {
			t.Fatal("corrupt/empty records must resolve to unknown and preserve ssh32")
		}
		if env.shell.wroteCommand("rm -rf "+SSH32Dir) || env.shell.wroteCommand("killall dropbear") {
			t.Fatal("ssh32 was removed despite corrupt/unreadable ownership records")
		}
	})

	t.Run("unknown_allows_explicit_delete_pre_existing_ssh", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:                 RestoreFull,
			ConfirmFull:          true,
			DeletePreExistingSSH: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if res.SSHKept {
			t.Fatal("DeletePreExistingSSH=true should allow removing unknown-ownership ssh32")
		}
		if findPluginRow(env.shell.pluginRows, "ssh32") != nil {
			t.Fatal("ssh32 row survived explicit DeletePreExistingSSH=true")
		}
	})

	t.Run("conflicting_records_preserve_conservatively", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}
		// Remote install record says false, while SSHMetaPath says true -> conservative preserve.
		recFalse, _ := json.Marshal(installRecord{SchemaVersion: 1, Product: "zteplus", PreExistingSSH: false})
		metaTrue, _ := json.Marshal(sshCompanionMeta{SchemaVersion: 1, PreExistingSSH: true})
		env.shell.files[RemoteRecordPath] = recFalse
		env.shell.files[SSHMetaPath] = metaTrue

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.SSHKept {
			t.Fatal("conflicting records (true vs false) must preserve SSH conservatively")
		}
		if env.shell.wroteCommand("rm -rf "+SSH32Dir) || env.shell.wroteCommand("killall dropbear") {
			t.Fatal("conflicting records did not stop ssh32 deletion")
		}
	})
}

// =============================================================================
// S2: Strict StartCMD validation & preflight before any mutation
// =============================================================================

func TestS2StrictStartCMDAndPreflightRefusal(t *testing.T) {
	t.Run("resolvePluginRow_rejects_empty_drifted_and_duplicate", func(t *testing.T) {
		if _, err := resolvePluginRow([]PluginInfoRow{{Row: 2, ID: "zteplus", StartCMD: ""}}, "zteplus"); err == nil {
			t.Fatal("resolvePluginRow accepted empty StartCMD")
		}
		if _, err := resolvePluginRow([]PluginInfoRow{{Row: 2, ID: "zteplus", StartCMD: "/bin/sh /evil/start.sh"}}, "zteplus"); err == nil {
			t.Fatal("resolvePluginRow accepted drifted StartCMD")
		}
		dups := []PluginInfoRow{
			{Row: 1, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus")},
			{Row: 2, Name: "zteplus", StartCMD: ExpectedStartCMD("zteplus")},
		}
		if _, err := resolvePluginRow(dups, "zteplus"); err == nil {
			t.Fatal("resolvePluginRow accepted duplicate zteplus rows")
		}
		// Absent row remains permitted (restrained boundary).
		if row, err := resolvePluginRow([]PluginInfoRow{{Row: 0, ID: "uu", StartCMD: "/bin/sh /apps/apps/uu/start.sh"}}, "zteplus"); err != nil || row != nil {
			t.Fatalf("absent row = (%+v, %v), want (nil, nil)", row, err)
		}
	})

	t.Run("registerPluginInfo_refuses_empty_drifted_and_duplicate", func(t *testing.T) {
		for name, rows := range map[string][]PluginInfoRow{
			"empty":     {{Row: 1, ID: "ssh32", StartCMD: "", Fields: map[string]string{"ID": "ssh32"}}},
			"drifted":   {{Row: 1, ID: "ssh32", StartCMD: "/bin/sh /other/start.sh", Fields: map[string]string{"ID": "ssh32", "StartCMD": "/bin/sh /other/start.sh"}}},
			"duplicate": {{Row: 1, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}}, {Row: 2, Name: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"Name": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}}},
		} {
			t.Run(name, func(t *testing.T) {
				sh := newFakeShell()
				sh.pluginRows = rows
				if _, err := registerPluginInfo(context.Background(), sh, "ssh32"); err == nil {
					t.Fatalf("%s: registerPluginInfo accepted invalid row", name)
				}
				if sh.wroteCommand("DB addr") || sh.wroteCommand("DB set") {
					t.Fatalf("%s: registerPluginInfo mutated DB despite invalid row", name)
				}
			})
		}
	})

	badZTEPlusCases := map[string][]PluginInfoRow{
		"empty_startcmd":   {{Row: 1, ID: "zteplus", StartCMD: "", Fields: map[string]string{"ID": "zteplus"}}},
		"drifted_startcmd": {{Row: 1, ID: "zteplus", StartCMD: "/bin/sh /other/start.sh", Fields: map[string]string{"ID": "zteplus", "StartCMD": "/bin/sh /other/start.sh"}}},
		"duplicate_rows": {
			{Row: 1, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 2, Name: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"Name": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
		},
	}

	for name, rows := range badZTEPlusCases {
		t.Run("install_aborts_zero_writes_"+name, func(t *testing.T) {
			env := newTestEnv(t)
			daemon, core := installFixtures(t)
			env.shell.pluginRows = rows
			_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
				ZteplusXZPath: daemon,
				CoreXZPath:    core,
				SSHOptions:    SetupSSHOptions{LockUpgrade: true},
			}, nil)
			if err == nil {
				t.Fatalf("InstallZTEPlus accepted %s", name)
			}
			if env.shell.wroteCommand(AppDir+"/stop.sh") || env.shell.wroteCommand("mkdir -p") ||
				env.shell.wroteCommand("sendcmd 1 DB set") || len(env.shell.uploads) != 0 {
				t.Fatalf("InstallZTEPlus performed writes despite %s: uploads=%v seen=%v", name, env.shell.uploads, env.shell.seen)
			}
		})

		t.Run("restore_aborts_zero_writes_"+name, func(t *testing.T) {
			env := newTestEnv(t)
			env.shell.pluginRows = rows
			_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
				Tier: RestoreStandard,
			}, nil)
			if err == nil {
				t.Fatalf("RestoreStock accepted %s", name)
			}
			if env.shell.wroteCommand("stop.sh") || env.shell.wroteCommand("pkill") ||
				env.shell.wroteCommand("iptables") || env.shell.wroteCommand("rm -rf") {
				t.Fatalf("RestoreStock executed destructive commands despite %s: %v", name, env.shell.seen)
			}
		})
	}

	t.Run("restore_full_aborts_before_mutation_on_bad_ssh32_row", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
			{Row: 1, ID: "ssh32", StartCMD: "", Fields: map[string]string{"ID": "ssh32"}},
		}
		seedOwnedSSHMeta(env.shell)
		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, nil)
		if err == nil {
			t.Fatal("RestoreFull accepted empty ssh32 StartCMD")
		}
		if env.shell.wroteCommand("stop.sh") || env.shell.wroteCommand("iptables") || env.shell.wroteCommand("rm -rf") {
			t.Fatalf("RestoreFull ran destructive actions before ssh32 StartCMD check: %v", env.shell.seen)
		}
	})

	t.Run("install_auto_ssh_aborts_before_writing_ssh32_on_drifted_zteplus_row", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		daemon, core := installFixtures(t)
		env.sshOpen = false
		env.telnetOK = true
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 1, ID: "zteplus", StartCMD: "/bin/sh /third-party/start.sh", Fields: map[string]string{"ID": "zteplus", "StartCMD": "/bin/sh /third-party/start.sh"}},
		}
		req := env.req()
		req.TelnetPassword = "telpw"
		_, err := InstallZTEPlus(context.Background(), req, env.deps, InstallOptions{
			ZteplusXZPath:    daemon,
			CoreXZPath:       core,
			SetupSSHIfNeeded: true,
			SSHOptions:       SetupSSHOptions{DropbearPath: tree, LockUpgrade: true},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "StartCMD") {
			t.Fatalf("err = %v, want StartCMD error", err)
		}
		if len(env.shell.uploads) != 0 || findPluginRow(env.shell.pluginRows, "ssh32") != nil {
			t.Fatalf("auto-SSH wrote ssh32 despite drifted zteplus row: uploads=%v", env.shell.uploads)
		}
	})
}

// =============================================================================
// S3: Standalone SetupSSH flash floor + early preflight before auto-SSH
// =============================================================================

func TestS3SetupSSHFlashFloorAndInstallEarlyPreflight(t *testing.T) {
	t.Run("setup_ssh_at_exact_floor_rejected_zero_writes", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		env.shell.freeBytes = FlashFloorBytes // writing ssh32 would drop below 2.5 MiB

		_, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
			DropbearPath: tree,
			LockUpgrade:  true,
		}, nil)
		if !errors.Is(err, ErrFlashFloor) {
			t.Fatalf("err = %v, want ErrFlashFloor", err)
		}
		if len(env.shell.uploads) != 0 || env.shell.wroteCommand("mkdir -p") ||
			findPluginRow(env.shell.pluginRows, "ssh32") != nil {
			t.Fatalf("SetupSSH wrote to router despite flash floor violation: uploads=%v seen=%v", env.shell.uploads, env.shell.seen)
		}
	})

	t.Run("setup_ssh_df_failure_rejected_zero_writes", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		env.shell.prefixes = append([]fakePrefix{{
			prefix: "df -k ",
			result: fakeResult{stderr: "df failed", code: 1},
		}}, env.shell.prefixes...)

		_, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
			DropbearPath: tree,
			LockUpgrade:  true,
		}, nil)
		if !errors.Is(err, ErrFlashFloor) {
			t.Fatalf("err = %v, want ErrFlashFloor when df fails", err)
		}
		if len(env.shell.uploads) != 0 || env.shell.wroteCommand("mkdir -p") {
			t.Fatalf("SetupSSH wrote despite df error: uploads=%v", env.shell.uploads)
		}
	})

	autoSSHPreflightCases := []struct {
		name      string
		setup     func(env *testEnv)
		wantErr   string
		wantFloor bool
	}{
		{
			name: "old_firmware",
			setup: func(env *testEnv) {
				env.shell.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.3B7.8000\n"}
			},
			wantErr: "固件",
		},
		{
			name: "nonzero_bad_blocks",
			setup: func(env *testEnv) {
				env.shell.badBlocks = 2
			},
			wantErr: "坏块",
		},
		{
			name: "enough_for_ssh32_not_zteplus",
			setup: func(env *testEnv) {
				// 6 MiB fits standalone ssh32 (~0.25 MiB + 2.5 MiB floor), but NOT meow-rs (~8.7 MiB + 2.5 MiB).
				env.shell.freeBytes = 6 * MiB
			},
			wantFloor: true,
		},
	}

	for _, tc := range autoSSHPreflightCases {
		t.Run("install_auto_ssh_preflight_"+tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			tree := writeSSH32Fixture(t, t.TempDir())
			daemon, core := installFixtures(t)
			env.sshOpen = false
			env.telnetOK = true
			tc.setup(env)

			req := env.req()
			req.TelnetPassword = "telpw"
			_, err := InstallZTEPlus(context.Background(), req, env.deps, InstallOptions{
				ZteplusXZPath:    daemon,
				CoreXZPath:       core,
				CoreName:         "meow-rs",
				SetupSSHIfNeeded: true,
				SSHOptions: SetupSSHOptions{
					DropbearPath: tree,
					LockUpgrade:  true,
				},
			}, nil)
			if err == nil {
				t.Fatalf("%s: expected preflight failure", tc.name)
			}
			if tc.wantFloor && !errors.Is(err, ErrFlashFloor) {
				t.Fatalf("%s: err = %v, want ErrFlashFloor", tc.name, err)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
			if len(env.shell.uploads) != 0 {
				t.Fatalf("%s: files were uploaded to /Plugin despite preflight abort: %v", tc.name, env.shell.uploads)
			}
			if env.shell.has(SSH32Dir) || findPluginRow(env.shell.pluginRows, "ssh32") != nil {
				t.Fatalf("%s: ssh32 tree or PluginInfo row created despite preflight abort", tc.name)
			}
			if env.shell.switches["CloudServer.AutoUpgrade"] != "1" {
				t.Fatalf("%s: upgrade switches were mutated despite preflight abort: %+v", tc.name, env.shell.switches)
			}
		})
	}

	t.Run("install_post_df_below_floor_records_warning", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		started := false
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && started
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						started = true
						// Simulate post-install /Plugin dropping below 2.5 MiB floor.
						env.shell.freeBytes = 2 * MiB
					}
				},
			}, nil
		}
		res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, env.emit())
		if err != nil {
			t.Fatalf("InstallZTEPlus: %v", err)
		}
		if res.FreeAfter != 2*MiB {
			t.Fatalf("FreeAfter = %d, want %d", res.FreeAfter, 2*MiB)
		}
		if !containsSubstring(res.Warnings, "低于") {
			t.Fatalf("expected post-install low-space warning, got %v", res.Warnings)
		}
		if !env.hasEvent("安装后闪存低于底线") {
			t.Fatalf("expected low-space event, got %v", env.eventTitles())
		}
	})
}

// =============================================================================
// S4: Complete rollback on first install & upgrade install failure
// =============================================================================

func TestS4InstallFailureCompleteRollback(t *testing.T) {
	t.Run("first_install_readiness_timeout_rolls_back_everything", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "1",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		// Console never comes up -> readiness timeout.
		env.deps.Probe = func(context.Context, string, int, time.Duration) bool { return false }

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, env.emit())
		if err == nil || !strings.Contains(err.Error(), "控制台未在") {
			t.Fatalf("err = %v, want readiness timeout", err)
		}
		if env.shell.has(PkgDir) || env.shell.has(AppDir) {
			t.Fatalf("new files survived first-install rollback: %v", mapKeys(env.shell.files))
		}
		if findPluginRow(env.shell.pluginRows, "zteplus") != nil {
			t.Fatal("newly registered zteplus PluginInfo row was not removed on rollback")
		}
		if !env.shell.wroteCommand("rm -rf "+AppDir) || !env.shell.wroteCommand("rm -rf "+PkgDir) {
			t.Fatal("first-install rollback did not clean newly created PkgDir/AppDir")
		}
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" {
			t.Fatalf("upgrade switches were not restored on rollback: %+v", env.shell.switches)
		}
	})

	t.Run("first_install_last_script_upload_failure_cleans_prior_files", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.failUploads[AppDir+"/stop.sh"] = true

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "stop.sh") {
			t.Fatalf("err = %v, want stop.sh upload error", err)
		}
		if env.shell.has(PkgDir) || env.shell.has(AppDir) || len(env.shell.files) != 0 {
			t.Fatalf("prior uploaded files were not cleaned on rollback: %v", mapKeys(env.shell.files))
		}
		if findPluginRow(env.shell.pluginRows, "zteplus") != nil {
			t.Fatal("zteplus row should not exist after upload failure")
		}
	})

	t.Run("upgrade_install_readiness_failure_restores_old_files_and_restarts_service", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)

		oldDaemon := []byte("\xfd7zXZ\x00old-daemon-v1")
		oldDaemonSHA := []byte(AssetDigest(oldDaemon) + "  zteplus.xz\n")
		oldCore := []byte("\xfd7zXZ\x00old-core-v1")
		oldCoreSHA := []byte(AssetDigest(oldCore) + "  meow-rs.xz\n")
		oldInit := []byte("#!/bin/sh\n# old init v1\n")
		oldStart := []byte("#!/bin/sh\n# old start v1\n")
		oldStop := []byte("#!/bin/sh\n# old stop v1\n")
		oldControl := []byte("Package: zteplus\nVersion: 0.9.0\n")
		oldCfg := []byte(`{"auth":{"setup_complete":true,"ha_token":"old-token"}}` + "\n")
		oldRec, _ := json.Marshal(installRecord{SchemaVersion: 1, Product: "zteplus", Version: "0.9.0", PreExistingSSH: true})

		env.shell.files[DaemonXZ] = append([]byte(nil), oldDaemon...)
		env.shell.files[DaemonSHA] = append([]byte(nil), oldDaemonSHA...)
		env.shell.files[CoreXZ] = append([]byte(nil), oldCore...)
		env.shell.files[CoreSHA] = append([]byte(nil), oldCoreSHA...)
		env.shell.files[ConfigPath] = append([]byte(nil), oldCfg...)
		env.shell.files[AppDir+"/init.sh"] = append([]byte(nil), oldInit...)
		env.shell.files[AppDir+"/start.sh"] = append([]byte(nil), oldStart...)
		env.shell.files[AppDir+"/stop.sh"] = append([]byte(nil), oldStop...)
		env.shell.files[AppDir+"/control"] = append([]byte(nil), oldControl...)
		env.shell.files[RemoteRecordPath] = append([]byte(nil), oldRec...)
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 1, ID: "zteplus", StartCMD: ExpectedStartCMD("zteplus"), Fields: map[string]string{"ID": "zteplus", "StartCMD": ExpectedStartCMD("zteplus")}},
		}

		// Simulate old service running on :9099 before stop.sh; new version fails HTTP readiness.
		consoleUp := true
		startCalls := 0
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && consoleUp
		}
		env.deps.ProbeConsoleHTTP = func(context.Context, string, int, time.Duration) error {
			return errors.New("HTTP 500 new daemon crashed")
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, "pkill") && strings.Contains(cmd, "[z]teplus") {
						consoleUp = false
					}
					if strings.Contains(cmd, AppDir+"/start.sh") {
						startCalls++
						consoleUp = true
					}
				},
			}, nil
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, env.emit())
		if err == nil || !strings.Contains(err.Error(), "HTTP 就绪校验失败") {
			t.Fatalf("err = %v, want HTTP readiness failure", err)
		}

		// Every pre-existing file must be restored byte-for-byte.
		for path, want := range map[string][]byte{
			DaemonXZ:             oldDaemon,
			DaemonSHA:            oldDaemonSHA,
			CoreXZ:               oldCore,
			CoreSHA:              oldCoreSHA,
			ConfigPath:           oldCfg,
			AppDir + "/init.sh":  oldInit,
			AppDir + "/start.sh": oldStart,
			AppDir + "/stop.sh":  oldStop,
			AppDir + "/control":  oldControl,
			RemoteRecordPath:     oldRec,
		} {
			if !bytes.Equal(env.shell.files[path], want) {
				t.Fatalf("%s was not restored on upgrade rollback: got %q want %q", path, env.shell.files[path], want)
			}
		}
		// Pre-existing PluginInfo row must remain untouched.
		if findPluginRow(env.shell.pluginRows, "zteplus") == nil {
			t.Fatal("pre-existing zteplus PluginInfo row was wrongly deleted on upgrade rollback")
		}
		// Must not rm -rf pre-existing PkgDir or AppDir.
		if env.shell.wroteCommand("rm -rf "+PkgDir) || env.shell.wroteCommand("rm -rf "+AppDir) {
			t.Fatal("upgrade rollback deleted pre-existing PkgDir or AppDir")
		}
		// No leftover .install-bak- files.
		for p := range env.shell.files {
			if strings.Contains(p, ".install-bak-") {
				t.Fatalf("leftover .install-bak- file after upgrade rollback: %s", p)
			}
		}
		// start.sh should have been called once for new daemon and once to restart old daemon.
		if startCalls < 2 {
			t.Fatalf("expected rollback to restart previously running service (startCalls=%d, want >= 2)", startCalls)
		}
	})
}

// =============================================================================
// S5: Standalone LockUpgradeSwitches persists original values & preserves S1
// =============================================================================

func TestS5StandaloneLockUpgradePersistsAndRestoresWithoutBreakingS1(t *testing.T) {
	t.Run("standalone_lock_then_restart_then_restore_full_restores_switches_and_keeps_preexisting_ssh", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "0",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		// Pre-existing SSH with no companion-meta.json and no ZTEPlus install record.
		env.shell.files[SSH32Dir+"/dropbear"] = []byte("pre-existing-dropbear")
		env.shell.pluginRows = []PluginInfoRow{
			{Row: 0, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
		}

		res1, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, env.emit())
		if err != nil {
			t.Fatalf("first LockUpgradeSwitches: %v", err)
		}
		if res1.Changed != 3 || res1.AlreadyClosed != 1 {
			t.Fatalf("unexpected first result: %+v", res1)
		}
		// Local file must exist.
		origFile := upgradeSwitchesOrigPath(env.workDir, env.req().HostOrDefault())
		if _, err := os.Stat(origFile); err != nil {
			t.Fatalf("local original switches file missing: %v", err)
		}
		// Remote SSHMetaPath must preserve PreExistingSSH=true so S1 won't delete it!
		meta, err := readSSHCompanionMeta(context.Background(), env.shell)
		if err != nil || meta == nil {
			t.Fatalf("expected companion-meta.json written when /Plugin/ssh32 exists: %v", err)
		}
		if !meta.PreExistingSSH {
			t.Fatal("LockUpgradeSwitches wrongly marked pre-existing ssh32 as PreExistingSSH=false!")
		}

		// Second call must NOT overwrite saved original switches with all zeros!
		res2, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("second LockUpgradeSwitches: %v", err)
		}
		if res2.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" ||
			res2.OriginalSwitches["CloudServer.ScheduledUpgrade"] != "0" {
			t.Fatalf("second call clobbered original switches: %+v", res2.OriginalSwitches)
		}

		// Simulate companion restart (fresh Request) and even remove remote meta so
		// local fallback file is strictly exercised too.
		delete(env.shell.files, SSHMetaPath)
		freshReq := Request{Host: env.req().Host, WorkDir: env.workDir}
		restRes, err := RestoreStock(context.Background(), freshReq, env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock(full): %v", err)
		}
		if !restRes.SSHKept {
			t.Fatal("RestoreFull deleted pre-existing SSH after standalone LockUpgradeSwitches")
		}
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" ||
			env.shell.switches["CloudServer.ScheduledUpgrade"] != "0" ||
			env.shell.switches["TimeUpgrade.TimerSwitch"] != "1" ||
			env.shell.switches["Upgrade.UpgradeUserCfgEn"] != "1" {
			t.Fatalf("RestoreFull did not restore original switches from standalone local store: %+v", env.shell.switches)
		}
	})

	t.Run("standalone_lock_preserves_existing_owned_ssh_meta", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.files[SSH32Dir+"/dropbear"] = []byte("owned-dropbear")
		seedOwnedSSHMeta(env.shell)

		if _, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil); err != nil {
			t.Fatalf("LockUpgradeSwitches: %v", err)
		}
		meta, err := readSSHCompanionMeta(context.Background(), env.shell)
		if err != nil || meta == nil {
			t.Fatalf("readSSHCompanionMeta: %v", err)
		}
		if meta.PreExistingSSH {
			t.Fatal("LockUpgradeSwitches flipped owned PreExistingSSH=false to true")
		}
		if meta.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" {
			t.Fatalf("expected original switches merged into owned meta, got %+v", meta.OriginalSwitches)
		}
	})
}

// =============================================================================
// F3: config.bin restore preflight + real post-reboot Telnet port probe
// =============================================================================

func TestF3ConfigBinPreflightAndPostRebootTelnetProbe(t *testing.T) {
	t.Run("rejects_telnet_enabled_config_bin_zero_commands", func(t *testing.T) {
		env := newTestEnv(t)
		telnetOnXML := `<DB>
<Tbl name="PortControl" RowCount="1">
<Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="1"/></Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0"><DM name="TS_Enable" val="1"/><DM name="Lan_Enable" val="1"/><DM name="Wan_Enable" val="0"/></Row>
</Tbl>
</DB>`
		binPath := filepath.Join(t.TempDir(), "telnet-on.bin")
		if err := os.WriteFile(binPath, encodeSyntheticConfig(t, telnetOnXML), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "Telnet") {
			t.Fatalf("err = %v, want Telnet-enabled rejection", err)
		}
		if len(env.shell.seen) != 0 {
			t.Fatalf("shell commands ran despite Telnet-enabled config.bin: %v", env.shell.seen)
		}
	})

	t.Run("rejects_config_bin_with_zteplus_plugin_row_zero_commands", func(t *testing.T) {
		env := newTestEnv(t)
		dirtyXML := `<DB>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row>
</Tbl>
<Tbl name="PluginInfo" RowCount="1">
<Row No="0"><DM name="ID" val="zteplus"/><DM name="Name" val="zteplus"/><DM name="StartCMD" val="/bin/sh /apps/apps/zteplus/start.sh"/></Row>
</Tbl>
</DB>`
		binPath := filepath.Join(t.TempDir(), "with-zteplus.bin")
		if err := os.WriteFile(binPath, encodeSyntheticConfig(t, dirtyXML), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "zteplus") {
			t.Fatalf("err = %v, want zteplus PluginInfo rejection", err)
		}
		if len(env.shell.seen) != 0 {
			t.Fatalf("shell commands ran despite dirty config.bin: %v", env.shell.seen)
		}
	})

	t.Run("rejects_config_bin_with_ssh32_row_unless_keeping_ssh", func(t *testing.T) {
		sshXML := `<DB>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row>
</Tbl>
<Tbl name="PluginInfo" RowCount="1">
<Row No="0"><DM name="ID" val="ssh32"/><DM name="Name" val="ssh32"/><DM name="StartCMD" val="/bin/sh /apps/apps/ssh32/start.sh"/></Row>
</Tbl>
</DB>`
		binPath := filepath.Join(t.TempDir(), "with-ssh32.bin")
		if err := os.WriteFile(binPath, encodeSyntheticConfig(t, sshXML), 0o600); err != nil {
			t.Fatal(err)
		}

		// Owned SSH (not kept) -> rejected before any destructive command.
		env := newTestEnv(t)
		seedOwnedSSHMeta(env.shell)
		_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "ssh32") {
			t.Fatalf("err = %v, want ssh32 PluginInfo rejection", err)
		}
		if env.shell.wroteCommand("stop.sh") || env.shell.wroteCommand("rm -rf") || len(env.web.uploaded) != 0 {
			t.Fatalf("destructive commands ran despite ssh32 in config.bin: %v", env.shell.seen)
		}

		// With KeepSSH=true -> permitted.
		env2 := newTestEnv(t)
		res, err := RestoreStock(context.Background(), env2.req(), env2.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			KeepSSH:          true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, nil)
		if err != nil {
			t.Fatalf("RestoreStock(KeepSSH=true): %v", err)
		}
		if !res.SSHKept || !res.Rebooted {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("rejects_corrupted_manifest_sha256_and_mismatched_host", func(t *testing.T) {
		env := newTestEnv(t)
		bdir := t.TempDir()
		binPath := filepath.Join(bdir, "config.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}
		sum, sz, err := FileDigest(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteManifest(bdir, Manifest{
			Host:      "192.168.5.1",
			ProfileID: "be5100",
			Files:     []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
		}); err != nil {
			t.Fatal(err)
		}
		// Corrupt manifest.sha256.
		if err := os.WriteFile(filepath.Join(bdir, "manifest.sha256"), []byte("deadbeef  manifest.json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "校验清单") {
			t.Fatalf("err = %v, want corrupted manifest.sha256 rejection", err)
		}
		if len(env.shell.seen) != 0 {
			t.Fatalf("shell commands ran despite corrupted manifest.sha256: %v", env.shell.seen)
		}

		// Valid manifest but mismatched host.
		if err := WriteManifest(bdir, Manifest{
			Host:      "192.168.88.1",
			ProfileID: "be5100",
			Files:     []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
		}); err != nil {
			t.Fatal(err)
		}
		_, err = RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "不一致") {
			t.Fatalf("err = %v, want mismatched host rejection", err)
		}
	})

	t.Run("ssh32_rm_failure_after_upload_records_warning", func(t *testing.T) {
		env := newTestEnv(t)
		seedOwnedSSHMeta(env.shell)
		env.shell.commands["rm -rf "+SSH32Dir+" "+SSH32AppDir+" && sync"] = fakeResult{stderr: "connection reset", code: 1}
		binPath := filepath.Join(t.TempDir(), "config.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !containsSubstring(res.Warnings, "清理 ssh32 目录失败") {
			t.Fatalf("expected ssh32 cleanup warning, got %v", res.Warnings)
		}
		if !res.Partial {
			t.Fatalf("expected Partial=true when post-upload ssh32 removal fails, got %+v", res)
		}
		if last := env.events[len(env.events)-1]; last.Level != LevelWarn {
			t.Fatalf("final event level = %q, want warn", last.Level)
		}
	})

	t.Run("post_reboot_telnet_port_still_open_marks_partial_and_not_closed", func(t *testing.T) {
		env := newTestEnv(t)
		seedOwnedSSHMeta(env.shell)
		env.setOpenPorts(map[int]bool{TelnetPort: true})
		binPath := filepath.Join(t.TempDir(), "config.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if res.TelnetClosed {
			t.Fatal("TelnetClosed must be false when TCP/23 stays open after reboot")
		}
		if !res.Partial || !res.Rebooted {
			t.Fatalf("expected Partial=true Rebooted=true, got %+v", res)
		}
		if !containsSubstring(res.Warnings, "Telnet 端口") {
			t.Fatalf("expected warning about open Telnet port, got %v", res.Warnings)
		}
		if last := env.events[len(env.events)-1]; last.Level != LevelWarn {
			t.Fatalf("final event level = %q, want warn", last.Level)
		}
	})

	t.Run("post_reboot_telnet_port_closed_marks_closed", func(t *testing.T) {
		env := newTestEnv(t)
		seedOwnedSSHMeta(env.shell)
		env.setOpenPorts(map[int]bool{TelnetPort: false})
		binPath := filepath.Join(t.TempDir(), "config.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.TelnetClosed || res.Partial || !res.Rebooted {
			t.Fatalf("expected TelnetClosed=true Partial=false Rebooted=true, got %+v", res)
		}
		if !containsSubstring(res.Warnings, "不含校验清单") {
			t.Fatalf("expected loose config.bin warning, got %v", res.Warnings)
		}
	})
}

// =============================================================================
// F4: Residue true exit codes + strict 5-field validation + partial completion
// =============================================================================

func TestF4ResidueStrictValidationAndPartialCompletion(t *testing.T) {
	badResidueCases := map[string]fakeResult{
		"missing_field":     {stdout: "iptables=0\nip6tables=0\npkg=0\napp=0\n", code: 0},
		"command_err_rc1":   {stdout: "iptables=ERR\nip6tables=0\npkg=0\napp=0\nmount=0\n", code: 1},
		"empty_value":       {stdout: "iptables=\nip6tables=0\npkg=0\napp=0\nmount=0\n", code: 0},
		"non_integer_value": {stdout: "iptables=ERR\nip6tables=0\npkg=0\napp=0\nmount=0\n", code: 0},
		"negative_value":    {stdout: "iptables=-1\nip6tables=0\npkg=0\napp=0\nmount=0\n", code: 0},
	}

	for name, resMock := range badResidueCases {
		t.Run("checkResidue_fails_closed_"+name, func(t *testing.T) {
			env := newTestEnv(t)
			env.shell.prefixes = append([]fakePrefix{{
				prefix: "rc=0; if n=$(iptables -t nat -S",
				result: resMock,
			}}, env.shell.prefixes...)
			if _, err := checkResidue(context.Background(), env.shell); err == nil {
				t.Fatalf("%s: checkResidue accepted invalid/failed output %+v", name, resMock)
			}

			// RestoreFull must fail and keep SSH & Telnet intact.
			env.shell.pluginRows = []PluginInfoRow{
				{Row: 0, ID: "ssh32", StartCMD: ExpectedStartCMD("ssh32"), Fields: map[string]string{"ID": "ssh32", "StartCMD": ExpectedStartCMD("ssh32")}},
			}
			seedOwnedSSHMeta(env.shell)
			restRes, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
				Tier:        RestoreFull,
				ConfirmFull: true,
			}, env.emit())
			if err == nil {
				t.Fatalf("%s: RestoreFull succeeded despite invalid residue check", name)
			}
			if restRes == nil || !restRes.SSHKept || !restRes.Partial || restRes.TelnetClosed {
				t.Fatalf("%s: unexpected RestoreFull result: %+v", name, restRes)
			}
			if env.shell.wroteCommand("killall dropbear") || env.shell.wroteCommand("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0") {
				t.Fatalf("%s: rescue channel torn down despite residue check failure", name)
			}
		})
	}

	t.Run("standard_uninstall_with_residue_marks_partial_and_emits_warn", func(t *testing.T) {
		env := newTestEnv(t)
		env.shell.prefixes = append([]fakePrefix{{
			prefix: "rc=0; if n=$(iptables -t nat -S",
			result: fakeResult{stdout: "iptables=2\nip6tables=0\npkg=1\napp=0\nmount=0\n", code: 0},
		}}, env.shell.prefixes...)

		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier: RestoreStandard,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStandard: %v", err)
		}
		if !res.Partial || len(res.Residue) != 2 || res.Residue[0] != "iptables" || res.Residue[1] != "pkg" {
			t.Fatalf("unexpected partial result: %+v", res)
		}
		if !containsSubstring(res.Warnings, "iptables, pkg") {
			t.Fatalf("expected residue warning, got %v", res.Warnings)
		}
		if len(env.events) == 0 {
			t.Fatal("no events emitted")
		}
		last := env.events[len(env.events)-1]
		if last.Level != LevelWarn || !strings.Contains(last.Title, "部分完成") {
			t.Fatalf("final event = %+v, want LevelWarn with 部分完成 title", last)
		}
	})
}

func containsSubstring(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func mapKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// =============================================================================
// Phase 2 Red-Team Follow-Up Regressions (Items 1, 2, 4, 5, 6, 7)
// =============================================================================

type errOnCmdShell struct {
	*fakeShell
	matchCmd string
	retErr   error
}

func (s *errOnCmdShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if cmd == s.matchCmd {
		return "", "", 0, s.retErr
	}
	return s.fakeShell.Run(ctx, cmd)
}

func TestPhase2RemoteDirExistsFailClosedAndRollbackExistedBefore(t *testing.T) {
	t.Run("remoteDirExists_fails_closed_on_nonzero_and_garbage_output", func(t *testing.T) {
		for name, mock := range map[string]fakeResult{
			"nonzero_rc":  {stdout: "no\n", stderr: "ssh broken", code: 1},
			"garbage_out": {stdout: "unexpected\n", code: 0},
			"empty_out":   {stdout: "", code: 0},
		} {
			t.Run(name, func(t *testing.T) {
				env := newTestEnv(t)
				daemon, core := installFixtures(t)
				env.shell.commands["test -d "+PkgDir+" && echo yes || echo no"] = mock

				_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
					ZteplusXZPath: daemon,
					CoreXZPath:    core,
					CoreName:      "meow-rs",
				}, nil)
				if err == nil || !strings.Contains(err.Error(), "无法确认") {
					t.Fatalf("%s: err = %v, want fail-closed dir state error", name, err)
				}
				if len(env.shell.uploads) != 0 || env.shell.wroteCommand("mkdir -p") || env.shell.wroteCommand("rm -rf") {
					t.Fatalf("%s: install mutated router despite remoteDirExists error: uploads=%v seen=%v",
						name, env.shell.uploads, env.shell.seen)
				}
			})
		}

		t.Run("transport_err", func(t *testing.T) {
			env := newTestEnv(t)
			daemon, core := installFixtures(t)
			env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
				return &errOnCmdShell{
					fakeShell: env.shell,
					matchCmd:  "test -d " + PkgDir + " && echo yes || echo no",
					retErr:    errors.New("connection lost"),
				}, nil
			}
			_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
				ZteplusXZPath: daemon,
				CoreXZPath:    core,
				CoreName:      "meow-rs",
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "无法确认") {
				t.Fatalf("transport_err: err = %v, want fail-closed dir state error", err)
			}
			if len(env.shell.uploads) != 0 || env.shell.wroteCommand("mkdir -p") || env.shell.wroteCommand("rm -rf") {
				t.Fatalf("transport_err: install mutated router despite remoteDirExists transport error: uploads=%v seen=%v",
					env.shell.uploads, env.shell.seen)
			}
		})
	})

	t.Run("existedPkgDir_defensive_fallback_from_existing_config_prevents_rm_rf", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.files[ConfigPath] = []byte(`{"auth":{"setup_complete":true}}` + "\n")
		// Simulate test -d returning "no" despite existing config.json detected by probeRemoteFileState.
		env.shell.commands["test -d "+PkgDir+" && echo yes || echo no"] = fakeResult{stdout: "no\n", code: 0}
		env.shell.failUploads[AppDir+"/stop.sh"] = true

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, nil)
		if err == nil {
			t.Fatal("expected install failure")
		}
		if env.shell.wroteCommand("rm -rf " + PkgDir) {
			t.Fatalf("rollback ran rm -rf %s despite existing config.json", PkgDir)
		}
		if _, ok := env.shell.files[ConfigPath]; !ok {
			t.Fatal("existing config.json was deleted on rollback")
		}
	})

	t.Run("upgrade_rollback_never_deletes_preexisting_files_when_backup_missing", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)

		oldDaemon := []byte("\xfd7zXZ\x00old-daemon-keep")
		oldDaemonSHA := []byte(AssetDigest(oldDaemon) + "  zteplus.xz\n")
		oldCore := []byte("\xfd7zXZ\x00old-core-keep")
		oldCoreSHA := []byte(AssetDigest(oldCore) + "  meow-rs.xz\n")
		oldInit := []byte("#!/bin/sh\n# old init\n")
		oldStart := []byte("#!/bin/sh\n# old start\n")
		oldStop := []byte("#!/bin/sh\n# old stop\n")

		env.shell.files[DaemonXZ] = append([]byte(nil), oldDaemon...)
		env.shell.files[DaemonSHA] = append([]byte(nil), oldDaemonSHA...)
		env.shell.files[CoreXZ] = append([]byte(nil), oldCore...)
		env.shell.files[CoreSHA] = append([]byte(nil), oldCoreSHA...)
		env.shell.files[ConfigPath] = []byte(`{"auth":{"setup_complete":true}}` + "\n")
		env.shell.files[AppDir+"/init.sh"] = append([]byte(nil), oldInit...)
		env.shell.files[AppDir+"/start.sh"] = append([]byte(nil), oldStart...)
		env.shell.files[AppDir+"/stop.sh"] = append([]byte(nil), oldStop...)

		// Readiness times out; right before rollback runs, wipe every .install-bak-*
		// file to simulate unexpectedly missing backups.
		env.deps.Probe = func(context.Context, string, int, time.Duration) bool { return false }
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						for p := range env.shell.files {
							if strings.Contains(p, ".install-bak-") {
								delete(env.shell.files, p)
							}
						}
					}
				},
			}, nil
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, nil)
		if err == nil {
			t.Fatal("expected readiness timeout")
		}
		for _, path := range []string{DaemonXZ, DaemonSHA, CoreXZ, CoreSHA, AppDir + "/init.sh", AppDir + "/start.sh", AppDir + "/stop.sh"} {
			if _, ok := env.shell.files[path]; !ok {
				t.Fatalf("rollback deleted pre-existing %s despite missing backup", path)
			}
		}
		for _, seenCmd := range env.shell.seen {
			if strings.Contains(seenCmd, DaemonXZ) && strings.Contains(seenCmd, `else rm -f "$p"`) {
				t.Fatalf("rollbackSwappedBinaries emitted rm -f for pre-existing binary: %s", seenCmd)
			}
			if strings.Contains(seenCmd, AppDir+"/init.sh") && strings.Contains(seenCmd, `else rm -f "$p"`) {
				t.Fatalf("rollbackUploadedFiles emitted rm -f for pre-existing init.sh: %s", seenCmd)
			}
		}
	})
}

func TestPhase2ParseDMFieldsSingleLineMultipleTags(t *testing.T) {
	t.Run("parseDMFields_extracts_all_tags_on_same_line", func(t *testing.T) {
		raw := `<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="2"/><DM name="Wan_Enable" val="true"/></Row>`
		fields := parseDMFields(raw)
		if fields["TS_Enable"] != "0" || fields["Lan_Enable"] != "2" || fields["Wan_Enable"] != "true" {
			t.Fatalf("parseDMFields single-line = %+v", fields)
		}
	})

	for name, rowXML := range map[string]string{
		"single_line_lan_enable_2":    `<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="2"/><DM name="Wan_Enable" val="0"/></Row>`,
		"single_line_wan_enable_true": `<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="true"/></Row>`,
	} {
		t.Run("f3_rejects_"+name, func(t *testing.T) {
			env := newTestEnv(t)
			xmlBody := `<DB><Tbl name="TelnetCfg" RowCount="1">` + rowXML + `</Tbl></DB>`
			binPath := filepath.Join(t.TempDir(), name+".bin")
			if err := os.WriteFile(binPath, encodeSyntheticConfig(t, xmlBody), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
				Tier:             RestoreFull,
				ConfirmFull:      true,
				RestoreConfigBin: true,
				ConfigBinPath:    binPath,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "Telnet") {
				t.Fatalf("%s: err = %v, want Telnet rejection", name, err)
			}
			if len(env.shell.seen) != 0 {
				t.Fatalf("%s: shell commands executed despite bad config.bin: %v", name, env.shell.seen)
			}
		})
	}
}

func TestPhase2SwitchChainAndPreRecCleanup(t *testing.T) {
	t.Run("s5_lock_then_install_then_restore_full_preserves_original_switches", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "0",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		seedOwnedSSHMeta(env.shell)

		// 1) Standalone S5 LockUpgradeSwitches locks all switches to 0 and persists orig locally.
		if _, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil); err != nil {
			t.Fatalf("LockUpgradeSwitches: %v", err)
		}
		// Remove remote SSHMetaPath so InstallZTEPlus MUST read local S5 fallback
		// (proving it does not clobber orig with the now-zero live router switches).
		delete(env.shell.files, SSHMetaPath)

		started := false
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort && started
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, AppDir+"/start.sh") {
						started = true
					}
				},
			}, nil
		}

		instRes, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, nil)
		if err != nil {
			t.Fatalf("InstallZTEPlus: %v", err)
		}
		if instRes.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" ||
			instRes.OriginalSwitches["CloudServer.ScheduledUpgrade"] != "0" ||
			instRes.OriginalSwitches["TimeUpgrade.TimerSwitch"] != "1" ||
			instRes.OriginalSwitches["Upgrade.UpgradeUserCfgEn"] != "1" {
			t.Fatalf("InstallZTEPlus lost S5 original switches: %+v", instRes.OriginalSwitches)
		}

		// Delete standalone S5 file so RestoreFull relies purely on InstallZTEPlus's record.
		_ = os.Remove(upgradeSwitchesOrigPath(env.workDir, env.req().HostOrDefault()))
		if _, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:        RestoreFull,
			ConfirmFull: true,
		}, nil); err != nil {
			t.Fatalf("RestoreStock(full): %v", err)
		}
		if env.shell.switches["CloudServer.AutoUpgrade"] != "1" ||
			env.shell.switches["CloudServer.ScheduledUpgrade"] != "0" ||
			env.shell.switches["TimeUpgrade.TimerSwitch"] != "1" ||
			env.shell.switches["Upgrade.UpgradeUserCfgEn"] != "1" {
			t.Fatalf("RestoreFull did not restore S5->Install switches: %+v", env.shell.switches)
		}
	})

	t.Run("failed_install_clean_rollback_removes_preRec_without_shadowing_history", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		// Seed a prior committed install record in backups/ with distinct original switches.
		priorDir := filepath.Join(env.workDir, "backups", "20261216-000001-stock")
		if err := os.MkdirAll(priorDir, 0o700); err != nil {
			t.Fatal(err)
		}
		priorRec := installRecord{
			SchemaVersion:    1,
			Product:          "zteplus",
			Version:          "0.9.0",
			Host:             env.req().HostOrDefault(),
			OriginalSwitches: map[string]string{"CloudServer.AutoUpgrade": "1", "CloudServer.ScheduledUpgrade": "0"},
		}
		if err := writeInstallRecordFile(priorDir, priorRec); err != nil {
			t.Fatal(err)
		}

		// Trigger a failed install whose switch rollback succeeds cleanly.
		env.shell.failUploads[AppDir+"/stop.sh"] = true
		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, nil)
		if err == nil {
			t.Fatal("expected install failure")
		}

		// The uncommitted preRec in the new backup dir must be removed so the prior
		// committed record remains the latest fallback.
		got := readLocalInstallRecordFallback(env.workDir, env.req().HostOrDefault())
		if got == nil || got.Version != "0.9.0" {
			t.Fatalf("expected prior committed record v0.9.0 unshadowed, got %+v", got)
		}
	})

	t.Run("failed_install_with_failed_switch_rollback_retains_preRec", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.switches = map[string]string{
			"CloudServer.AutoUpgrade":      "1",
			"CloudServer.ScheduledUpgrade": "0",
			"TimeUpgrade.TimerSwitch":      "1",
			"Upgrade.UpgradeUserCfgEn":     "1",
		}
		env.shell.failUploads[AppDir+"/stop.sh"] = true
		saveCount := 0
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if cmd == "sendcmd 1 DB save && sync" {
						saveCount++
						// First save succeeds (lockUpgradeSwitches); arm failure for
						// rollback's restoreUpgradeSwitches DB save.
						if saveCount == 1 {
							env.shell.commands["sendcmd 1 DB save && sync"] = fakeResult{stderr: "db busy", code: 1}
						}
					}
				},
			}, nil
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
			SSHOptions:    SetupSSHOptions{LockUpgrade: true},
		}, nil)
		if err == nil {
			t.Fatal("expected install failure")
		}
		// Because switch rollback failed, preRec must be retained so RestoreFull can
		// still recover the pre-mutation switch snapshot!
		got := readLocalInstallRecordFallback(env.workDir, env.req().HostOrDefault())
		if got == nil || got.OriginalSwitches["CloudServer.AutoUpgrade"] != "1" || got.OriginalSwitches["CloudServer.ScheduledUpgrade"] != "0" {
			t.Fatalf("expected preRec retained after failed switch rollback, got %+v", got)
		}
	})
}

func TestPhase2UpgradeRollbackEdgeCases(t *testing.T) {
	t.Run("does_not_restart_old_service_when_old_daemon_never_stopped", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.files[AppDir+"/start.sh"] = []byte("#!/bin/sh\n# old start\n")
		env.shell.files[AppDir+"/stop.sh"] = []byte("#!/bin/sh\n# old stop\n")
		env.shell.failUploads[AppDir+"/control"] = true

		// :9099 stays open throughout stop attempts -> stoppedOldDaemon remains false.
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == ConsolePort
		}
		startCalls := 0
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, "nohup /bin/sh "+AppDir+"/start.sh") {
						startCalls++
					}
				},
			}, nil
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, nil)
		if err == nil {
			t.Fatal("expected upload failure")
		}
		if startCalls != 0 {
			t.Fatalf("rollback launched duplicate start.sh (%d calls) even though old daemon never stopped", startCalls)
		}
	})

	t.Run("waits_for_console_port_release_before_restarting_old_service", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, core := installFixtures(t)
		env.shell.files[AppDir+"/start.sh"] = []byte("#!/bin/sh\n# old start\n")
		env.shell.files[AppDir+"/stop.sh"] = []byte("#!/bin/sh\n# old stop\n")
		env.shell.files[DaemonXZ] = []byte("\xfd7zXZ\x00old-daemon")
		env.shell.files[DaemonSHA] = []byte(AssetDigest(env.shell.files[DaemonXZ]) + "  zteplus.xz\n")

		consoleUp := true
		inRollback := false
		rollbackPortBusyProbes := 0
		rollbackSleeps := 0
		startCalls := 0
		env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
			if port != ConsolePort {
				return false
			}
			if inRollback {
				rollbackPortBusyProbes++
				// Stay bound for 2 probes, then release on the 3rd.
				return rollbackPortBusyProbes <= 2
			}
			return consoleUp
		}
		env.deps.Sleep = func(_ context.Context, d time.Duration) error {
			if inRollback && d == 500*time.Millisecond {
				rollbackSleeps++
			}
			return nil
		}
		env.deps.ProbeConsoleHTTP = func(context.Context, string, int, time.Duration) error {
			return errors.New("HTTP 500")
		}
		env.deps.OpenSSH = func(context.Context, Request) (Transport, error) {
			return &hookShell{
				fakeShell: env.shell,
				onRun: func(cmd string) {
					if strings.Contains(cmd, "pkill") && strings.Contains(cmd, "[z]teplus") {
						if startCalls == 0 {
							consoleUp = false
						} else {
							inRollback = true
						}
					}
					if strings.Contains(cmd, "nohup /bin/sh "+AppDir+"/start.sh") {
						startCalls++
						if startCalls == 1 {
							consoleUp = true
						}
					}
				},
			}, nil
		}

		_, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
			ZteplusXZPath: daemon,
			CoreXZPath:    core,
			CoreName:      "meow-rs",
		}, nil)
		if err == nil {
			t.Fatal("expected HTTP readiness failure")
		}
		if startCalls != 2 {
			t.Fatalf("startCalls = %d, want 2 (new start + rollback restart)", startCalls)
		}
		if rollbackPortBusyProbes != 3 || rollbackSleeps != 2 {
			t.Fatalf("expected rollback to poll port release (probes=%d sleeps=%d, want 3/2)",
				rollbackPortBusyProbes, rollbackSleeps)
		}
	})

	t.Run("uploadStagedBinary_cleans_newly_created_files_on_partial_swap_failure", func(t *testing.T) {
		sh := newFakeShell()
		data := []byte("\xfd7zXZ\x00new-bin")
		_, err := uploadStagedBinary(context.Background(), sh, DaemonXZ, DaemonSHA, "zteplus.xz", data, AssetDigest(data), "deadbeef")
		if err != nil {
			t.Fatalf("uploadStagedBinary: %v", err)
		}
		found := false
		for _, cmd := range sh.seen {
			if strings.Contains(cmd, `elif [ "$existed" = "0" ]; then rm -f "$p"; fi`) &&
				strings.Contains(cmd, `elif [ "$sexisted" = "0" ]; then rm -f "$s"; fi`) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("uploadStagedBinary swap command missing partial-failure cleanup for newly created targets: %v", sh.seen)
		}
	})
}

func TestPhase2F3KeepSSHWarningAndUnlistedManifestFile(t *testing.T) {
	t.Run("restore_config_bin_keep_ssh_without_ssh32_row_warns_no_autostart", func(t *testing.T) {
		env := newTestEnv(t)
		binPath := filepath.Join(t.TempDir(), "stock.bin")
		if err := os.WriteFile(binPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			KeepSSH:          true,
			RestoreConfigBin: true,
			ConfigBinPath:    binPath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock: %v", err)
		}
		if !res.SSHKept {
			t.Fatal("expected SSHKept=true")
		}
		if !containsSubstring(res.Warnings, "不含 ssh32 自启行") {
			t.Fatalf("expected no-autostart warning when config.bin lacks ssh32 row, got %v", res.Warnings)
		}
	})

	t.Run("unlisted_bin_next_to_valid_manifest_warns_while_tampered_manifest_rejects", func(t *testing.T) {
		env := newTestEnv(t)
		seedOwnedSSHMeta(env.shell)
		bdir := t.TempDir()

		// Listed stock.bin with a DIFFERENT host recorded in manifest.json.
		listedPath := filepath.Join(bdir, "stock.bin")
		if err := os.WriteFile(listedPath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}
		sum, sz, err := FileDigest(listedPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteManifest(bdir, Manifest{
			Host:      "192.168.88.1",
			ProfileID: "be5100",
			Files:     []ManifestEntry{{Path: "stock.bin", Size: sz, SHA256: sum}},
		}); err != nil {
			t.Fatal(err)
		}

		// Separate unlisted loose.bin placed in the same directory.
		loosePath := filepath.Join(bdir, "loose.bin")
		if err := os.WriteFile(loosePath, env.configBin, 0o600); err != nil {
			t.Fatal(err)
		}

		// 1) Restoring loose.bin succeeds with an explicit unlisted-file warning
		// (must NOT falsely treat it as manifest-verified or fail on stock.bin's host).
		res, err := RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    loosePath,
		}, env.emit())
		if err != nil {
			t.Fatalf("RestoreStock(unlisted loose.bin): %v", err)
		}
		if !containsSubstring(res.Warnings, "未登记在同目录校验清单") {
			t.Fatalf("expected unlisted-file warning, got %v", res.Warnings)
		}

		// 2) Tampering manifest.sha256 in that directory MUST still reject immediately.
		if err := os.WriteFile(filepath.Join(bdir, "manifest.sha256"), []byte("deadbeef  manifest.json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = RestoreStock(context.Background(), env.req(), env.deps, RestoreOptions{
			Tier:             RestoreFull,
			ConfirmFull:      true,
			RestoreConfigBin: true,
			ConfigBinPath:    loosePath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "校验清单") {
			t.Fatalf("err = %v, want tampered manifest rejection", err)
		}
	})
}

func TestPhase2S3TelnetB64PeakAndPreStageBeforeTelnet(t *testing.T) {
	t.Run("ssh32_flash_peak_includes_telnet_b64_staging_overhead", func(t *testing.T) {
		env := newTestEnv(t)
		tree := t.TempDir()
		// Create a 300 KiB fake dropbear ELF so its Telnet .b64 staging peak is ~400 KiB.
		bigDropbear := append([]byte("\x7fELF\x01\x01\x01\x00"), bytes.Repeat([]byte("D"), 300*1024-8)...)
		if err := os.WriteFile(filepath.Join(tree, "dropbear"), bigDropbear, 0o755); err != nil {
			t.Fatal(err)
		}
		// Compute what peak would be WITHOUT .b64 overhead: ~300 KiB + 64 KiB + wrappers (~366 KiB).
		// Give 450 KiB above FlashFloorBytes: enough without .b64, NOT enough with +400 KiB .b64 peak!
		env.shell.freeBytes = FlashFloorBytes + 450*1024

		_, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
			DropbearPath: tree,
		}, nil)
		if !errors.Is(err, ErrFlashFloor) {
			t.Fatalf("err = %v, want ErrFlashFloor accounting for Telnet .b64 staging peak", err)
		}
		if len(env.shell.uploads) != 0 || env.shell.wroteCommand("mkdir -p") {
			t.Fatalf("SetupSSH wrote despite Telnet .b64 flash floor breach: uploads=%v", env.shell.uploads)
		}
	})

	t.Run("install_auto_ssh_stages_remote_artifacts_before_opening_telnet", func(t *testing.T) {
		env := newTestEnv(t)
		tree := writeSSH32Fixture(t, t.TempDir())
		env.sshOpen = false
		env.telnetOK = true

		daemonPayload := []byte("\xfd7zXZ\x00remote-daemon-payload")
		corePayload := []byte("\xfd7zXZ\x00remote-core-payload")
		manifestBody, _ := json.Marshal(map[string]any{
			"version": "1.2.3",
			"files": []map[string]string{
				{"name": "zteplus.xz", "kind": "zteplus", "url": "https://example.invalid/zteplus.xz", "sha256": AssetDigest(daemonPayload)},
				{"name": "meow-rs.xz", "kind": "core", "url": "https://example.invalid/meow-rs.xz", "sha256": AssetDigest(corePayload)},
			},
		})

		var eventsOrder []string
		env.deps.DownloadArtifact = func(_ context.Context, u, _ string) ([]byte, error) {
			eventsOrder = append(eventsOrder, "download:"+filepath.Base(u))
			switch u {
			case "https://example.invalid/manifest.json":
				return manifestBody, nil
			case "https://example.invalid/zteplus.xz":
				return daemonPayload, nil
			case "https://example.invalid/meow-rs.xz":
				return corePayload, nil
			default:
				return nil, errors.New("unexpected url " + u)
			}
		}
		origOpenTelnet := env.deps.OpenTelnet
		env.deps.OpenTelnet = func(ctx context.Context, req Request) (Transport, error) {
			eventsOrder = append(eventsOrder, "open_telnet")
			return origOpenTelnet(ctx, req)
		}
		// Abort cleanly at preflight (bad_blocks=1) after Telnet opens so we test
		// pure ordering without needing full dropbear key verification.
		env.shell.badBlocks = 1
		req := env.req()
		req.TelnetPassword = "telpw"

		_, err := InstallZTEPlus(context.Background(), req, env.deps, InstallOptions{
			ManifestURL:           "https://example.invalid/manifest.json",
			AllowUnsignedManifest: true,
			SetupSSHIfNeeded:      true,
			SSHOptions:            SetupSSHOptions{DropbearPath: tree},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "坏块") {
			t.Fatalf("err = %v, want bad-blocks preflight error", err)
		}
		// Verify all 3 downloads happened strictly BEFORE open_telnet.
		telnetIdx := -1
		downloadCountBeforeTelnet := 0
		for i, ev := range eventsOrder {
			if ev == "open_telnet" {
				telnetIdx = i
				break
			}
			if strings.HasPrefix(ev, "download:") {
				downloadCountBeforeTelnet++
			}
		}
		if telnetIdx < 3 || downloadCountBeforeTelnet != 3 {
			t.Fatalf("expected all 3 remote downloads before open_telnet, got order: %v", eventsOrder)
		}

		// Also verify: when artifact download fails, OpenTelnet & Telnet-unlock UploadConfig are NEVER called!
		env2 := newTestEnv(t)
		env2.sshOpen = false
		env2.telnetOK = false
		telnetOpened := false
		env2.deps.OpenTelnet = func(context.Context, Request) (Transport, error) {
			telnetOpened = true
			return nil, errors.New("should not open telnet")
		}
		env2.deps.DownloadArtifact = func(context.Context, string, string) ([]byte, error) {
			return nil, errors.New("github unreachable")
		}
		_, err = InstallZTEPlus(context.Background(), env2.req(), env2.deps, InstallOptions{
			ManifestURL:           "https://example.invalid/manifest.json",
			AllowUnsignedManifest: true,
			SetupSSHIfNeeded:      true,
			SSHOptions:            SetupSSHOptions{DropbearPath: tree},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "github unreachable") {
			t.Fatalf("err = %v, want download failure", err)
		}
		if telnetOpened || len(env2.web.uploaded) != 0 {
			t.Fatalf("download failure should abort before Telnet unlock/open (telnetOpened=%v uploads=%d)",
				telnetOpened, len(env2.web.uploaded))
		}
	})
}
