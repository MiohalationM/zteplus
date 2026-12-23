package workflow

import (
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

func TestUpgradeReadsAndWriteVerification(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, reply string
		code        int
	}{
		{"failed table", "", 1},
		{"wrong row", `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="1"/></Row><Row No="1"><DM name="ScheduledUpgrade" val="1"/></Row></Tbl>`, 0},
		{"wrong table", `<Tbl name="Other"><Row No="0"><DM name="AutoUpgrade" val="1"/><DM name="ScheduledUpgrade" val="1"/></Row></Tbl>`, 0},
		{"missing required despite optional", `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="1"/><DM name="RandomUpgrade" val="1"/></Row></Tbl>`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := newFakeShell()
			sh.commands["sendcmd 1 DB p CloudServer 2>/dev/null"] = fakeResult{stdout: tc.reply, code: tc.code}
			if _, _, err := lockUpgradeSwitches(ctx, sh); err == nil || !strings.Contains(err.Error(), "CloudServer") {
				t.Fatalf("missing diagnostic: %v", err)
			}
			if sh.wroteCommand("DB set") || sh.wroteCommand("DB save") {
				t.Fatal("modified incomplete snapshot")
			}
		})
	}
	sh := newFakeShell()
	sh.commands["sendcmd 1 DB set CloudServer 0 AutoUpgrade 0"] = fakeResult{}
	if _, _, err := lockUpgradeSwitches(ctx, sh); err == nil || !strings.Contains(err.Error(), "回读") {
		t.Fatalf("ignored lock readback: %v", err)
	}
	sh.commands["sendcmd 1 DB set TimeUpgrade 0 TimerSwitch 1"] = fakeResult{}
	if _, err := restoreUpgradeSwitches(ctx, sh, map[string]string{"TimeUpgrade.TimerSwitch": "1"}); err == nil || !strings.Contains(err.Error(), "回读") {
		t.Fatalf("ignored restore readback: %v", err)
	}
}

func TestQDUUInstallationRollback(t *testing.T) {
	disableLiteEphemeralServer(t)
	ctx := context.Background()
	for _, tc := range []struct{ name, hook, conf, flag string }{
		{"fresh", "", "", "0"},
		{"SSH hook", QDUUHookVersion + "\n# existing", QDUUConfContent, "1"},
		{"missing conf", QDUUHookVersion, "", "0"},
		{"stock conf", "", "version=factory\n", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := newSR7011FakeShell()
			sh.qduuEnable = tc.flag
			if tc.hook != "" {
				sh.files[QDUUPluginPath] = []byte(tc.hook)
			}
			if tc.conf != "" {
				sh.files[QDUUConfPath] = []byte(tc.conf)
			}
			tx := installTx{}
			err := tx.qduu.enable(ctx, sh, "")
			if tc.name == "stock conf" {
				if err == nil {
					t.Fatal("accepted foreign uu.conf")
				}
			} else if err != nil || sh.qduuEnable != "1" || len(sh.files[QDUUPluginPath]) == 0 {
				t.Fatalf("enable: %v", err)
			}
			rollbackInstallTx(ctx, sh, Deps{}, "", &tx)
			if sh.qduuEnable != tc.flag || string(sh.files[QDUUPluginPath]) != tc.hook || string(sh.files[QDUUConfPath]) != tc.conf {
				t.Fatal("rollback did not restore the pre-install state")
			}
		})
	}
}

type staticPluginShell struct {
	*sr7011FakeShell
	db *fakeShell
}

func (s staticPluginShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "PluginInfo") {
		return s.db.Run(ctx, cmd)
	}
	return s.sr7011FakeShell.Run(ctx, cmd)
}

func TestStaticARM64WithPluginInfo(t *testing.T) {
	disableLiteEphemeralServer(t)
	p, _ := ztecfg.ProfileByID("be5100")
	p.StaticDropbearARM64 = true
	sh := staticPluginShell{newSR7011FakeShell(), newFakeShell()}
	deps := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil }}
	res, err := setupStaticARM64SSH(context.Background(), Request{WorkDir: t.TempDir()}, deps, SetupSSHOptions{KeepTelnet: true}, p, nil, sh, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.PluginInfoRow < 0 || !res.Verified || len(sh.files[SSH32AppDir+"/start.sh"]) == 0 || !strings.Contains(res.DropbearSource, "arm64") {
		t.Fatalf("unexpected setup: %+v", res)
	}
	for _, s := range []string{"QDCfg", QDUUPluginPath, QDUUConfPath} {
		if containsSubstring(sh.cmds, s) {
			t.Fatalf("used QDUU: %s", s)
		}
	}
}

func TestLiteLocalRestoreRequiresFingerprint(t *testing.T) {
	p, _ := ztecfg.ProfileByID("e2631")
	for _, fp := range []string{"", "SHA256:other-router", "SHA256:fakeLiteHostKey"} {
		t.Run("record-"+fp, func(t *testing.T) {
			sh := newLiteFakeShell(6144)
			sh.files[liteDropbearXZPath] = []byte("existing")
			sh.switches["CloudServer.AutoUpgrade"] = "0"
			req := Request{Host: "router.test", WorkDir: t.TempDir()}
			dir := filepath.Join(req.WorkDir, "backups", "fixture")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			orig := map[string]string{"CloudServer.AutoUpgrade": "1"}
			rec := installRecord{SchemaVersion: 1, Host: req.Host, ProfileID: p.ID, Firmware: sh.firmware, SSHHostKeyFingerprint: fp, OriginalSwitches: orig}
			if err := writeInstallRecordFile(dir, rec); err != nil {
				t.Fatal(err)
			}
			if _, err := saveLocalUpgradeSwitchesOriginalForIdentity(req.WorkDir, req.Host, fp, p.ID, sh.firmware, orig); err != nil {
				t.Fatal(err)
			}
			if got := readLocalUpgradeSwitchesFallbackForIdentity(req.WorkDir, req.Host, "", p.ID, sh.firmware); len(got) != 0 {
				t.Fatal("accepted missing live identity")
			}
			deps := Deps{Probe: func(context.Context, string, int, time.Duration) bool { return false }, Sleep: func(context.Context, time.Duration) error { return nil }}
			res, err := runLiteRestoreOverTransport(context.Background(), sh, req, deps, RestoreOptions{Tier: RestoreFull}, p, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			match := fp == sh.HostKeyFingerprint()
			if res.SSHKept == match || (sh.switches["CloudServer.AutoUpgrade"] == "1") != match {
				t.Fatalf("invalid restore: %+v", res)
			}
		})
	}
}

func TestLiteConfigUploadBeforeSSHRemoval(t *testing.T) {
	p, _ := ztecfg.ProfileByID("e2631")
	for _, reject := range []bool{false, true} {
		sh := newLiteFakeShell(6144)
		sh.files[liteDropbearXZPath] = []byte("ssh")
		sh.files[LiteHookDir+"/start.sh"] = []byte(liteHookStartScript)
		sh.files[LiteMetaPath] = []byte(`{"schema_version":1,"pre_existing_ssh":false,"original_owdpts_enable":"0"}`)
		sh.qdCfg["OwdptsplugindEnable"] = "1"
		called := false
		web := &fakeWeb{loggedIn: true}
		if reject {
			web.uploadErr = errors.New("rejected")
		}
		ordered := &countingWebAPI{inner: web, onUpload: func() {
			called = true
			if len(sh.files[liteDropbearXZPath]) == 0 || len(sh.files[LiteHookDir+"/start.sh"]) == 0 || sh.qdCfg["OwdptsplugindEnable"] != "1" {
				t.Fatal("lost rescue channel before upload")
			}
		}}
		deps := Deps{Probe: func(context.Context, string, int, time.Duration) bool { return false }, Sleep: func(context.Context, time.Duration) error { return nil }}
		res, err := restoreStockLiteWithConfig(context.Background(), sh, Request{WorkDir: t.TempDir()}, deps, RestoreOptions{Tier: RestoreFull, RestoreConfigBin: true}, p, ordered, []byte("fixture"), nil, false, nil)
		if called == reject || (err != nil) != reject || (reject && !errors.Is(err, web.uploadErr)) || sh.qdCfg["OwdptsplugindEnable"] != "1" || res.SSHKept != reject || (len(sh.files[liteDropbearXZPath]) > 0) != reject || (len(sh.files[LiteHookDir+"/start.sh"]) > 0) != reject {
			t.Fatalf("reject=%t res=%+v err=%v", reject, res, err)
		}
	}
}

type liteAutostartFailure struct {
	*liteFakeShell
	failSave bool
}

func (s liteAutostartFailure) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "DB set QDCfg 0 OwdptsplugindEnable 1") {
		if s.failSave {
			return "", "save failed", 1, nil
		}
		return "", "", 0, nil // accepted but not applied
	}
	return s.liteFakeShell.Run(ctx, cmd)
}

func TestLiteAutostartFailureKeepsTelnet(t *testing.T) {
	disableLiteEphemeralServer(t)
	for _, failSave := range []bool{false, true} {
		sh := liteAutostartFailure{newLiteFakeShell(6144), failSave}
		env := newTestEnv(t)
		web := env.web
		web.configBlob = syntheticE2631ConfigBlob(t, false)
		web.deviceInfo = WebDeviceInfo{Model: "ZXHN E2631", Firmware: sh.firmware}
		deps := Deps{NewWeb: func(Request) WebAPI { return web }, OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil }, Probe: func(context.Context, string, int, time.Duration) bool { return false }, Sleep: func(context.Context, time.Duration) error { return nil }}
		res, err := SetupSSH(context.Background(), Request{Host: "router.test", WorkDir: t.TempDir(), ProfileID: "e2631", WebPassword: env.req().WebPassword}, deps, SetupSSHOptions{}, nil)
		if err == nil || !strings.Contains(err.Error(), "OwdptsplugindEnable") || res != nil || containsSubstring(sh.seen, "DB set TelnetCfg") {
			t.Fatalf("save failure=%v: res=%+v err=%v", failSave, res, err)
		}
	}
}

func TestLiteRestoreOnlyOwnHook(t *testing.T) {
	p, _ := ztecfg.ProfileByID("e2631")
	for _, hook := range []string{liteHookStartScript, "stock script"} {
		sh := newLiteFakeShell(6144)
		sh.files[LiteHookDir+"/start.sh"] = []byte(hook)
		sh.files[LiteMetaPath], _ = json.Marshal(liteCompanionMeta{SchemaVersion: 1, OriginalOwdptsEnable: "1"})
		deps := Deps{Probe: func(context.Context, string, int, time.Duration) bool { return false }, Sleep: func(context.Context, time.Duration) error { return nil }}
		_, err := runLiteRestoreOverTransport(context.Background(), sh, Request{WorkDir: t.TempDir()}, deps, RestoreOptions{Tier: RestoreFull}, p, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		own := hook == liteHookStartScript
		if (sh.qdCfg["OwdptsplugindEnable"] == "1") != own || (len(sh.files[LiteHookDir+"/start.sh"]) == 0) != own {
			t.Fatal("did not respect hook ownership or saved flag")
		}
	}
}

func TestRescueBoardSelection(t *testing.T) {
	for _, id := range []string{"auto", "be5100"} {
		reads := 0
		tr := scriptedRescue{run: func(cmd string) (string, int) {
			if strings.Contains(cmd, "boardtype") {
				reads++
				return "type : E1630", 0
			}
			if id != "auto" {
				t.Fatal("continued after explicit mismatch")
			}
			if cmd == markerCommand(markerProbe, true) {
				return "absent", 0
			}
			if strings.Contains(cmd, "/tmp/zteplus-lite/.ctl/plugins") && strings.Contains(cmd, "ctl plugins inventory") {
				return `{"disabled":false,"ready":true}`, 0
			}
			t.Fatalf("unexpected command: %s", cmd)
			return "", 1
		}}
		_, err := RescuePlugins(context.Background(), Request{Host: "router.test", ProfileID: id}, Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil }}, PluginStatus, nil)
		if reads != 1 || (err == nil) != (id == "auto") {
			t.Fatalf("%s reads=%d err=%v", id, reads, err)
		}
	}
}

func TestInspectUsesProfileTelnetTable(t *testing.T) {
	p, _ := ztecfg.ProfileByID("be5100")
	p.TelnetTable = "TestTelnet"
	sh := newFakeShell()
	sh.commands["sendcmd 1 DB p TestTelnet 2>/dev/null"] = fakeResult{stdout: `<DM name="TS_Enable" val="1"/>`}
	var res InspectResult
	collectSSHFactsForProfile(context.Background(), sh, &res, p)
	if !res.Telnet.Enabled || sh.wroteCommand("DB p TelnetCfg") {
		t.Fatal("ignored profile Telnet table")
	}
}
