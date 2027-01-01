package workflow

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticE2633XML(telnetOpen bool) []byte {
	en := "0"
	if telnetOpen {
		en = "1"
	}
	return []byte(fmt.Sprintf(`<DB>
<Tbl name="DevInfo" RowCount="1">
  <Row No="0">
    <DM name="CfgLable" val="V1.0.0-3440H"/>
  </Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
  <Row No="0">
    <DM name="TS_Enable" val="%s"/>
    <DM name="Wan_Enable" val="0"/>
    <DM name="Lan_Enable" val="%s"/>
    <DM name="TS_Port" val="23"/>
    <DM name="TS_UName" val="admin"/>
    <DM name="TS_UPwd" val="synth-telnet-pw"/>
  </Row>
</Tbl>
<Tbl name="PortControl" RowCount="1">
  <Row No="3">
    <DM name="PortValue" val="23"/>
    <DM name="PortEnable" val="%s"/>
    <DM name="ServName" val="TELNET"/>
    <DM name="ServIPMode" val="0"/>
    <DM name="PortLANEnable" val="1"/>
  </Row>
</Tbl>
<Tbl name="CloudServer" RowCount="1">
  <Row No="0">
    <DM name="AutoUpgrade" val="1"/>
    <DM name="ScheduledUpgrade" val="1"/>
    <DM name="RandomUpgrade" val="0"/>
  </Row>
</Tbl>
<Tbl name="Upgrade" RowCount="1">
  <Row No="0">
    <DM name="UpgradeUserCfgEn" val="1"/>
  </Row>
</Tbl>
</DB>`, en, en, en))
}

type fakeE2633Shell struct {
	files            map[string][]byte
	hookState        string // "stock", "owned", "foreign", "absent"
	tmpappFreeKB     int64
	portEnable       string
	portLANEnable    string
	autoUpgrade      string
	schedUpgrade     string
	randUpgrade      string
	upgradeUserCfgEn string
	seen             []string
	hasCurl          bool
}

func newFakeE2633Shell(hookState string) *fakeE2633Shell {
	return &fakeE2633Shell{
		files:            map[string][]byte{},
		hookState:        hookState,
		tmpappFreeKB:     20616,
		portEnable:       "1",
		portLANEnable:    "1",
		autoUpgrade:      "1",
		schedUpgrade:     "1",
		randUpgrade:      "0",
		upgradeUserCfgEn: "1",
	}
}

func (f *fakeE2633Shell) User() string               { return "Z500_w9bZ" }
func (f *fakeE2633Shell) HostKeyFingerprint() string { return "SHA256:fakeE2633HostKey" }
func (f *fakeE2633Shell) Close() error               { return nil }

func (f *fakeE2633Shell) UploadBytes(_ context.Context, path string, data []byte, _ uint32) error {
	f.files[path] = append([]byte(nil), data...)
	if path == LitePluginDaemonHookPath && bytes.Contains(data, []byte(LitePluginDaemonHookTag)) {
		f.hookState = "owned"
	}
	return nil
}

func (f *fakeE2633Shell) DownloadBytes(_ context.Context, path string) ([]byte, error) {
	data, ok := f.files[path]
	if !ok {
		return nil, fmt.Errorf("missing %s", path)
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeE2633Shell) Run(_ context.Context, cmd string) (string, string, int, error) {
	f.seen = append(f.seen, cmd)
	switch {
	case strings.Contains(cmd, "cat /proc/capability/boardtype"):
		return "type       : E1630\ncpuname    : ZX279128R\n", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB p DevInfo"):
		return `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXHN E2633"/><DM name="SoftwareVer" val="V1.0.9"/></Row></Tbl>`, "", 0, nil
	case strings.Contains(cmd, "cat /proc/zte/verinfo/softVersion"):
		return "V1.0.9\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "1 10\n", "", 0, nil
	case (strings.Contains(cmd, "df -Pk") || strings.Contains(cmd, "df -k")) && strings.Contains(cmd, "/tmpapp"):
		return fmt.Sprintf("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/mtdblock10 24576 3960 %d 16%% /tmpapp\n", f.tmpappFreeKB), "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB p CloudServer"):
		return fmt.Sprintf(`<Tbl name="CloudServer" RowCount="1"><Row No="0"><DM name="AutoUpgrade" val="%s"/><DM name="ScheduledUpgrade" val="%s"/><DM name="RandomUpgrade" val="%s"/></Row></Tbl>`,
			f.autoUpgrade, f.schedUpgrade, f.randUpgrade), "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB p Upgrade"):
		return fmt.Sprintf(`<Tbl name="Upgrade" RowCount="1"><Row No="0"><DM name="UpgradeUserCfgEn" val="%s"/></Row></Tbl>`, f.upgradeUserCfgEn), "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB p TimeUpgrade"), strings.Contains(cmd, "sendcmd 1 DB p ZlinkUpgradeCfg"):
		return "table not find\n", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB all"):
		return "22 CloudServer\n169 PluginCtrl\n216 Upgrade\n", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set CloudServer 0 AutoUpgrade "):
		f.autoUpgrade = cmd[len(cmd)-1:]
		return "", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set CloudServer 0 ScheduledUpgrade "):
		f.schedUpgrade = cmd[len(cmd)-1:]
		return "", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set CloudServer 0 RandomUpgrade "):
		f.randUpgrade = cmd[len(cmd)-1:]
		return "", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set Upgrade 0 UpgradeUserCfgEn "):
		f.upgradeUserCfgEn = cmd[len(cmd)-1:]
		return "", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB p PortControl"):
		return `<Tbl name="PortControl" RowCount="1"><Row No="3"><DM name="PortEnable" val="` + f.portEnable + `"/><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/><DM name="PortLANEnable" val="` + f.portLANEnable + `"/></Row></Tbl>`, "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set PortControl 3 PortEnable "):
		f.portEnable = cmd[len(cmd)-1:]
		return "", "", 0, nil
	case strings.Contains(cmd, "sendcmd 1 DB set PortControl 3 PortLANEnable "):
		f.portLANEnable = cmd[len(cmd)-1:]
		return "", "", 0, nil
	case strings.Contains(cmd, "test -x '/bin/pluginDaemon'"):
		return "ok\n", "", 0, nil
	case strings.Contains(cmd, "ln -sfn '/bin/pluginDaemon' '/tmpapp/net/pluginDaemon'"):
		f.hookState = "stock"
		delete(f.files, LitePluginDaemonHookPath)
		return "", "", 0, nil
	case strings.Contains(cmd, LitePluginDaemonHookTag) && strings.Contains(cmd, "echo owned"):
		return f.hookState + "\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -d "):
		path := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(cmd, "test -d "), "&& echo yes || echo no"))
		path = strings.Trim(path, "'")
		for k := range f.files {
			if strings.HasPrefix(k, path+"/") {
				return "yes\n", "", 0, nil
			}
		}
		return "no\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -f ") || strings.HasPrefix(cmd, "test -r "):
		parts := strings.Split(cmd, "'")
		path := ""
		if len(parts) >= 2 {
			path = parts[1]
		}
		if _, ok := f.files[path]; ok {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "__ZTEPLUS_ENOENT__"):
		parts := strings.Split(cmd, "'")
		if len(parts) >= 2 {
			if _, ok := f.files[parts[1]]; ok {
				return "__ZTEPLUS_OK__\n", "", 0, nil
			}
		}
		return "__ZTEPLUS_ENOENT__\n", "", 0, nil
	case strings.Contains(cmd, "hexdump -v "):
		parts := strings.Split(cmd, "'")
		if len(parts) >= 2 {
			path := parts[len(parts)-2]
			if data, ok := f.files[path]; ok {
				return hex.EncodeToString(data), "", 0, nil
			}
		}
		return "", "no file", 1, nil
	case strings.HasPrefix(cmd, "mv -f "):
		parts := strings.Split(cmd, "'")
		if len(parts) >= 4 {
			src, dst := parts[1], parts[3]
			if data, ok := f.files[src]; ok {
				f.files[dst] = data
				delete(f.files, src)
				if dst == LitePluginDaemonHookPath && bytes.Contains(data, []byte(LitePluginDaemonHookTag)) {
					f.hookState = "owned"
				}
			}
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "curl -sS "):
		if !f.hasCurl {
			return "", "curl: not found", 127, nil
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "wget -q -O "):
		// Extract URL and destination path from single-quoted args.
		parts := strings.Split(cmd, "'")
		if len(parts) >= 4 {
			dst, rawURL := parts[1], parts[3]
			resp, err := http.Get(rawURL)
			if err != nil {
				return "", err.Error(), 1, nil
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			f.files[dst] = body
			return "", "", 0, nil
		}
		return "", "bad wget", 1, nil
	case strings.Contains(cmd, "md5sum "):
		parts := strings.Split(cmd, "'")
		if len(parts) >= 2 {
			if data, ok := f.files[parts[1]]; ok {
				return liteMD5Hex(data) + "  " + parts[1] + "\n", "", 0, nil
			}
		}
		return "", "no file", 1, nil
	case strings.HasPrefix(cmd, "chmod ") && strings.Contains(cmd, " && mv -f "):
		parts := strings.Split(cmd, "'")
		if len(parts) >= 6 {
			src, dst := parts[3], parts[5]
			if data, ok := f.files[src]; ok {
				f.files[dst] = data
				delete(f.files, src)
				if dst == LitePluginDaemonHookPath && bytes.Contains(data, []byte(LitePluginDaemonHookTag)) {
					f.hookState = "owned"
				}
			}
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "nat_dns"):
		return "nat_dns=0\nnat_proxy=0\nfilter_guard=0\nfilter_proxy=0\nfilter_paused=0\nip6_dns6=0\nip6_paused=0\nbin_dir=0\nrun_bin=0\n", "", 0, nil
	case strings.HasPrefix(cmd, "rm -rf "):
		if strings.Contains(cmd, LitePluginDaemonDir) {
			for k := range f.files {
				if strings.HasPrefix(k, LitePluginDaemonDir) {
					delete(f.files, k)
				}
			}
		}
		return "", "", 0, nil
	case strings.Contains(cmd, "cd "+LitePluginDaemonDir):
		if _, ok := f.files[LitePluginDaemonDir+"/bin/zteplus-lite.xz"]; ok {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "command -v base64"):
		return "no\n", "", 0, nil
	case strings.Contains(cmd, "base64") && strings.Contains(cmd, "sha256sum"):
		return "no\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}

func TestE2633ReadUpgradeSwitchesSkipsConfirmedAbsentTimeUpgrade(t *testing.T) {
	sh := newFakeE2633Shell("stock")
	sw, err := readUpgradeSwitches(context.Background(), sh)
	if err != nil {
		t.Fatalf("readUpgradeSwitches: %v", err)
	}
	if sw["CloudServer.AutoUpgrade"] != "1" || sw["CloudServer.ScheduledUpgrade"] != "1" || sw["Upgrade.UpgradeUserCfgEn"] != "1" {
		t.Fatalf("unexpected switches: %+v", sw)
	}
	if _, hasTU := sw["TimeUpgrade.TimerSwitch"]; hasTU {
		t.Fatalf("TimeUpgrade should be absent, got %+v", sw)
	}
}

func TestE2633PluginDaemonHookPreflightAndForeignGuard(t *testing.T) {
	p, ok := ztecfg.ProfileByID("e2633")
	if !ok {
		t.Fatal("missing e2633 profile")
	}
	layout := liteLayoutFor(p)
	if !layout.PluginDaemonMode || layout.RootDir != "/tmpapp" || layout.BaseDir != "/tmpapp/permanent/zteplus-lite" {
		t.Fatalf("unexpected layout: %+v", layout)
	}

	shForeign := newFakeE2633Shell("foreign")
	if _, err := preflightPluginDaemonHook(context.Background(), shForeign, layout); err == nil || !strings.Contains(err.Error(), "其他自定义脚本占用") {
		t.Fatalf("expected foreign hook rejection, got %v", err)
	}

	shStock := newFakeE2633Shell("stock")
	state, err := preflightPluginDaemonHook(context.Background(), shStock, layout)
	if err != nil || state != "stock" {
		t.Fatalf("preflightPluginDaemonHook(stock) = (%q, %v), want (stock, nil)", state, err)
	}
}

func TestE2633UploadFileLiteFallsBackToWgetWhenCurlMissing(t *testing.T) {
	sh := newFakeE2633Shell("stock")
	payload := []byte("hello-e2633-wget-fallback")

	prevHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = prevHook }()
	liteEphemeralServerHook = func(_ string, data []byte) (string, func(), error) {
		mux := http.NewServeMux()
		mux.HandleFunc("/f", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data)
		})
		srv := httptest.NewServer(mux)
		return srv.URL + "/f", srv.Close, nil
	}

	dst := LitePluginDaemonDir + "/ssh/test.bin"
	if err := uploadFileLite(withLiteHTTPPullState(context.Background()), sh, "192.168.10.1", dst, payload, 0o644); err != nil {
		t.Fatalf("uploadFileLite with wget fallback failed: %v", err)
	}
	if !bytes.Equal(sh.files[dst], payload) {
		t.Fatalf("uploaded payload = %q, want %q", sh.files[dst], payload)
	}
	if !containsSubstring(sh.seen, "wget -q -O ") {
		t.Fatalf("expected wget fallback after curl rc=127, seen: %v", sh.seen)
	}
}

func TestE2633InspectRestorePlanAndFullCleanup(t *testing.T) {
	p, ok := ztecfg.ProfileByID("e2633")
	if !ok {
		t.Fatal("missing e2633 profile")
	}
	sh := newFakeE2633Shell("owned")
	layout := liteLayoutFor(p)
	sh.files[LitePluginDaemonHookPath] = []byte(layout.pluginDaemonHookScript())
	sh.files[LitePluginDaemonDir+"/ssh/dropbear.xz"] = []byte("fake-xz")
	sh.files[layout.MetaPath] = []byte(`{"schema_version":1,"pre_existing_ssh":false}`)

	res := &InspectResult{ProfileID: "e2633", SupportTier: "lite_beta", Model: "ZXHN E2633"}
	collectLiteSSHFactsForProfile(context.Background(), sh, p, res)

	if v, ok := factValueByName(res, "/tmpapp 剩余"); !ok || !strings.Contains(v, "MiB") {
		t.Fatalf("expected /tmpapp 剩余 fact, got %+v", res.Facts)
	}
	if v, ok := factValueByName(res, "pluginDaemon 自启挂钩"); !ok || !strings.Contains(v, "ZTEPlus-Lite") {
		t.Fatalf("expected pluginDaemon hook fact, got %+v", res.Facts)
	}

	res.SSH.Authenticated = true
	plan := PlanRestore(res, RestoreOptions{Tier: RestoreFull, ConfirmFull: true}, true)
	if !strings.Contains(plan.Summary, "pluginDaemon") {
		t.Fatalf("PlanRestore summary = %q, want pluginDaemon mention", plan.Summary)
	}
	foundHookStep := false
	for _, st := range plan.Steps {
		if strings.Contains(st.Detail, "/tmpapp/net/pluginDaemon") && strings.Contains(st.Detail, "/tmpapp/permanent/zteplus-lite") {
			foundHookStep = true
		}
	}
	if !foundHookStep {
		t.Fatalf("PlanRestore steps missing /tmpapp paths: %+v", plan.Steps)
	}

	// Execute full restore and verify stock pluginDaemon symlink is restored and PortEnable is closed.
	deps := Deps{
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	req := Request{Host: "192.168.10.1", ProfileID: "e2633", WorkDir: t.TempDir()}
	restoreRes, err := runLiteRestoreOverTransport(
		context.Background(), sh, req, deps,
		RestoreOptions{Tier: RestoreFull, ConfirmFull: true},
		p, false, nil,
	)
	if err != nil {
		t.Fatalf("runLiteRestoreOverTransport: %v", err)
	}
	if restoreRes.Partial || restoreRes.SSHKept {
		t.Fatalf("unexpected restore result: %+v", restoreRes)
	}
	if sh.hookState != "stock" {
		t.Fatalf("hookState after full restore = %q, want stock", sh.hookState)
	}
	if sh.portEnable != "0" {
		t.Fatalf("PortControl.PortEnable after full restore = %q, want 0", sh.portEnable)
	}
	if _, exists := sh.files[LitePluginDaemonDir+"/ssh/dropbear.xz"]; exists {
		t.Fatal("expected /tmpapp/permanent/zteplus-lite removed on full restore")
	}
}

func TestBE5100EmptyDBAllNeverSkipsTimeUpgrade(t *testing.T) {
	tr := scriptedRescue{run: func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, "sendcmd 1 DB p CloudServer"):
			return `<Tbl name="CloudServer" RowCount="1"><Row No="0"><DM name="AutoUpgrade" val="1"/><DM name="ScheduledUpgrade" val="1"/></Row></Tbl>`, 0
		case strings.Contains(cmd, "sendcmd 1 DB p Upgrade"):
			return `<Tbl name="Upgrade" RowCount="1"><Row No="0"><DM name="UpgradeUserCfgEn" val="1"/></Row></Tbl>`, 0
		case strings.Contains(cmd, "sendcmd 1 DB p TimeUpgrade"):
			return "", 0
		case strings.Contains(cmd, "sendcmd 1 DB all"):
			return "", 0
		case strings.Contains(cmd, "/proc/zte/verinfo/softVersion"):
			return "V1.0.0.4B8.8000\n", 0
		default:
			return "", 0
		}
	}}
	if _, err := readUpgradeSwitches(context.Background(), tr); err == nil || !strings.Contains(err.Error(), "TimeUpgrade") {
		t.Fatalf("readUpgradeSwitches(BE5100 empty DB all) = %v, want TimeUpgrade failure", err)
	}
}

func TestE2633RescueDirectChecksLayoutStartPath(t *testing.T) {
	p, ok := ztecfg.ProfileByID("e2633")
	if !ok {
		t.Fatal("missing e2633 profile")
	}
	layout := liteLayoutFor(p)
	directLatched := false
	pluginLatched := false
	tr := scriptedRescue{run: func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, "grep -q -F '.direct' "+layout.BinStartPath):
			return "", 0
		case strings.Contains(cmd, "grep -q -F '.direct' "+liteBinStartPath):
			t.Fatalf("E2633 rescueDirect checked legacy /status start path: %s", cmd)
			return "", 1
		case strings.HasPrefix(cmd, "df -k "):
			return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtdblock12 10240 2048 8192 20% /tmpapp\n", 0
		case strings.Contains(cmd, ".direct") && strings.Contains(cmd, "echo present"):
			if directLatched {
				return "present\n", 0
			}
			return "absent\n", 0
		case strings.Contains(cmd, ".plugins-disabled") && strings.Contains(cmd, "echo present"):
			if pluginLatched {
				return "present\n", 0
			}
			return "absent\n", 0
		case strings.Contains(cmd, ".direct") && strings.Contains(cmd, "sync"):
			directLatched = true
			return "", 0
		case strings.Contains(cmd, ".plugins-disabled") && strings.Contains(cmd, "sync"):
			pluginLatched = true
			return "", 0
		default:
			return "", 0
		}
	}}
	res, err := rescueDirect(context.Background(), tr, p, PluginDirect, false)
	if err != nil {
		t.Fatalf("rescueDirect(e2633): %v", err)
	}
	if res.Partial {
		t.Fatalf("rescueDirect(e2633) returned Partial=true: %+v", res)
	}
}
