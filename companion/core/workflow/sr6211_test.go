package workflow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR6211ConfigBlob(t *testing.T, telnetEnabled bool) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr6211")
	if !ok {
		t.Fatal("missing sr6211 profile")
	}
	en := "0"
	if telnetEnabled {
		en = "1"
	}
	xmlDoc := fmt.Sprintf(`<DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR6211"/><DM name="HostName" val="ZXSLC SR6211-test"/></Row></Tbl>
<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="OwdptsplugindEnable" val="0"/><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>
<Tbl name="PortControl" RowCount="4">
<Row No="0"><DM name="ServName" val="HTTP"/><DM name="ServIPMode" val="1"/></Row>
<Row No="1"><DM name="ServName" val="FTP"/><DM name="ServIPMode" val="0"/></Row>
<Row No="2"><DM name="ServName" val="SSH"/><DM name="ServIPMode" val="0"/></Row>
<Row No="3"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="%s"/></Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="%s"/><DM name="Lan_Enable" val="%s"/><DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row></Tbl>
</DB>`, en, en, en)
	blob, err := ztecfg.Encode([]byte(xmlDoc), p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("encode synthetic SR6211 config: %v", err)
	}
	return blob
}

func newSR6211FakeShell(statusFreeKB int64) *liteFakeShell {
	base := newLiteFakeShell(statusFreeKB)
	// Real SR6211 hardware reports the shared AX5400 Pro baseboard code E3630V10a
	// in /proc/capability/boardtype while Web Model / Type-4 key are ZXSLC SR6211.
	base.boardType = "E3630V10a"
	base.firmware = "V1.0.0.7B6.8000"
	base.elfHeaderOverride = "7f454c460201010000000000000000000200b700"
	return base
}

func TestSR6211LiteProfileUsesARM64Owdpts(t *testing.T) {
	p, ok := ztecfg.ProfileByID("sr6211")
	if !ok || !p.LitePlatform || !p.StaticDropbearARM64 || p.AutostartMode != "owdpts" {
		t.Fatalf("sr6211 lite profile mismatch: %+v, found=%v", p, ok)
	}
	startSh := liteBinStartScriptFor(p)
	if !strings.Contains(startSh, "7f454c460201????????????????????????b700") ||
		!strings.Contains(startSh, "expected ELF64 LE AArch64") ||
		!strings.Contains(startSh, "GOMEMLIMIT=28MiB GOGC=50") {
		t.Fatalf("liteBinStartScriptFor(sr6211) missing ARM64 ELF64 guard or 28MiB limit:\n%s", startSh)
	}
}

func TestSR6211InspectAndBackupStock(t *testing.T) {
	p, ok := ztecfg.ProfileByID("sr6211")
	if !ok {
		t.Fatal("missing sr6211 profile")
	}
	blob := syntheticSR6211ConfigBlob(t, false)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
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
		t.Fatalf("Inspect(sr6211): %v", err)
	}
	if report.ProfileID != "sr6211" || report.SupportTier != "lite_beta" {
		t.Fatalf("Inspect = (%q, tier=%q), want (sr6211, lite_beta)", report.ProfileID, report.SupportTier)
	}
	joinedWarn := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joinedWarn, "Beta 轻量增强模式（ARM64）") || !strings.Contains(joinedWarn, "受 /status 与可用内存限制") {
		t.Fatalf("expected generalized ARM64 Lite notice in warnings, got %v", report.Warnings)
	}
	if strings.Contains(joinedWarn, "256 MiB") || strings.Contains(joinedWarn, "32 位软浮点") {
		t.Fatalf("SR6211 warning must not claim 256 MiB or 32-bit soft-float: %v", report.Warnings)
	}

	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock(sr6211): %v", err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "sr6211" {
		t.Fatalf("backup = (%q, verified=%t, clean=%t), want verified clean sr6211",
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
		t.Fatalf("SR6211 RoundTripVerify failed: %v", err)
	}

	for _, wrongID := range []string{"be5100", "e2631", "sr6110"} {
		wrongReq := req
		wrongReq.ProfileID = wrongID
		if _, err := BackupStock(ctx, wrongReq, deps, nil); err == nil {
			t.Errorf("pinned %s unexpectedly accepted an SR6211 backup", wrongID)
		}
	}
}

func TestSR6211SetupSSHAndInstallWithSharedBaseboard(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	origHealth := liteHealthVersionFunc
	liteHealthVersionFunc = func(context.Context, string, int, time.Duration) (string, error) {
		return "0.2.0-beta", nil
	}
	defer func() { liteHealthVersionFunc = origHealth }()

	arm64Dropbear, err := EmbeddedDropbearARM64XZ()
	if err != nil {
		t.Fatalf("EmbeddedDropbearARM64XZ: %v", err)
	}

	blob := syntheticSR6211ConfigBlob(t, false)
	sh := newSR6211FakeShell(4700) // ~4.59 MiB free on /status (mtd11)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}
	sshReady := false
	workDir := t.TempDir()

	setupDeps := Deps{
		NewWeb:     func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) { return sh, nil },
		OpenSSH: func(context.Context, Request) (Transport, error) {
			if !sshReady && len(sh.files[liteDropbearXZPath]) == 0 {
				return nil, errors.New("ssh not running yet")
			}
			sshReady = true
			return sh, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return sshReady },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr6211",
	}
	resSSH, err := SetupSSH(context.Background(), req, setupDeps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(sr6211 with E3630V10a baseboard): %v", err)
	}
	if !resSSH.Verified || !resSSH.TelnetClosed || resSSH.DropbearSource != "embedded:dropbear-arm64-2026.94" {
		t.Fatalf("SetupSSH(sr6211) = %+v", resSSH)
	}
	if !bytes.Equal(sh.files[liteDropbearXZPath], arm64Dropbear) {
		t.Fatalf("uploaded dropbear.xz (%d B) does not match EmbeddedDropbearARM64XZ (%d B)",
			len(sh.files[liteDropbearXZPath]), len(arm64Dropbear))
	}
	if sh.qdCfg["OwdptsplugindEnable"] != "1" {
		t.Fatalf("OwdptsplugindEnable = %q, want 1", sh.qdCfg["OwdptsplugindEnable"])
	}

	// Signed manifest install should pick zteplus-lite-arm64.xz and reject ELF32 ARMv5.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	arm5XZ := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd}
	arm64XZ := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55}
	fullXZ := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x99, 0x88, 0x77, 0x66}

	const (
		manifestURL = "https://github.com/MiohalationM/zteplus/releases/download/v2.3.2/manifest.json"
		arm5URL     = "https://github.com/MiohalationM/zteplus/releases/download/v2.3.2/zteplus-lite-arm5.xz"
		arm64URL    = "https://github.com/MiohalationM/zteplus/releases/download/v2.3.2/zteplus-lite-arm64.xz"
		fullURL     = "https://github.com/MiohalationM/zteplus/releases/download/v2.3.2/zteplus.xz"
	)
	signed := signTestManifest(t, releaseManifest{
		Version:     "2.3.2",
		LiteVersion: "0.2.0-beta",
		Build:       "2.3.2+test",
		PublishedAt: "2026-12-26T00:00:00Z",
		URL:         fullURL,
		SHA256:      shaHex(fullXZ),
		Size:        int64(len(fullXZ)),
		Files: []releaseEntry{
			{Name: "zteplus-lite-arm5.xz", Kind: "zteplus-lite", Version: "0.2.0-beta", URL: arm5URL, SHA256: shaHex(arm5XZ)},
			{Name: "zteplus-lite-arm64.xz", Kind: "zteplus-lite-arm64", Version: "0.2.0-beta", URL: arm64URL, SHA256: shaHex(arm64XZ)},
		},
	}, priv)
	manifestRaw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}

	var pickedURL string
	installDeps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == ConsolePort },
		Sleep:   func(context.Context, time.Duration) error { return nil },
		DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
			switch url {
			case manifestURL:
				return manifestRaw, nil
			case arm64URL:
				pickedURL = url
				return arm64XZ, nil
			default:
				return nil, fmt.Errorf("unexpected artifact url %s", url)
			}
		},
	}

	instRes, err := InstallZTEPlus(context.Background(), req, installDeps, InstallOptions{
		ManifestURL:       manifestURL,
		MirrorMode:        "direct",
		ReleasePublicKeys: []string{pubB64},
	}, nil)
	if err != nil {
		t.Fatalf("InstallZTEPlus(sr6211): %v", err)
	}
	if !instRes.Installed || instRes.Version != "0.2.0-beta" || pickedURL != arm64URL {
		t.Fatalf("InstallZTEPlus(sr6211) = %+v, pickedURL=%q", instRes, pickedURL)
	}
	var rec installRecord
	if err := json.Unmarshal(sh.files[LiteRecordPath], &rec); err != nil {
		t.Fatalf("unmarshal install-record.json: %v", err)
	}
	if rec.Product != "zteplus-lite-arm64" || rec.ProfileID != "sr6211" || rec.Mode != "lite_beta" {
		t.Fatalf("unexpected SR6211 install record: %+v", rec)
	}

	badShell := newSR6211FakeShell(4700)
	badShell.elfHeaderOverride = "7f454c4601010100000000000000000002002800" // ELF32 LE ARM
	badDeps := installDeps
	badDeps.OpenSSH = func(context.Context, Request) (Transport, error) { return badShell, nil }
	if _, err := InstallZTEPlus(context.Background(), Request{
		Host:        "192.168.5.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "sr6211",
	}, badDeps, InstallOptions{
		ManifestURL:       manifestURL,
		MirrorMode:        "direct",
		ReleasePublicKeys: []string{pubB64},
	}, nil); err == nil || !strings.Contains(err.Error(), "ELF64 LE AArch64") {
		t.Fatalf("expected ELF64 rejection on ARMv5 binary for sr6211, got %v", err)
	}
}

func TestSR6211RejectsCrossModelRestoreBeforeUpload(t *testing.T) {
	be, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	beXML := []byte(`<DB>
<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR7100"/></Row></Tbl>
<Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>`)
	beBlob, err := ztecfg.Encode(beXML, be.Keys[0], be.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	e26Blob := syntheticE2631ConfigBlob(t, false)
	sr61Blob := syntheticSR6110ConfigBlob(t, false)
	sr62Blob := syntheticSR6211ConfigBlob(t, false)

	for _, tc := range []struct {
		name   string
		live   string
		backup []byte
	}{
		{"be5100_backup_on_sr6211", "ZXSLC SR6211", beBlob},
		{"e2631_backup_on_sr6211", "ZXSLC SR6211", e26Blob},
		{"sr6110_backup_on_sr6211", "ZXSLC SR6211", sr61Blob},
		{"sr6211_backup_on_be5100", "ZXSLC SR7100", sr62Blob},
		{"sr6211_backup_on_sr6110", "ZXSLC SR6110", sr62Blob},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.bin")
			if err := os.WriteFile(path, tc.backup, 0o600); err != nil {
				t.Fatal(err)
			}
			web := &fakeWeb{password: "test-pw", deviceInfo: WebDeviceInfo{Model: tc.live}}
			req := Request{WorkDir: dir, WebPassword: web.password}
			deps := Deps{NewWeb: func(Request) WebAPI { return web }}
			_, err := RestoreStock(context.Background(), req, deps, RestoreOptions{
				Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: path,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "不一致") || len(web.uploaded) != 0 || web.rebootWaited != 0 {
				t.Fatalf("cross-model restore %s: err=%v, uploads=%d, reboots=%d", tc.name, err, len(web.uploaded), web.rebootWaited)
			}
		})
	}
}

func TestLiteSSHStartScriptDeferredLANOnlyStart(t *testing.T) {
	for _, want := range []string{
		"detect_lan_ip()",
		"ip -4 addr show br0",
		"start_dropbear()",
		`-p "$_lip:22" -p 127.0.0.1:22`,
		`if [ "$1" = "--wait-lan" ]; then`,
		`setsid /bin/sh "$BASE/start.sh" --wait-lan`,
	} {
		if !strings.Contains(liteSSHStartScript, want) {
			t.Fatalf("liteSSHStartScript missing %q", want)
		}
	}
	// Never bind Dropbear to wildcard port 22 (which would listen on WAN / IPv6 [::]:22).
	if strings.Contains(liteSSHStartScript, "-p 22") || strings.Contains(liteSSHStartScript, `-p "22"`) {
		t.Fatal("liteSSHStartScript must not bind wildcard -p 22")
	}
	if !strings.Contains(liteSSHStartScript, `/^0\.0\.0\.0$/d`) {
		t.Fatal("liteSSHStartScript detect_lan_ip must reject unspecified 0.0.0.0 address")
	}
	if runtime.GOOS != "windows" {
		assertPOSIXShellSyntax(t, "liteSSHStartScript", liteSSHStartScript)
	}
}

type sr6211DevInfoShell struct {
	*liteFakeShell
	devInfoXML string
}

func (s *sr6211DevInfoShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "sendcmd 1 DB p DevInfo") {
		s.mu.Lock()
		s.seen = append(s.seen, cmd)
		s.mu.Unlock()
		return s.devInfoXML, "", 0, nil
	}
	return s.liteFakeShell.Run(ctx, cmd)
}

func TestSR6211AutoRestoreAndSSHKeysResolveViaDevInfo(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " test@sr6211\n"

	base := newSR6211FakeShell(3200)
	base.files[liteAuthorizedKeysPath] = []byte(authLine)
	base.files[LiteRecordPath] = []byte(`{"profile_id":"sr6211","mode":"lite_beta","product":"zteplus-lite-arm64"}`)
	sh := &sr6211DevInfoShell{
		liteFakeShell: base,
		devInfoXML:    `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR6211"/></Row></Tbl>`,
	}
	deps := Deps{
		OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		Sleep:   func(context.Context, time.Duration) error { return nil },
	}
	req := Request{
		Host:      "192.168.5.1",
		WorkDir:   t.TempDir(),
		ProfileID: "auto",
	}

	keys, err := ListAuthorizedKeys(context.Background(), req, deps)
	if err != nil {
		t.Fatalf("ListAuthorizedKeys(auto, sr6211 shared board): %v", err)
	}
	if len(keys) != 1 || keys[0].Comment != "test@sr6211" {
		t.Fatalf("ListAuthorizedKeys = %+v, want 1 SR6211 Lite key", keys)
	}

	res, err := RestoreStock(context.Background(), req, deps, RestoreOptions{Tier: RestoreStandard}, nil)
	if err != nil {
		t.Fatalf("RestoreStock(auto, standard, sr6211 shared board): %v", err)
	}
	if res == nil || !res.SSHKept {
		t.Fatalf("RestoreStock(standard) = %+v, want SSHKept=true", res)
	}
	for _, cmd := range base.seen {
		if strings.Contains(cmd, "PluginInfo") || strings.Contains(cmd, "/Plugin/zteplus") {
			t.Fatalf("SR6211 auto standard restore touched /Plugin or PluginInfo: %q", cmd)
		}
	}
}
