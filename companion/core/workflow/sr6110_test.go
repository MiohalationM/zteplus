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
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR6110ConfigBlob(t *testing.T, telnetEnabled bool) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr6110")
	if !ok {
		t.Fatal("missing sr6110 profile")
	}
	en := "0"
	if telnetEnabled {
		en = "1"
	}
	xmlDoc := fmt.Sprintf(`<DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR6110"/><DM name="HostName" val="ZXSLC SR6110-test"/></Row></Tbl>
<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="OwdptsplugindEnable" val="0"/><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>
<Tbl name="PortControl" RowCount="1"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="%s"/></Row></Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="%s"/><DM name="Lan_Enable" val="%s"/><DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row></Tbl>
</DB>`, en, en, en)
	blob, err := ztecfg.Encode([]byte(xmlDoc), p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("encode synthetic SR6110 config: %v", err)
	}
	return blob
}

// sr6110FakeShell simulates ZXSLC SR6110: BusyBox v1.17.2 host lacks md5sum
// and base64, while /lxc/lxclower/bin/busybox (v1.35.0) provides both.
type sr6110FakeShell struct {
	*liteFakeShell
	hasROMBusyBoxMD5    bool
	hasROMBusyBoxBase64 bool
	romBusyBoxMD5Calls  int
	uploadBytesCalls    int
	downloadBytesCalls  int
}

func newSR6110FakeShell(statusFreeKB int64) *sr6110FakeShell {
	base := newLiteFakeShell(statusFreeKB)
	base.boardType = "SR6110"
	base.firmware = "V1.0.0.5B7.8000"
	base.elfHeaderOverride = "7f454c460201010000000000000000000200b700"
	return &sr6110FakeShell{
		liteFakeShell:       base,
		hasROMBusyBoxMD5:    true,
		hasROMBusyBoxBase64: false,
	}
}

func (s *sr6110FakeShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	s.mu.Lock()
	switch {
	case strings.HasPrefix(cmd, "md5sum '"):
		// Host /bin:/usr/bin lacks md5sum on SR6110.
		s.seen = append(s.seen, cmd)
		s.mu.Unlock()
		return "", "md5sum: not found", 127, nil
	case strings.HasPrefix(cmd, BusyBox+" md5sum '"):
		s.seen = append(s.seen, cmd)
		s.romBusyBoxMD5Calls++
		if !s.hasROMBusyBoxMD5 {
			s.mu.Unlock()
			return "", "not found", 127, nil
		}
		p := strings.TrimPrefix(cmd, BusyBox+" md5sum '")
		p = strings.TrimSuffix(p, "' 2>/dev/null")
		if ov, ok := s.md5Override[p]; ok {
			s.mu.Unlock()
			return ov + "  " + p + "\n", "", 0, nil
		}
		data, ok := s.files[p]
		s.mu.Unlock()
		if !ok {
			return "", "no such file", 1, nil
		}
		return liteMD5Hex(data) + "  " + p + "\n", "", 0, nil
	case strings.Contains(cmd, "[ -x "+BusyBox+" ]") && strings.Contains(cmd, "base64"):
		s.seen = append(s.seen, cmd)
		has := s.hasROMBusyBoxBase64
		s.mu.Unlock()
		if has {
			return "yes\n", "", 0, nil
		}
		return "no\n", "", 0, nil
	}
	s.mu.Unlock()
	return s.liteFakeShell.Run(ctx, cmd)
}

func (s *sr6110FakeShell) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	s.mu.Lock()
	s.uploadBytesCalls++
	s.mu.Unlock()
	return s.liteFakeShell.UploadBytes(ctx, remotePath, data, perm)
}

func (s *sr6110FakeShell) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	s.mu.Lock()
	s.downloadBytesCalls++
	s.mu.Unlock()
	return s.liteFakeShell.DownloadBytes(ctx, remotePath)
}

func TestSR6110InspectAndBackupStock(t *testing.T) {
	p, ok := ztecfg.ProfileByID("sr6110")
	if !ok {
		t.Fatal("missing sr6110 profile")
	}
	blob := syntheticSR6110ConfigBlob(t, false)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6110", Firmware: "V1.0.0.5B7.8000"},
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
		t.Fatalf("Inspect(sr6110): %v", err)
	}
	if report.ProfileID != "sr6110" || report.SupportTier != "lite_beta" {
		t.Fatalf("Inspect = (%q, tier=%q), want (sr6110, lite_beta)", report.ProfileID, report.SupportTier)
	}
	joinedWarn := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joinedWarn, "Beta 轻量增强模式（ARM64）") {
		t.Fatalf("expected ARM64 Lite notice in warnings, got %v", report.Warnings)
	}
	if strings.Contains(joinedWarn, "32 位软浮点") {
		t.Fatalf("SR6110 warning must not claim 32-bit soft-float: %v", report.Warnings)
	}

	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock(sr6110): %v", err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "sr6110" {
		t.Fatalf("backup = (%q, verified=%t, clean=%t), want verified clean sr6110",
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
		t.Fatalf("SR6110 RoundTripVerify failed: %v", err)
	}

	// Pinned be5100 or e2631 must reject SR6110 backup.
	for _, wrongID := range []string{"be5100", "e2631"} {
		wrongReq := req
		wrongReq.ProfileID = wrongID
		if _, err := BackupStock(ctx, wrongReq, deps, nil); err == nil {
			t.Errorf("pinned %s unexpectedly accepted an SR6110 backup", wrongID)
		}
	}
}

func TestSR6110BusyBoxMD5AndBase64FallbacksAndScripts(t *testing.T) {
	sr6110, ok := ztecfg.ProfileByID("sr6110")
	if !ok {
		t.Fatal("missing sr6110 profile")
	}
	e2631, ok := ztecfg.ProfileByID("e2631")
	if !ok {
		t.Fatal("missing e2631 profile")
	}

	// 1. Validate POSIX shell syntax and ELF / md5sum fallback content of Lite scripts.
	arm64Start := liteBinStartScriptFor(sr6110)
	arm5Start := liteBinStartScriptFor(e2631)
	assertPOSIXShellSyntax(t, "liteSSHStartScript", liteSSHStartScript)
	assertPOSIXShellSyntax(t, "liteBinStartScript(sr6110)", arm64Start)
	assertPOSIXShellSyntax(t, "liteBinStartScript(e2631)", arm5Start)

	if !strings.Contains(liteSSHStartScript, BusyBox+" md5sum") {
		t.Fatal("liteSSHStartScript missing ROM BusyBox md5sum fallback")
	}
	if !strings.Contains(arm64Start, BusyBox+" md5sum") {
		t.Fatal("liteBinStartScript(sr6110) missing ROM BusyBox md5sum fallback")
	}
	if !strings.Contains(arm64Start, "7f454c460201????????????????????????b700") ||
		!strings.Contains(arm64Start, "expected ELF64 LE AArch64") {
		t.Fatal("liteBinStartScript(sr6110) missing ELF64 LE AArch64 header check")
	}
	if strings.Contains(arm64Start, "7f454c460101????????????????????????2800") {
		t.Fatal("liteBinStartScript(sr6110) must not accept ELF32 LE ARM")
	}
	if !strings.Contains(arm64Start, "GOMEMLIMIT=28MiB GOGC=50") {
		t.Fatal("liteBinStartScript(sr6110) missing GOMEMLIMIT=28MiB GOGC=50")
	}
	if strings.Contains(arm64Start, "GOMEMLIMIT=20MiB") {
		t.Fatal("liteBinStartScript(sr6110) must raise GOMEMLIMIT from 20MiB to 28MiB")
	}
	if !strings.Contains(arm5Start, "7f454c460101????????????????????????2800") ||
		!strings.Contains(arm5Start, "expected ELF32 LE ARM") {
		t.Fatal("liteBinStartScript(e2631) lost ELF32 LE ARM header check")
	}
	if !strings.Contains(arm5Start, "GOMEMLIMIT=20MiB GOGC=50") || strings.Contains(arm5Start, "GOMEMLIMIT=28MiB") {
		t.Fatal("liteBinStartScript(e2631) must preserve GOMEMLIMIT=20MiB GOGC=50")
	}
	if !strings.Contains(liteBinStartScript, "GOMEMLIMIT=20MiB GOGC=50") || strings.Contains(liteBinStartScript, "GOMEMLIMIT=28MiB") {
		t.Fatal("liteBinStartScript constant must stay untouched at GOMEMLIMIT=20MiB")
	}

	// 2. Direct verifyRemoteMD5 fallback to /lxc/lxclower/bin/busybox md5sum.
	payload := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, '\n', '\'', 0xff, 'A', 'B'}
	sh := newSR6110FakeShell(4650)
	sh.files["/status/zteplus-lite/sample.bin"] = payload
	if err := verifyRemoteMD5(context.Background(), sh, "/status/zteplus-lite/sample.bin", liteMD5Hex(payload)); err != nil {
		t.Fatalf("verifyRemoteMD5 with ROM BusyBox fallback: %v", err)
	}
	if sh.romBusyBoxMD5Calls != 1 {
		t.Fatalf("romBusyBoxMD5Calls = %d, want 1", sh.romBusyBoxMD5Calls)
	}
	if err := verifyRemoteMD5(context.Background(), sh, "/status/zteplus-lite/sample.bin", strings.Repeat("0", 32)); err == nil || !strings.Contains(err.Error(), "MD5") {
		t.Fatalf("expected MD5 mismatch via ROM BusyBox, got %v", err)
	}

	// 3. uploadFileLite & downloadFileLite over HTTP pull / hexdump using ROM BusyBox md5sum.
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	shPull := newSR6110FakeShell(4650)
	if err := uploadFileLite(context.Background(), shPull, "127.0.0.1", "/status/zteplus-lite/pull.bin", payload, 0o644); err != nil {
		t.Fatalf("uploadFileLite(HTTP pull + ROM md5sum): %v", err)
	}
	if shPull.romBusyBoxMD5Calls == 0 {
		t.Fatal("expected ROM BusyBox md5sum verification during HTTP pull")
	}
	got, err := downloadFileLite(context.Background(), shPull, "/status/zteplus-lite/pull.bin")
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloadFileLite(hexdump + ROM md5sum) = (%x, %v), want %x", got, err, payload)
	}

	// 4. When curl fails and ROM BusyBox base64 is available (SR6110 Telnet), uploadFileLite/downloadFileLite delegate cleanly.
	shB64 := newSR6110FakeShell(4650)
	shB64.failCurl = true
	shB64.hasROMBusyBoxBase64 = true
	if err := uploadFileLite(context.Background(), shB64, "127.0.0.1", "/status/zteplus-lite/b64.bin", payload, 0o600); err != nil {
		t.Fatalf("uploadFileLite(ROM BusyBox base64): %v", err)
	}
	if shB64.uploadBytesCalls != 1 {
		t.Fatalf("uploadBytesCalls = %d, want 1 via ROM BusyBox base64", shB64.uploadBytesCalls)
	}
	gotB64, err := downloadFileLite(context.Background(), shB64, "/status/zteplus-lite/b64.bin")
	if err != nil || !bytes.Equal(gotB64, payload) {
		t.Fatalf("downloadFileLite(ROM BusyBox base64) = (%x, %v), want %x", gotB64, err, payload)
	}
	if shB64.downloadBytesCalls != 1 {
		t.Fatalf("downloadBytesCalls = %d, want 1 via ROM BusyBox base64", shB64.downloadBytesCalls)
	}
	if _, err := downloadFileLite(context.Background(), shB64, "/status/zteplus-lite/missing.bin"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file err = %v, want os.ErrNotExist", err)
	}
}

func TestSR6110SetupSSHUsesARM64DropbearOwdptsAndBusyBoxMD5(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	arm64Dropbear, err := EmbeddedDropbearARM64XZ()
	if err != nil {
		t.Fatalf("EmbeddedDropbearARM64XZ: %v", err)
	}

	blob := syntheticSR6110ConfigBlob(t, false)
	sh := newSR6110FakeShell(4650) // ~4.54 MiB free on /status (mtd12)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6110", Firmware: "V1.0.0.5B7.8000"},
	}
	sshReady := false
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			return sh, nil
		},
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

	var events []Event
	req := Request{
		Host:        "192.168.5.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "sr6110",
	}
	res, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, func(ev Event) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("SetupSSH(sr6110): %v", err)
	}
	if !res.Verified || !res.TelnetClosed {
		t.Fatalf("SetupSSH(sr6110) = %+v, want Verified=true TelnetClosed=true", res)
	}
	if res.DropbearSource != "embedded:dropbear-arm64-2026.94" {
		t.Fatalf("DropbearSource = %q, want embedded:dropbear-arm64-2026.94", res.DropbearSource)
	}
	if !bytes.Equal(sh.files[liteDropbearXZPath], arm64Dropbear) {
		t.Fatalf("uploaded dropbear.xz (%d bytes) does not match EmbeddedDropbearARM64XZ (%d bytes)",
			len(sh.files[liteDropbearXZPath]), len(arm64Dropbear))
	}
	if string(sh.files[LiteHookDir+"/bin/.version"]) != liteHookVersionContent {
		t.Fatalf("owdpts .version = %q, want %q", string(sh.files[LiteHookDir+"/bin/.version"]), liteHookVersionContent)
	}
	if sh.qdCfg["OwdptsplugindEnable"] != "1" {
		t.Fatalf("OwdptsplugindEnable = %q, want 1", sh.qdCfg["OwdptsplugindEnable"])
	}
	if sh.romBusyBoxMD5Calls == 0 {
		t.Fatal("expected /lxc/lxclower/bin/busybox md5sum fallback to run during SR6110 SetupSSH")
	}
	sawARM64Hint := false
	for _, ev := range events {
		if strings.Contains(ev.Title, "ARM64 Dropbear") || strings.Contains(ev.Detail, "dropbear-arm64.xz") {
			sawARM64Hint = true
			break
		}
	}
	if !sawARM64Hint {
		t.Fatalf("expected ARM64 Dropbear progress event, got %+v", events)
	}
}

func TestSR6110InstallZTEPlusLiteARM64AndELFGuard(t *testing.T) {
	origHealth := liteHealthVersionFunc
	liteHealthVersionFunc = func(context.Context, string, int, time.Duration) (string, error) {
		return "0.2.0-beta", nil
	}
	defer func() { liteHealthVersionFunc = origHealth }()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	arm5XZ := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd}
	arm64XZ := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55}
	fullXZ := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x99, 0x88, 0x77, 0x66}

	const (
		manifestURL = "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/manifest.json"
		arm5URL     = "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/zteplus-lite-arm5.xz"
		arm64URL    = "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/zteplus-lite-arm64.xz"
		fullURL     = "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/zteplus.xz"
	)
	signed := signTestManifest(t, releaseManifest{
		Version:     "2.0.0",
		LiteVersion: "0.2.0-beta",
		Build:       "2.0.0+test",
		PublishedAt: "2026-12-25T00:00:00Z",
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

	makeDeps := func(sh *sr6110FakeShell, pickedURL *string) Deps {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: syntheticSR6110ConfigBlob(t, false),
			deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6110", Firmware: "V1.0.0.5B7.8000"},
		}
		return Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == ConsolePort },
			Sleep:   func(context.Context, time.Duration) error { return nil },
			DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
				switch url {
				case manifestURL:
					return manifestRaw, nil
				case arm64URL:
					if pickedURL != nil {
						*pickedURL = url
					}
					return arm64XZ, nil
				case arm5URL:
					if pickedURL != nil {
						*pickedURL = url
					}
					return arm5XZ, nil
				default:
					return nil, fmt.Errorf("unexpected artifact url %s", url)
				}
			},
		}
	}

	t.Run("selects_lite_arm64_and_writes_elf64_start_script", func(t *testing.T) {
		sh := newSR6110FakeShell(4650)
		var pickedURL string
		res, err := InstallZTEPlus(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			WorkDir:     t.TempDir(),
			ProfileID:   "sr6110",
		}, makeDeps(sh, &pickedURL), InstallOptions{
			ManifestURL:       manifestURL,
			MirrorMode:        "direct",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err != nil {
			t.Fatalf("InstallZTEPlus(sr6110): %v", err)
		}
		if !res.Installed || res.Version != "0.2.0-beta" {
			t.Fatalf("InstallZTEPlus result = %+v", res)
		}
		if pickedURL != arm64URL {
			t.Fatalf("downloaded %q, want %q", pickedURL, arm64URL)
		}
		if !bytes.Equal(sh.files[LiteBinaryXZ], arm64XZ) {
			t.Fatalf("installed LiteBinaryXZ does not match zteplus-lite-arm64.xz")
		}
		startSh := string(sh.files[liteBinStartPath])
		if !strings.Contains(startSh, "7f454c460201????????????????????????b700") ||
			!strings.Contains(startSh, BusyBox+" md5sum") ||
			!strings.Contains(startSh, "GOMEMLIMIT=28MiB GOGC=50") ||
			strings.Contains(startSh, "GOMEMLIMIT=20MiB") {
			t.Fatalf("uploaded start.sh missing ELF64 guard, ROM BusyBox md5sum, or GOMEMLIMIT=28MiB:\n%s", startSh)
		}
		var rec installRecord
		if err := json.Unmarshal(sh.files[LiteRecordPath], &rec); err != nil {
			t.Fatalf("unmarshal install-record.json: %v", err)
		}
		if rec.Product != "zteplus-lite-arm64" || rec.ProfileID != "sr6110" || rec.Mode != "lite_beta" {
			t.Fatalf("unexpected SR6110 install record: %+v", rec)
		}
	})

	t.Run("rejects_arm5_elf32_binary_on_sr6110", func(t *testing.T) {
		sh := newSR6110FakeShell(4650)
		sh.elfHeaderOverride = "7f454c4601010100000000000000000002002800" // ELF32 LE ARM (wrong arch!)
		_, err := InstallZTEPlus(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			WorkDir:     t.TempDir(),
			ProfileID:   "sr6110",
		}, makeDeps(sh, nil), InstallOptions{
			ManifestURL:       manifestURL,
			MirrorMode:        "direct",
			ReleasePublicKeys: []string{pubB64},
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "ELF64 LE AArch64") {
			t.Fatalf("expected ELF64 rejection on ARMv5 binary, got %v", err)
		}
	})
}

func TestSR6110CheckUpdatesForLiteARM64(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	const manifestURL = "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/manifest.json"
	makeManifest := func(includeARM64 bool) []byte {
		files := []releaseEntry{
			{
				Name:    "zteplus-lite-arm5.xz",
				Kind:    "zteplus-lite",
				Version: "0.2.0-beta",
				URL:     "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/zteplus-lite-arm5.xz",
				SHA256:  strings.Repeat("a", 64),
			},
		}
		if includeARM64 {
			files = append(files, releaseEntry{
				Name:    "zteplus-lite-arm64.xz",
				Kind:    "zteplus-lite-arm64",
				Version: "0.2.0-beta",
				URL:     "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/zteplus-lite-arm64.xz",
				SHA256:  strings.Repeat("b", 64),
			})
		}
		signed := signTestManifest(t, releaseManifest{
			Version:     "2.0.0",
			LiteVersion: "0.2.0-beta",
			Build:       "2.0.0+test",
			PublishedAt: "2026-12-25T00:00:00Z",
			URL:         "https://github.com/MiohalationM/zteplus/releases/download/v2.0.0/zteplus.xz",
			SHA256:      strings.Repeat("c", 64),
			Size:        1024,
			Files:       files,
		}, priv)
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	withARM64 := makeManifest(true)
	onlyARM5 := makeManifest(false)

	runCheck := func(raw []byte, curRouter string) *UpdateCheckResult {
		t.Helper()
		res, err := CheckUpdates(context.Background(), Deps{
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) { return raw, nil },
		}, UpdateCheckOptions{
			ManifestURL:          manifestURL,
			MirrorMode:           "direct",
			CurrentToolVersion:   "2.0.0",
			CurrentRouterVersion: curRouter,
			RouterProduct:        "zteplus-lite-arm64",
			ReleasePublicKeys:    []string{pubB64},
		})
		if err != nil {
			t.Fatalf("CheckUpdates(zteplus-lite-arm64): %v", err)
		}
		return res
	}

	if r := runCheck(withARM64, "0.1.0-beta"); !r.RouterUpdateAvailable || r.LatestRouterVersion != "0.2.0-beta" {
		t.Fatalf("0.1.0-beta -> 0.2.0-beta = %+v, want router_update_available=true", r)
	}
	if r := runCheck(withARM64, "0.2.0-beta"); r.RouterUpdateAvailable || r.LatestRouterVersion != "0.2.0-beta" {
		t.Fatalf("0.2.0-beta -> 0.2.0-beta = %+v, want router_update_available=false", r)
	}
	if r := runCheck(onlyARM5, "0.1.0-beta"); r.RouterUpdateAvailable {
		t.Fatalf("arm5-only manifest must not offer router update for zteplus-lite-arm64: %+v", r)
	}
}

func TestSR6110RejectsCrossModelRestoreBeforeUpload(t *testing.T) {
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

	for _, tc := range []struct {
		name   string
		live   string
		backup []byte
	}{
		{"be5100_backup_on_sr6110", "ZXSLC SR6110", beBlob},
		{"e2631_backup_on_sr6110", "ZXSLC SR6110", e26Blob},
		{"sr6110_backup_on_be5100", "ZXSLC SR7100", sr61Blob},
		{"sr6110_backup_on_e2631", "ZXHN E2631", sr61Blob},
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
