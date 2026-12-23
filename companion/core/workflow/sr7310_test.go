package workflow

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR7310ConfigBlob(t *testing.T, hostName string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1">
<Row No="0">
<DM name="HostName" val="` + hostName + `"/>
</Row>
</Tbl>
<Tbl name="PortControl" RowCount="1">
<Row No="0">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="0"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
<DM name="Lan_Enable" val="0"/>
<DM name="Wan_Enable" val="0"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val=""/>
</Row>
</Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
<Tbl name="CloudServer" RowCount="1">
<Row No="0">
<DM name="AutoUpgrade" val="0"/>
<DM name="ScheduledUpgrade" val="1"/>
</Row>
</Tbl>
</DB>
`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode synthetic SR7310 config: %v", err)
	}
	return blob
}

func TestSR7310SharedKeyBackupInspectAndStockTuning(t *testing.T) {
	blob := syntheticSR7310ConfigBlob(t, "ZXSLC SR7310-000000")
	workDir := t.TempDir()

	newDeps := func() Deps {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{
				Model:    "ZXSLC SR7310",
				Firmware: "V1.0.0.4B8.8000",
				Hardware: "V1.0.0",
			},
		}
		return Deps{
			NewWeb: func(Request) WebAPI { return web },
			Probe:  func(context.Context, string, int, time.Duration) bool { return false },
		}
	}

	// 1. Auto-detect BackupStock resolves sr7310 via Web DeviceInfo even though
	// SR7110Key80718010 is shared with be5100.
	resAuto, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
	}, newDeps(), nil)
	if err != nil {
		t.Fatalf("BackupStock(auto): %v", err)
	}
	if resAuto.ProfileID != "sr7310" || !resAuto.CleanStock {
		t.Fatalf("BackupStock(auto) = (profile=%q, clean=%v), want (sr7310, true)", resAuto.ProfileID, resAuto.CleanStock)
	}

	// 2. Explicitly pinned --profile sr7310 must NOT be rejected by ProfileByKey returning be5100.
	resPinned, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr7310",
	}, newDeps(), nil)
	if err != nil {
		t.Fatalf("BackupStock(pinned sr7310): %v", err)
	}
	if resPinned.ProfileID != "sr7310" {
		t.Fatalf("BackupStock(pinned) profile = %q, want sr7310", resPinned.ProfileID)
	}

	// 3. Cross-family pinning (--profile sr7410 against SR7110Key80718010) must still fail closed.
	if _, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr7410",
	}, newDeps(), nil); err == nil {
		t.Fatal("BackupStock(pinned sr7410 on SR7310) unexpectedly succeeded")
	}

	// 4. PopulateInspectFromConfigBin preserves sr7310 instead of regressing to be5100.
	inspectRes := &InspectResult{
		Host:      "192.168.6.1",
		ProfileID: "sr7310",
		Model:     "ZXSLC SR7310",
		Firmware:  "V1.0.0.4B8.8000",
	}
	if !PopulateInspectFromConfigBin(inspectRes, resAuto.ConfigPath, "") {
		t.Fatal("PopulateInspectFromConfigBin returned false")
	}
	if inspectRes.ProfileID != "sr7310" {
		t.Fatalf("PopulateInspectFromConfigBin clobbered profile_id to %q, want sr7310", inspectRes.ProfileID)
	}

	// 5. findVerifiedBackupForStockTuning matches the sr7310 backup without losing its profile_id.
	cand, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "sr7310", "V1.0.0.4B8.8000")
	if err != nil {
		t.Fatalf("findVerifiedBackupForStockTuning: %v", err)
	}
	if cand == nil || cand.ProfileID != "sr7310" {
		t.Fatalf("stock tuning candidate = %+v, want profile sr7310", cand)
	}
}

func TestSR7310RestoreAcceptsOwnBackupAndRejectsBE5100XMLHint(t *testing.T) {
	workDir := t.TempDir()
	sr7310Blob := syntheticSR7310ConfigBlob(t, "ZXSLC SR7310-000000")
	be5100Blob := syntheticSR7310ConfigBlob(t, "ZXSLC SR7100-000000")

	mkDeps := func(blob []byte) (Deps, *fakeWeb, *fakeShell) {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{
				Model:    "ZXSLC SR7310",
				Firmware: "V1.0.0.4B8.8000",
			},
		}
		sh := newFakeShell()
		sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		}
		return deps, web, sh
	}

	// Backup SR7310 -> RestoreStock(full + restore config.bin) must succeed.
	deps1, web1, _ := mkDeps(sr7310Blob)
	bk, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, deps1, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, deps1, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    bk.ConfigPath,
	}, nil); err != nil {
		t.Fatalf("RestoreStock(SR7310 own backup): %v", err)
	}
	if len(web1.uploaded) != 1 {
		t.Fatalf("expected 1 uploaded config.bin, got %d", len(web1.uploaded))
	}

	// Backup with BE5100 DevInfo.HostName (no manifest) must be rejected on SR7310.
	bePath := t.TempDir() + "/be5100-raw.bin"
	if err := os.WriteFile(bePath, be5100Blob, 0o600); err != nil {
		t.Fatal(err)
	}
	deps2, _, _ := mkDeps(sr7310Blob)
	_, err = RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, deps2, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    bePath,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("RestoreStock(be5100 XML onto SR7310) err = %v, want mismatch error", err)
	}
}

func syntheticSharedKeyBlobWithDevInfo(t *testing.T, devInfoXML string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	xmlDoc := []byte(`<DB>` + devInfoXML + `
<Tbl name="PortControl" RowCount="1">
<Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row>
</Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>
`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode synthetic shared-key config: %v", err)
	}
	return blob
}

func TestResolveContainerProfilePrecedenceAndAttrOrder(t *testing.T) {
	// 1. Reversed attribute order in both <Tbl> and <DM>, stale be5100 manifest -> XML wins (sr7310).
	blobReversed := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl RowCount="1" name="DevInfo"><Row No="0"><DM val="ZXSLC SR7310" name="ModelName"/><DM val="MyRouter" name="HostName"/></Row></Tbl>`)
	cRev, err := ztecfg.DecodeAuto(blobReversed)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly := ResolveContainerProfile("be5100", cRev)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(stale be5100 + reversed SR7310 ModelName) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}

	// 2. ProductClass wins over customized HostName.
	blobPC := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM val="BE6800 Pro+" name="ProductClass"/><DM name="HostName" val="HomeRouter"/></Row></Tbl>`)
	cPC, err := ztecfg.DecodeAuto(blobPC)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly = ResolveContainerProfile("auto", cPC)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(ProductClass) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}

	// 3. No DevInfo + valid non-auto manifest sr7310 -> preserves sr7310 (fromKeyOnly=false).
	blobNoDev := syntheticSharedKeyBlobWithDevInfo(t, "")
	cNoDev, err := ztecfg.DecodeAuto(blobNoDev)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly = ResolveContainerProfile("sr7310", cNoDev)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(manifest sr7310, no DevInfo) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}

	// 4. No DevInfo + auto manifest -> ProfileByKey fallback sets fromKeyOnly=true.
	prof, ok, fromKeyOnly = ResolveContainerProfile("auto", cNoDev)
	if !ok || prof.ID != "be5100" || !fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(auto, no DevInfo) = (%q, %v, %v), want (be5100, true, true)",
			prof.ID, ok, fromKeyOnly)
	}

	// 5. Spoofed cross-family DevInfo (SR7410 inside SR7110-key container) is ignored by AcceptsKey.
	blobSpoof := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7410"/></Row></Tbl>`)
	cSpoof, err := ztecfg.DecodeAuto(blobSpoof)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly = ResolveContainerProfile("sr7310", cSpoof)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(spoofed SR7410 XML + sr7310 manifest) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}
}

func TestSR7310StaleManifestRestoreStockTuningAndBackupXMLDetection(t *testing.T) {
	// A. Stale be5100 manifest + SR7310 XML is recognized as sr7310 in both RestoreStock and stock_tuning.
	workDir := t.TempDir()
	sr7310Blob := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM val="ZXSLC SR7310" name="ModelName"/><DM name="HostName" val="CustomRouter"/></Row></Tbl>`)

	bdir := workDir + "/backups/20261220-120000-stock"
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := bdir + "/config.bin"
	if err := os.WriteFile(cfgPath, sr7310Blob, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, sz, err := FileDigest(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	clean := true
	if err := WriteManifest(bdir, Manifest{
		SchemaVersion: 1,
		Host:          "192.168.6.1",
		ProfileID:     "be5100", // stale mislabeled manifest
		Firmware:      "V1.0.0.4B8.8000",
		CleanStock:    &clean,
		Files:         []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
	}); err != nil {
		t.Fatal(err)
	}

	// stock_tuning must match this backup for sr7310 and reject it for be5100.
	candSR73, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "sr7310", "V1.0.0.4B8.8000")
	if err != nil || candSR73 == nil || candSR73.ProfileID != "sr7310" {
		t.Fatalf("findVerifiedBackupForStockTuning(sr7310) = (%+v, %v), want sr7310", candSR73, err)
	}
	candBE, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "be5100", "V1.0.0.4B8.8000")
	if err != nil || candBE != nil {
		t.Fatalf("findVerifiedBackupForStockTuning(be5100) = (%+v, %v), want nil", candBE, err)
	}

	// RestoreStock on SR7310 accepts stale-be5100 manifest whose XML is SR7310.
	webSR73 := &fakeWeb{
		password:   "test-pw",
		configBlob: sr7310Blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7310", Firmware: "V1.0.0.4B8.8000"},
	}
	shSR73 := newFakeShell()
	shSR73.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
	depsSR73 := Deps{
		NewWeb:  func(Request) WebAPI { return webSR73 },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shSR73, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsSR73, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cfgPath,
	}, nil); err != nil {
		t.Fatalf("RestoreStock(stale be5100 manifest + SR7310 XML onto SR7310): %v", err)
	}

	// RestoreStock on BE5100 rejects that same stale-be5100 manifest because XML says SR7310.
	webBE := &fakeWeb{
		password:   "test-pw",
		configBlob: sr7310Blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
	}
	shBE := newFakeShell()
	shBE.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7100\n", code: 0}
	depsBE := Deps{
		NewWeb:  func(Request) WebAPI { return webBE },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shBE, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsBE, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cfgPath,
	}, nil); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("RestoreStock(SR7310 XML onto BE5100) err = %v, want mismatch error", err)
	}

	// B. External BE5100 .bin with customized HostName (but ModelName=ZXSLC SR7100) is blocked on SR7310.
	beCustomHostBlob := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7100"/><DM name="HostName" val="MyCustomHomeWiFi"/></Row></Tbl>`)
	beCustomPath := t.TempDir() + "/be5100-custom-host.bin"
	if err := os.WriteFile(beCustomPath, beCustomHostBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsSR73, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: beCustomPath,
	}, nil); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("RestoreStock(BE5100 with customized HostName onto SR7310) err = %v, want mismatch error", err)
	}

	// C. BackupStock(auto) when web.DeviceInfo omits Model still identifies sr7310 from XML DevInfo.
	webNoModel := &fakeWeb{
		password:   "test-pw",
		configBlob: sr7310Blob,
		deviceInfo: WebDeviceInfo{Model: "", Firmware: "V1.0.0.4B8.8000"},
	}
	depsNoModel := Deps{
		NewWeb: func(Request) WebAPI { return webNoModel },
		Probe:  func(context.Context, string, int, time.Duration) bool { return false },
	}
	bk, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "auto",
	}, depsNoModel, nil)
	if err != nil {
		t.Fatalf("BackupStock(auto, missing web model): %v", err)
	}
	if bk.ProfileID != "sr7310" {
		t.Fatalf("BackupStock(auto, missing web model) profile = %q, want sr7310", bk.ProfileID)
	}

	// D. BackupStock(pinned be5100) aborts when XML DevInfo reports sr7310 even if web.DeviceInfo omits Model.
	if _, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "be5100",
	}, depsNoModel, nil); err == nil || !strings.Contains(err.Error(), "sr7310") {
		t.Fatalf("BackupStock(pinned be5100 on SR7310 XML) err = %v, want sr7310 mismatch abort", err)
	}
}
