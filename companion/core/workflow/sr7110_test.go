package workflow

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR7110ConfigBlob(t *testing.T, hostName string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr7110")
	if !ok {
		t.Fatal("sr7110 profile missing")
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
		t.Fatalf("Encode synthetic SR7110 config: %v", err)
	}
	return blob
}

func TestSR7110SharedKeyBackupInspectAndStockTuning(t *testing.T) {
	blob := syntheticSR7110ConfigBlob(t, "ZXSLC SR7110-000000")
	workDir := t.TempDir()

	newDeps := func() Deps {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{
				Model:    "ZXSLC SR7110",
				Firmware: "V1.0.0.4B8.8000",
				Hardware: "V1.0.0",
			},
		}
		return Deps{
			NewWeb: func(Request) WebAPI { return web },
			Probe:  func(context.Context, string, int, time.Duration) bool { return false },
		}
	}

	// 1. Auto-detect BackupStock resolves sr7110 via Web DeviceInfo even though
	// SR7110Key80718010 is shared with be5100 and sr7310.
	resAuto, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
	}, newDeps(), nil)
	if err != nil {
		t.Fatalf("BackupStock(auto): %v", err)
	}
	if resAuto.ProfileID != "sr7110" || !resAuto.CleanStock {
		t.Fatalf("BackupStock(auto) = (profile=%q, clean=%v), want (sr7110, true)", resAuto.ProfileID, resAuto.CleanStock)
	}

	// 2. Pinned --profile sr7110 succeeds cleanly.
	resPinned, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr7110",
	}, newDeps(), nil)
	if err != nil {
		t.Fatalf("BackupStock(pinned sr7110): %v", err)
	}
	if resPinned.ProfileID != "sr7110" {
		t.Fatalf("BackupStock(pinned) profile = %q, want sr7110", resPinned.ProfileID)
	}

	// 3. Cross-family pinning (--profile sr7410) fails closed.
	if _, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr7410",
	}, newDeps(), nil); err == nil {
		t.Fatal("BackupStock(pinned sr7410 on SR7110) unexpectedly succeeded")
	}

	// 4. PopulateInspectFromConfigBin preserves sr7110 instead of regressing to be5100.
	inspectRes := &InspectResult{
		Host:      "192.168.6.1",
		ProfileID: "sr7110",
		Model:     "ZXSLC SR7110",
		Firmware:  "V1.0.0.4B8.8000",
	}
	if !PopulateInspectFromConfigBin(inspectRes, resAuto.ConfigPath, "") {
		t.Fatal("PopulateInspectFromConfigBin returned false")
	}
	if inspectRes.ProfileID != "sr7110" {
		t.Fatalf("PopulateInspectFromConfigBin clobbered profile_id to %q, want sr7110", inspectRes.ProfileID)
	}

	// 5. findVerifiedBackupForStockTuning matches sr7110 and rejects be5100/sr7310.
	cand, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "sr7110", "V1.0.0.4B8.8000")
	if err != nil || cand == nil || cand.ProfileID != "sr7110" {
		t.Fatalf("stock tuning candidate(sr7110) = (%+v, %v), want sr7110", cand, err)
	}
	for _, other := range []string{"be5100", "sr7310"} {
		if got, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", other, "V1.0.0.4B8.8000"); err != nil || got != nil {
			t.Fatalf("stock tuning candidate(%s) = (%+v, %v), want nil", other, got, err)
		}
	}
}

func TestSR7110ThreeWaySiblingIsolationAndE3710PBoardType(t *testing.T) {
	workDir := t.TempDir()
	sr7110Blob := syntheticSR7110ConfigBlob(t, "ZXSLC SR7110-000000")
	be5100Blob := syntheticSR7110ConfigBlob(t, "ZXSLC SR7100-000000")
	sr7310Blob := syntheticSR7110ConfigBlob(t, "ZXSLC SR7310-000000")

	// ResolveContainerProfile with "BE5100 Pro+" ModelName must resolve to sr7110 (not shadowed by be5100).
	blobProPlus := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE5100 Pro+"/></Row></Tbl>`)
	cPro, err := ztecfg.DecodeAuto(blobProPlus)
	if err != nil {
		t.Fatal(err)
	}
	if prof, ok, fromKey := ResolveContainerProfile("be5100", cPro); !ok || prof.ID != "sr7110" || fromKey {
		t.Fatalf("ResolveContainerProfile(BE5100 Pro+) = (%q, %v, %v), want (sr7110, true, false)", prof.ID, ok, fromKey)
	}

	mkDeps := func(blob []byte) (Deps, *fakeWeb) {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{
				Model:    "ZXSLC SR7110",
				Firmware: "V1.0.0.4B8.8000",
			},
		}
		sh := newFakeShell()
		sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type       : E3710P\n", code: 0}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		}
		return deps, web
	}

	// Own SR7110 backup restores cleanly on boardtype E3710P.
	depsOwn, webOwn := mkDeps(sr7110Blob)
	bk, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsOwn, nil)
	if err != nil {
		t.Fatalf("BackupStock(sr7110): %v", err)
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsOwn, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: bk.ConfigPath,
	}, nil); err != nil {
		t.Fatalf("RestoreStock(SR7110 own backup on E3710P): %v", err)
	}
	if len(webOwn.uploaded) != 1 {
		t.Fatalf("expected 1 uploaded config.bin, got %d", len(webOwn.uploaded))
	}

	// Both BE5100 and SR7310 shared-key backups must be rejected on SR7110 (E3710P).
	for name, otherBlob := range map[string][]byte{
		"be5100": be5100Blob,
		"sr7310": sr7310Blob,
	} {
		otherPath := t.TempDir() + "/" + name + ".bin"
		if err := os.WriteFile(otherPath, otherBlob, 0o600); err != nil {
			t.Fatal(err)
		}
		depsOther, _ := mkDeps(sr7110Blob)
		_, err := RestoreStock(context.Background(), Request{
			Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
		}, depsOther, RestoreOptions{
			Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: otherPath,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "不一致") {
			t.Fatalf("RestoreStock(%s onto SR7110/E3710P) err = %v, want mismatch error", name, err)
		}
	}
}
