package workflow

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR1010Backup(t *testing.T) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr1010")
	if !ok {
		t.Fatal("missing sr1010 profile")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo"><Row No="0"><DM name="HostName" val="ZXSLC SR1010-test"/></Row></Tbl>
<Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PortControl"><Row No="3"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
<Tbl name="LXCInfo"><Row No="0"><DM name="LXCName" val="nativeC"/><DM name="Enable" val="1"/></Row></Tbl>
</DB>`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestSR1010StockBackupAndIdentity(t *testing.T) {
	blob := syntheticSR1010Backup(t)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR1010", Firmware: "V1.0.0.2B7.8000", Hardware: "V1.0.0"},
	}
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, context.Canceled },
	}
	req := Request{Host: "10.10.10.1", WorkDir: t.TempDir(), WebPassword: web.password}
	ctx := context.Background()
	report, err := Inspect(ctx, req, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.ProfileID != "sr1010" || report.SupportTier != "full" || len(report.Warnings) != 0 {
		t.Errorf("Inspect = (%q, %q, %v); want sr1010 full without warnings", report.ProfileID, report.SupportTier, report.Warnings)
	}
	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "sr1010" {
		t.Errorf("backup = (%q, verified=%t, clean=%t); want verified clean sr1010", backup.ProfileID, backup.Verified, backup.CleanStock)
	}
	c, err := ztecfg.DecodeAuto(blob)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok, fromKey := ResolveContainerProfile("auto", c); !ok || fromKey || p.ID != "sr1010" {
		t.Errorf("ResolveContainerProfile = (%q, ok=%t, keyOnly=%t), want sr1010 from DevInfo", p.ID, ok, fromKey)
	}
	req.ProfileID = "be5100"
	if _, err := BackupStock(ctx, req, deps, nil); err == nil {
		t.Error("pinned be5100 accepted an SR1010 backup")
	}
}

func TestSR1010RejectsCrossModelRestoreBeforeUpload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.bin")
	if err := os.WriteFile(path, syntheticSR1010Backup(t), 0o600); err != nil {
		t.Fatal(err)
	}
	web := &fakeWeb{password: "test-pw", deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100"}}
	req := Request{WorkDir: dir, WebPassword: web.password}
	deps := Deps{NewWeb: func(Request) WebAPI { return web }}
	_, err := RestoreStock(context.Background(), req, deps, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: path,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "不一致") || len(web.uploaded) != 0 || web.rebootWaited != 0 {
		t.Fatalf("cross-model restore: err=%v, uploads=%d, reboots=%d", err, len(web.uploaded), web.rebootWaited)
	}
}
