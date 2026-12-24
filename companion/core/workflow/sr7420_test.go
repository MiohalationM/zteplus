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

// Stock SR7420 2B4 shares the SR7410 container format. The stock export can
// identify the Max only by DevInfo.HostName, without ModelName or ProductClass.
func syntheticBE7200Backup(t *testing.T, board string) []byte {
	t.Helper()
	pro, _ := ztecfg.ProfileByID("sr7410")
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo"><Row No="0"><DM name="HostName" val="ZXSLC ` + board + `-test"/></Row></Tbl>
<Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PortControl"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>`)
	blob, err := ztecfg.Encode(xmlDoc, pro.Keys[0], pro.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestSR7420StockBackupIdentity(t *testing.T) {
	blob := syntheticBE7200Backup(t, "SR7420")
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7420", Firmware: "V1.0.0.2B4.8000"},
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
		t.Fatal(err)
	}
	if report.ProfileID != "sr7420" || len(report.Warnings) != 0 {
		t.Errorf("Inspect = %q, %v; want sr7420 without a firmware warning", report.ProfileID, report.Warnings)
	}
	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "sr7420" {
		t.Errorf("backup = %q, verified=%t; want verified sr7420", backup.ProfileID, backup.Verified)
	}
	c, err := ztecfg.DecodeAuto(blob)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok, fromKey := ResolveContainerProfile("sr7410", c); !ok || fromKey || p.ID != "sr7420" {
		t.Errorf("stale Pro+ manifest won over DevInfo: profile=%q, ok=%t, keyOnly=%t", p.ID, ok, fromKey)
	}
	req.ProfileID = "sr7410"
	if _, err := BackupStock(ctx, req, deps, nil); err == nil {
		t.Error("pinned Pro+ accepted a Max backup")
	}
}

func TestBE7200RejectsSiblingRestoreBeforeUpload(t *testing.T) {
	for _, tc := range []struct{ live, backup string }{
		{"SR7420", "SR7410"},
		{"SR7410", "SR7420"},
	} {
		t.Run(tc.live, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.bin")
			if err := os.WriteFile(path, syntheticBE7200Backup(t, tc.backup), 0o600); err != nil {
				t.Fatal(err)
			}
			web := &fakeWeb{password: "test-pw", deviceInfo: WebDeviceInfo{Model: "ZXSLC " + tc.live}}
			req := Request{WorkDir: dir, WebPassword: web.password}
			deps := Deps{NewWeb: func(Request) WebAPI { return web }}
			_, err := RestoreStock(context.Background(), req, deps, RestoreOptions{
				Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: path,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "不一致") || len(web.uploaded) != 0 || web.rebootWaited != 0 {
				t.Fatalf("cross-model restore: err=%v, uploads=%d, reboots=%d", err, len(web.uploaded), web.rebootWaited)
			}
		})
	}
}
