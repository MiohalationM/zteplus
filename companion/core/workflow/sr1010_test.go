package workflow

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/telnet"
	"zteplus-companion/core/ztecfg"
)

func syntheticSR1010Backup(t *testing.T) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr1010")
	if !ok {
		t.Fatal("missing sr1010 profile")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR1010"/><DM name="HostName" val="ZXSLC SR1010-test"/></Row></Tbl>
<Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl>
<Tbl name="PortControl"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestSR1010StockBackupIdentity(t *testing.T) {
	p, ok := ztecfg.ProfileByID("sr1010")
	if !ok {
		t.Fatal("missing sr1010 profile")
	}
	blob := syntheticSR1010Backup(t)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR1010", Firmware: "V1.0.0.2B7.8000"},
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
	if report.ProfileID != "sr1010" || report.SupportTier != "full" || len(report.Warnings) != 0 {
		t.Errorf("Inspect = (%q, tier=%q, warnings=%v); want sr1010 full without warnings",
			report.ProfileID, report.SupportTier, report.Warnings)
	}

	backup, err := BackupStock(ctx, req, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !backup.Verified || !backup.CleanStock || backup.ProfileID != "sr1010" {
		t.Errorf("backup = %q, verified=%t, clean=%t; want verified clean sr1010",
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
		t.Fatalf("SR1010 RoundTripVerify failed: %v", err)
	}

	c, err := ztecfg.DecodeAuto(blob)
	if err != nil {
		t.Fatal(err)
	}
	if got, found, fromKey := ResolveContainerProfile("be5100", c); !found || fromKey || got.ID != "sr1010" {
		t.Errorf("ResolveContainerProfile = (%q, found=%t, keyOnly=%t), want (sr1010, true, false)", got.ID, found, fromKey)
	}

	req.ProfileID = "be5100"
	if _, err := BackupStock(ctx, req, deps, nil); err == nil {
		t.Error("pinned be5100 accepted an SR1010 backup")
	}
}

func TestSR1010RejectsCrossModelRestoreBeforeUpload(t *testing.T) {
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
	sr10Blob := syntheticSR1010Backup(t)

	for _, tc := range []struct {
		name   string
		live   string
		backup []byte
	}{
		{"be5100_backup_on_sr1010", "ZXSLC SR1010", beBlob},
		{"sr1010_backup_on_be5100", "ZXSLC SR7100", sr10Blob},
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
				t.Fatalf("cross-model restore: err=%v, uploads=%d, reboots=%d", err, len(web.uploaded), web.rebootWaited)
			}
		})
	}
}

func TestBackupStockTypedNilSSHDoesNotPanic(t *testing.T) {
	var nilSSH *sshclient.Client
	var nilTel *telnet.Client
	if err := nilSSH.Close(); err != nil {
		t.Fatalf("nil sshclient.Close: %v", err)
	}
	if err := nilTel.Close(); err != nil {
		t.Fatalf("nil telnet.Close: %v", err)
	}

	blob := syntheticSR1010Backup(t)
	web := &fakeWeb{
		password:   "test-pw",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR1010", Firmware: "V1.0.0.2B7.8000"},
	}
	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		Probe:  func(context.Context, string, int, time.Duration) bool { return true },
		OpenSSH: func(context.Context, Request) (Transport, error) {
			var typedNil *sshclient.Client
			return typedNil, context.DeadlineExceeded
		},
	}
	req := Request{WorkDir: t.TempDir(), WebPassword: web.password, ProfileID: "sr1010"}
	backup, err := BackupStock(context.Background(), req, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock panicked or failed on typed-nil OpenSSH error: %v", err)
	}
	if !backup.Verified || backup.ProfileID != "sr1010" {
		t.Fatalf("unexpected backup result: %+v", backup)
	}
}
