package workflow

import (
	"context"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR7115Blob(t *testing.T, modelName, hostName string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr7115")
	if !ok {
		t.Fatal("sr7115 profile missing")
	}
	xmlDoc := []byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="` + modelName + `"/><DM name="ProductClass" val="` + modelName + `"/><DM name="HostName" val="` + hostName + `"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row></Tbl><Tbl name="PluginInfo" RowCount="0"/></DB>`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestSR7115SharedKeyAndSharedBaseboardResolution(t *testing.T) {
	blob := syntheticSR7115Blob(t, "ZXSLC SR7115", "ZXSLC SR7115-000000")
	c, err := ztecfg.DecodeAuto(blob)
	if err != nil {
		t.Fatal(err)
	}
	if prof, ok, fromKey := ResolveContainerProfile("auto", c); !ok || prof.ID != "sr7115" || fromKey {
		t.Fatalf("ResolveContainerProfile(sr7115 auto) = (%q, %v, %v), want (sr7115, true, false)", prof.ID, ok, fromKey)
	}
	for _, other := range []string{"be5100", "sr7310", "sr7110"} {
		if prof, ok, _ := ResolveContainerProfile(other, c); !ok || prof.ID != "sr7115" {
			t.Fatalf("ResolveContainerProfile(%q manifest on SR7115 DevInfo) = (%q, %v), want sr7115", other, prof.ID, ok)
		}
	}

	p10, _ := ztecfg.ProfileByID("sr7110")
	xml10 := []byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/><DM name="HostName" val="ZXSLC SR7110-000000"/></Row></Tbl></DB>`)
	b10, err := ztecfg.Encode(xml10, p10.Keys[0], p10.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	c10, err := ztecfg.DecodeAuto(b10)
	if err != nil {
		t.Fatal(err)
	}
	if prof, ok, _ := ResolveContainerProfile("auto", c10); !ok || prof.ID != "sr7110" {
		t.Fatalf("SR7110 DevInfo resolved to %q (ok=%v), want sr7110", prof.ID, ok)
	}

	sharedBT := "type       : E3710P\nflag       : 1\n"
	sh15 := newFakeShell()
	sh15.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7115"/><DM name="ProductClass" val="ZXSLC SR7115"/><DM name="HostName" val="ZXSLC SR7115-000000"/></Row></Tbl>`, code: 0}
	if got, ok := probeTransportProfile(context.Background(), sh15, sharedBT); !ok || got.ID != "sr7115" {
		t.Fatalf("probeTransportProfile(SR7115 on E3710P) = (%q, %v), want sr7115", got.ID, ok)
	}
	sh10 := newFakeShell()
	sh10.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/></Row></Tbl>`, code: 0}
	if got, ok := probeTransportProfile(context.Background(), sh10, sharedBT); !ok || got.ID != "sr7110" {
		t.Fatalf("probeTransportProfile(SR7110 on E3710P) = (%q, %v), want sr7110", got.ID, ok)
	}
	if got, ok := probeTransportProfile(context.Background(), nil, sharedBT); !ok || got.ID != "sr7110" {
		t.Fatalf("probeTransportProfile(nil on E3710P) = (%q, %v), want primary owner sr7110", got.ID, ok)
	}
}

func TestSR7115AutoBackupAndRestoreGuards(t *testing.T) {
	blob := syntheticSR7115Blob(t, "ZXSLC SR7115", "ZXSLC SR7115-000000")
	deps := Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{
				password:   "test-pw",
				configBlob: blob,
				deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7115", Firmware: "V1.0.0.4B8.8000"},
			}
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
	}
	res, err := BackupStock(context.Background(), Request{
		Host: "192.168.5.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "auto",
	}, deps, nil)
	if err != nil {
		t.Fatalf("BackupStock(auto SR7115): %v", err)
	}
	if res.ProfileID != "sr7115" || !res.CleanStock {
		t.Fatalf("BackupStock(auto SR7115) = (%q, %v), want (sr7115, true)", res.ProfileID, res.CleanStock)
	}
	ins := &InspectResult{Host: "192.168.5.1", ProfileID: "sr7115", Model: "ZXSLC SR7115", Firmware: "V1.0.0.4B8.8000"}
	if !PopulateInspectFromConfigBin(ins, res.ConfigPath, "") || ins.ProfileID != "sr7115" {
		t.Fatalf("PopulateInspectFromConfigBin clobbered SR7115 profile: %+v", ins)
	}

	p15, _ := ztecfg.ProfileByID("sr7115")
	sharedBT := "type       : E3710P\n"
	if err := verifyRestoreBackupIdentity("sr7115", sharedBT, "sr7115", p15.Keys[0].Key, false, "V1.0.0.4B8.8000", "V1.0.0.4B8.8000"); err != nil {
		t.Fatalf("own SR7115 backup on E3710P rejected: %v", err)
	}
	for _, other := range []string{"be5100", "sr7310", "sr7110"} {
		if err := verifyRestoreBackupIdentity("sr7115", sharedBT, other, p15.Keys[0].Key, false, "V1.0.0.4B8.8000", "V1.0.0.4B8.8000"); err == nil {
			t.Fatalf("%s backup must be rejected on pinned sr7115 target", other)
		}
		if err := verifyRestoreBackupIdentity(other, sharedBT, "sr7115", p15.Keys[0].Key, false, "V1.0.0.4B8.8000", "V1.0.0.4B8.8000"); err == nil {
			t.Fatalf("sr7115 backup must be rejected on pinned %s target", other)
		}
	}
	if err := verifyRestoreBackupIdentity("sr7115", "type : SR7100\n", "sr7115", p15.Keys[0].Key, false, "V1.0.0.4B8.8000", "V1.0.0.4B8.8000"); err == nil {
		t.Fatal("sr7115 backup must be rejected on SR7100 boardtype")
	}
}

func TestSR7115SSHOnlyInspectDisambiguatesSharedE3710P(t *testing.T) {
	sharedBT := "type       : E3710P\nflag       : 1\n"
	cases := []struct {
		name     string
		devModel string
		wantID   string
	}{
		{"sr7115 via DevInfo without WebPassword", "ZXSLC SR7115", "sr7115"},
		{"sr7110 via DevInfo without WebPassword", "ZXSLC SR7110", "sr7110"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			xmlDoc := []byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="` + tc.devModel + `"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl>`)
			p, _ := ztecfg.ProfileByID("sr7115")
			blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
			if err != nil {
				t.Fatal(err)
			}
			web := &fakeWeb{
				password:   "test-pw",
				configBlob: blob,
				deviceInfo: WebDeviceInfo{Model: tc.devModel, Firmware: "V1.0.0.4B8.8000"},
			}
			sh := newFakeShell()
			sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: sharedBT, code: 0}
			sh.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="` + tc.devModel + `"/></Row></Tbl>`, code: 0}
			deps := Deps{
				NewWeb:  func(Request) WebAPI { return web },
				OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
				Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
			}
			res, err := Inspect(context.Background(), Request{Host: "192.168.5.1", ProfileID: "auto"}, deps, nil)
			if err != nil {
				t.Fatalf("Inspect(ssh-only) error: %v", err)
			}
			if res.ProfileID != tc.wantID || res.Unregistered {
				t.Fatalf("Inspect(ssh-only) profile_id=%q unregistered=%v, want %q", res.ProfileID, res.Unregistered, tc.wantID)
			}
		})
	}
}

func TestSSHOnlyInspectRejectsUnregisteredSharedBaseboardAndKeepsMarketingWebMatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		boardType string
		devModel  string
	}{
		{"unregistered SR7999 on shared E3710P", "type       : E3710P\nflag       : 1\n", "ZXSLC SR7999"},
		{"unregistered carrier E1630 on shared E1630", "type       : E1630\nflag       : 1\n", "ZXHN E1630"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := newFakeShell()
			sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: tc.boardType, code: 0}
			sh.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="` + tc.devModel + `"/></Row></Tbl>`, code: 0}
			deps := Deps{
				OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
				Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
			}
			res, err := Inspect(context.Background(), Request{Host: "192.168.5.1", ProfileID: "auto"}, deps, nil)
			if err != nil {
				t.Fatalf("Inspect(%s) error: %v", tc.name, err)
			}
			if !res.Unregistered || res.ProfileID != "" {
				t.Fatalf("Inspect(%s) = (profile_id=%q unregistered=%v), want unregistered", tc.name, res.ProfileID, res.Unregistered)
			}
		})
	}

	t.Run("web marketing name keeps sr7115 on shared E3710P when DevInfo probe fails", func(t *testing.T) {
		sh := newFakeShell()
		sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type       : E3710P\nflag       : 1\n", code: 0}
		sh.commands["sendcmd 1 DB p DevInfo 2>/dev/null"] = fakeResult{stdout: "", code: 1}
		web := &fakeWeb{
			password:   "test-pw",
			deviceInfo: WebDeviceInfo{Model: "中兴晴天 BE5100 Pro+", Firmware: "V1.0.0.4B8.8000"},
		}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(_ context.Context, _ string, port int, _ time.Duration) bool { return port == SSHPort },
		}
		res, err := Inspect(context.Background(), Request{Host: "192.168.5.1", WebPassword: "test-pw", ProfileID: "auto"}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect error: %v", err)
		}
		if res.ProfileID != "sr7115" || res.Unregistered {
			t.Fatalf("Inspect = (profile_id=%q unregistered=%v), want sr7115", res.ProfileID, res.Unregistered)
		}
	})
}
