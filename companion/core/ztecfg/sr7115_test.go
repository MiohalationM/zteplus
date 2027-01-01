package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR7115ProfileMetadataSharedBaseAndIsolation(t *testing.T) {
	p, ok := ProfileByID("sr7115")
	if !ok {
		t.Fatal("sr7115 profile not registered")
	}
	if p.BoardType != "SR7115" || p.FirmwareMin != "V1.0.0.4B8.8000" {
		t.Fatalf("unexpected sr7115 identity: %+v", p)
	}
	if len(p.SharedBoardTypes) != 1 || p.SharedBoardTypes[0] != "E3710P" {
		t.Fatalf("sr7115 SharedBoardTypes = %+v, want [E3710P]", p.SharedBoardTypes)
	}
	if !p.DeclaredKeysOnly || p.NoPluginPlatform || p.LitePlatform || p.SupportTier() != "full" || p.EffectiveAutostartMode() != "plugininfo" {
		t.Fatalf("sr7115 must be full + plugininfo + DeclaredKeysOnly: %+v", p)
	}
	caps := p.Capabilities()
	if caps.Tier != "full" || !caps.CanSSH || !caps.CanInstall || caps.InstallProduct != "zteplus" {
		t.Fatalf("unexpected sr7115 capabilities: %+v", caps)
	}
	be, _ := ProfileByID("be5100")
	if len(p.Keys) != 1 || p.Keys[0] != be.Keys[0] {
		t.Fatalf("sr7115 must declare the single verified shared 4B8 key pair matching be5100.Keys[0]")
	}

	for _, tc := range []struct {
		model, board, want string
		wantOK             bool
	}{
		{"ZXSLC SR7115", "", "sr7115", true},
		{"晴天 BE5100 Pro+", "", "sr7115", true},
		{"晴天BE5100Pro+", "", "sr7115", true},
		{"中兴晴天 BE5100 Pro+", "", "sr7115", true},
		{"晴天 BE5100 Pro+", "type       : E3710P\nflag       : 1\n", "sr7115", true},
		{"晴天BE5100Pro+", "E3710P", "sr7115", true},
		{"晴天 BE5100 Pro+ / ZXSLC SR7115", "", "sr7115", true},
		{"ZXSLC SR7115", "type       : E3710P\nflag       : 1\n", "sr7115", true},
		{"ZXSLC SR7110", "type       : E3710P\nflag       : 1\n", "sr7110", true},
		{"", "SR7115", "sr7115", true},
		{"", "type       : E3710P\nflag       : 1\n", "sr7110", true},
		{"", "E3710P", "sr7110", true},
		{"BE5100 Pro+", "", "sr7110", true},
		{"巡天 BE5100 Pro+", "", "sr7110", true},
		{"中兴晴天 BE5100", "", "", false},
		{"中兴晴天 BE5100 Pro+ Max", "", "", false},
		{"", "SR7110", "sr7110", true},
	} {
		got, found := ProfileByBoardOrModel(tc.model, tc.board)
		if found != tc.wantOK || (found && got.ID != tc.want) {
			t.Errorf("ProfileByBoardOrModel(%q, %q) = (%q, %v), want (%q, %v)", tc.model, tc.board, got.ID, found, tc.want, tc.wantOK)
		}
	}

	if !p.AcceptsBoardType("E3710P") || !p.AcceptsBoardType("type : E3710P\n") || !p.AcceptsBoardType("SR7115") {
		t.Fatal("sr7115 must accept SR7115 and shared baseboard E3710P")
	}
	for _, badBT := range []string{"", "SR7100", "SR7310", "E3710P / SR7100"} {
		if p.AcceptsBoardType(badBT) {
			t.Errorf("sr7115 must reject boardtype %q", badBT)
		}
	}

	// Key ownership: shared primary key stays owned by be5100 for key-only lookup;
	// be5100 secondary fallback keys and other families must not be accepted.
	if owner, ok := ProfileByKey(p.Keys[0].Key); !ok || owner.ID != "be5100" {
		t.Fatalf("ProfileByKey(shared 4B8 key) must stay be5100, got (%q, %v)", owner.ID, ok)
	}
	if !p.AcceptsKey(be.Keys[0].Key) {
		t.Fatal("sr7115 must accept its declared shared key")
	}
	for _, kp := range be.Keys[1:] {
		if p.AcceptsKey(kp.Key) {
			t.Errorf("sr7115 (DeclaredKeysOnly) must reject be5100 fallback key index entry")
		}
	}
	sr7410, _ := ProfileByID("sr7410")
	if p.AcceptsKey(sr7410.Keys[0].Key) {
		t.Fatal("sr7115 must reject sr7410 key")
	}

	if !FirmwareSupported("V1.0.0.4B8.8000", p.FirmwareMin) || FirmwareSupported("V1.0.0.3B7.8000", p.FirmwareMin) {
		t.Fatal("sr7115 FirmwareMin check failed")
	}
}

func TestSR7115SyntheticRoundTripAndTelnetPatch(t *testing.T) {
	p, _ := ProfileByID("sr7115")
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7115"/><DM name="ProductClass" val="ZXSLC SR7115"/><DM name="HostName" val="ZXSLC SR7115-000000"/></Row></Tbl>
<Tbl name="PortControl" RowCount="2"><Row No="0"><DM name="ServName" val="HTTP"/><DM name="ServIPMode" val="3"/></Row><Row No="3"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl>
<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Wan_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row></Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>`)

	blob, err := Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if err := RoundTripVerify(blob, p.Keys[0]); err != nil {
		t.Fatalf("RoundTripVerify: %v", err)
	}
	c, err := DecodeAuto(blob)
	if err != nil {
		t.Fatalf("DecodeAuto: %v", err)
	}
	if !bytes.Equal(c.XML, xmlDoc) || c.ChunkSize != p.DefaultChunkSize() {
		t.Fatal("decoded XML/chunk mismatch")
	}
	patched, changes, err := EnableLANTelnetProfile(c.XML, "SynthTelnet!Pass1", p)
	if err != nil || len(changes) == 0 {
		t.Fatalf("EnableLANTelnetProfile: changes=%+v err=%v", changes, err)
	}
	if !bytes.Contains(patched, []byte(`name="Lan_Enable" val="1"`)) ||
		!bytes.Contains(patched, []byte(`name="TS_Enable" val="1"`)) ||
		!bytes.Contains(patched, []byte(`name="Wan_Enable" val="0"`)) {
		t.Fatal("LAN Telnet patch did not enable LAN-only Telnet")
	}
}
