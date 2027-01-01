package ztecfg

import (
	"bytes"
	"strings"
	"testing"
)

func TestE2633ProfileMetadataAndDisambiguation(t *testing.T) {
	p, ok := ProfileByID("e2633")
	if !ok {
		t.Fatal("ProfileByID(e2633) = false, want true")
	}
	if p.BoardType != "E2633" {
		t.Fatalf("BoardType = %q, want E2633", p.BoardType)
	}
	if p.FirmwareMin != "V1.0.9" {
		t.Fatalf("FirmwareMin = %q, want V1.0.9", p.FirmwareMin)
	}
	if p.SupportTier() != "lite_beta" {
		t.Fatalf("SupportTier = %q, want lite_beta", p.SupportTier())
	}
	if p.EffectiveAutostartMode() != "plugindaemon" {
		t.Fatalf("EffectiveAutostartMode = %q, want plugindaemon", p.EffectiveAutostartMode())
	}
	if !p.UsesPluginDaemonAutostart() {
		t.Fatal("UsesPluginDaemonAutostart = false, want true")
	}
	if !p.TelnetPortEnable {
		t.Fatal("TelnetPortEnable = false, want true")
	}
	caps := p.Capabilities()
	if caps.SSHAuthorizedKeysPath != "/tmpapp/permanent/zteplus-lite/ssh/authorized_keys" {
		t.Fatalf("SSHAuthorizedKeysPath = %q, want /tmpapp/permanent/zteplus-lite/ssh/authorized_keys", caps.SSHAuthorizedKeysPath)
	}
	if caps.LiteArtifactName != "zteplus-lite-arm5.xz" {
		t.Fatalf("LiteArtifactName = %q, want zteplus-lite-arm5.xz", caps.LiteArtifactName)
	}

	// Shared baseboard E1630 disambiguation: E2633 vs E2631 vs SR6105 vs unregistered E1630.
	cases := []struct {
		model   string
		board   string
		wantID  string
		wantHit bool
	}{
		{"ZXHN E2633", "E1630", "e2633", true},
		{"ZXHN E2633", "", "e2633", true},
		{"E2633_YD_UBUS", "E1630", "e2633", true},
		{"ZXHN E2631", "E1630", "e2631", true},
		{"ZXSLC SR6105", "E1630", "sr6105", true},
		{"ZXHN E1630", "E1630", "", false},
	}
	for _, tc := range cases {
		got, hit := ProfileByBoardOrModel(tc.model, tc.board)
		if hit != tc.wantHit || (hit && got.ID != tc.wantID) {
			t.Errorf("ProfileByBoardOrModel(%q, %q) = (%q, %v), want (%q, %v)",
				tc.model, tc.board, got.ID, hit, tc.wantID, tc.wantHit)
		}
	}

	// Key discovery & isolation.
	byKey, ok := ProfileByKey("E2633Key0238002E")
	if !ok || byKey.ID != "e2633" {
		t.Fatalf("ProfileByKey(E2633Key0238002E) = (%q, %v), want (e2633, true)", byKey.ID, ok)
	}
	if !p.AcceptsKey("E2633Key0238002E") {
		t.Fatal("e2633 should accept E2633Key0238002E")
	}
	if p.AcceptsKey("E2631Key13515211") {
		t.Fatal("e2633 must not accept E2631Key13515211")
	}

	// 3-segment Venus firmware isolation from 4-segment retail firmware.
	if !FirmwareSupported("V1.0.9", p.FirmwareMin) {
		t.Fatal("V1.0.9 should satisfy V1.0.9")
	}
	if !FirmwareSupported("V1.0.10", p.FirmwareMin) {
		t.Fatal("V1.0.10 should satisfy V1.0.9")
	}
	if FirmwareSupported("V1.0.8", p.FirmwareMin) {
		t.Fatal("V1.0.8 must not satisfy V1.0.9")
	}
	if FirmwareSupported("V1.0.9", "V1.0.0.7B6.8000") {
		t.Fatal("3-segment V1.0.9 must not cross-match 4-segment E2631 FirmwareMin")
	}
	if FirmwareSupported("V1.0.0.7B6.8000", "V1.0.9") {
		t.Fatal("4-segment V1.0.0.7B6.8000 must not cross-match 3-segment E2633 FirmwareMin")
	}
}

func TestE2633SyntheticRoundTripAndPortEnableTelnet(t *testing.T) {
	p, ok := ProfileByID("e2633")
	if !ok {
		t.Fatal("missing e2633 profile")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1">
  <Row No="0">
    <DM name="CfgLable" val="V1.0.0-3440H"/>
  </Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
  <Row No="0">
    <DM name="TS_Enable" val="0"/>
    <DM name="Wan_Enable" val="0"/>
    <DM name="Lan_Enable" val="0"/>
    <DM name="TS_Port" val="23"/>
    <DM name="TS_UName" val="admin"/>
    <DM name="TS_UPwd" val=""/>
  </Row>
</Tbl>
<Tbl name="PortControl" RowCount="1">
  <Row No="3">
    <DM name="PortValue" val="23"/>
    <DM name="PortEnable" val="0"/>
    <DM name="ServName" val="TELNET"/>
    <DM name="ServIPMode" val="0"/>
    <DM name="PortLANEnable" val="1"/>
  </Row>
</Tbl>
</DB>`)

	blob, err := Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	c, err := DecodeAuto(blob)
	if err != nil {
		t.Fatalf("DecodeAuto: %v", err)
	}
	if c.Key != p.Keys[0].Key {
		t.Fatalf("decoded key = %q, want %q", c.Key, p.Keys[0].Key)
	}
	if err := RoundTripVerify(blob, p.Keys[0]); err != nil {
		t.Fatalf("RoundTripVerify: %v", err)
	}

	st0, err := InspectTelnetProfile(c.XML, p)
	if err != nil {
		t.Fatalf("InspectTelnetProfile(before): %v", err)
	}
	if st0.PortEnabled == nil || *st0.PortEnabled {
		t.Fatalf("PortEnabled before enable = %v, want false", st0.PortEnabled)
	}
	if st0.LANAccessible() {
		t.Fatal("LANAccessible before enable = true, want false")
	}

	edited, changes, err := EnableLANTelnetProfile(c.XML, "SynthPass-1234", p)
	if err != nil {
		t.Fatalf("EnableLANTelnetProfile: %v", err)
	}
	if !strings.Contains(string(edited), `name="PortEnable" val="1"`) {
		t.Fatalf("PortEnable was not set to 1: %s", edited)
	}
	if !strings.Contains(string(edited), `name="ServIPMode" val="0"`) {
		t.Fatalf("ServIPMode should remain untouched on E2633: %s", edited)
	}
	if len(changes) < 7 {
		t.Fatalf("changes count = %d, want >= 7", len(changes))
	}

	st1, err := InspectTelnetProfile(edited, p)
	if err != nil {
		t.Fatalf("InspectTelnetProfile(after enable): %v", err)
	}
	if st1.PortEnabled == nil || !*st1.PortEnabled || !st1.LANAccessible() {
		t.Fatalf("after enable: PortEnabled=%v LANAccessible=%v", st1.PortEnabled, st1.LANAccessible())
	}

	rebuilt, err := VerifyRoundTripAfterEdit(c, edited)
	if err != nil || len(rebuilt) < 72 || !bytes.Equal(rebuilt[:4], []byte{0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("VerifyRoundTripAfterEdit failed: len=%d err=%v", len(rebuilt), err)
	}

	closed, _, err := DisableLANTelnetProfile(edited, p)
	if err != nil {
		t.Fatalf("DisableLANTelnetProfile: %v", err)
	}
	st2, err := InspectTelnetProfile(closed, p)
	if err != nil {
		t.Fatalf("InspectTelnetProfile(after disable): %v", err)
	}
	if st2.PortEnabled == nil || *st2.PortEnabled || st2.LANAccessible() {
		t.Fatalf("after disable: PortEnabled=%v LANAccessible=%v", st2.PortEnabled, st2.LANAccessible())
	}
}
