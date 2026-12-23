package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR7011ProfileRegistrationAndIsolation(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must remain first in DefaultProfiles(), got %+v", profiles)
	}

	// Existing profiles retain zero-value defaults for the SR7011-specific flags
	// (while e2631 explicitly exports its verified "owdpts" autostart mode).
	for _, id := range []string{"be5100", "sr7110", "sr7310", "sr7410", "e2631"} {
		p, ok := ProfileByID(id)
		if !ok {
			t.Fatalf("existing profile %q missing", id)
		}
		if id == "e2631" {
			if p.EffectiveAutostartMode() != "owdpts" || p.UsesQDUUAutostart() || p.StaticDropbearARM64 || p.DirectFlashELF || p.BusyBoxPath != "" {
				t.Fatalf("e2631 autostart/flags mismatch: %+v", p)
			}
			continue
		}
		if p.AutostartMode != "" || p.StaticDropbearARM64 || p.DirectFlashELF || p.BusyBoxPath != "" {
			t.Fatalf("existing profile %q unexpectedly gained SR7011 flags: %+v", id, p)
		}
		if p.EffectiveAutostartMode() != "plugininfo" || p.UsesQDUUAutostart() || p.EffectiveBusyBox() != "/lxc/lxclower/bin/busybox" {
			t.Fatalf("existing profile %q helpers changed: mode=%q qduu=%v bb=%q",
				id, p.EffectiveAutostartMode(), p.UsesQDUUAutostart(), p.EffectiveBusyBox())
		}
	}

	sr, ok := ProfileByID("sr7011")
	if !ok {
		t.Fatal("sr7011 profile not registered")
	}
	if err := sr.Validate(); err != nil {
		t.Fatalf("sr7011.Validate(): %v", err)
	}
	if sr.BoardType != "SR7011" || sr.FirmwareMin != "V1.0.0.2B4.8000" {
		t.Fatalf("unexpected sr7011 identity: board=%q fwmin=%q", sr.BoardType, sr.FirmwareMin)
	}
	if sr.EffectiveAutostartMode() != "qduu" || !sr.UsesQDUUAutostart() ||
		!sr.StaticDropbearARM64 || !sr.DirectFlashELF || sr.EffectiveBusyBox() != "/bin/busybox" {
		t.Fatalf("unexpected sr7011 platform flags: %+v", sr)
	}
	caps := sr.Capabilities()
	if caps.Tier != "full" || !caps.CanSSH || !caps.CanManageSSHKeys ||
		caps.SSHAuthorizedKeysPath != "/Plugin/ssh32/dbd/authorized_keys" ||
		!caps.CanInstall || caps.InstallProduct != "zteplus" ||
		!caps.CanResetPanelPassword || !caps.CanStockTuning ||
		!caps.CanLockUpgrade || !caps.CanRestoreStandard {
		t.Fatalf("unexpected sr7011 capabilities: %+v", caps)
	}

	// Board / model / alias auto-detection without shadowing siblings.
	cases := []struct {
		model     string
		boardType string
		wantID    string
	}{
		{"", "SR7011", "sr7011"},
		{"", "type       : SR7011", "sr7011"},
		{"ZXSLC SR7011", "", "sr7011"},
		{"BE3600 Pro", "", "sr7011"},
		{"BE3600Pro", "", "sr7011"},
		{"SR7010", "", "sr7011"},
		{"BE5100 Pro+", "", "sr7110"},
		{"BE5100", "", "be5100"},
	}
	for _, tc := range cases {
		got, found := ProfileByBoardOrModel(tc.model, tc.boardType)
		if !found || got.ID != tc.wantID {
			t.Errorf("ProfileByBoardOrModel(%q, %q) = (%q, %v), want (%q, true)",
				tc.model, tc.boardType, got.ID, found, tc.wantID)
		}
	}

	// Key ownership & cross-family isolation.
	byKey, ok := ProfileByKey("SR7010Key80718010")
	if !ok || byKey.ID != "sr7011" {
		t.Fatalf("ProfileByKey(SR7010Key80718010) = (%q, %v), want (sr7011, true)", byKey.ID, ok)
	}
	if !sr.AcceptsKey("SR7010Key80718010") {
		t.Fatal("sr7011 should accept SR7010Key80718010")
	}
	if sr.AcceptsKey("SR7110Key80718010") {
		t.Fatal("sr7011 must reject SR7110Key80718010")
	}
	be, _ := ProfileByID("be5100")
	if be.AcceptsKey("SR7010Key80718010") {
		t.Fatal("be5100 must reject SR7010Key80718010")
	}

	// Firmware version gate.
	if FirmwareSupported("V1.0.0.1B9.8000", sr.FirmwareMin) {
		t.Fatal("expected V1.0.0.1B9.8000 to be rejected on sr7011")
	}
	if !FirmwareSupported("V1.0.0.2B4.8000", sr.FirmwareMin) {
		t.Fatal("expected V1.0.0.2B4.8000 to be accepted on sr7011")
	}
	if !FirmwareSupported("V1.0.0.3B1.8000", sr.FirmwareMin) {
		t.Fatal("expected V1.0.0.3B1.8000 to be accepted on sr7011")
	}
}

func TestSR7011SyntheticConfigRoundTripAndTelnetToggle(t *testing.T) {
	sr, ok := ProfileByID("sr7011")
	if !ok {
		t.Fatal("sr7011 profile missing")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1">
<Row No="0">
<DM name="ModelName" val="BE3600 Pro"/>
<DM name="HostName" val="ZXSLC SR7011-000000"/>
</Row>
</Tbl>
<Tbl name="QDCfg" RowCount="1">
<Row No="0">
<DM name="QdUUplugindEnable" val="0"/>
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
</DB>
`)
	blob, err := Encode(xmlDoc, sr.Keys[0], sr.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := DecodeAuto(blob)
	if err != nil {
		t.Fatalf("DecodeAuto: %v", err)
	}
	if decoded.Key != sr.Keys[0].Key || decoded.IV != sr.Keys[0].IV {
		t.Fatalf("decoded key/iv = (%q, %q), want (%q, %q)", decoded.Key, decoded.IV, sr.Keys[0].Key, sr.Keys[0].IV)
	}
	if !bytes.Equal(decoded.XML, xmlDoc) {
		t.Fatal("decoded XML mismatch")
	}
	if err := RoundTripVerify(blob, sr.Keys[0]); err != nil {
		t.Fatalf("RoundTripVerify: %v", err)
	}

	edited, changes, err := EnableLANTelnetProfile(decoded.XML, "SynthPass-1234", sr)
	if err != nil {
		t.Fatalf("EnableLANTelnetProfile: %v", err)
	}
	if len(changes) == 0 {
		t.Fatal("expected EnableLANTelnetProfile to report changes")
	}
	rebuilt, err := VerifyRoundTripAfterEdit(decoded, edited)
	if err != nil {
		t.Fatalf("VerifyRoundTripAfterEdit: %v", err)
	}
	reDecoded, err := DecodeAuto(rebuilt)
	if err != nil {
		t.Fatalf("DecodeAuto(rebuilt): %v", err)
	}
	st, err := InspectTelnetProfile(reDecoded.XML, sr)
	if err != nil {
		t.Fatalf("InspectTelnetProfile: %v", err)
	}
	if !st.LANAccessible() || st.WanEnabled {
		t.Fatalf("expected LAN-only telnet enabled, got %+v", st)
	}
	disabled, _, err := DisableLANTelnetProfile(reDecoded.XML, sr)
	if err != nil {
		t.Fatalf("DisableLANTelnetProfile: %v", err)
	}
	stOff, err := InspectTelnetProfile(disabled, sr)
	if err != nil {
		t.Fatalf("InspectTelnetProfile(disabled): %v", err)
	}
	if stOff.Enabled || stOff.LanEnabled || stOff.WanEnabled || stOff.ServIPMode != 0 {
		t.Fatalf("expected telnet fully disabled, got %+v", stOff)
	}
}
