package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR6001TIdentityAndFirmware(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must stay first in DefaultProfiles, got %+v", profiles)
	}

	p, ok := ProfileByID("sr6001t")
	if !ok {
		t.Fatal("missing sr6001t profile")
	}
	if p.DisplayName != "中兴巡天青春版 AX1500（ZXSLC SR6001_T）" ||
		p.Model != "巡天青春版 AX1500 / ZXSLC SR6001_T" ||
		p.BoardType != "SR6001T" ||
		p.DefaultChunkSize() != 65536 ||
		p.FirmwareMin != "V1.0.0.4B3.8000" {
		t.Fatalf("unexpected SR6001_T identity: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("SR6001_T Validate(): %v", err)
	}
	if p.SupportTier() != "tier1_config" || p.EffectiveAutostartMode() != "none" ||
		!p.NoPluginPlatform || p.LitePlatform ||
		p.SupportsPluginPlatform() || p.SupportsLitePlatform() || p.UsesQDUUAutostart() ||
		p.LiteArtifactKind() != "" || p.LiteArtifactName() != "" {
		t.Fatalf("unexpected SR6001_T platform flags: tier=%q autostart=%q noPlugin=%v lite=%v",
			p.SupportTier(), p.EffectiveAutostartMode(), p.NoPluginPlatform, p.LitePlatform)
	}
	if len(p.Keys) != 1 || p.Keys[0].Key != "SR6001Key80608001" || p.Keys[0].IV != "SR6001Iv80608001" {
		t.Fatalf("unexpected SR6001_T keys: %+v", p.Keys)
	}

	caps := p.Capabilities()
	if caps.Tier != "tier1_config" ||
		caps.CanSSH || caps.CanManageSSHKeys || caps.SSHAuthorizedKeysPath != "" ||
		caps.CanInstall || caps.InstallProduct != "" || caps.LiteArtifactName != "" ||
		caps.CanResetPanelPassword || caps.CanStockTuning ||
		caps.CanLockUpgrade || caps.CanRestoreStandard {
		t.Fatalf("unexpected SR6001_T capabilities: %+v", caps)
	}

	// Positive board / model / alias matches.
	for _, name := range []string{
		"ZXSLC SR6001_T",
		"ZXSLC SR6001_T-test",
		"SR6001_T",
		"SR6001T",
		"巡天青春版AX1500",
		"巡天青春版 AX1500",
		"中兴巡天青春版 AX1500",
		"AX1500",
		"巡天青春版 AX1500 / ZXSLC SR6001_T",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(%q, \"\") = (%q, %v), want (sr6001t, true)", name, got.ID, found)
		}
	}
	for _, board := range []string{"SR6001T", "SR6001_T", "type       : SR6001T\nflag       : 1\n"} {
		if got, found := ProfileByBoardOrModel("", board); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(\"\", %q) = (%q, %v), want (sr6001t, true)", board, got.ID, found)
		}
	}

	// Negative / variant labels must NOT match sr6001t.
	for _, name := range []string{
		"ZXSLC SR6001_X",
		"SR6001",
		"SR6001A",
		"SR6001_TA",
		"SR6001_T_X",
		"AX1500 / ZXSLC SR6001_X",
		"巡天青春版AX1500 / ZXSLC SR6001_X",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported model %q matched %q", name, got.ID)
		}
	}
	for _, board := range []string{"SR6001", "SR6001_X", "SR6001A", "SR6001_T_X"} {
		if got, found := ProfileByBoardOrModel("", board); found {
			t.Errorf("unsupported board %q matched %q", board, got.ID)
		}
	}
	if got, found := ProfileByBoardOrModel("AX1500 / ZXSLC SR7410", ""); !found || got.ID != "sr7410" {
		t.Errorf("explicit SR7410 code lost to AX1500 alias: (%q, %v)", got.ID, found)
	}

	// Key ownership & cross-family isolation from be5100 / e2631 / sr6110.
	if got, found := ProfileByKey("SR6001Key80608001"); !found || got.ID != "sr6001t" {
		t.Errorf("ProfileByKey(SR6001Key80608001) = (%q, %v), want (sr6001t, true)", got.ID, found)
	}
	be, ok := ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	for _, kp := range be.Keys {
		if kp.Key == "SR6001Key80608001" {
			t.Fatal("be5100.Keys must not contain SR6001Key80608001")
		}
	}
	if !p.AcceptsKey("SR6001Key80608001") {
		t.Fatal("sr6001t must accept SR6001Key80608001")
	}
	if p.AcceptsKey("SR6001Key99999999") {
		t.Fatal("sr6001t must not accept undeclared SR6001 non-T key")
	}
	if be.AcceptsKey("SR6001Key80608001") {
		t.Fatal("be5100 must not accept SR6001Key80608001")
	}
	if p.AcceptsKey(be.Keys[0].Key) {
		t.Fatal("sr6001t must not accept be5100 primary key")
	}

	// Firmware baseline checks.
	if !FirmwareSupported("V1.0.0.4B3.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.4B4.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.5B1.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.4B2.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.3B9.8000", p.FirmwareMin) {
		t.Errorf("wrong SR6001_T firmware floor %q", p.FirmwareMin)
	}
}

func TestSR6001TSyntheticStockRoundTripAndTelnetToggle(t *testing.T) {
	p, ok := ProfileByID("sr6001t")
	if !ok {
		t.Fatal("missing sr6001t profile")
	}
	blob, err := Encode([]byte(sampleXML), p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if err := RoundTripVerify(blob, p.Keys[0]); err != nil {
		t.Fatalf("RoundTripVerify: %v", err)
	}
	c, err := DecodeAuto(blob)
	if err != nil || !bytes.Equal(c.XML, []byte(sampleXML)) {
		t.Fatalf("DecodeAuto synthetic round-trip failed: %v", err)
	}
	if c.Key != "SR6001Key80608001" || c.IV != "SR6001Iv80608001" {
		t.Fatalf("DecodeAuto discovered %q/%q, want SR6001Key80608001/SR6001Iv80608001", c.Key, c.IV)
	}

	edited, changes, err := EnableLANTelnetProfile(c.XML, "SynthPass-6001", p)
	if err != nil {
		t.Fatalf("EnableLANTelnetProfile: %v", err)
	}
	if len(changes) == 0 {
		t.Fatal("expected EnableLANTelnetProfile to report changes")
	}
	rebuiltOn, err := VerifyRoundTripAfterEdit(c, edited)
	if err != nil {
		t.Fatalf("VerifyRoundTripAfterEdit(enable): %v", err)
	}
	decodedOn, err := DecodeAuto(rebuiltOn)
	if err != nil {
		t.Fatalf("DecodeAuto(enabled): %v", err)
	}
	stOn, err := InspectTelnetProfile(decodedOn.XML, p)
	if err != nil || !stOn.Enabled || !stOn.LanEnabled || !stOn.WanField || stOn.WanEnabled || !stOn.ServIPModeKnown || stOn.ServIPMode != 1 {
		t.Fatalf("expected LAN-only telnet enabled, got %+v, err=%v", stOn, err)
	}

	disabled, offChanges, err := DisableLANTelnetProfile(decodedOn.XML, p)
	if err != nil {
		t.Fatalf("DisableLANTelnetProfile: %v", err)
	}
	if len(offChanges) == 0 {
		t.Fatal("expected DisableLANTelnetProfile to report changes")
	}
	rebuiltOff, err := VerifyRoundTripAfterEdit(decodedOn, disabled)
	if err != nil {
		t.Fatalf("VerifyRoundTripAfterEdit(disable): %v", err)
	}
	decodedOff, err := DecodeAuto(rebuiltOff)
	if err != nil {
		t.Fatalf("DecodeAuto(disabled): %v", err)
	}
	stOff, err := InspectTelnetProfile(decodedOff.XML, p)
	if err != nil || stOff.Enabled || stOff.LanEnabled || stOff.WanEnabled || !stOff.ServIPModeKnown || stOff.ServIPMode != 0 {
		t.Fatalf("expected telnet fully disabled, got %+v, err=%v", stOff, err)
	}
}
