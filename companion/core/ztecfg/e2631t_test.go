package ztecfg

import (
	"bytes"
	"testing"
)

func TestE2631TIdentityAndFirmware(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must stay first in DefaultProfiles, got %+v", profiles)
	}

	p, ok := ProfileByID("e2631t")
	if !ok {
		t.Fatal("missing e2631t profile")
	}
	if p.DisplayName != "中兴巡天 AX3000T（ZXHN E2631_T）" ||
		p.Model != "巡天 AX3000T / ZXHN E2631_T" ||
		p.BoardType != "E2631T" ||
		p.DefaultChunkSize() != 65536 ||
		p.FirmwareMin != "V1.0.0.8B6.8000" {
		t.Fatalf("unexpected E2631_T identity: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("E2631_T Validate(): %v", err)
	}
	if p.SupportTier() != "tier1_config" || p.EffectiveAutostartMode() != "none" ||
		!p.NoPluginPlatform || p.LitePlatform ||
		p.SupportsPluginPlatform() || p.SupportsLitePlatform() || p.UsesQDUUAutostart() ||
		p.LiteArtifactKind() != "" || p.LiteArtifactName() != "" {
		t.Fatalf("unexpected E2631_T platform flags: tier=%q autostart=%q noPlugin=%v lite=%v",
			p.SupportTier(), p.EffectiveAutostartMode(), p.NoPluginPlatform, p.LitePlatform)
	}
	if len(p.Keys) != 1 || p.Keys[0].Key != "E2631Key80268031" || p.Keys[0].IV != "E2631Iv80268031" {
		t.Fatalf("unexpected E2631_T keys: %+v", p.Keys)
	}

	caps := p.Capabilities()
	if caps.Tier != "tier1_config" ||
		caps.CanSSH || caps.CanManageSSHKeys || caps.SSHAuthorizedKeysPath != "" ||
		caps.CanInstall || caps.InstallProduct != "" || caps.LiteArtifactName != "" ||
		caps.CanResetPanelPassword || caps.CanStockTuning ||
		caps.CanLockUpgrade || caps.CanRestoreStandard {
		t.Fatalf("unexpected E2631_T capabilities: %+v", caps)
	}

	// Positive board / model / alias matches.
	for _, name := range []string{
		"ZXHN E2631_T",
		"ZXHN E2631_T-test",
		"E2631_T",
		"E2631T",
		"巡天AX3000T",
		"巡天 AX3000T",
		"中兴巡天 AX3000T",
		"AX3000T",
		"巡天 AX3000T / ZXHN E2631_T",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(%q, \"\") = (%q, %v), want (e2631t, true)", name, got.ID, found)
		}
	}
	for _, board := range []string{"E2631T", "E2631_T", "type       : E2631T\nflag       : 1\n"} {
		if got, found := ProfileByBoardOrModel("", board); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(\"\", %q) = (%q, %v), want (e2631t, true)", board, got.ID, found)
		}
	}

	// Non-collision with e2631 (ZXHN E2631 / E1630 / AX3000).
	for _, name := range []string{"ZXHN E2631", "E2631", "AX3000", "中兴巡天 AX3000"} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != "e2631" {
			t.Errorf("ProfileByBoardOrModel(%q, \"\") = (%q, %v), want (e2631, true)", name, got.ID, found)
		}
	}
	for _, board := range []string{"E1630", "E2631", "type : E1630\ncpuname : ZX279128R"} {
		if got, found := ProfileByBoardOrModel("", board); !found || got.ID != "e2631" {
			t.Errorf("ProfileByBoardOrModel(\"\", %q) = (%q, %v), want (e2631, true)", board, got.ID, found)
		}
	}

	// Negative / variant labels must NOT match e2631t or e2631.
	for _, name := range []string{
		"ZXHN E2631_X",
		"E2631A",
		"E2631_TA",
		"E2631_T_X",
		"AX3000T / ZXHN E2631_X",
		"巡天AX3000T / ZXHN E2631_X",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported model %q matched %q", name, got.ID)
		}
	}
	for _, board := range []string{"E2631_X", "E2631A", "E2631_T_X"} {
		if got, found := ProfileByBoardOrModel("", board); found {
			t.Errorf("unsupported board %q matched %q", board, got.ID)
		}
	}
	if got, found := ProfileByBoardOrModel("AX3000T / ZXSLC SR7410", ""); !found || got.ID != "sr7410" {
		t.Errorf("explicit SR7410 code lost to AX3000T alias: (%q, %v)", got.ID, found)
	}

	// Key ownership & isolation between E2631Key80268031 and E2631Key13515211.
	if got, found := ProfileByKey("E2631Key80268031"); !found || got.ID != "e2631t" {
		t.Errorf("ProfileByKey(E2631Key80268031) = (%q, %v), want (e2631t, true)", got.ID, found)
	}
	if got, found := ProfileByKey("E2631Key13515211"); !found || got.ID != "e2631" {
		t.Errorf("ProfileByKey(E2631Key13515211) = (%q, %v), want (e2631, true)", got.ID, found)
	}
	be, ok := ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	e26, ok := ProfileByID("e2631")
	if !ok {
		t.Fatal("missing e2631 profile")
	}
	for _, kp := range be.Keys {
		if kp.Key == "E2631Key80268031" {
			t.Fatal("be5100.Keys must not contain E2631Key80268031")
		}
	}
	if !p.AcceptsKey("E2631Key80268031") {
		t.Fatal("e2631t must accept E2631Key80268031")
	}
	if p.AcceptsKey("E2631Key13515211") {
		t.Fatal("e2631t must not accept e2631 key E2631Key13515211")
	}
	if e26.AcceptsKey("E2631Key80268031") {
		t.Fatal("e2631 must not accept e2631t key E2631Key80268031")
	}
	if !e26.AcceptsKey("E2631Key13515211") {
		t.Fatal("e2631 must continue accepting E2631Key13515211")
	}
	if p.AcceptsKey("E2631Key99999999") {
		t.Fatal("e2631t must not accept undeclared E2631 non-T key")
	}
	if be.AcceptsKey("E2631Key80268031") {
		t.Fatal("be5100 must not accept E2631Key80268031")
	}
	if p.AcceptsKey(be.Keys[0].Key) {
		t.Fatal("e2631t must not accept be5100 primary key")
	}

	// Firmware baseline checks.
	if !FirmwareSupported("V1.0.0.8B6.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.8B7.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.9B1.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.8B5.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.7B9.8000", p.FirmwareMin) {
		t.Errorf("wrong E2631_T firmware floor %q", p.FirmwareMin)
	}
}

func TestE2631TSyntheticStockRoundTripAndTelnetToggle(t *testing.T) {
	p, ok := ProfileByID("e2631t")
	if !ok {
		t.Fatal("missing e2631t profile")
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
	if c.Key != "E2631Key80268031" || c.IV != "E2631Iv80268031" {
		t.Fatalf("DecodeAuto discovered %q/%q, want E2631Key80268031/E2631Iv80268031", c.Key, c.IV)
	}

	edited, changes, err := EnableLANTelnetProfile(c.XML, "SynthPass-2631T", p)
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
