package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR6211IdentityAndFirmware(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must stay first in DefaultProfiles, got %+v", profiles)
	}

	p, ok := ProfileByID("sr6211")
	if !ok || p.BoardType != "SR6211" || p.DefaultChunkSize() != 65536 {
		t.Fatal("missing or incomplete SR6211 profile")
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("SR6211 Validate(): %v", err)
	}
	if p.SupportTier() != "lite_beta" || p.EffectiveAutostartMode() != "owdpts" ||
		!p.NoPluginPlatform || !p.LitePlatform || !p.StaticDropbearARM64 {
		t.Fatalf("unexpected SR6211 platform settings: tier=%q autostart=%q noPlugin=%v lite=%v arm64=%v",
			p.SupportTier(), p.EffectiveAutostartMode(), p.NoPluginPlatform, p.LitePlatform, p.StaticDropbearARM64)
	}
	if len(p.Keys) != 1 || p.Keys[0].Key != "SR6211Key18416211" || p.Keys[0].IV != "SR6211Iv18416211" {
		t.Fatalf("unexpected SR6211 keys: %+v", p.Keys)
	}
	caps := p.Capabilities()
	if caps.Tier != "lite_beta" || !caps.CanSSH || !caps.CanInstall || caps.InstallProduct != "zteplus-lite-arm64" || !caps.CanLockUpgrade || caps.LiteArtifactName != "zteplus-lite-arm64.xz" {
		t.Fatalf("unexpected SR6211 capabilities: %+v", caps)
	}

	for _, name := range []string{"ZXSLC SR6211", "AX5400Pro+", "AX5400 Pro+", "中兴 AX5400 Pro+", "中兴AX5400Pro+"} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != "sr6211" {
			t.Errorf("ProfileByBoardOrModel(%q) = (%q, %v), want (sr6211, true)", name, got.ID, found)
		}
	}
	// The shared baseboard /proc/capability/boardtype is E3630V10a (AX5400 Pro baseboard),
	// which must NOT resolve to sr6211 on its own nor falsely conflict with it.
	if _, found := ProfileByBoardOrModel("", "type       : E3630V10a\nflag       : 1\n"); found {
		t.Fatal("E3630V10a boardtype must not map to sr6211 (it is an unregistered shared baseboard code)")
	}
	// Plain AX5400 (Pro, ZXHN E3630) must not map to AX5400 Pro+.
	if got, _ := ProfileByBoardOrModel("AX5400", ""); got.ID == "sr6211" {
		t.Fatal("plain AX5400 must not match sr6211")
	}
	if got, _ := ProfileByBoardOrModel("AX5400 Pro+ / ZXSLC SR6110", ""); got.ID != "sr6110" {
		t.Errorf("explicit SR6110 code lost to marketing alias: %q", got.ID)
	}

	if got, found := ProfileByKey("SR6211Key18416211"); !found || got.ID != "sr6211" {
		t.Errorf("ProfileByKey(SR6211Key18416211) = (%q, %v)", got.ID, found)
	}
	be, _ := ProfileByID("be5100")
	if p.AcceptsKey(be.Keys[0].Key) {
		t.Fatal("sr6211 must not accept be5100 primary key")
	}
	sr61, _ := ProfileByID("sr6110")
	if p.AcceptsKey(sr61.Keys[0].Key) || sr61.AcceptsKey(p.Keys[0].Key) {
		t.Fatal("sr6211 and sr6110 must not accept each other's container keys")
	}

	if !FirmwareSupported("V1.0.0.7B6.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.8B1.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.7B5.8000", p.FirmwareMin) {
		t.Errorf("wrong SR6211 firmware floor %q", p.FirmwareMin)
	}
}

func TestSR6211SyntheticStockRoundTrip(t *testing.T) {
	p, ok := ProfileByID("sr6211")
	if !ok {
		t.Fatal("missing SR6211 profile")
	}
	blob, err := Encode([]byte(sampleXML), p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	if err := RoundTripVerify(blob, p.Keys[0]); err != nil {
		t.Fatal(err)
	}
	c, err := DecodeAuto(blob)
	if err != nil || !bytes.Equal(c.XML, []byte(sampleXML)) {
		t.Fatalf("synthetic round trip failed: %v", err)
	}
	if c.Key != "SR6211Key18416211" || c.IV != "SR6211Iv18416211" {
		t.Fatalf("DecodeAuto discovered %q/%q", c.Key, c.IV)
	}
	edited, _, err := EnableLANTelnetProfile(c.XML, "synthetic-test-only", p)
	if err != nil {
		t.Fatal(err)
	}
	state, err := InspectTelnetProfile(edited, p)
	if err != nil || !state.Enabled || !state.LanEnabled || !state.WanField || state.WanEnabled {
		t.Fatalf("expected LAN only, got %+v, err=%v", state, err)
	}
	if _, err := VerifyRoundTripAfterEdit(c, edited); err != nil {
		t.Fatal(err)
	}
}
