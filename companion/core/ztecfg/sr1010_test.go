package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR1010IdentityAndFirmware(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must stay first in DefaultProfiles, got %+v", profiles)
	}

	p, ok := ProfileByID("sr1010")
	if !ok || p.BoardType != "SR1010" || p.DefaultChunkSize() != 65536 {
		t.Fatal("missing or incomplete SR1010 profile")
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("SR1010 Validate(): %v", err)
	}
	if p.SupportTier() != "full" || p.EffectiveAutostartMode() != "plugininfo" || p.NoPluginPlatform || p.LitePlatform {
		t.Fatalf("unexpected SR1010 platform settings: tier=%q autostart=%q noPlugin=%v lite=%v",
			p.SupportTier(), p.EffectiveAutostartMode(), p.NoPluginPlatform, p.LitePlatform)
	}
	if len(p.Keys) != 1 || p.Keys[0].Key != "SR1010Key05100001" || p.Keys[0].IV != "SR1010Iv05100001" {
		t.Fatalf("unexpected SR1010 keys: %+v", p.Keys)
	}

	for _, name := range []string{
		"ZXSLC SR1010",
		"ZXSLC SR1010-test",
		"星云 MAX",
		"中兴星云 MAX",
		"星云MAX",
		"中兴星云MAX",
		"NebulaMax",
		"星云 MAX / ZXSLC SR1010",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(%q, \"\") = (%q, %v), want (sr1010, true)", name, got.ID, found)
		}
	}
	for _, board := range []string{"SR1010", "type       : SR1010\nflag       : 1\n"} {
		if got, found := ProfileByBoardOrModel("", board); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(\"\", %q) = (%q, %v), want (sr1010, true)", board, got.ID, found)
		}
	}
	for _, name := range []string{
		"SR1010A",
		"星云 MAX / ZXSLC SR1010A",
		"星云MAX / ZXSLC SR1010A",
		"星云MAX2",
		"星云",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported %q matched %q", name, got.ID)
		}
	}
	if got, found := ProfileByBoardOrModel("", "SR1010A"); found {
		t.Errorf("unsupported board SR1010A matched %q", got.ID)
	}
	if got, _ := ProfileByBoardOrModel("星云MAX / ZXSLC SR7410", ""); got.ID != "sr7410" {
		t.Errorf("explicit SR7410 code lost to a marketing alias: %q", got.ID)
	}

	if got, found := ProfileByKey("SR1010Key05100001"); !found || got.ID != "sr1010" {
		t.Errorf("ProfileByKey(SR1010Key05100001) = (%q, %v), want (sr1010, true)", got.ID, found)
	}
	be, ok := ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	for _, kp := range be.Keys {
		if kp.Key == "SR1010Key05100001" {
			t.Fatal("be5100.Keys must not contain SR1010Key05100001")
		}
	}
	if !p.AcceptsKey("SR1010Key05100001") {
		t.Fatal("sr1010 must accept its own key")
	}
	if be.AcceptsKey("SR1010Key05100001") {
		t.Fatal("be5100 must not accept SR1010Key05100001")
	}
	if p.AcceptsKey(be.Keys[0].Key) {
		t.Fatal("sr1010 must not accept be5100 primary key")
	}

	if !FirmwareSupported("V1.0.0.2B7.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.2B8.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.2B6.8000", p.FirmwareMin) {
		t.Errorf("wrong SR1010 firmware floor %q", p.FirmwareMin)
	}
}

func TestSR1010SyntheticStockRoundTrip(t *testing.T) {
	p, ok := ProfileByID("sr1010")
	if !ok {
		t.Fatal("missing SR1010 profile")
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
	if c.Key != "SR1010Key05100001" || c.IV != "SR1010Iv05100001" {
		t.Fatalf("DecodeAuto discovered %q/%q, want SR1010Key05100001/SR1010Iv05100001", c.Key, c.IV)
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
