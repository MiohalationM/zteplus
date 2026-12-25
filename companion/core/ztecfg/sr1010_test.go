package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR1010IdentityAndFirmware(t *testing.T) {
	p, ok := ProfileByID("sr1010")
	if !ok || p.BoardType != "SR1010" || p.DefaultChunkSize() != 65536 {
		t.Fatal("missing or incomplete SR1010 profile")
	}
	if p.SupportTier() != "full" || p.EffectiveAutostartMode() != "plugininfo" {
		t.Fatalf("unexpected SR1010 tier/autostart: tier=%q autostart=%q", p.SupportTier(), p.EffectiveAutostartMode())
	}
	for _, name := range []string{"ZXSLC SR1010", "ZXSLC SR1010-test", "星云全屋主路由MAX", "中兴星云MAX"} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("profile for %q = %q, want sr1010", name, got.ID)
		}
	}
	if got, found := ProfileByBoardOrModel("", "SR1010"); !found || got.ID != p.ID {
		t.Errorf("profile for board SR1010 = %q, want sr1010", got.ID)
	}
	for _, name := range []string{"SR1010A", "星云全屋主路由MAX / ZXSLC SR1010A", "星云MAX / ZXSLC SR1010A"} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported %q matched %q", name, got.ID)
		}
	}
	if !FirmwareSupported("V1.0.0.2B7.8000", p.FirmwareMin) || FirmwareSupported("V1.0.0.2B6.8000", p.FirmwareMin) {
		t.Errorf("wrong SR1010 firmware floor %q", p.FirmwareMin)
	}
	if !p.AcceptsKey("SR1010Key05100001") || p.AcceptsKey("SR7110Key80718010") || p.AcceptsKey("SR7410Key80748010") {
		t.Fatal("SR1010 key isolation failed")
	}
	if got, found := ProfileByKey("SR1010Key05100001"); !found || got.ID != "sr1010" {
		t.Fatalf("ProfileByKey(SR1010Key05100001) = (%q, %t), want sr1010", got.ID, found)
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
		t.Fatalf("unexpected discovered key/iv: %q / %q", c.Key, c.IV)
	}
	edited, _, err := EnableLANTelnetProfile(c.XML, "synthetic-test-only", p)
	if err != nil {
		t.Fatal(err)
	}
	state, err := InspectTelnetProfile(edited, p)
	if err != nil || !state.Enabled || !state.LanEnabled || !state.WanField || state.WanEnabled || state.ServIPMode != 1 {
		t.Fatalf("expected LAN only with ServIPMode=1, got %+v, err=%v", state, err)
	}
	if _, err := VerifyRoundTripAfterEdit(c, edited); err != nil {
		t.Fatal(err)
	}
}
