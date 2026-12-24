package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR7420IdentityAndFirmware(t *testing.T) {
	p, ok := ProfileByID("sr7420")
	if !ok || p.BoardType != "SR7420" || p.DefaultChunkSize() != 65536 {
		t.Fatal("missing or incomplete SR7420 profile")
	}
	for _, name := range []string{"ZXSLC SR7420", "ZXSLC SR7420-test", "中兴问天 BE7200 Max", "BE7200MAX"} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("profile for %q = %q, want sr7420", name, got.ID)
		}
	}
	for _, name := range []string{"BE7200", "SR7420A", "BE7200 Max / ZXSLC SR7420A", "BE7200Max / ZXSLC SR7420A"} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported %q matched %q", name, got.ID)
		}
	}
	if got, _ := ProfileByBoardOrModel("BE7200Max / ZXSLC SR7410", ""); got.ID != "sr7410" {
		t.Errorf("explicit Pro+ code lost to a marketing alias: %q", got.ID)
	}
	if !FirmwareSupported("V1.0.0.2B4.8000", p.FirmwareMin) || FirmwareSupported("V1.0.0.2B3.8000", p.FirmwareMin) {
		t.Errorf("wrong SR7420 firmware floor %q", p.FirmwareMin)
	}
	pro, _ := ProfileByID("sr7410")
	if !p.AcceptsKey(pro.Keys[0].Key) || p.AcceptsKey("SR7420Key80748010") {
		t.Fatal("SR7420 must accept only its verified shared format")
	}
}

func TestSR7420SyntheticStockRoundTrip(t *testing.T) {
	p, ok := ProfileByID("sr7420")
	if !ok {
		t.Fatal("missing SR7420 profile")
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
