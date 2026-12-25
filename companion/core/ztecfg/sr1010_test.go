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
	for _, name := range []string{"ZXSLC SR1010", "ZXSLC SR1010-test", "中兴星云 MAX", "星云MAX", "NebulaMax"} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("profile for %q = %q, want sr1010", name, got.ID)
		}
	}
	for _, name := range []string{"SR1010A", "星云 MAX / ZXSLC SR1010A", "NebulaMax / ZXSLC SR1010A"} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported %q matched %q", name, got.ID)
		}
	}
	if !FirmwareSupported("V1.0.0.2B7.8000", p.FirmwareMin) || FirmwareSupported("V1.0.0.2B6.8000", p.FirmwareMin) {
		t.Errorf("wrong SR1010 firmware floor %q", p.FirmwareMin)
	}
	if !p.AcceptsKey("SR1010Key05100001") || p.AcceptsKey("SR7110Key80718010") {
		t.Fatal("SR1010 must accept its own Type-4 key and reject unrelated keys")
	}
	if got, ok := ProfileByKey("SR1010Key05100001"); !ok || got.ID != "sr1010" {
		t.Fatalf("ProfileByKey(SR1010Key05100001) = (%q, %v), want (sr1010, true)", got.ID, ok)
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
