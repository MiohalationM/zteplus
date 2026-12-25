package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR6110IdentityAndFirmware(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must stay first in DefaultProfiles, got %+v", profiles)
	}

	p, ok := ProfileByID("sr6110")
	if !ok || p.BoardType != "SR6110" || p.DefaultChunkSize() != 65536 {
		t.Fatal("missing or incomplete SR6110 profile")
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("SR6110 Validate(): %v", err)
	}
	if p.SupportTier() != "lite_beta" || p.EffectiveAutostartMode() != "owdpts" ||
		!p.NoPluginPlatform || !p.LitePlatform || !p.StaticDropbearARM64 {
		t.Fatalf("unexpected SR6110 platform settings: tier=%q autostart=%q noPlugin=%v lite=%v arm64=%v",
			p.SupportTier(), p.EffectiveAutostartMode(), p.NoPluginPlatform, p.LitePlatform, p.StaticDropbearARM64)
	}
	if len(p.Keys) != 1 || p.Keys[0].Key != "SR6110Key80618010" || p.Keys[0].IV != "SR6110Iv80618010" {
		t.Fatalf("unexpected SR6110 keys: %+v", p.Keys)
	}
	if got := p.LiteArtifactKind(); got != "zteplus-lite-arm64" {
		t.Fatalf("sr6110.LiteArtifactKind() = %q, want zteplus-lite-arm64", got)
	}
	if got := p.LiteArtifactName(); got != "zteplus-lite-arm64.xz" {
		t.Fatalf("sr6110.LiteArtifactName() = %q, want zteplus-lite-arm64.xz", got)
	}

	caps := p.Capabilities()
	if caps.Tier != "lite_beta" || !caps.CanSSH || !caps.CanManageSSHKeys ||
		caps.SSHAuthorizedKeysPath != "/status/zteplus-lite/ssh/authorized_keys" ||
		!caps.CanInstall || caps.InstallProduct != "zteplus-lite-arm64" ||
		caps.LiteArtifactName != "zteplus-lite-arm64.xz" ||
		caps.CanResetPanelPassword || caps.CanStockTuning ||
		!caps.CanLockUpgrade || !caps.CanRestoreStandard {
		t.Fatalf("unexpected SR6110 capabilities: %+v", caps)
	}

	// Ensure e2631 and be5100 artifact helpers remain untouched.
	e26, ok := ProfileByID("e2631")
	if !ok {
		t.Fatal("missing e2631 profile")
	}
	if e26.LiteArtifactKind() != "zteplus-lite" || e26.LiteArtifactName() != "zteplus-lite-arm5.xz" {
		t.Fatalf("e2631 artifact helpers drifted: kind=%q name=%q", e26.LiteArtifactKind(), e26.LiteArtifactName())
	}
	be, ok := ProfileByID("be5100")
	if !ok {
		t.Fatal("missing be5100 profile")
	}
	if be.LiteArtifactKind() != "" || be.LiteArtifactName() != "" {
		t.Fatalf("be5100 artifact helpers should be empty: kind=%q name=%q", be.LiteArtifactKind(), be.LiteArtifactName())
	}

	for _, name := range []string{
		"ZXSLC SR6110",
		"ZXSLC SR6110-test",
		"AX3000 Pro+",
		"中兴巡天 AX3000 Pro+",
		"AX3000Pro+",
		"巡天AX3000Pro+",
		"中兴巡天AX3000Pro+",
		"AX3000 Pro+ / ZXSLC SR6110",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(%q, \"\") = (%q, %v), want (sr6110, true)", name, got.ID, found)
		}
	}
	for _, board := range []string{"SR6110", "type       : SR6110\nflag       : 1\n"} {
		if got, found := ProfileByBoardOrModel("", board); !found || got.ID != p.ID {
			t.Errorf("ProfileByBoardOrModel(\"\", %q) = (%q, %v), want (sr6110, true)", board, got.ID, found)
		}
	}

	// Negative variants must NOT match sr6110.
	for _, name := range []string{
		"SR6110A",
		"AX3000 Pro+ / ZXSLC SR6110A",
		"AX3000Pro+ / ZXSLC SR6110A",
	} {
		if got, found := ProfileByBoardOrModel(name, ""); found {
			t.Errorf("unsupported %q matched %q", name, got.ID)
		}
	}
	if got, found := ProfileByBoardOrModel("", "SR6110A"); found {
		t.Errorf("unsupported board SR6110A matched %q", got.ID)
	}
	// Plain "AX3000" and "ZXHN E2631" must stay mapped to e2631, never sr6110.
	for _, name := range []string{"AX3000", "中兴巡天 AX3000", "ZXHN E2631"} {
		if got, found := ProfileByBoardOrModel(name, ""); !found || got.ID != "e2631" {
			t.Errorf("ProfileByBoardOrModel(%q, \"\") = (%q, %v), want (e2631, true)", name, got.ID, found)
		}
	}
	if got, _ := ProfileByBoardOrModel("AX3000Pro+ / ZXSLC SR7410", ""); got.ID != "sr7410" {
		t.Errorf("explicit SR7410 code lost to a marketing alias: %q", got.ID)
	}

	// Key ownership & cross-family isolation from be5100 and e2631.
	if got, found := ProfileByKey("SR6110Key80618010"); !found || got.ID != "sr6110" {
		t.Errorf("ProfileByKey(SR6110Key80618010) = (%q, %v), want (sr6110, true)", got.ID, found)
	}
	for _, kp := range be.Keys {
		if kp.Key == "SR6110Key80618010" {
			t.Fatal("be5100.Keys must not contain SR6110Key80618010")
		}
	}
	if !p.AcceptsKey("SR6110Key80618010") {
		t.Fatal("sr6110 must accept its own key")
	}
	if be.AcceptsKey("SR6110Key80618010") {
		t.Fatal("be5100 must not accept SR6110Key80618010")
	}
	if e26.AcceptsKey("SR6110Key80618010") {
		t.Fatal("e2631 must not accept SR6110Key80618010")
	}
	if p.AcceptsKey(be.Keys[0].Key) {
		t.Fatal("sr6110 must not accept be5100 primary key")
	}
	if p.AcceptsKey(e26.Keys[0].Key) {
		t.Fatal("sr6110 must not accept e2631 key")
	}

	if !FirmwareSupported("V1.0.0.5B7.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.5B8.8000", p.FirmwareMin) ||
		!FirmwareSupported("V1.0.0.6B1.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.5B6.8000", p.FirmwareMin) ||
		FirmwareSupported("V1.0.0.4B8.8000", p.FirmwareMin) {
		t.Errorf("wrong SR6110 firmware floor %q", p.FirmwareMin)
	}
}

func TestSR6110SyntheticStockRoundTrip(t *testing.T) {
	p, ok := ProfileByID("sr6110")
	if !ok {
		t.Fatal("missing SR6110 profile")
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
	if c.Key != "SR6110Key80618010" || c.IV != "SR6110Iv80618010" {
		t.Fatalf("DecodeAuto discovered %q/%q, want SR6110Key80618010/SR6110Iv80618010", c.Key, c.IV)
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
