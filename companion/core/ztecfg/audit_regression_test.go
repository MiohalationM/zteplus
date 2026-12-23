package ztecfg

import "testing"

func TestAuditProfileMetadataAndBoundaries(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 || profiles[0].ID != "be5100" {
		t.Fatalf("be5100 must remain first in DefaultProfiles(), got %+v", profiles)
	}

	e2631, ok := ProfileByID("e2631")
	if !ok {
		t.Fatal("e2631 profile missing")
	}
	if e2631.AutostartMode != "owdpts" || e2631.EffectiveAutostartMode() != "owdpts" {
		t.Fatalf("e2631 autostart = (%q, %q), want owdpts", e2631.AutostartMode, e2631.EffectiveAutostartMode())
	}

	// Reject ambiguous/unregistered variant identifiers.
	for _, tc := range []struct {
		model     string
		boardType string
	}{
		{"BE5100Pro+", ""},
		{"SR7115", ""},
		{"BE5100 Pro+ / ZXSLC SR7115", ""},
		{"SR7100A", ""},
		{"ZXSLC SR7100A", ""},
		{"BE5100", "SR7115"},
		{"", "SR7100A"},
		{"", "SR7115"},
	} {
		if got, found := ProfileByBoardOrModel(tc.model, tc.boardType); found {
			t.Errorf("ProfileByBoardOrModel(%q, %q) matched %q, want no match", tc.model, tc.boardType, got.ID)
		}
	}

	// Preserve verified aliases and official model strings.
	for _, tc := range []struct {
		model     string
		boardType string
		wantID    string
	}{
		{"SR7110", "", "sr7110"},
		{"", "E3710P", "sr7110"},
		{"BE5100 Pro+", "", "sr7110"},
		{"BE5100 Pro+ / ZXSLC SR7110", "", "sr7110"},
		{"BE5100", "", "be5100"},
		{"ZXSLC SR7100", "", "be5100"},
		{"", "SR7100", "be5100"},
		{"BE3600 Pro", "", "sr7011"},
		{"", "SR7011", "sr7011"},
		{"SR7010", "", "sr7011"},
		{"ZXHN E2631", "", "e2631"},
		{"", "E1630", "e2631"},
		{"ZXSLC SR7310", "", "sr7310"},
		{"ZXSLC SR7410", "", "sr7410"},
	} {
		got, found := ProfileByBoardOrModel(tc.model, tc.boardType)
		if !found || got.ID != tc.wantID {
			t.Errorf("ProfileByBoardOrModel(%q, %q) = (%q, %v), want (%q, true)",
				tc.model, tc.boardType, got.ID, found, tc.wantID)
		}
	}

	// Unparseable firmware strings must never pass FirmwareSupported.
	for _, bad := range []string{"", "Vunknown", "unknown", "4B8", "V9.9.9.invalid"} {
		if FirmwareSupported(bad, FirmwareMin) {
			t.Errorf("FirmwareSupported(%q, %q) = true, want false", bad, FirmwareMin)
		}
	}
	if FirmwareSupported("V1.0.0.4B8.8000", "Vunknown") {
		t.Error("FirmwareSupported accepted unparseable minimum firmware")
	}
}
