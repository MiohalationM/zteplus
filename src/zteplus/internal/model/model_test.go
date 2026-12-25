package model

import "testing"

func TestFirmwareBaselineFor(t *testing.T) {
	cases := []struct {
		board   string
		name    string
		current string
		want    string
	}{
		{"SR1010", "", "", "V1.0.0.2B7.8000"},
		{"sr1010", "BE5100 / ZXSLC SR7100", "V1.0.0.2B9.8000", "V1.0.0.2B7.8000"},
		{"", "ZXSLC SR1010", "", "V1.0.0.2B7.8000"},
		{"", "星云 MAX / ZXSLC SR1010", "", "V1.0.0.2B7.8000"},
		{"", "星云 Max / ZXSLC SR1010", "V1.0.0.2B9.8000", "V1.0.0.2B7.8000"},
		{"SR1010A", "星云 MAX / ZXSLC SR1010", "V1.0.0.1B1.8000", "V1.0.0.1B1.8000"},
		{"SR1010A", "", "", FirmwareBaseline},
		{"SR7420", "", "", "V1.0.0.2B4.8000"},
		{"", "BE7200 Max / ZXSLC SR7420", "", "V1.0.0.2B4.8000"},
		{"SR7100", "BE5100 / ZXSLC SR7100", "V1.0.0.5B1.8000", FirmwareBaseline},
		{"SR7410", "BE7200 Pro+ / ZXSLC SR7410", "V1.0.0.7B4.8000", "V1.0.0.7B4.8000"},
	}
	for _, tc := range cases {
		got := FirmwareBaselineFor(tc.board, tc.name, tc.current)
		if got != tc.want {
			t.Errorf("FirmwareBaselineFor(%q, %q, %q) = %q, want %q", tc.board, tc.name, tc.current, got, tc.want)
		}
	}
}
