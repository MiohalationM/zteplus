package rpkg

import (
	"reflect"
	"testing"
)

func TestManifestRedirectCIDRsValidation(t *testing.T) {
	base := func(net *NetworkSpec) Manifest {
		return Manifest{
			Format:  1,
			ID:      "cidr-demo",
			Name:    "CIDR Demo",
			Version: "1.0.0",
			Arch:    ArchARM64,
			Kind:    KindService,
			Entry:   "bin/run.sh",
			Network: net,
		}
	}

	m := base(&NetworkSpec{
		RedirectTCPPort: 7892,
		RedirectCIDRs:   []string{"198.18.0.1/15", "198.18.0.0/15", " 2001:db8:1::1/48 "},
	})
	if err := m.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid redirect_cidrs rejected: %v", err)
	}
	want := []string{"198.18.0.0/15", "2001:db8:1::/48"}
	if !reflect.DeepEqual(m.Network.RedirectCIDRs, want) {
		t.Fatalf("normalized RedirectCIDRs = %v, want %v", m.Network.RedirectCIDRs, want)
	}

	badCases := []struct {
		name string
		net  *NetworkSpec
	}{
		{"missing_port", &NetworkSpec{RedirectCIDRs: []string{"198.18.0.0/15"}}},
		{"zero_v4", &NetworkSpec{RedirectTCPPort: 7892, RedirectCIDRs: []string{"0.0.0.0/0"}}},
		{"zero_v6", &NetworkSpec{RedirectTCPPort: 7892, RedirectCIDRs: []string{"::/0"}}},
		{"malformed", &NetworkSpec{RedirectTCPPort: 7892, RedirectCIDRs: []string{"not-a-cidr"}}},
		{"too_many", &NetworkSpec{RedirectTCPPort: 7892, RedirectCIDRs: make([]string, 17)}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			bm := base(tc.net)
			if err := bm.NormalizeAndValidate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
