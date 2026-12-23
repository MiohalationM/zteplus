package workflow

import "testing"

func TestSameModelIsNotDeviceIdentity(t *testing.T) {
	m := Manifest{Files: []ManifestEntry{{Path: "config.bin", SHA256: "digest"}}}
	if m.MatchesDevice("unit-alpha", "key-alpha") {
		t.Fatal("legacy binding")
	}
	m.WebBinding = binding("digest", "web", "unit-alpha")
	m.SSHBinding = binding("digest", "ssh", "key-alpha")
	for _, c := range []struct {
		web, ssh string
		ok       bool
	}{{"unit-alpha", "", true}, {"", "key-alpha", true}, {"unit-other", "key-alpha", false}, {"unit-alpha", "key-other", false}, {"******", "", false}, {"", "", false}} {
		if m.MatchesDevice(c.web, c.ssh) != c.ok {
			t.Fatal(c)
		}
	}
	m.Files[0].SHA256 = "other"
	if m.MatchesDevice("unit-alpha", "key-alpha") {
		t.Fatal("different content")
	}
}
