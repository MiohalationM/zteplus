package core

import (
	"strings"
	"testing"
)

func TestStockResolverFollowsLAN(t *testing.T) {
	spec := Spec{Core: "meow-rs", Mode: "hybrid", BindAddress: "192.168.5.1", APISecret: "test-only"}
	for _, upstream := range []string{"127.0.0.1:53", "https://example.org/dns-query", "192.168.5.2:5353"} {
		spec.DNSUpstream = upstream
		raw, err := BuildConfig(spec)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "127.0.0.1:53") {
			t.Fatal("loopback resolver leaked into bootstrap")
		}
		if upstream == "127.0.0.1:53" && strings.Count(string(raw), "192.168.5.1:53") != 3 {
			t.Fatal("missing LAN resolver")
		}
		if upstream != "127.0.0.1:53" && !strings.Contains(string(raw), upstream) {
			t.Fatal("lost configured resolver")
		}
	}
}
