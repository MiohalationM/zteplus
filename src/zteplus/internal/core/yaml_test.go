package core

import (
	"strings"
	"testing"
)

func TestValidateYAMLStructureAcceptsGeneratedConfig(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", MixedPort: 7890, RedirPort: 7892,
		APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "127.0.0.1:53",
		FakeIPCIDR: "198.18.0.0/16", TunName: "tun0", TunStack: "system",
		BindAddress: "192.168.5.1", APISecret: "test-secret", LogLevel: "warning",
		AdsRules: "/run/ads.mrs", AdsEnabled: true, ResponseRule: true, IPv6: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateYAMLStructure(string(raw)); err != nil {
		t.Fatalf("generated config rejected: %v", err)
	}
}

func TestValidateYAMLStructureRejectsGarbage(t *testing.T) {
	bad := []string{
		"",
		"   \n\t\n",
		"just a scalar",
		"mixed-port: 7890\n\tproxies:",
		"mixed-port: 7890\n  stray line",
		"dns:\n  nameserver: [127.0.0.1:53",
		"name: \"unterminated",
		"map:\n  - name: a\n    bad line",
	}
	for _, doc := range bad {
		if err := ValidateYAMLStructure(doc); err == nil {
			t.Fatalf("accepted invalid document: %q", doc)
		}
	}
}

func TestValidateYAMLStructureAllowsRealShapes(t *testing.T) {
	good := strings.Join([]string{
		"mixed-port: 7890",
		"allow-lan: true",
		"bind-address: \"192.168.5.1\"",
		"dns:",
		"  enable: true",
		"  nameserver:",
		"    - \"127.0.0.1:53\"",
		"    - https://dns.example/dns-query",
		"proxies:",
		"  - name: hk-01",
		"    type: ss",
		"    plugin-opts: {mode: tls, host: example.com}",
		"rules:",
		"  - DOMAIN-SUFFIX,ads.example,REJECT",
		"  - MATCH,DIRECT",
		"script: |",
		"  function main(ctx) { return ctx; }",
		"",
	}, "\n")
	if err := ValidateYAMLStructure(good); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
}
