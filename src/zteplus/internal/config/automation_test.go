package config

import (
	"strings"
	"testing"
)

func TestValidateRulesDeliverTargets(t *testing.T) {
	validTargets := []string{
		"plugin:lan-speed",
		"plugin:a0",
		"plugin:" + strings.Repeat("a", 32),
		"0123456789abcdef0123456789abcdef",
		"01234567890123456789012345678901",
	}
	for _, target := range validTargets {
		r := []Rule{{Trigger: "dns_down", Action: "deliver", Target: target}}
		if err := ValidateRules(r, true); err != nil {
			t.Fatalf("expected valid live deliver target %q, got err=%v", target, err)
		}
		if err := ValidateRules(r, false); err == nil {
			t.Fatalf("expected deliver target %q rejected when live=false", target)
		}
		startup := []Rule{{Trigger: "startup", Action: "deliver", Target: target}}
		if err := ValidateRules(startup, true); err == nil {
			t.Fatalf("expected startup deliver target %q rejected", target)
		}
	}

	invalidTargets := []string{
		"",
		"stale",
		"plugin:",
		"plugin:a",
		"plugin:../bad",
		"plugin:-bad",
		"plugin:Bad",
		"plugin:lan_speed",
		"plugin:" + strings.Repeat("a", 33),
		"0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdef0123456789abcdeg",
		strings.Repeat("a", 31),
		strings.Repeat("a", 33),
	}
	for _, target := range invalidTargets {
		r := []Rule{{Trigger: "dns_down", Action: "deliver", Target: target}}
		if err := ValidateRules(r, true); err == nil {
			t.Fatalf("expected invalid deliver target %q rejected", target)
		}
	}
}
