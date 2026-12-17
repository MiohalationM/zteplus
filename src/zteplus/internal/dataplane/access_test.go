package dataplane

import (
	"context"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestSyncAccessIncludesDynamicRoutePortsAndResyncsOnApply(t *testing.T) {
	m, k := newTestManager(t)
	k.ip6Enabled = true
	ctx := context.Background()
	const pausedMAC = "02:00:00:00:00:01"

	// 1. Pause device before any per-device routes exist.
	if err := m.SyncAccess(ctx, []string{pausedMAC}); err != nil {
		t.Fatalf("SyncAccess: %v", err)
	}
	if !ruleHas(k.chainRules("filter", "INPUT"), "-i", "br0", "-p", "tcp", "-m", "multiport", "--dports", "7890,7892", "-j", accessChain) {
		t.Fatalf("initial INPUT jump missing: %v", k.chainRules("filter", "INPUT"))
	}

	// 2. Apply policy with an active per-device RoutePort: paused INPUT jump must
	// automatically re-sync to include 25430 and prune the stale 7890,7892 jump.
	p := Policy{
		DefaultRole: model.RoleSmart,
		Devices: []DeviceRule{
			{MAC: pausedMAC, Role: model.RoleSmart, RoutePort: 25430},
			{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean, RoutePort: 25431}, // direct_clean ignored
		},
	}
	if err := m.Apply(ctx, model.ModeHybrid, p); err != nil {
		t.Fatalf("Apply with RoutePort: %v", err)
	}
	for _, tc := range []struct {
		name  string
		rules [][]string
	}{
		{"iptables", k.chainRules("filter", "INPUT")},
		{"ip6tables", k.ip6Tables["filter"]["INPUT"]},
	} {
		accessJumps := 0
		for _, r := range tc.rules {
			if jumpTarget(append([]string{"-A", "INPUT"}, r...)) == accessChain {
				accessJumps++
			}
		}
		if accessJumps != 1 {
			t.Fatalf("%s: expected 1 access INPUT jump, got %d: %v", tc.name, accessJumps, tc.rules)
		}
		if !ruleHas(tc.rules, "--dports", "7890,7892,25430", "-j", accessChain) {
			t.Fatalf("%s: RoutePort 25430 not covered in paused INPUT jump: %v", tc.name, tc.rules)
		}
		if ruleHas(tc.rules, "25431") {
			t.Fatalf("%s: direct_clean RoutePort unexpectedly included: %v", tc.name, tc.rules)
		}
	}

	// 3. Rebinding dynamic ports (e.g. hot-reload or second device route) updates INPUT jump cleanly.
	p.Devices[0].RoutePort = 25499
	p.Devices = append(p.Devices, DeviceRule{MAC: "02:00:00:00:00:04", Role: model.RoleGlobal, RoutePort: 25500})
	if err := m.Apply(ctx, model.ModeHybrid, p); err != nil {
		t.Fatalf("Apply updated RoutePorts: %v", err)
	}
	in4 := k.chainRules("filter", "INPUT")
	if !ruleHas(in4, "--dports", "7890,7892,25499,25500", "-j", accessChain) {
		t.Fatalf("updated RoutePorts missing: %v", in4)
	}
	if ruleHas(in4, "25430") {
		t.Fatalf("stale RoutePort jump survived: %v", in4)
	}

	// 4. Unpausing removes all jumps and deletes ZTEPLUS_PAUSED cleanly in both families.
	if err := m.SyncAccess(ctx, nil); err != nil {
		t.Fatalf("SyncAccess(nil): %v", err)
	}
	if k.hasChain("filter", accessChain) {
		t.Fatal("v4 ZTEPLUS_PAUSED chain left behind")
	}
	if _, ok := k.ip6Tables["filter"][accessChain]; ok {
		t.Fatal("v6 ZTEPLUS_PAUSED chain left behind")
	}
	for _, d := range k.deleteList() {
		if strings.HasPrefix(d, "NUMERIC ") {
			t.Fatalf("numeric deletion used: %s", d)
		}
	}
}

func TestSyncAccessResilientWhenIP6TablesUnavailable(t *testing.T) {
	// Case 1: ip6tables binary unavailable (--version fails).
	m, k := newTestManager(t)
	k.ip6Enabled = false
	ctx := context.Background()
	const mac = "02:aa:bb:cc:dd:01"
	if err := m.SyncAccess(ctx, []string{mac}); err != nil {
		t.Fatalf("SyncAccess failed when ip6tables unavailable: %v", err)
	}
	if !k.hasChain("filter", accessChain) {
		t.Fatal("v4 ZTEPLUS_PAUSED chain missing")
	}
	if !ruleHas(k.chainRules("filter", accessChain), "--mac-source", mac, "-j", "DROP") {
		t.Fatalf("v4 MAC drop missing: %v", k.chainRules("filter", accessChain))
	}

	// Case 2: ip6tables --version succeeds, but kernel ip6table_filter table fails.
	k.ip6Enabled = true
	k.ip6FailApply = true
	if err := m.SyncAccess(ctx, []string{mac, "02:aa:bb:cc:dd:02"}); err != nil {
		t.Fatalf("SyncAccess failed when ip6table_filter errored: %v", err)
	}
	if len(k.chainRules("filter", accessChain)) != 2 {
		t.Fatalf("v4 rules=%v", k.chainRules("filter", accessChain))
	}
	if err := m.SyncAccess(ctx, nil); err != nil {
		t.Fatalf("unpause failed when ip6table_filter errored: %v", err)
	}
	if k.hasChain("filter", accessChain) {
		t.Fatal("v4 chain not cleaned up on unpause")
	}
}

func TestAccessTCPPortGroupsMultiportChunking(t *testing.T) {
	o := Options{MixedPort: 7890, RedirPort: 7892}
	p := Policy{DefaultRole: model.RoleSmart}
	// 16 distinct route ports + MixedPort + RedirPort = 18 ports -> 2 chunks (15 + 3).
	for i := 0; i < 16; i++ {
		p.Devices = append(p.Devices, DeviceRule{
			MAC:       "02:00:00:00:00:01",
			Role:      model.RoleSmart,
			RoutePort: 20000 + i,
		})
	}
	groups := accessTCPPortGroups(o, model.ModeHybrid, p)
	if len(groups) != 2 {
		t.Fatalf("expected 2 multiport chunks, got %v", groups)
	}
	if got := len(strings.Split(groups[0], ",")); got != 15 {
		t.Fatalf("chunk 0 has %d ports, want 15: %s", got, groups[0])
	}
	if got := len(strings.Split(groups[1], ",")); got != 3 {
		t.Fatalf("chunk 1 has %d ports, want 3: %s", got, groups[1])
	}
}
