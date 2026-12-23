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

	// 2. Apply bypass policy: paused device FORWARD & INPUT jumps remain intact
	// and legacy RoutePort is never added in proxy-free mode.
	p := Policy{
		DefaultRole: model.RoleAdblockOnly,
		Devices: []DeviceRule{
			{MAC: pausedMAC, Role: model.RoleAdblockOnly, RoutePort: 25430},
		},
	}
	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatalf("Apply bypass: %v", err)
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
		if ruleHas(tc.rules, "25430") {
			t.Fatalf("%s: proxy RoutePort unexpectedly included in bypass mode: %v", tc.name, tc.rules)
		}
	}

	// 3. Re-applying bypass with StandaloneDNS keeps ZTEPLUS_PAUSED cleanly without proxy ports.
	p.StandaloneDNS = true
	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatalf("Apply bypass standalone DNS: %v", err)
	}
	in4 := k.chainRules("filter", "INPUT")
	if !ruleHas(in4, "-j", accessChain) {
		t.Fatalf("ZTEPLUS_PAUSED INPUT jump missing after bypass standalone DNS: %v", in4)
	}
	if ruleHas(in4, "25430") {
		t.Fatalf("proxy RoutePort survived: %v", in4)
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

type failedAccessFamily struct {
	*stubBackend
	fail string
}

func (s failedAccessFamily) ExecFamily(ctx context.Context, family string, args ...string) (string, error) {
	if family == s.fail {
		return "", context.DeadlineExceeded
	}
	return s.stubBackend.ExecFamily(ctx, family, args...)
}

func TestAccessFamilyOutcomes(t *testing.T) {
	for _, test := range []struct {
		v6                       bool
		fail, v4Status, v6Status string
	}{
		{false, "", "applied", "unavailable"},
		{true, "ip6tables", "applied", "failed"},
		{true, "iptables", "failed", "unknown"},
		{true, "", "applied", "applied"},
	} {
		b := failedAccessFamily{&stubBackend{name: "test", hasV6: test.v6}, test.fail}
		m := New(nil, fakeSysctl{k: newFakeKernel()}, Options{Backend: b})
		err := m.SyncAccess(context.Background(), []string{"02:00:00:00:00:01"})
		v4, v6 := m.AccessStatus()
		if (err != nil) != (test.fail == "iptables") || v4 != test.v4Status || v6 != test.v6Status {
			t.Fatal(v4, v6, err)
		}
	}
}
