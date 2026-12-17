package dataplane

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"zteplus/internal/model"
)

func testPolicy() Policy {
	return Policy{
		DefaultRole: model.RoleSmart,
		Devices: []DeviceRule{
			{MAC: "02:00:00:00:00:01", Role: model.RoleSmart},
			{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly},
			{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
			{MAC: "02:00:00:00:00:04", Role: model.RoleGlobal},
		},
	}
}

func newTestManager(t *testing.T) (*Manager, *fakeKernel) {
	t.Helper()
	k := newFakeKernel()
	o := DefaultOptions()
	o.LanCIDR = "192.168.5.0/24"
	o.StateFile = t.TempDir() + "/ipforward-owned"
	o.Alert = func(s string) { k.alerts = append(k.alerts, s) }
	return New(k, fakeSysctl{k}, o), k
}

func ruleHas(rules [][]string, sub ...string) bool {
	want := strings.Join(sub, " ")
	for _, r := range rules {
		if strings.Contains(strings.Join(r, " "), want) {
			return true
		}
	}
	return false
}

func exactRule(rules [][]string, spec ...string) bool {
	want := strings.Join(spec, " ")
	for _, r := range rules {
		if strings.Join(r, " ") == want {
			return true
		}
	}
	return false
}

func TestHybridBuildsEveryChainAndMarkGuard(t *testing.T) {
	m, k := newTestManager(t)
	if err := m.Apply(context.Background(), model.ModeHybrid, testPolicy()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, c := range []struct{ table, chain string }{
		{"nat", ChainDNSRedir}, {"nat", ChainTCPRedir}, {"filter", ChainFwdGuard}, {"filter", ChainSecGuard},
	} {
		if !k.hasChain(c.table, c.chain) {
			t.Fatalf("missing chain %s/%s", c.table, c.chain)
		}
	}
	if k.hasChain("mangle", ChainUDPMark) {
		t.Fatal("hybrid must not install ZTEPLUS_UDP_MARK")
	}
	dns := k.chainRules("nat", ChainDNSRedir)
	if !ruleHas(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:02", "-j", "REDIRECT", "--to-ports", "1054") {
		t.Fatalf("role 2 DNS must use real-IP :1054; got %v", dns)
	}
	if !ruleHas(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:03", "-j", "RETURN") {
		t.Fatalf("role 3 DNS must RETURN")
	}
	tcp := k.chainRules("nat", ChainTCPRedir)
	if !ruleHas(tcp, "-m", "mac", "--mac-source", "02:00:00:00:00:02", "-j", "RETURN") {
		t.Fatal("role 2 must skip TCP capture")
	}
	if !ruleHas(tcp, "-j", "REDIRECT", "--to-ports", "7892") {
		t.Fatal("default smart role must REDIRECT to 7892")
	}
	fwd := k.chainRules("filter", ChainFwdGuard)
	if !ruleHas(fwd, "-d", "198.18.0.0/16", "-j", "REJECT") {
		t.Fatal("fake-IP leak guard missing")
	}
	if !ruleHas(fwd, "-p", "udp", "--dport", "443", "-j", "REJECT") {
		t.Fatal("QUIC fallback REJECT missing")
	}
	if k.ipForward() != "0" {
		t.Fatal("hybrid must keep stock ip_forward=0")
	}
}

func TestTunOnlyMarkChainStartsWithStockMarkGuard(t *testing.T) {
	m, k := newTestManager(t)
	if err := m.Apply(context.Background(), model.ModeTunOnly, testPolicy()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rules := k.chainRules("mangle", ChainUDPMark)
	if len(rules) == 0 {
		t.Fatal("tun_only must install UDP mark chain")
	}
	first := strings.Join(rules[0], " ")
	if first != "-m mark ! --mark 0/0xffffffff -j RETURN" {
		t.Fatalf("first UDP rule must protect stock marks, got %q", first)
	}
	if !ruleHas(rules, "-j", "MARK", "--set-xmark", "0x00100000/0x00100000") {
		t.Fatal("fwmark rule missing")
	}
	if !ruleHas(rules, "-p", "udp", "-m", "multiport", "--dports", "14554,16363", "-j", "RETURN") {
		t.Fatal("UU ports must be excluded")
	}
	if k.ipForward() != "1" {
		t.Fatal("tun_only must set ip_forward=1")
	}
	if len(k.ipRules) != 1 || !strings.Contains(k.ipRules[0], "fwmark 0x00100000/0xffffffff lookup 1000") {
		t.Fatalf("pref 100 rule missing: %v", k.ipRules)
	}
	if got := k.routes["1000"]; len(got) != 1 || !strings.Contains(got[0], "default dev tun0") {
		t.Fatalf("table 1000 route missing: %v", got)
	}
}

func TestBypassRestoresStockAndKeepsSecGuard(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeTunOnly, testPolicy()); err != nil {
		t.Fatalf("apply tun: %v", err)
	}
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatalf("bypass: %v", err)
	}
	for _, c := range captureChains {
		if k.hasChain(c.Table, c.Chain) {
			t.Fatalf("bypass left chain %s/%s", c.Table, c.Chain)
		}
	}
	if !k.hasChain("filter", ChainSecGuard) {
		t.Fatal("bypass must preserve ZTEPLUS_SEC_GUARD")
	}
	if !ruleHas(k.chainRules("filter", "INPUT"), "-p", "tcp", "-m", "multiport", "--dports", "1053,1054,8085,8086,9099", "-j", ChainSecGuard) {
		t.Fatal("SEC_GUARD INPUT jump missing after bypass")
	}
	if !ruleHas(k.chainRules("filter", "INPUT"), "-p", "udp", "-m", "multiport", "--dports", "1053,1054", "-j", ChainSecGuard) {
		t.Fatal("SEC_GUARD UDP jump missing after bypass")
	}
	if k.ipForward() != "0" {
		t.Fatalf("bypass must restore ip_forward=0, got %s", k.ipForward())
	}
	if len(k.ipRules) != 0 {
		t.Fatalf("bypass left ip rules: %v", k.ipRules)
	}
	if len(k.routes["1000"]) != 0 {
		t.Fatalf("bypass left table 1000: %v", k.routes["1000"])
	}
}

func TestDeletionAlwaysReplaysExactSSpecNeverRuleNumber(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatalf("bypass: %v", err)
	}
	dels := k.deleteList()
	if len(dels) == 0 {
		t.Fatal("expected spec deletions")
	}
	foundMAC := false
	for _, d := range dels {
		if strings.HasPrefix(d, "NUMERIC ") {
			t.Fatalf("numeric iptables delete used (EMLINK regression): %s", d)
		}
		if strings.Contains(d, "-m mac --mac-source") {
			foundMAC = true
		}
	}
	if !foundMAC {
		t.Fatal("expected MAC rule to be deleted by full spec")
	}
}

func TestForeignReservationAbortsAttachWithoutDeletingIt(t *testing.T) {
	m, k := newTestManager(t)
	k.setRule(100, "100:\tfrom all iif br0 lookup 1000")
	k.setRoute(1000, "default dev eth9 scope link")
	beforeRules := append([]string(nil), k.ipRules...)
	beforeRoutes := append([]string(nil), k.routes["1000"]...)
	err := m.Apply(context.Background(), model.ModeTunOnly, testPolicy())
	if err == nil {
		t.Fatal("expected foreign reservation failure")
	}
	if k.ipForward() != "0" {
		t.Fatal("foreign reservation must not change ip_forward")
	}
	if len(k.alerts) == 0 {
		t.Fatal("foreign reservation must raise an alert")
	}
	if strings.Join(k.ipRules, "|") != strings.Join(beforeRules, "|") {
		t.Fatal("foreign ip rule was modified")
	}
	if strings.Join(k.routes["1000"], "|") != strings.Join(beforeRoutes, "|") {
		t.Fatal("foreign table 1000 was modified")
	}
	if m.Mode() != model.ModeTunOnly {
		t.Fatalf("mode bookkeeping wrong: %s", m.Mode())
	}
	if !m.Snapshot().Aborted {
		t.Fatal("snapshot must show aborted attach")
	}
}

func TestForbiddenKernelFeatureScan(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	for _, mode := range []model.Mode{model.ModeHybrid, model.ModeTunOnly, model.ModeExplicit, model.ModeBypass} {
		if err := m.Apply(ctx, mode, testPolicy()); err != nil {
			t.Fatalf("apply %s: %v", mode, err)
		}
	}
	forbidden := []string{
		"TPROXY", "nft", "ipset", "raw", "CONNMARK",
		"-m comment", "--comment", "-m owner", "-m socket", "-m conntrack",
		"--wait", "--wait-interval", "--random-fully",
	}
	forbiddenTokens := map[string]bool{"-w": true, "-W": true}
	for _, call := range k.callList() {
		for _, bad := range forbidden {
			if strings.Contains(call, bad) {
				t.Fatalf("forbidden feature %q emitted: %s", bad, call)
			}
		}
		for _, tok := range strings.Fields(call) {
			if forbiddenTokens[tok] {
				t.Fatalf("forbidden iptables 1.4.13 token %q emitted: %s", tok, call)
			}
		}
	}
}

func TestXtablesHelpers(t *testing.T) {
	for _, bin := range []string{"iptables", "/usr/sbin/iptables", "ip6tables", "/sbin/ip6tables", "iptables-restore", "ip6tables-restore", "ebtables"} {
		if !isXtablesBinary(bin) {
			t.Fatalf("expected %q to be classified as xtables binary", bin)
		}
	}
	for _, bin := range []string{"ip", "/sbin/ip", "sendcmd", "/sbin/iw"} {
		if isXtablesBinary(bin) {
			t.Fatalf("unexpected xtables classification for %q", bin)
		}
	}
	if !isTransientXtablesLockErr([]byte("iptables: Resource temporarily unavailable.\n")) {
		t.Fatal("expected EAGAIN stderr to be classified as transient")
	}
	if !isTransientXtablesLockErr([]byte("Another app is currently holding the xtables lock.")) {
		t.Fatal("expected xtables lock stderr to be classified as transient")
	}
	if isTransientXtablesLockErr([]byte(`iptables v1.4.13: unknown option "-w"`)) {
		t.Fatal("unknown option error must not be retried")
	}
}

func TestExplicitInstallsNoCaptureButKeepsSecGuard(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeExplicit, testPolicy()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, c := range captureChains {
		if k.hasChain(c.Table, c.Chain) {
			t.Fatalf("explicit left capture chain %s", c.Chain)
		}
	}
	if !k.hasChain("filter", ChainSecGuard) {
		t.Fatal("explicit must keep SEC_GUARD")
	}
	if k.ipForward() != "0" {
		t.Fatal("explicit must not change ip_forward")
	}
	res := m.Check(ctx)
	if !res.OK || !res.SecGuard {
		t.Fatalf("check should be clean: %+v", res)
	}
}

func TestReconcileRepairsMissingJump(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// Simulate an external flush of PREROUTING.
	k.mu.Lock()
	k.tables["nat"]["PREROUTING"] = nil
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("check should detect missing jump")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("reconcile did not repair: %+v", res)
	}
}

func TestCheckFlagsStaleCaptureInBypass(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatalf("bypass: %v", err)
	}
	// Recreate a jump behind the manager's back.
	k.mu.Lock()
	k.tables["nat"]["ZTEPLUS_DNS_REDIR"] = nil
	k.tables["nat"]["PREROUTING"] = append(k.tables["nat"]["PREROUTING"], []string{"-i", "br0", "-p", "udp", "--dport", "53", "-j", ChainDNSRedir})
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("stale capture jump must be flagged")
	}
}

func TestReconcileRemovesStaleCaptureInBypass(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatalf("bypass: %v", err)
	}
	// Recreate a capture chain and jump behind the manager's back.
	k.mu.Lock()
	k.tables["nat"]["ZTEPLUS_DNS_REDIR"] = [][]string{{"-j", "RETURN"}}
	k.tables["nat"]["PREROUTING"] = append(k.tables["nat"]["PREROUTING"],
		[]string{"-i", "br0", "-p", "udp", "--dport", "53", "-j", ChainDNSRedir})
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("stale capture jump must be flagged")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("reconcile left stale capture: %+v", res.Issues)
	}
	if !k.hasChain("filter", ChainSecGuard) {
		t.Fatal("reconcile removed SEC_GUARD")
	}
}

func TestValidatePolicyNormalizesAndDeduplicates(t *testing.T) {
	p := Policy{DefaultRole: model.RoleSmart, Devices: []DeviceRule{
		{MAC: "AA-BB-CC-DD-EE-01", Role: model.RoleSmart},
		{MAC: "aa:bb:cc:dd:ee:01", Role: model.RoleGlobal},
	}}
	if err := ValidatePolicy(&p); err != nil {
		t.Fatal(err)
	}
	if len(p.Devices) != 1 || p.Devices[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("normalisation failed: %+v", p.Devices)
	}
	p.Devices[0].Role = "bogus"
	if err := ValidatePolicy(&p); err == nil {
		t.Fatal("invalid role accepted")
	}
}

func TestVerifyEngineRequires14x(t *testing.T) {
	k := newFakeKernel()
	m := New(k, fakeSysctl{k}, DefaultOptions())
	if err := m.VerifyEngine(context.Background()); err != nil {
		t.Fatalf("1.4.13 should pass: %v", err)
	}
}

func TestTeardownAllRemovesSecGuard(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := m.TeardownAll(ctx); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if k.hasChain("filter", ChainSecGuard) {
		t.Fatal("full uninstall must remove SEC_GUARD")
	}
}

func TestBuildFwdGuardHonorsRoleSkipsForQUIC(t *testing.T) {
	o := DefaultOptions()
	rules := buildFwdGuardRules(o, testPolicy())
	if !ruleHas(rules, "-m", "mac", "--mac-source", "02:00:00:00:00:02", "-p", "udp", "--dport", "443", "-j", "RETURN") {
		t.Fatal("role 2 must be exempt from QUIC reject")
	}
	if !ruleHas(rules, "-m", "mac", "--mac-source", "02:00:00:00:00:03", "-p", "udp", "--dport", "443", "-j", "RETURN") {
		t.Fatal("role 3 must be exempt from QUIC reject")
	}
}

func TestEveryRedirectHasExplicitProtocol(t *testing.T) {
	o := DefaultOptions()
	p := Policy{DefaultRole: model.RoleSmart, Devices: []DeviceRule{
		{MAC: "02:00:00:00:00:01", Role: model.RoleAdblockOnly},
		{MAC: "02:00:00:00:00:02", Role: model.RoleSmart},
	}}
	has := func(rule []string, sub ...string) bool {
		return strings.Contains(strings.Join(rule, " "), strings.Join(sub, " "))
	}
	for name, rules := range map[string][][]string{
		"dns": buildDNSRules(o, p),
		"tcp": buildTCPRules(o, p),
	} {
		for _, rule := range rules {
			if !has(rule, "-j", "REDIRECT") {
				continue
			}
			if !has(rule, "-p", "tcp") && !has(rule, "-p", "udp") {
				t.Fatalf("%s REDIRECT without -p: %v", name, rule)
			}
		}
	}
}

func TestAdblockBypassKeepsCoreDomainMapping(t *testing.T) {
	o := DefaultOptions()
	o.DNSFilteredPort = 1055
	p := Policy{DefaultRole: model.RoleSmart, Devices: []DeviceRule{
		{MAC: "02:00:00:00:00:05", Role: model.RoleSmart, AdblockBypass: true},
	}}
	dns := buildDNSRules(o, p)
	if !ruleHas(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:05", "-j", "REDIRECT", "--to-ports", "1053") {
		t.Fatal("bypass must retain Fake-IP")
	}
	if !ruleHas(dns, "-j", "REDIRECT", "--to-ports", "1055") {
		t.Fatal("default must still reach the filter")
	}
	tcp := buildTCPRules(o, p)
	if !ruleHas(tcp, "-j", "REDIRECT", "--to-ports", "7892") {
		t.Fatal("adblock_bypass smart device must still be proxied")
	}
}

// TestUnifiedDevicePolicyMatrix proves the four rule families agree for every
// role x default_role x adblock_bypass x dnsguard combination.
func TestUnifiedDevicePolicyMatrix(t *testing.T) {
	const mac = "02:00:00:00:00:aa"
	roles := []model.Role{model.RoleDirectClean, model.RoleAdblockOnly, model.RoleSmart, model.RoleGlobal}
	defaults := []model.Role{model.RoleDirectClean, model.RoleAdblockOnly, model.RoleSmart, model.RoleGlobal}
	for _, role := range roles {
		for _, def := range defaults {
			for _, bypass := range []bool{false, true} {
				for _, guard := range []bool{false, true} {
					o := DefaultOptions()
					o.DNSGuardEnabled = guard
					o.QuicReject = true
					p := Policy{DefaultRole: def, Devices: []DeviceRule{{MAC: mac, Role: role, AdblockBypass: bypass}}}
					dns, tcp := buildDNSRules(o, p), buildTCPRules(o, p)
					udp, fwd := buildUDPMarkRules(o, p), buildFwdGuardRules(o, p)
					tag := fmt.Sprintf("role=%s default=%s bypass=%v guard=%v", role, def, bypass, guard)
					macName := []string{"-m", "mac", "--mac-source", mac}
					switch role {
					case model.RoleDirectClean:
						for name, rules := range map[string][][]string{"dns": dns, "tcp": tcp, "udp": udp} {
							if !ruleHas(rules, append(macName, "-j", "RETURN")...) {
								t.Fatalf("%s: %s must RETURN", tag, name)
							}
						}
						if !ruleHas(fwd, append(macName, "-p", "udp", "--dport", "443", "-j", "RETURN")...) {
							t.Fatalf("%s: QUIC must RETURN", tag)
						}
					case model.RoleAdblockOnly:
						if bypass || !guard {
							if !ruleHas(dns, append(macName, "-j", "RETURN")...) {
								t.Fatalf("%s: DNS must RETURN to stock dnsmasq", tag)
							}
						} else if !ruleHas(dns, append(macName, "-j", "REDIRECT", "--to-ports", "1054")...) {
							t.Fatalf("%s: DNS must redirect to real-IP :1054", tag)
						}
						if !ruleHas(tcp, append(macName, "-j", "RETURN")...) {
							t.Fatalf("%s: TCP must RETURN", tag)
						}
						if !ruleHas(udp, append(macName, "-j", "RETURN")...) {
							t.Fatalf("%s: UDP must RETURN", tag)
						}
						if !ruleHas(fwd, append(macName, "-p", "udp", "--dport", "443", "-j", "RETURN")...) {
							t.Fatalf("%s: QUIC must RETURN", tag)
						}
					default: // smart / global
						if !ruleHas(dns, append(macName, "-j", "REDIRECT", "--to-ports", "1053")...) {
							t.Fatalf("%s: smart DNS must use Fake-IP", tag)
						}
						clean := def == model.RoleDirectClean || def == model.RoleAdblockOnly
						if clean {
							if !ruleHas(tcp, append(macName, "-j", "REDIRECT", "--to-ports", "7892")...) {
								t.Fatalf("%s: proxied device needs explicit TCP redirect", tag)
							}
							if !ruleHas(udp, append(macName, "-j", "MARK")...) {
								t.Fatalf("%s: proxied device needs explicit UDP mark", tag)
							}
							if !ruleHas(fwd, append(macName, "-p", "udp", "--dport", "443", "-j", "REJECT")...) {
								t.Fatalf("%s: proxied device needs explicit QUIC reject", tag)
							}
						} else {
							if ruleHas(tcp, append(macName, "-j", "REDIRECT")...) {
								t.Fatalf("%s: catch-all already redirects", tag)
							}
							if !ruleHas(tcp, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "7892") {
								t.Fatalf("%s: global TCP redirect missing", tag)
							}
						}
					}
					if guard {
						if def == model.RoleAdblockOnly && !ruleHas(dns, "-j", "REDIRECT", "--to-ports", "1054") {
							t.Fatalf("%s: default adblock DNS redirect missing", tag)
						}
					} else if role == model.RoleAdblockOnly || def == model.RoleAdblockOnly {
						if ruleHas(dns, "-j", "REDIRECT", "--to-ports", "1054") {
							t.Fatalf("%s: guard disabled must never redirect to :1054", tag)
						}
					}
					if def == model.RoleDirectClean || def == model.RoleAdblockOnly {
						if exactRule(fwd, "-p", "udp", "--dport", "443", "-j", "REJECT") {
							t.Fatalf("%s: global QUIC reject must not exist for a direct default role", tag)
						}
					}
				}
			}
		}
	}
}

func TestSecGuardIsIdempotentWhenHealthy(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.EnsureSecGuard(ctx); err != nil {
		t.Fatal(err)
	}
	before := len(k.deleteList())
	if err := m.EnsureSecGuard(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(k.deleteList()); got != before {
		t.Fatalf("healthy guard was flushed again: deletes %d -> %d", before, got)
	}
}

func TestGuardHealthRejectsEmptyChain(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	k.tables["filter"][ChainSecGuard] = nil // simulate an external flush
	k.mu.Unlock()
	res := m.Check(ctx)
	if res.OK || res.SecGuard {
		t.Fatalf("empty guard chain reported healthy: %+v", res)
	}
}

func TestCancelledContextNeverTreatedAsChainAbsent(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.Apply(context.Background(), model.ModeHybrid, testPolicy()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Bypass(ctx); err == nil {
		t.Fatal("cancelled teardown reported success")
	}
}

func TestReservationDeletesOnlyTheExactTuple(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeTunOnly, testPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, call := range k.callList() {
		if strings.Contains(call, "ip rule del pref 100 fwmark 0x00100000/0xffffffff lookup 1000") {
			found = true
		}
		if strings.HasSuffix(strings.TrimSpace(call), "ip rule del pref 100") {
			t.Fatalf("bare pref deletion used: %s", call)
		}
	}
	if !found {
		t.Fatal("exact fwmark+table+pref deletion missing")
	}
}

func TestIndependentRouteRunsAfterLocalExceptions(t *testing.T) {
	p := testPolicy()
	p.Devices[0].RoutePort = 25430
	p.Devices[2].RoutePort = 25431
	rules := buildTCPRules(Options{RedirPort: 7892}, p)
	check := strings.Join(rules[2+len(PrivateCIDRs)], " ")
	if !strings.Contains(check, "--mac-source "+p.Devices[0].MAC+" -j REDIRECT --to-ports 25430") {
		t.Fatal(check)
	}
	if strings.Contains(fmt.Sprint(rules), "25431") || !strings.HasSuffix(strings.Join(rules[len(rules)-1], " "), "--to-ports 7892") {
		t.Fatal(rules)
	}
}

func TestSecGuardPrunesStaleUpgradeJumps(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
		t.Fatal(err)
	}
	// Simulate pre-1055 upgrade jumps left behind in INPUT alongside the current pair.
	k.mu.Lock()
	k.tables["filter"]["INPUT"] = append([][]string{
		{"-p", "tcp", "-m", "multiport", "--dports", "1053,1054,8085,8086,9099", "-j", ChainSecGuard},
		{"-p", "udp", "-m", "multiport", "--dports", "1053,1054", "-j", ChainSecGuard},
	}, k.tables["filter"]["INPUT"]...)
	k.mu.Unlock()

	if res := m.Check(ctx); res.OK || res.SecGuard {
		t.Fatalf("stale SecGuard INPUT jumps should fail Check, got %+v", res)
	}
	if err := m.EnsureSecGuard(ctx); err != nil {
		t.Fatalf("EnsureSecGuard: %v", err)
	}
	if res := m.Check(ctx); !res.OK || !res.SecGuard {
		t.Fatalf("Check after EnsureSecGuard should pass, got %+v", res)
	}
	in := k.chainRules("filter", "INPUT")
	guardJumps := 0
	for _, r := range in {
		if strings.HasSuffix(strings.Join(r, " "), "-j "+ChainSecGuard) {
			guardJumps++
		}
	}
	if guardJumps != 2 {
		t.Fatalf("expected exactly 2 SecGuard INPUT jumps after pruning, got %d: %v", guardJumps, in)
	}
}

func TestAntiDOTExemptsDirectCleanAndRespectsDefaultRole(t *testing.T) {
	const (
		directMAC  = "02:00:00:00:00:11"
		adblockMAC = "02:00:00:00:00:12"
		smartMAC   = "02:00:00:00:00:13"
	)
	devices := []DeviceRule{
		{MAC: directMAC, Role: model.RoleDirectClean},
		{MAC: adblockMAC, Role: model.RoleAdblockOnly},
		{MAC: smartMAC, Role: model.RoleSmart},
	}

	// 1. DefaultRole != RoleDirectClean: direct_clean gets per-MAC RETURN before catch-all REJECT;
	// smart and adblock_only fall into the catch-all TCP 853 REJECT.
	for _, def := range []model.Role{model.RoleSmart, model.RoleGlobal, model.RoleAdblockOnly} {
		o := DefaultOptions()
		o.AntiDOT = true
		o.QuicReject = true
		fwd := buildFwdGuardRules(o, Policy{DefaultRole: def, Devices: devices})
		returnSpec := "-m mac --mac-source " + directMAC + " -p tcp --dport 853 -j RETURN"
		catchAllSpec := "-p tcp --dport 853 -j REJECT"
		idxRet, idxCatch := -1, -1
		for i, r := range fwd {
			s := strings.Join(r, " ")
			if s == returnSpec {
				idxRet = i
			}
			if s == catchAllSpec {
				idxCatch = i
			}
		}
		if idxRet == -1 || idxCatch == -1 || idxRet >= idxCatch {
			t.Fatalf("default=%s: direct_clean AntiDOT RETURN (idx=%d) must precede catch-all REJECT (idx=%d): %v", def, idxRet, idxCatch, fwd)
		}
		if ruleHas(fwd, "-m", "mac", "--mac-source", adblockMAC, "-p", "tcp", "--dport", "853", "-j", "RETURN") {
			t.Fatalf("default=%s: adblock_only must not bypass AntiDOT: %v", def, fwd)
		}
		if ruleHas(fwd, "-m", "mac", "--mac-source", smartMAC, "-p", "tcp", "--dport", "853", "-j", "RETURN") {
			t.Fatalf("default=%s: smart must not bypass AntiDOT: %v", def, fwd)
		}
	}

	// 2. DefaultRole == RoleDirectClean: no catch-all TCP 853 REJECT; only explicit
	// non-direct_clean devices (smart + adblock_only) get per-MAC TCP 853 REJECT.
	o := DefaultOptions()
	o.AntiDOT = true
	o.QuicReject = true
	fwd := buildFwdGuardRules(o, Policy{DefaultRole: model.RoleDirectClean, Devices: devices})
	if exactRule(fwd, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
		t.Fatalf("default=direct_clean must not emit catch-all TCP 853 REJECT: %v", fwd)
	}
	if !exactRule(fwd, "-m", "mac", "--mac-source", smartMAC, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
		t.Fatalf("default=direct_clean: smart device missing explicit TCP 853 REJECT: %v", fwd)
	}
	if !exactRule(fwd, "-m", "mac", "--mac-source", adblockMAC, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
		t.Fatalf("default=direct_clean: adblock_only device missing explicit TCP 853 REJECT: %v", fwd)
	}
	if ruleHas(fwd, "-m", "mac", "--mac-source", directMAC, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
		t.Fatalf("default=direct_clean: direct_clean device must never get TCP 853 REJECT: %v", fwd)
	}

	// 3. AntiDOT disabled: zero TCP 853 rules emitted.
	o.AntiDOT = false
	fwdOff := buildFwdGuardRules(o, Policy{DefaultRole: model.RoleSmart, Devices: devices})
	if ruleHas(fwdOff, "--dport", "853") {
		t.Fatalf("AntiDOT=false emitted port 853 rule: %v", fwdOff)
	}

	// 4. Apply + Bypass lifecycle with AntiDOT=true deletes per-MAC 853 rules by exact spec (no EMLINK).
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeHybrid, Policy{DefaultRole: model.RoleSmart, Devices: devices}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetBypassGuards(ctx, true, true); err != nil {
		t.Fatal(err)
	}
	if !exactRule(k.chainRules("filter", ChainFwdGuard), "-m", "mac", "--mac-source", directMAC, "-p", "tcp", "--dport", "853", "-j", "RETURN") {
		t.Fatalf("live ChainFwdGuard missing direct_clean AntiDOT RETURN: %v", k.chainRules("filter", ChainFwdGuard))
	}
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatal(err)
	}
	for _, d := range k.deleteList() {
		if strings.HasPrefix(d, "NUMERIC ") {
			t.Fatalf("numeric deletion used during AntiDOT teardown: %s", d)
		}
	}
}

func TestStandaloneDNSBypassAndExplicitChains(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []model.Mode{model.ModeBypass, model.ModeExplicit} {
		for _, antiDOT := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/antidot=%v", mode, antiDOT), func(t *testing.T) {
				m, k := newTestManager(t)
				m.o.AntiDOT = antiDOT
				m.o.QuicReject = true

				p := Policy{
					StandaloneDNS:    true,
					AdblockFiltering: true,
					DefaultRole:      model.RoleSmart,
					Devices: []DeviceRule{
						{MAC: "02:00:00:00:00:01", Role: model.RoleSmart},
						{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly},
						{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
						{MAC: "02:00:00:00:00:04", Role: model.RoleSmart, AdblockBypass: true},
					},
				}
				if err := m.Apply(ctx, mode, p); err != nil {
					t.Fatalf("apply %s: %v", mode, err)
				}

				if m.CaptureActive() {
					t.Fatalf("%s standalone DNS must keep CaptureActive() == false", mode)
				}
				if !m.DNSCaptureActive() {
					t.Fatalf("%s standalone DNS must report DNSCaptureActive() == true", mode)
				}
				snap := m.Snapshot()
				if !snap.Applied || snap.Aborted || !snap.DNSCapture || !snap.SecGuard {
					t.Fatalf("unexpected snapshot: %+v", snap)
				}

				if !k.hasChain("nat", ChainDNSRedir) {
					t.Fatal("missing nat/ZTEPLUS_DNS_REDIR")
				}
				if !k.hasChain("filter", ChainSecGuard) {
					t.Fatal("missing filter/ZTEPLUS_SEC_GUARD")
				}
				if k.hasChain("nat", ChainTCPRedir) {
					t.Fatal("standalone DNS must never install ZTEPLUS_TCP_REDIR")
				}
				if k.hasChain("mangle", ChainUDPMark) {
					t.Fatal("standalone DNS must never install ZTEPLUS_UDP_MARK")
				}
				if k.ipForward() != "0" || len(k.ipRules) != 0 || len(k.routes["1000"]) != 0 {
					t.Fatalf("standalone DNS must not touch ip_forward/ip rule/routes: fwd=%s rules=%v routes=%v",
						k.ipForward(), k.ipRules, k.routes["1000"])
				}

				pre := k.chainRules("nat", "PREROUTING")
				if !ruleHas(pre, "-i", "br0", "-p", "udp", "--dport", "53", "-j", ChainDNSRedir) ||
					!ruleHas(pre, "-i", "br0", "-p", "tcp", "--dport", "53", "-j", ChainDNSRedir) {
					t.Fatalf("PREROUTING must hook tcp+udp:53 to %s; got %v", ChainDNSRedir, pre)
				}

				dns := k.chainRules("nat", ChainDNSRedir)
				if len(dns) == 0 || strings.Join(dns[0], " ") != "-m mark ! --mark 0/0xffffffff -j RETURN" {
					t.Fatalf("first DNS rule must protect stock marks; got %v", dns)
				}
				if !exactRule(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:03", "-j", "RETURN") {
					t.Fatalf("direct_clean must RETURN in standalone DNS: %v", dns)
				}
				if !exactRule(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:04", "-j", "RETURN") {
					t.Fatalf("adblock_bypass with AdblockFiltering=true must RETURN: %v", dns)
				}
				if !exactRule(dns, "-p", "udp", "-m", "mac", "--mac-source", "02:00:00:00:00:01", "-j", "REDIRECT", "--to-ports", "1054") ||
					!exactRule(dns, "-p", "tcp", "-m", "mac", "--mac-source", "02:00:00:00:00:01", "-j", "REDIRECT", "--to-ports", "1054") {
					t.Fatalf("smart device must redirect tcp+udp to :1054: %v", dns)
				}
				if !exactRule(dns, "-p", "udp", "-j", "REDIRECT", "--to-ports", "1054") ||
					!exactRule(dns, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "1054") {
					t.Fatalf("catch-all must redirect tcp+udp to :1054: %v", dns)
				}

				if !antiDOT {
					if k.hasChain("filter", ChainFwdGuard) {
						t.Fatal("AntiDOT=false must not install ZTEPLUS_FWD_GUARD in standalone DNS")
					}
					if ruleHas(k.chainRules("filter", "FORWARD"), ChainFwdGuard) {
						t.Fatal("AntiDOT=false must not add FORWARD jump")
					}
				} else {
					if !k.hasChain("filter", ChainFwdGuard) {
						t.Fatal("AntiDOT=true must install ZTEPLUS_FWD_GUARD in standalone DNS")
					}
					if !ruleHas(k.chainRules("filter", "FORWARD"), "-i", "br0", "-j", ChainFwdGuard) {
						t.Fatalf("missing FORWARD jump: %v", k.chainRules("filter", "FORWARD"))
					}
					fwd := k.chainRules("filter", ChainFwdGuard)
					if len(fwd) == 0 || strings.Join(fwd[0], " ") != "-m mark ! --mark 0/0xffffffff -j RETURN" {
						t.Fatalf("first FWD_GUARD rule must protect stock marks; got %v", fwd)
					}
					for _, cidr := range PrivateCIDRs {
						if !exactRule(fwd, "-d", cidr, "-j", "RETURN") {
							t.Fatalf("missing PrivateCIDR %s RETURN in standalone FWD_GUARD: %v", cidr, fwd)
						}
					}
					if ruleHas(fwd, "198.18.0.0/16") {
						t.Fatalf("standalone FWD_GUARD must not emit Fake-IP REJECT: %v", fwd)
					}
					if ruleHas(fwd, "--dport", "443") {
						t.Fatalf("standalone FWD_GUARD must not emit QUIC REJECT: %v", fwd)
					}
					if !exactRule(fwd, "-m", "mac", "--mac-source", "02:00:00:00:00:03", "-p", "tcp", "--dport", "853", "-j", "RETURN") {
						t.Fatalf("direct_clean missing AntiDOT RETURN: %v", fwd)
					}
					if !exactRule(fwd, "-m", "mac", "--mac-source", "02:00:00:00:00:04", "-p", "tcp", "--dport", "853", "-j", "RETURN") {
						t.Fatalf("adblock_bypass missing AntiDOT RETURN: %v", fwd)
					}
					if !exactRule(fwd, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
						t.Fatalf("catch-all AntiDOT REJECT missing: %v", fwd)
					}
				}

				if res := m.Check(ctx); !res.OK || !res.SecGuard {
					t.Fatalf("Check failed: %+v", res)
				}
			})
		}
	}
}

func TestStandaloneDNSDeviceRoleAndAdblockBypassMatrix(t *testing.T) {
	const mac = "02:00:00:00:00:bb"
	roles := []model.Role{model.RoleDirectClean, model.RoleAdblockOnly, model.RoleSmart, model.RoleGlobal}
	defaults := []model.Role{model.RoleDirectClean, model.RoleAdblockOnly, model.RoleSmart, model.RoleGlobal}

	for _, role := range roles {
		for _, def := range defaults {
			for _, bypass := range []bool{false, true} {
				for _, filtering := range []bool{false, true} {
					for _, antiDOT := range []bool{false, true} {
						o := DefaultOptions()
						o.AntiDOT = antiDOT
						o.QuicReject = true
						p := Policy{
							StandaloneDNS:    true,
							AdblockFiltering: filtering,
							DefaultRole:      def,
							Devices:          []DeviceRule{{MAC: mac, Role: role, AdblockBypass: bypass}},
						}
						dns := buildStandaloneDNSRules(o, p)
						fwd := buildStandaloneFwdGuardRules(o, p)
						tag := fmt.Sprintf("role=%s def=%s bypass=%v filtering=%v antidot=%v", role, def, bypass, filtering, antiDOT)

						if strings.Join(dns[0], " ") != "-m mark ! --mark 0/0xffffffff -j RETURN" {
							t.Fatalf("%s: DNS missing leading mark guard", tag)
						}
						if strings.Join(fwd[0], " ") != "-m mark ! --mark 0/0xffffffff -j RETURN" {
							t.Fatalf("%s: FWD missing leading mark guard", tag)
						}
						for _, rule := range dns {
							if ruleHas([][]string{rule}, "-j", "REDIRECT") {
								if !ruleHas([][]string{rule}, "-p", "tcp") && !ruleHas([][]string{rule}, "-p", "udp") {
									t.Fatalf("%s: REDIRECT missing explicit -p: %v", tag, rule)
								}
								if !ruleHas([][]string{rule}, "--to-ports", "1054") {
									t.Fatalf("%s: standalone DNS redirected to wrong port: %v", tag, rule)
								}
							}
						}
						if ruleHas(fwd, "198.18.0.0/16") || ruleHas(fwd, "--dport", "443") {
							t.Fatalf("%s: standalone FWD emitted Fake-IP or QUIC rule: %v", tag, fwd)
						}
						if !antiDOT && ruleHas(fwd, "--dport", "853") {
							t.Fatalf("%s: AntiDOT=false emitted port 853 rule: %v", tag, fwd)
						}

						exempt := role == model.RoleDirectClean || (bypass && filtering)
						if exempt {
							if !exactRule(dns, "-m", "mac", "--mac-source", mac, "-j", "RETURN") {
								t.Fatalf("%s: exempt device must DNS RETURN: %v", tag, dns)
							}
							if antiDOT {
								if !exactRule(fwd, "-m", "mac", "--mac-source", mac, "-p", "tcp", "--dport", "853", "-j", "RETURN") {
									t.Fatalf("%s: exempt device must AntiDOT RETURN: %v", tag, fwd)
								}
								if exactRule(fwd, "-m", "mac", "--mac-source", mac, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
									t.Fatalf("%s: exempt device must never AntiDOT REJECT: %v", tag, fwd)
								}
							}
						} else {
							if !exactRule(dns, "-p", "tcp", "-m", "mac", "--mac-source", mac, "-j", "REDIRECT", "--to-ports", "1054") ||
								!exactRule(dns, "-p", "udp", "-m", "mac", "--mac-source", mac, "-j", "REDIRECT", "--to-ports", "1054") {
								t.Fatalf("%s: captured device must redirect tcp+udp to :1054: %v", tag, dns)
							}
							if antiDOT {
								if def == model.RoleDirectClean {
									if !exactRule(fwd, "-m", "mac", "--mac-source", mac, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
										t.Fatalf("%s: captured device with direct_clean default needs explicit AntiDOT REJECT: %v", tag, fwd)
									}
								} else if ruleHas(fwd, "--mac-source", mac) {
									t.Fatalf("%s: captured device with non-direct_clean default should inherit catch-all AntiDOT: %v", tag, fwd)
								}
							}
						}

						if def == model.RoleDirectClean {
							if exactRule(dns, "-p", "udp", "-j", "REDIRECT", "--to-ports", "1054") ||
								exactRule(dns, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "1054") {
								t.Fatalf("%s: direct_clean default must not emit catch-all DNS REDIRECT: %v", tag, dns)
							}
							if exactRule(fwd, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
								t.Fatalf("%s: direct_clean default must not emit catch-all AntiDOT REJECT: %v", tag, fwd)
							}
						} else {
							if !exactRule(dns, "-p", "udp", "-j", "REDIRECT", "--to-ports", "1054") ||
								!exactRule(dns, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "1054") {
								t.Fatalf("%s: non-direct_clean default missing catch-all DNS REDIRECT: %v", tag, dns)
							}
							if antiDOT && !exactRule(fwd, "-p", "tcp", "--dport", "853", "-j", "REJECT") {
								t.Fatalf("%s: non-direct_clean default missing catch-all AntiDOT REJECT: %v", tag, fwd)
							}
						}
					}
				}
			}
		}
	}
}

func TestStandaloneDNSCheckReconcileAndSetBypassGuards(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	p := Policy{
		StandaloneDNS:    true,
		AdblockFiltering: true,
		DefaultRole:      model.RoleSmart,
		Devices: []DeviceRule{
			{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
			{MAC: "02:00:00:00:00:04", Role: model.RoleSmart, AdblockBypass: true},
		},
	}

	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatalf("apply standalone: %v", err)
	}
	if k.hasChain("filter", ChainFwdGuard) {
		t.Fatal("default AntiDOT=false must not install FWD_GUARD")
	}

	// Toggling QuicReject alone in standalone DNS must not rebuild chains.
	callsBefore := len(k.callList())
	if err := m.SetBypassGuards(ctx, false, false); err != nil {
		t.Fatalf("SetBypassGuards quic only: %v", err)
	}
	if len(k.callList()) != callsBefore {
		t.Fatalf("toggling QuicReject alone in standalone DNS unexpectedly ran iptables (%d -> %d)", callsBefore, len(k.callList()))
	}

	// Enabling AntiDOT in standalone DNS immediately installs AntiDOT-only FWD_GUARD.
	if err := m.SetBypassGuards(ctx, true, false); err != nil {
		t.Fatalf("SetBypassGuards enable AntiDOT: %v", err)
	}
	if !k.hasChain("filter", ChainFwdGuard) {
		t.Fatal("SetBypassGuards(true, false) did not install FWD_GUARD")
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Check after enabling AntiDOT failed: %+v", res)
	}

	// Healthy Reconcile in standalone DNS should not delete or rebuild rules.
	delsBefore := len(k.deleteList())
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("healthy Reconcile: %v", err)
	}
	if len(k.deleteList()) != delsBefore {
		t.Fatalf("healthy standalone Reconcile unexpectedly mutated rules (%d -> %d)", delsBefore, len(k.deleteList()))
	}

	// Drift 1: drop TCP DNS jump while leaving UDP jump intact.
	k.mu.Lock()
	var keptPre [][]string
	for _, r := range k.tables["nat"]["PREROUTING"] {
		if !ruleHas([][]string{r}, "-p", "tcp", "--dport", "53", "-j", ChainDNSRedir) {
			keptPre = append(keptPre, r)
		}
	}
	k.tables["nat"]["PREROUTING"] = keptPre
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("Check must flag missing TCP DNS jump")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile missing TCP jump: %v", err)
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Reconcile did not restore TCP DNS jump: %+v", res)
	}

	// Drift 2: flush FWD_GUARD body while AntiDOT=true.
	k.mu.Lock()
	k.tables["filter"][ChainFwdGuard] = nil
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("Check must flag empty FWD_GUARD when AntiDOT=true")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile empty FWD_GUARD: %v", err)
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Reconcile did not rebuild FWD_GUARD: %+v", res)
	}

	// Drift 3: inject stale TCP_REDIR jump in standalone DNS mode.
	k.mu.Lock()
	k.tables["nat"][ChainTCPRedir] = [][]string{{"-j", "RETURN"}}
	k.tables["nat"]["PREROUTING"] = append(k.tables["nat"]["PREROUTING"], []string{"-i", "br0", "-p", "tcp", "-j", ChainTCPRedir})
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("Check must flag stale ZTEPLUS_TCP_REDIR in standalone DNS")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile stale TCP_REDIR: %v", err)
	}
	if k.hasChain("nat", ChainTCPRedir) {
		t.Fatal("Reconcile left stale ZTEPLUS_TCP_REDIR chain")
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Check after cleaning stale TCP_REDIR failed: %+v", res)
	}

	// Disabling AntiDOT immediately tears down FWD_GUARD while keeping DNS_REDIR.
	if err := m.SetBypassGuards(ctx, false, true); err != nil {
		t.Fatalf("SetBypassGuards disable AntiDOT: %v", err)
	}
	if k.hasChain("filter", ChainFwdGuard) {
		t.Fatal("SetBypassGuards(false, true) left FWD_GUARD behind")
	}
	if !k.hasChain("nat", ChainDNSRedir) {
		t.Fatal("disabling AntiDOT must keep ZTEPLUS_DNS_REDIR")
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Check after disabling AntiDOT failed: %+v", res)
	}

	// Drift 4: stale FWD_GUARD jump injected while AntiDOT=false must be flagged and cleaned.
	k.mu.Lock()
	k.tables["filter"][ChainFwdGuard] = [][]string{{"-j", "RETURN"}}
	k.tables["filter"]["FORWARD"] = append(k.tables["filter"]["FORWARD"], []string{"-i", "br0", "-j", ChainFwdGuard})
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("Check must flag stale FWD_GUARD when AntiDOT=false")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile stale FWD_GUARD: %v", err)
	}
	if k.hasChain("filter", ChainFwdGuard) {
		t.Fatal("Reconcile left stale FWD_GUARD when AntiDOT=false")
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Check after cleaning stale FWD_GUARD failed: %+v", res)
	}

	// Verify BE5100 iptables v1.4.13 compliance across all standalone operations.
	for _, d := range k.deleteList() {
		if strings.HasPrefix(d, "NUMERIC ") {
			t.Fatalf("numeric deletion used: %s", d)
		}
	}
	forbiddenTokens := map[string]bool{"-w": true, "-W": true, "--wait": true, "--wait-interval": true}
	for _, call := range k.callList() {
		for _, tok := range strings.Fields(call) {
			if forbiddenTokens[tok] {
				t.Fatalf("forbidden iptables 1.4.13 token %q emitted: %s", tok, call)
			}
		}
	}
}

func TestStandaloneDNSTransitionsAndBypassTeardown(t *testing.T) {
	ctx := context.Background()

	// 1. Transition tun_only -> bypass (StandaloneDNS: true) -> Bypass(ctx).
	m, k := newTestManager(t)
	m.o.AntiDOT = true
	if err := m.Apply(ctx, model.ModeTunOnly, testPolicy()); err != nil {
		t.Fatalf("apply tun_only: %v", err)
	}
	if !m.CaptureActive() || !m.DNSCaptureActive() || !m.Snapshot().DNSCapture {
		t.Fatalf("tun_only capture bits wrong: cap=%v dns=%v snap=%+v", m.CaptureActive(), m.DNSCaptureActive(), m.Snapshot())
	}

	sp := Policy{StandaloneDNS: true, AdblockFiltering: true, DefaultRole: model.RoleSmart}
	if err := m.Apply(ctx, model.ModeBypass, sp); err != nil {
		t.Fatalf("apply bypass standalone: %v", err)
	}
	if m.CaptureActive() {
		t.Fatal("bypass standalone must clear CaptureActive()")
	}
	if !m.DNSCaptureActive() || !m.Snapshot().DNSCapture {
		t.Fatalf("bypass standalone must set DNSCaptureActive: dns=%v snap=%+v", m.DNSCaptureActive(), m.Snapshot())
	}
	if k.hasChain("nat", ChainTCPRedir) || k.hasChain("mangle", ChainUDPMark) {
		t.Fatal("transition from tun_only left proxy capture chains")
	}
	if k.ipForward() != "0" || len(k.ipRules) != 0 || len(k.routes["1000"]) != 0 {
		t.Fatalf("transition from tun_only did not clean reservation: fwd=%s rules=%v routes=%v",
			k.ipForward(), k.ipRules, k.routes["1000"])
	}
	if !k.hasChain("nat", ChainDNSRedir) || !k.hasChain("filter", ChainFwdGuard) {
		t.Fatal("standalone DNS chains missing after transition")
	}

	// Emergency Bypass(ctx) passes Policy{} (StandaloneDNS: false) and removes all capture chains.
	if err := m.Bypass(ctx); err != nil {
		t.Fatalf("Bypass: %v", err)
	}
	if m.CaptureActive() || m.DNSCaptureActive() || m.Snapshot().DNSCapture {
		t.Fatalf("Bypass(ctx) must clear both CaptureActive and DNSCaptureActive: cap=%v dns=%v snap=%+v",
			m.CaptureActive(), m.DNSCaptureActive(), m.Snapshot())
	}
	for _, c := range captureChains {
		if k.hasChain(c.Table, c.Chain) {
			t.Fatalf("Bypass(ctx) left capture chain %s/%s", c.Table, c.Chain)
		}
	}
	if !k.hasChain("filter", ChainSecGuard) {
		t.Fatal("Bypass(ctx) removed ZTEPLUS_SEC_GUARD")
	}
	if res := m.Check(ctx); !res.OK || !res.SecGuard {
		t.Fatalf("Check after Bypass(ctx) failed: %+v", res)
	}

	// 2. Rollback on mid-apply failure leaves zero capture chains and marks aborted=true.
	m2, k2 := newTestManager(t)
	if err := m2.EnsureSecGuard(ctx); err != nil {
		t.Fatalf("EnsureSecGuard: %v", err)
	}
	k2.failAdd = true
	if err := m2.Apply(ctx, model.ModeBypass, sp); err == nil {
		t.Fatal("expected standalone apply failure with failAdd=true")
	}
	if m2.DNSCaptureActive() || m2.CaptureActive() {
		t.Fatal("aborted standalone apply must report inactive capture")
	}
	if snap := m2.Snapshot(); !snap.Aborted || snap.Applied || snap.DNSCapture {
		t.Fatalf("unexpected aborted snapshot: %+v", snap)
	}
	for _, c := range captureChains {
		if k2.hasChain(c.Table, c.Chain) {
			t.Fatalf("aborted standalone apply left partial chain %s/%s", c.Table, c.Chain)
		}
	}
	if !k2.hasChain("filter", ChainSecGuard) {
		t.Fatal("aborted standalone apply removed ZTEPLUS_SEC_GUARD")
	}
	if len(k2.alerts) == 0 {
		t.Fatal("aborted standalone apply must fire alert")
	}

	// 3. SEC_GUARD failure aborts StandaloneDNS attach without installing capture.
	m3, k3 := newTestManager(t)
	k3.failAdd = true
	if err := m3.Apply(ctx, model.ModeExplicit, sp); err == nil {
		t.Fatal("expected standalone apply failure when SEC_GUARD fails")
	}
	if snap := m3.Snapshot(); !snap.Aborted || snap.Applied || snap.DNSCapture {
		t.Fatalf("unexpected secErr aborted snapshot: %+v", snap)
	}
	for _, c := range captureChains {
		if k3.hasChain(c.Table, c.Chain) {
			t.Fatalf("secErr standalone apply installed chain %s/%s", c.Table, c.Chain)
		}
	}
}

func TestVerifyEngineFailureBlocksAllDataplaneMutations(t *testing.T) {
	ctx := context.Background()
	m, k := newTestManager(t)
	k.iptablesVer = "iptables v1.8.9 (nf_tables)"

	if err := m.VerifyEngine(ctx); err == nil {
		t.Fatal("expected unsupported iptables version to fail VerifyEngine")
	}
	if !m.EngineFailed() {
		t.Fatal("expected EngineFailed() == true after VerifyEngine failure")
	}
	callsAfterVerify := len(k.callList())

	wantSub := "iptables 引擎校验失败，已禁止写入数据面规则，仅保留控制台诊断"
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err == nil || !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("Apply after VerifyEngine failure = %v, want %q", err, wantSub)
	}
	if err := m.EnsureSecGuard(ctx); err == nil || !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("EnsureSecGuard after VerifyEngine failure = %v, want %q", err, wantSub)
	}
	if err := m.Reconcile(ctx); err == nil || !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("Reconcile after VerifyEngine failure = %v, want %q", err, wantSub)
	}
	if err := m.SyncAccess(ctx, []string{"02:00:00:00:00:01"}); err == nil || !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("SyncAccess after VerifyEngine failure = %v, want %q", err, wantSub)
	}
	if err := m.Bypass(ctx); err == nil || !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("Bypass after VerifyEngine failure = %v, want %q", err, wantSub)
	}

	if gotCalls := len(k.callList()); gotCalls != callsAfterVerify {
		t.Fatalf("dataplane invoked iptables after VerifyEngine failure: calls=%v", k.callList()[callsAfterVerify:])
	}
	if snap := m.Snapshot(); snap.Applied || !snap.Aborted || snap.SecGuard || snap.Mode != model.ModeBypass {
		t.Fatalf("unexpected snapshot after VerifyEngine failure: %+v", snap)
	}
	if chk := m.Check(ctx); chk.OK || chk.SecGuard || len(chk.Issues) == 0 {
		t.Fatalf("unexpected Check after VerifyEngine failure: %+v", chk)
	}

	// If VerifyEngine later succeeds (e.g., recovered), mutations are permitted again.
	k.iptablesVer = "iptables v1.4.13 (legacy)"
	if err := m.VerifyEngine(ctx); err != nil {
		t.Fatalf("VerifyEngine recovery failed: %v", err)
	}
	if m.EngineFailed() {
		t.Fatal("expected EngineFailed() == false after passing VerifyEngine")
	}
	if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
		t.Fatalf("Apply after VerifyEngine recovery failed: %v", err)
	}
}

func TestBypassPartialTeardownFailureNeverReattachesOnReconcile(t *testing.T) {
	ctx := context.Background()

	t.Run("hybrid_partial_jump_delete_failure", func(t *testing.T) {
		m, k := newTestManager(t)
		if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
			t.Fatalf("apply hybrid: %v", err)
		}

		// Allow deleting the first jump (ZTEPLUS_DNS_REDIR), then fail on
		// deleting ZTEPLUS_TCP_REDIR jump to simulate a partial teardown.
		k.mu.Lock()
		k.failHook = func(name string, args []string) error {
			if name == "iptables" && strings.Contains(strings.Join(args, " "), "-D PREROUTING") && strings.Contains(strings.Join(args, " "), ChainTCPRedir) {
				return fmt.Errorf("injected transient delete failure")
			}
			return nil
		}
		k.mu.Unlock()

		if err := m.Bypass(ctx); err == nil {
			t.Fatal("expected Bypass to return partial teardown error")
		}
		if got := m.Mode(); got != model.ModeBypass {
			t.Fatalf("mode after failed Bypass = %q, want %q", got, model.ModeBypass)
		}
		if m.CaptureActive() || m.DNSCaptureActive() {
			t.Fatalf("failed Bypass must clear capture active bits: cap=%v dns=%v", m.CaptureActive(), m.DNSCaptureActive())
		}
		if snap := m.Snapshot(); snap.Applied || snap.Aborted {
			t.Fatalf("snapshot after failed Bypass = %+v, want Applied=false Aborted=false", snap)
		}
		if chk := m.Check(ctx); chk.OK {
			t.Fatalf("Check should detect leftover capture after partial Bypass failure: %+v", chk)
		}

		// Recover the runner and invoke Reconcile: it MUST only finish cleaning
		// up leftover capture objects and MUST NEVER re-create proxy capture!
		k.mu.Lock()
		k.failHook = nil
		callsBeforeReconcile := len(k.calls)
		k.mu.Unlock()

		if err := m.Reconcile(ctx); err != nil {
			t.Fatalf("Reconcile after runner recovery: %v", err)
		}
		for _, call := range k.callList()[callsBeforeReconcile:] {
			if strings.Contains(call, "-N "+ChainTCPRedir) ||
				strings.Contains(call, "-N "+ChainDNSRedir) ||
				strings.Contains(call, "-A PREROUTING") {
				t.Fatalf("Reconcile unexpectedly re-attached proxy capture after failed Bypass: %s", call)
			}
		}
		for _, c := range captureChains {
			if k.hasChain(c.Table, c.Chain) {
				t.Fatalf("Reconcile left capture chain %s/%s behind", c.Table, c.Chain)
			}
		}
		if !k.hasChain("filter", ChainSecGuard) {
			t.Fatal("Reconcile must preserve ZTEPLUS_SEC_GUARD")
		}
		if snap := m.Snapshot(); !snap.Applied || snap.Aborted || snap.Mode != model.ModeBypass {
			t.Fatalf("snapshot after Reconcile cleanup = %+v, want Applied=true Aborted=false Mode=bypass", snap)
		}
		if chk := m.Check(ctx); !chk.OK || !chk.SecGuard {
			t.Fatalf("Check after Reconcile cleanup failed: %+v", chk)
		}
	})

	t.Run("tun_only_reservation_cleanup_failure_retried_by_reconcile", func(t *testing.T) {
		m, k := newTestManager(t)
		if err := m.Apply(ctx, model.ModeTunOnly, testPolicy()); err != nil {
			t.Fatalf("apply tun_only: %v", err)
		}
		// Let all iptables jumps/chains be removed, but fail `ip rule del`.
		k.mu.Lock()
		k.failHook = func(name string, args []string) error {
			if name == "ip" && len(args) >= 2 && args[0] == "rule" && args[1] == "del" {
				return fmt.Errorf("injected ip rule del failure")
			}
			return nil
		}
		k.mu.Unlock()

		if err := m.Bypass(ctx); err == nil {
			t.Fatal("expected Bypass to fail on ip rule del")
		}
		if chk := m.Check(ctx); chk.OK {
			t.Fatalf("Check should fail while reservation teardown is pending: %+v", chk)
		}

		k.mu.Lock()
		k.failHook = nil
		k.mu.Unlock()
		if err := m.Reconcile(ctx); err != nil {
			t.Fatalf("Reconcile retry of reservation teardown: %v", err)
		}
		if len(k.ipRules) != 0 || k.ipForward() != "0" {
			t.Fatalf("Reconcile did not complete tun_only reservation cleanup: rules=%v ip_forward=%s", k.ipRules, k.ipForward())
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check after reservation cleanup failed: %+v", chk)
		}
	})

	t.Run("non_direct_target_teardown_failure_marks_aborted", func(t *testing.T) {
		m, k := newTestManager(t)
		if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
			t.Fatalf("apply hybrid: %v", err)
		}
		k.mu.Lock()
		k.failHook = func(name string, args []string) error {
			if name == "iptables" && strings.Contains(strings.Join(args, " "), "-D PREROUTING") && strings.Contains(strings.Join(args, " "), ChainTCPRedir) {
				return fmt.Errorf("injected teardown failure")
			}
			return nil
		}
		k.mu.Unlock()

		if err := m.Apply(ctx, model.ModeTunOnly, testPolicy()); err == nil {
			t.Fatal("expected Apply(tun_only) to fail when teardownCaptureLocked fails")
		}
		snap := m.Snapshot()
		if snap.Applied || !snap.Aborted || snap.Mode != model.ModeTunOnly {
			t.Fatalf("non-direct target teardown failure left inconsistent snapshot: %+v", snap)
		}
	})
}

func TestSetBypassGuardsFailureRestoresOptionsAndRules(t *testing.T) {
	ctx := context.Background()

	t.Run("hybrid_transient_failure_restores_options_and_rules", func(t *testing.T) {
		m, k := newTestManager(t)
		// DefaultOptions: AntiDOT=false, QuicReject=true.
		if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
			t.Fatalf("apply hybrid: %v", err)
		}
		if ruleHas(k.chainRules("filter", ChainFwdGuard), "--dport", "853") {
			t.Fatal("initial hybrid rules unexpectedly contain AntiDOT")
		}
		if !ruleHas(k.chainRules("filter", ChainFwdGuard), "--dport", "443") {
			t.Fatal("initial hybrid rules missing QuicReject")
		}

		// Fail the first attempt to add rules to ZTEPLUS_FWD_GUARD, then allow
		// the atomic rollback applyLocked to succeed.
		failedOnce := false
		k.mu.Lock()
		k.failHook = func(name string, args []string) error {
			if !failedOnce && name == "iptables" && strings.Contains(strings.Join(args, " "), "-A "+ChainFwdGuard) {
				failedOnce = true
				return fmt.Errorf("injected fwd guard failure")
			}
			return nil
		}
		k.mu.Unlock()

		if err := m.SetBypassGuards(ctx, true, false); err == nil {
			t.Fatal("expected SetBypassGuards to return error on failed applyLocked")
		}
		if m.o.AntiDOT != false || m.o.QuicReject != true {
			t.Fatalf("options not restored after failed SetBypassGuards: AntiDOT=%v QuicReject=%v", m.o.AntiDOT, m.o.QuicReject)
		}
		if snap := m.Snapshot(); !snap.Applied || snap.Aborted {
			t.Fatalf("rollback should restore healthy applied state: %+v", snap)
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check after SetBypassGuards rollback failed: %+v", chk)
		}
		fwd := k.chainRules("filter", ChainFwdGuard)
		if ruleHas(fwd, "--dport", "853") {
			t.Fatalf("stale AntiDOT rule survived rollback: %v", fwd)
		}
		if !ruleHas(fwd, "--dport", "443") {
			t.Fatalf("previous QuicReject rule lost after rollback: %v", fwd)
		}
	})

	t.Run("persistent_failure_still_restores_in_memory_options", func(t *testing.T) {
		m, k := newTestManager(t)
		if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
			t.Fatalf("apply hybrid: %v", err)
		}
		k.mu.Lock()
		k.failAdd = true
		k.mu.Unlock()

		err := m.SetBypassGuards(ctx, true, false)
		if err == nil {
			t.Fatal("expected SetBypassGuards to fail when all adds fail")
		}
		if m.o.AntiDOT != false || m.o.QuicReject != true {
			t.Fatalf("in-memory options leaked new values on double failure: AntiDOT=%v QuicReject=%v", m.o.AntiDOT, m.o.QuicReject)
		}
	})

	t.Run("standalone_dns_failure_restores_antidot_false", func(t *testing.T) {
		m, k := newTestManager(t)
		p := Policy{StandaloneDNS: true, AdblockFiltering: true, DefaultRole: model.RoleSmart}
		if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
			t.Fatalf("apply standalone: %v", err)
		}
		failedOnce := false
		k.mu.Lock()
		k.failHook = func(name string, args []string) error {
			if !failedOnce && name == "iptables" && strings.Contains(strings.Join(args, " "), "-A "+ChainFwdGuard) {
				failedOnce = true
				return fmt.Errorf("injected standalone fwd guard failure")
			}
			return nil
		}
		k.mu.Unlock()

		if err := m.SetBypassGuards(ctx, true, false); err == nil {
			t.Fatal("expected SetBypassGuards to fail in standalone DNS")
		}
		if m.o.AntiDOT != false || m.o.QuicReject != true {
			t.Fatalf("standalone options not restored: AntiDOT=%v QuicReject=%v", m.o.AntiDOT, m.o.QuicReject)
		}
		if k.hasChain("filter", ChainFwdGuard) {
			t.Fatal("rollback left ZTEPLUS_FWD_GUARD behind when AntiDOT=false")
		}
		if !k.hasChain("nat", ChainDNSRedir) || !m.DNSCaptureActive() {
			t.Fatal("rollback did not preserve standalone DNS capture")
		}
	})

	t.Run("nearly_expired_parent_context_still_completes_rollback", func(t *testing.T) {
		m, k := newTestManager(t)
		if err := m.Apply(ctx, model.ModeHybrid, testPolicy()); err != nil {
			t.Fatalf("apply hybrid: %v", err)
		}

		// Cancel parent ctx right as the first apply fails, simulating an
		// almost-expired caller deadline that expires before rollback runs.
		reqCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		failedOnce := false
		k.mu.Lock()
		k.failHook = func(name string, args []string) error {
			if !failedOnce && name == "iptables" && strings.Contains(strings.Join(args, " "), "-A "+ChainFwdGuard) {
				failedOnce = true
				cancel()
				return fmt.Errorf("injected timeout failure")
			}
			return nil
		}
		k.mu.Unlock()

		if err := m.SetBypassGuards(reqCtx, true, false); err == nil {
			t.Fatal("expected SetBypassGuards to fail when parent ctx cancelled")
		}
		if m.o.AntiDOT != false || m.o.QuicReject != true {
			t.Fatalf("options not restored under cancelled parent ctx: AntiDOT=%v QuicReject=%v", m.o.AntiDOT, m.o.QuicReject)
		}
		if snap := m.Snapshot(); !snap.Applied || snap.Aborted {
			t.Fatalf("rollback did not recover under cancelled parent ctx: %+v", snap)
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check failed after rollback under cancelled parent ctx: %+v", chk)
		}
	})
}
