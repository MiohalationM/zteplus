package dataplane

import (
	"context"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func testPolicy() Policy {
	return Policy{
		DefaultRole:      model.RoleAdblockOnly,
		StandaloneDNS:    true,
		AdblockFiltering: true,
		Devices: []DeviceRule{
			{MAC: "02:00:00:00:00:01", Role: model.RoleAdblockOnly},
			{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly, AdblockBypass: true},
			{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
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

func (f *fakeKernel) seedChain(table, chain string, rule []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tables[table] == nil {
		f.tables[table] = map[string][][]string{}
	}
	f.tables[table][chain] = append(f.tables[table][chain], rule)
}

func (f *fakeKernel) seedRule(table, chain string, rule []string) {
	f.seedChain(table, chain, rule)
}

func (f *fakeKernel) setVersion(v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.iptablesVer = v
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

func TestRejectsProxyCaptureModes(t *testing.T) {
	for _, mode := range []model.Mode{model.ModeHybrid, model.ModeTunOnly, model.ModeExplicit} {
		m, k := newTestManager(t)
		err := m.Apply(context.Background(), mode, testPolicy())
		if err == nil {
			t.Fatalf("expected Apply(%s) to fail when proxy modes are disabled", mode)
		}
		if k.hasChain("nat", ChainTCPRedir) || k.hasChain("mangle", ChainUDPMark) || k.hasChain("nat", ChainDNSRedir) {
			t.Fatalf("Apply(%s) mutated capture chains unexpectedly", mode)
		}
		if k.ipForward() != "0" {
			t.Fatalf("Apply(%s) changed ip_forward to %s", mode, k.ipForward())
		}
	}
}

func TestBypassFlushesLegacyChainsAndKeepsSecGuard(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	// Seed leftover legacy proxy chains + owned reservation.
	k.seedChain("nat", ChainDNSRedir, []string{"-m", "mac", "--mac-source", "02:00:00:00:00:01", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "1053"})
	k.seedChain("nat", ChainTCPRedir, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", "7892"})
	k.seedChain("mangle", ChainUDPMark, []string{"-j", "MARK", "--set-xmark", "0x00100000/0x00100000"})
	k.seedChain("filter", ChainFwdGuard, []string{"-p", "udp", "--dport", "443", "-j", "REJECT"})
	k.seedRule("nat", "PREROUTING", []string{"-i", "br0", "-p", "udp", "--dport", "53", "-j", ChainDNSRedir})
	k.seedRule("nat", "PREROUTING", []string{"-i", "br0", "-p", "tcp", "-j", ChainTCPRedir})
	k.seedRule("mangle", "PREROUTING", []string{"-i", "br0", "-p", "udp", "-j", ChainUDPMark})
	k.seedRule("filter", "FORWARD", []string{"-i", "br0", "-j", ChainFwdGuard})
	k.setRule(100, "100:\tfrom all fwmark 0x00100000/0xffffffff lookup 1000")
	k.setRoute(1000, "default dev tun0")

	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatalf("bypass: %v", err)
	}
	for _, c := range captureChains {
		if k.hasChain(c.Table, c.Chain) {
			t.Fatalf("bypass left legacy chain %s/%s", c.Table, c.Chain)
		}
	}
	if !k.hasChain("filter", ChainSecGuard) {
		t.Fatal("bypass must preserve ZTEPLUS_SEC_GUARD")
	}
	if !ruleHas(k.chainRules("filter", "INPUT"), "-p", "tcp", "-m", "multiport", "--dports", "1053,1054,8085,8086,9099", "-j", ChainSecGuard) {
		t.Fatal("SEC_GUARD INPUT jump missing after bypass")
	}
	if len(k.ipRules) != 0 || len(k.routes["1000"]) != 0 {
		t.Fatalf("bypass left legacy reservation: rules=%v routes=%v", k.ipRules, k.routes["1000"])
	}
}

func TestStandaloneDNSHonorsBypassAndDirectClean(t *testing.T) {
	k := newFakeKernel()
	o := DefaultOptions()
	o.LanCIDR = "192.168.5.0/24"
	o.DNSRealPort = 1055
	o.AntiDOT = true
	o.StateFile = t.TempDir() + "/ipforward-owned"
	m := New(k, fakeSysctl{k}, o)
	ctx := context.Background()

	if err := m.Apply(ctx, model.ModeBypass, testPolicy()); err != nil {
		t.Fatalf("apply standalone DNS: %v", err)
	}
	if !k.hasChain("nat", ChainDNSRedir) || !k.hasChain("filter", ChainFwdGuard) || !k.hasChain("filter", ChainSecGuard) {
		t.Fatal("expected DNS_REDIR, FWD_GUARD (AntiDOT), and SEC_GUARD")
	}
	if k.hasChain("nat", ChainTCPRedir) || k.hasChain("mangle", ChainUDPMark) {
		t.Fatal("standalone DNS must never install TCP redirect or UDP mark chains")
	}
	dns := k.chainRules("nat", ChainDNSRedir)
	if !ruleHas(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:02", "-j", "RETURN") {
		t.Fatalf("adblock_bypass device must RETURN in standalone DNS; got %v", dns)
	}
	if !ruleHas(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:03", "-j", "RETURN") {
		t.Fatalf("direct_clean/UU device must RETURN in standalone DNS; got %v", dns)
	}
	if !ruleHas(dns, "-p", "udp", "-j", "REDIRECT", "--to-ports", "1055") {
		t.Fatalf("default UDP redirect to 1055 missing; got %v", dns)
	}
	if !ruleHas(dns, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "1055") {
		t.Fatalf("default TCP redirect to 1055 missing; got %v", dns)
	}
	if res := m.Check(ctx); !res.OK || !res.SecGuard {
		t.Fatalf("Check failed on healthy standalone DNS: %+v", res)
	}
	if !m.DNSCaptureActive() || m.CaptureActive() {
		t.Fatalf("expected DNSCaptureActive=true CaptureActive=false")
	}

	// Simulate dropped PREROUTING jump -> Reconcile repairs it cleanly.
	k.mu.Lock()
	k.tables["nat"]["PREROUTING"] = nil
	k.mu.Unlock()
	if res := m.Check(ctx); res.OK {
		t.Fatal("Check must detect missing DNS jump")
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if res := m.Check(ctx); !res.OK {
		t.Fatalf("Check failed after Reconcile: %+v", res)
	}
}

func TestDeletionAlwaysReplaysExactSSpecNeverRuleNumber(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeBypass, testPolicy()); err != nil {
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

func TestForbiddenKernelFeatureScan(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeBypass, testPolicy()); err != nil {
		t.Fatalf("apply standalone: %v", err)
	}
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatalf("apply bypass: %v", err)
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

func TestCheckAndReconcileClearStaleLegacyCaptureInBypass(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatal(err)
	}
	k.seedChain("nat", ChainTCPRedir, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", "7892"})
	k.seedRule("nat", "PREROUTING", []string{"-i", "br0", "-p", "tcp", "-j", ChainTCPRedir})
	if res := m.Check(ctx); res.OK {
		t.Fatalf("expected stale capture issue in bypass, got %+v", res)
	}
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if k.hasChain("nat", ChainTCPRedir) {
		t.Fatal("Reconcile did not remove stale legacy ZTEPLUS_TCP_REDIR")
	}
}

func TestValidatePolicyNormalizesAndDeduplicates(t *testing.T) {
	p := Policy{
		DefaultRole: model.RoleAdblockOnly,
		Devices: []DeviceRule{
			{MAC: "AA-BB-CC-DD-EE-01", Role: model.RoleDirectClean},
			{MAC: "aa:bb:cc:dd:ee:01", Role: model.RoleAdblockOnly},
		},
	}
	if err := ValidatePolicy(&p); err != nil {
		t.Fatalf("ValidatePolicy: %v", err)
	}
	if len(p.Devices) != 1 || p.Devices[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected normalized policy: %+v", p.Devices)
	}
}

func TestVerifyEngineRequires14xAndBlocksMutationsOnFailure(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	k.setVersion("iptables v1.8.8 (nf_tables)")
	if err := m.VerifyEngine(ctx); err == nil {
		t.Fatal("expected nf_tables iptables to be rejected")
	}
	if err := m.Apply(ctx, model.ModeBypass, testPolicy()); err == nil {
		t.Fatal("expected Apply to fail closed after VerifyEngine failure")
	}
	k.setVersion("iptables v1.4.13")
	if err := m.VerifyEngine(ctx); err != nil {
		t.Fatalf("expected iptables v1.4.13 to pass: %v", err)
	}
}

func TestTeardownAllRemovesSecGuard(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, model.ModeBypass, testPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := m.TeardownAll(ctx); err != nil {
		t.Fatalf("TeardownAll: %v", err)
	}
	if k.hasChain("filter", ChainSecGuard) {
		t.Fatal("TeardownAll left ZTEPLUS_SEC_GUARD")
	}
}

func TestSecGuardIsIdempotentWhenHealthy(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	if err := m.EnsureSecGuard(ctx); err != nil {
		t.Fatal(err)
	}
	before := len(k.callList())
	if err := m.EnsureSecGuard(ctx); err != nil {
		t.Fatal(err)
	}
	for _, call := range k.callList()[before:] {
		if strings.Contains(call, " -F ") || strings.Contains(call, " -A ") {
			t.Fatalf("healthy SEC_GUARD mutated on second EnsureSecGuard: %s", call)
		}
	}
}

func TestReservationDeletesOnlyTheExactTuple(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	k.mu.Lock()
	k.ipRules = []string{
		"100:\tfrom all iif br0 lookup 999",
		"100:\tfrom all fwmark 0x00100000/0xffffffff lookup 1000",
	}
	k.mu.Unlock()
	k.setRoute(1000, "default dev tun0")
	if err := m.Bypass(ctx); err != nil {
		t.Fatalf("Bypass: %v", err)
	}
	if len(k.ipRules) != 1 || !strings.Contains(k.ipRules[0], "lookup 999") {
		t.Fatalf("expected foreign pref 100 rule to stay intact, got %v", k.ipRules)
	}
}
