package dataplane

import (
	"context"
	"errors"
	"reflect"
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

func TestStandaloneDirectCleanCustomBridge(t *testing.T) {
	kernel := newFakeKernel()
	kernel.ip6Enabled = true
	kernel.iptablesVer = "iptables v1.6.2"
	kernel.ip6tablesVer = "ip6tables v1.6.2"
	manager := New(kernel, fakeSysctl{kernel}, Options{
		BrIface: "br-lan", LanCIDR: "192.0.2.0/24", DisableDefaultStockPorts: true,
		StateFile: t.TempDir() + "/ipforward-owned",
	})
	if err := manager.VerifyEngine(t.Context()); err != nil {
		t.Fatal(err)
	}
	policy := Policy{DefaultRole: model.RoleDirectClean, StandaloneDNS: true}
	if err := manager.Apply(t.Context(), model.ModeBypass, policy); err != nil {
		t.Fatal(err)
	}
	for _, rules := range [][][]string{kernel.tables["filter"]["INPUT"], kernel.ip6Tables["filter"]["INPUT"]} {
		if !ruleHas(rules, "--dports", "1053,1054,9099", "-j", ChainSecGuard) ||
			!ruleHas(rules, "--dports", "1053,1054", "-j", ChainSecGuard) {
			t.Fatalf("wrong security ports: %v", rules)
		}
	}
	if !ruleHas(kernel.ip6Tables["filter"][ChainSecGuard], "-i", "br-lan", "-j", "RETURN") {
		t.Fatal("missing LAN exemption on IPv6")
	}
	for _, proto := range []string{"udp", "tcp"} {
		if !ruleHas(kernel.chainRules("nat", "PREROUTING"), "-i", "br-lan", "-p", proto, "--dport", "53", "-j", ChainDNSRedir) {
			t.Fatalf("missing %s LAN hook", proto)
		}
	}
	if ruleHas(kernel.chainRules("nat", ChainDNSRedir), "-j", "REDIRECT") ||
		ruleHas(kernel.ip6Tables["filter"][ChainDNS6Guard], "-j", "REJECT") {
		t.Fatal("direct_clean intercepted DNS without a device override")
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
	if ruleHas(dns, "-m", "mac", "--mac-source", "02:00:00:00:00:01", "-j", "REDIRECT") {
		t.Fatalf("non-exempt device must not emit redundant per-MAC REDIRECT in default mode; got %v", dns)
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

func TestVerifyEngineRequiresLegacyAndBlocksMutationsOnFailure(t *testing.T) {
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

func TestTeardownAllDualStack(t *testing.T) {
	manager, kernel := newTestManager(t)
	kernel.ip6Enabled = true
	kernel.iptablesVer = "iptables v1.6.2"
	kernel.ip6tablesVer = "ip6tables v1.6.2"
	stock := [][]string{{"-i", "wg0", "-j", "ACCEPT"}, {"-j", ChainSecGuard + "_OTHER"}}
	for _, family := range []map[string]map[string][][]string{kernel.tables, kernel.ip6Tables} {
		family["filter"]["INPUT"] = append([][]string(nil), stock...)
		family["filter"][ChainSecGuard+"_OTHER"] = [][]string{{"-j", "RETURN"}}
	}
	if err := manager.Apply(t.Context(), model.ModeBypass, testPolicy()); err != nil {
		t.Fatal(err)
	}
	for _, family := range []map[string]map[string][][]string{kernel.tables, kernel.ip6Tables} {
		if !ruleHas(family["filter"]["INPUT"], "--dports", "1053,1054", "-j", ChainSecGuard) || len(family["filter"][ChainSecGuard]) == 0 {
			t.Fatal("expected a live security guard before teardown")
		}
		family["filter"]["INPUT"] = append(family["filter"]["INPUT"], []string{"-j", ChainSecGuard})
	}
	for range 2 {
		if err := manager.TeardownAll(t.Context()); err != nil {
			t.Fatal(err)
		}
		for name, family := range map[string]map[string]map[string][][]string{"v4": kernel.tables, "v6": kernel.ip6Tables} {
			filter := family["filter"]
			if _, found := filter[ChainSecGuard]; found || !reflect.DeepEqual(filter["INPUT"], stock) ||
				!reflect.DeepEqual(filter[ChainSecGuard+"_OTHER"], [][]string{{"-j", "RETURN"}}) {
				t.Fatalf("%s guard cleanup left stale rules or changed unrelated state: %v", name, filter)
			}
		}
	}
}

func TestTeardownAllRejectsFailedEngine(t *testing.T) {
	manager, kernel := newTestManager(t)
	kernel.setVersion("iptables v1.8.8 (nf_tables)")
	if err := manager.VerifyEngine(t.Context()); err == nil {
		t.Fatal("expected backend rejection")
	}
	kernel.calls = nil
	if err := manager.TeardownAll(t.Context()); err == nil || !strings.Contains(err.Error(), errEngineCheckFailedMsg) || len(kernel.calls) != 0 {
		t.Fatalf("blocked teardown returned %v, commands %v", err, kernel.calls)
	}
}

func TestTeardownAllReportsIPv6FailureAndRetries(t *testing.T) {
	manager, kernel := newTestManager(t)
	kernel.ip6Enabled = true
	if err := manager.EnsureSecGuard(t.Context()); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("delete denied")
	kernel.failHook = func(name string, args []string) error {
		if name == "ip6tables" && strings.Contains(strings.Join(args, " "), "-D INPUT ") {
			return injected
		}
		return nil
	}
	if err := manager.TeardownAll(t.Context()); !errors.Is(err, injected) {
		t.Fatalf("unreported IPv6 failure: %v", err)
	}
	kernel.failHook = nil
	if err := manager.TeardownAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found := kernel.ip6Tables["filter"][ChainSecGuard]; found {
		t.Fatal("IPv6 guard survived successful retry")
	}
}

func TestTeardownAllRejectsStaleDNS6Guard(t *testing.T) {
	manager, kernel := newTestManager(t)
	kernel.ip6Enabled = true
	kernel.ip6Tables["filter"][ChainDNS6Guard] = nil
	kernel.failHook = func(name string, args []string) error {
		if name == "ip6tables" && strings.Join(args, " ") == "-X "+ChainDNS6Guard {
			return errors.New("busy")
		}
		return nil
	}
	if err := manager.TeardownAll(t.Context()); err == nil || !strings.Contains(err.Error(), ChainDNS6Guard) {
		t.Fatalf("missed residual IPv6 DNS guard: %v", err)
	}
	kernel.failHook = nil
	if err := manager.TeardownAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found := kernel.ip6Tables["filter"][ChainDNS6Guard]; found {
		t.Fatal("residual DNS guard after retry")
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

func TestOpenWrtFW3GuardHeadPlacementAndRelocation(t *testing.T) {
	k := newFakeKernel()
	k.ip6Enabled = true
	k.iptablesVer = "iptables v1.6.2"
	k.ip6tablesVer = "ip6tables v1.6.2"
	// Populate OpenWrt fw3 terminating zone chains ahead of any trailing rules.
	k.tables["filter"]["INPUT"] = [][]string{
		{"-i", "br-lan", "-j", "zone_lan_input"},
		{"-i", "wg0", "-j", "zone_wg_input"},
		// Legacy misplaced SEC_GUARD jump sitting behind zone_wg_input:
		{"-p", "tcp", "-m", "multiport", "--dports", "1053,1054,9099", "-j", ChainSecGuard},
	}
	k.tables["filter"]["FORWARD"] = [][]string{
		{"-i", "br-lan", "-j", "zone_lan_forward"},
		{"-j", "reject"},
	}
	k.ip6Tables["filter"]["INPUT"] = [][]string{
		{"-i", "br-lan", "-j", "zone_lan_input"},
		{"-i", "wg0", "-j", "zone_wg_input"},
		{"-p", "tcp", "-m", "multiport", "--dports", "1053,1054,9099", "-j", ChainSecGuard},
		{"-i", "br-lan", "-p", "udp", "--dport", "53", "-j", ChainDNS6Guard},
	}
	k.ip6Tables["filter"]["FORWARD"] = [][]string{
		{"-i", "br-lan", "-j", "zone_lan_forward"},
		{"-j", "reject"},
		{"-i", "br-lan", "-p", "udp", "--dport", "53", "-j", ChainDNS6Guard},
	}

	m := New(k, fakeSysctl{k}, Options{
		BrIface:                  "br-lan",
		LanCIDR:                  "192.0.2.0/24",
		DisableDefaultStockPorts: true,
		AntiDOT:                  true,
		StateFile:                t.TempDir() + "/owned",
	})
	ctx := context.Background()
	if err := m.VerifyEngine(ctx); err != nil {
		t.Fatalf("VerifyEngine: %v", err)
	}
	// Pre-relocation Check must detect misplaced trailing SEC_GUARD.
	if chk := m.Check(ctx); chk.SecGuard {
		t.Fatalf("misplaced trailing SEC_GUARD behind zone_wg_input must not report healthy: %+v", chk)
	}
	pol := Policy{DefaultRole: model.RoleAdblockOnly, StandaloneDNS: true, AdblockFiltering: true}
	if err := m.Apply(ctx, model.ModeBypass, pol); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertBeforeBarrier := func(name string, rules [][]string, target, barrier string) {
		t.Helper()
		bIdx, hits := -1, 0
		for i, r := range rules {
			jt := jumpTarget(append([]string{"-A", "X"}, r...))
			if jt == barrier && bIdx == -1 {
				bIdx = i
			}
			if jt == target {
				hits++
				if bIdx != -1 && i >= bIdx {
					t.Fatalf("%s: %s at index %d shadowed by %s at index %d: %v", name, target, i, barrier, bIdx, rules)
				}
			}
		}
		if hits == 0 {
			t.Fatalf("%s: missing %s jump in %v", name, target, rules)
		}
	}

	assertBeforeBarrier("v4 INPUT", k.tables["filter"]["INPUT"], ChainSecGuard, "zone_lan_input")
	assertBeforeBarrier("v4 FORWARD", k.tables["filter"]["FORWARD"], ChainFwdGuard, "zone_lan_forward")
	assertBeforeBarrier("v6 INPUT sec", k.ip6Tables["filter"]["INPUT"], ChainSecGuard, "zone_lan_input")
	assertBeforeBarrier("v6 INPUT dns6", k.ip6Tables["filter"]["INPUT"], ChainDNS6Guard, "zone_lan_input")
	assertBeforeBarrier("v6 FORWARD dns6", k.ip6Tables["filter"]["FORWARD"], ChainDNS6Guard, "zone_lan_forward")

	if chk := m.Check(ctx); !chk.OK || !chk.SecGuard {
		t.Fatalf("post-apply Check failed: %+v", chk)
	}
	// Idempotent Reconcile should not mutate healthy head-placed guards.
	before := len(k.callList())
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, c := range k.callList()[before:] {
		if strings.Contains(c, " -I ") || strings.Contains(c, " -A ") || strings.Contains(c, " -D ") {
			t.Fatalf("healthy fw3 head guards mutated during Reconcile: %s", c)
		}
	}
}

func TestEnsureSecGuardPropagatesInputListError(t *testing.T) {
	m, k := newTestManager(t)
	ctx := context.Background()
	wantErr := errors.New("xtables lock busy")
	k.failHook = func(name string, args []string) error {
		if name == "iptables" && strings.Join(args, " ") == "-t filter -S INPUT" {
			return wantErr
		}
		return nil
	}
	if err := m.EnsureSecGuard(ctx); !errors.Is(err, wantErr) {
		t.Fatalf("EnsureSecGuard err = %v, want %v", err, wantErr)
	}
}

func TestBuildStandaloneDNSRulesNoRedundantPerDeviceRedirect(t *testing.T) {
	o := DefaultOptions()
	o.DNSRealPort = 1054

	t.Run("default_mode_omits_per_mac_redirect", func(t *testing.T) {
		p := Policy{
			DefaultRole:      model.RoleAdblockOnly,
			StandaloneDNS:    true,
			AdblockFiltering: true,
			Devices: []DeviceRule{
				{MAC: "02:00:00:00:00:01", Role: model.RoleAdblockOnly},
				{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly, AdblockBypass: true},
				{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
				{MAC: "02:00:00:00:00:04", Role: model.RoleSmart},
			},
		}
		got := buildStandaloneDNSRules(o, p)
		want := [][]string{
			{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
			{"-m", "mac", "--mac-source", "02:00:00:00:00:02", "-j", "RETURN"},
			{"-m", "mac", "--mac-source", "02:00:00:00:00:03", "-j", "RETURN"},
			{"-p", "tcp", "-j", "REDIRECT", "--to-ports", "1054"},
			{"-p", "udp", "-j", "REDIRECT", "--to-ports", "1054"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("rules mismatch:\n got: %v\nwant: %v", got, want)
		}
	})

	t.Run("direct_clean_default_emits_per_mac_redirect_only", func(t *testing.T) {
		p := Policy{
			DefaultRole:      model.RoleDirectClean,
			StandaloneDNS:    true,
			AdblockFiltering: true,
			Devices: []DeviceRule{
				{MAC: "02:00:00:00:00:01", Role: model.RoleAdblockOnly},
				{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly, AdblockBypass: true},
				{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
			},
		}
		got := buildStandaloneDNSRules(o, p)
		want := [][]string{
			{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
			{"-p", "tcp", "-m", "mac", "--mac-source", "02:00:00:00:00:01", "-j", "REDIRECT", "--to-ports", "1054"},
			{"-p", "udp", "-m", "mac", "--mac-source", "02:00:00:00:00:01", "-j", "REDIRECT", "--to-ports", "1054"},
			{"-m", "mac", "--mac-source", "02:00:00:00:00:02", "-j", "RETURN"},
			{"-m", "mac", "--mac-source", "02:00:00:00:00:03", "-j", "RETURN"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("rules mismatch:\n got: %v\nwant: %v", got, want)
		}
	})

	t.Run("adblock_filtering_off_uses_catch_all_without_bypass_return_or_mac_redirect", func(t *testing.T) {
		p := Policy{
			DefaultRole:      model.RoleAdblockOnly,
			StandaloneDNS:    true,
			AdblockFiltering: false,
			Devices: []DeviceRule{
				{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly, AdblockBypass: true},
				{MAC: "02:00:00:00:00:03", Role: model.RoleDirectClean},
			},
		}
		got := buildStandaloneDNSRules(o, p)
		want := [][]string{
			{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
			{"-m", "mac", "--mac-source", "02:00:00:00:00:03", "-j", "RETURN"},
			{"-p", "tcp", "-j", "REDIRECT", "--to-ports", "1054"},
			{"-p", "udp", "-j", "REDIRECT", "--to-ports", "1054"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("rules mismatch:\n got: %v\nwant: %v", got, want)
		}
	})
}

func TestCanonicalFwdGuardRuleAndPrivateCIDRs(t *testing.T) {
	for _, cidr := range PrivateCIDRs {
		if cidr == "198.18.0.0/15" || cidr == "198.18.0.0/16" {
			t.Fatalf("Fake-IP CIDR %s must not be listed in PrivateCIDRs", cidr)
		}
	}
	in := []string{"-m", "mark", "!", "--mark", "0x0", "-j", "RETURN"}
	if got := canonicalFwdGuardRule(in); got != "-m mark ! --mark 0/0xffffffff -j RETURN" {
		t.Fatalf("mark canon = %q", got)
	}
	rej := []string{"-d", "198.18.0.0/15", "-p", "udp", "-m", "mac", "--mac-source", "AA:BB:CC:DD:EE:01", "-m", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"}
	want := "-d 198.18.0.0/15 -p udp -m mac --mac-source aa:bb:cc:dd:ee:01 --dport 443 -j REJECT"
	if got := canonicalFwdGuardRule(rej); got != want {
		t.Fatalf("reject canon = %q, want %q", got, want)
	}
}

func TestBuildMarkGuardRulesDualWAN(t *testing.T) {
	// Empty / invalid marks keep exact legacy single rule.
	if got := buildMarkGuardRules([]uint32{0, 0xfe, 100}); !reflect.DeepEqual(got, [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
	}) {
		t.Fatalf("fallback rules = %v", got)
	}

	// Marks 2 & 3 (SR1010 WAN1/WAN2) allow only {0, 2, 3}, returning 1 and >=4 (incl. 0xfe).
	got := buildMarkGuardRules([]uint32{2, 3, 0xfe})
	want := [][]string{
		{"-m", "mark", "!", "--mark", "0x0/0xfffffffc", "-j", "RETURN"},
		{"-m", "mark", "--mark", "0x1/0xffffffff", "-j", "RETURN"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dual-WAN mark rules = %v, want %v", got, want)
	}

	// Canonicalizer aligns iptables v1.4.13 -S output with our spec.
	if c := canonicalFwdGuardRule([]string{"-m", "mark", "!", "--mark", "0x0/0xfffffffc", "-j", "RETURN"}); c != "-m mark ! --mark 0x0/0xfffffffc -j RETURN" {
		t.Fatalf("canon mask = %q", c)
	}
	if c := canonicalFwdGuardRule([]string{"-m", "mark", "--mark", "0x1", "-j", "RETURN"}); c != "-m mark --mark 0x1/0xffffffff -j RETURN" {
		t.Fatalf("canon exact = %q", c)
	}
}

func TestCheckDualWANMarkGuardDrift(t *testing.T) {
	m, k := newTestManager(t)
	p := testPolicy()
	p.DualWANMarks = []uint32{2, 3}
	if err := m.Apply(t.Context(), model.ModeBypass, p); err != nil {
		t.Fatal(err)
	}
	rules := k.tables["nat"][ChainDNSRedir]
	rules[1][3] = "1"
	if got := m.Check(t.Context()); !got.OK {
		t.Fatal(got.Issues)
	}
	rules[0] = buildMarkGuardRules(nil)[0]
	if got := m.Check(t.Context()); got.OK || !strings.Contains(strings.Join(got.Issues, " "), "mark guard") {
		t.Fatal(got.Issues)
	}
}
