package dataplane

import (
	"context"
	"errors"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestPluginRedirectAttachDegradesIPv6GracefullyAndDetachesCleanly(t *testing.T) {
	k := newFakeKernel()
	k.failHook = func(name string, args []string) error {
		if name == "ip6tables" {
			return errors.New("ip6table_nat missing")
		}
		return nil
	}
	m := New(k, &fakeSysctl{}, DefaultOptions())
	if err := m.Apply(context.Background(), model.ModeBypass, Policy{
		StandaloneDNS: true,
		Devices:       []DeviceRule{{MAC: "AA:BB:CC:DD:EE:03", Role: model.RoleDirectClean}},
	}); err != nil {
		t.Fatal(err)
	}

	st, err := m.AttachPluginRedirect(context.Background(), PluginRedirectSpec{
		PluginID:        "my-proxy",
		Scope:           "lan",
		RedirectTCPPort: 7892,
		RedirectUDPPort: 7893,
	})
	if err != nil {
		t.Fatalf("AttachPluginRedirect failed when ip6table_nat missing: %v", err)
	}
	if !st.Active || st.IPv6NAT || st.Chain != "ZTEPLUS_PLUG_MY_PROXY" {
		t.Fatalf("unexpected status: %+v", st)
	}

	rules := k.tables["nat"][st.Chain]
	var hasTCP, hasUDP, hasDirectCleanSkip, hasRFC2544Return, hasRFC1918_192Return, hasRFC1918_10Return bool
	for _, r := range rules {
		joined := strings.Join(r, " ")
		if strings.Contains(joined, "-p tcp -j REDIRECT --to-ports 7892") {
			hasTCP = true
		}
		if strings.Contains(joined, "-p udp -j REDIRECT --to-ports 7893") {
			hasUDP = true
		}
		if strings.Contains(joined, "--mac-source aa:bb:cc:dd:ee:03 -j RETURN") {
			hasDirectCleanSkip = true
		}
		if strings.Contains(joined, "-d 198.18.0.0/15 -j RETURN") {
			hasRFC2544Return = true
		}
		if strings.Contains(joined, "-d 192.168.0.0/16 -j RETURN") {
			hasRFC1918_192Return = true
		}
		if strings.Contains(joined, "-d 10.0.0.0/8 -j RETURN") {
			hasRFC1918_10Return = true
		}
	}
	if !hasTCP || !hasUDP || !hasDirectCleanSkip {
		t.Fatalf("missing expected rules tcp=%v udp=%v skip=%v (%v)", hasTCP, hasUDP, hasDirectCleanSkip, rules)
	}
	if hasRFC2544Return {
		t.Fatalf("198.18.0.0/15 must not be excluded in plugin redirect chain (%v)", rules)
	}
	if !hasRFC1918_192Return || !hasRFC1918_10Return {
		t.Fatalf("expected RFC1918 exclusions 192.168.0.0/16=%v 10.0.0.0/8=%v (%v)", hasRFC1918_192Return, hasRFC1918_10Return, rules)
	}

	if err := m.DetachPluginRedirect(context.Background(), "my-proxy"); err != nil {
		t.Fatalf("DetachPluginRedirect: %v", err)
	}
	if _, exists := k.tables["nat"][st.Chain]; exists {
		t.Fatal("plugin chain left behind after detach")
	}
	for _, r := range k.tables["nat"]["PREROUTING"] {
		if jumpTarget(r) == st.Chain {
			t.Fatal("PREROUTING jump left behind after detach")
		}
	}
}

func TestPluginRedirectDeviceScopeAndTeardown(t *testing.T) {
	k := newFakeKernel()
	k.ip6Enabled = true
	k.ip6Tables["nat"] = map[string][][]string{"PREROUTING": nil}
	m := New(k, &fakeSysctl{}, DefaultOptions())
	if err := m.Apply(context.Background(), model.ModeBypass, Policy{StandaloneDNS: true}); err != nil {
		t.Fatal(err)
	}
	st, err := m.AttachPluginRedirect(context.Background(), PluginRedirectSpec{
		PluginID:        "proxy",
		Scope:           "devices",
		MACs:            []string{"aa:bb:cc:dd:ee:01"},
		RedirectTCPPort: 7892,
	})
	if err != nil {
		t.Fatalf("AttachPluginRedirect: %v", err)
	}
	if !st.Active || !st.IPv6NAT {
		t.Fatalf("expected dual-stack active on fakeKernel supporting ip6 nat: %+v", st)
	}
	// Teardown (Bypass) sweeps all plugin chains cleanly.
	if err := m.Bypass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, exists := k.tables["nat"][st.Chain]; exists {
		t.Fatal("plugin chain survived Bypass teardown")
	}
	if _, exists := k.ip6Tables["nat"][st.Chain]; exists {
		t.Fatal("plugin ip6 chain survived Bypass teardown")
	}
}

func TestRedirectSurvivesApplyRepairPauseAndFailedDelete(t *testing.T) {
	ctx := context.Background()
	k := newFakeKernel()
	m := New(k, &fakeSysctl{}, DefaultOptions())
	p := Policy{StandaloneDNS: true}
	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatal(err)
	}
	st, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{PluginID: "lan-test", Scope: "lan", RedirectTCPPort: 7789})
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		jumps := 0
		for _, rule := range k.tables["nat"]["PREROUTING"] {
			if jumpTarget(rule) == st.Chain {
				jumps++
			}
		}
		if jumps != 1 || len(k.tables["nat"][st.Chain]) == 0 {
			t.Fatal("missing or duplicate redirect")
		}
	}
	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatal(err)
	}
	check()
	for _, chain := range []string{ChainDNSRedir, st.Chain} {
		delete(k.tables["nat"], chain)
		if err := m.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		check()
	}
	if err := m.Apply(ctx, model.ModeBypass, Policy{}); err != nil {
		t.Fatal(err)
	}
	m.teardownPending = true
	if err := m.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	check()
	mac := "02:00:00:00:00:ea"
	if err := m.SyncAccess(ctx, []string{mac}); err != nil {
		t.Fatal(err)
	}
	check()
	found := false
	for _, r := range k.tables["nat"][st.Chain] {
		if strings.Contains(strings.ToLower(strings.Join(r, " ")), mac) {
			found = true
		}
	}
	if !found {
		t.Fatal("paused device still redirected")
	}
	k.failHook = func(tool string, args []string) error {
		if tool == "iptables" && len(args) > 2 && args[1] == "nat" && args[2] == "-D" {
			return errors.New("busy")
		}
		return nil
	}
	if err := m.SyncAccess(ctx, []string{mac}); err != nil {
		t.Fatal("unchanged pause rewrote redirects", err)
	}
	if m.DetachPluginRedirect(ctx, "lan-test") == nil || m.pluginRedirects["lan-test"] == nil {
		t.Fatal("lost failed removal")
	}
	if m.DetachAllPluginRedirects(ctx) == nil || m.pluginRedirects["lan-test"] == nil {
		t.Fatal("lost failed sweep")
	}
	k.failHook = nil
	if err := m.Reconcile(ctx); err != nil || m.pluginRedirects["lan-test"] != nil {
		t.Fatal("failed to retry cleanup", err)
	}
}

func TestPluginChainNameSuffix(t *testing.T) {
	seen := map[string]bool{}
	for _, id := range []string{"abc-def", "abc.def", "abc_def", "long-identifier-plugin-a", "long-identifier-plugin-b"} {
		s := PluginChainName(id)
		if seen[s] || len(s) > 28 || !strings.HasPrefix(s, PluginChainPrefix) {
			t.Fatalf("invalid/duplicate %s", s)
		}
		seen[s] = true
	}
}

func TestReapplyPreservesPrivilegedPluginNAT(t *testing.T) {
	ctx := t.Context()
	k := newFakeKernel()
	k.ip6Enabled = true
	k.ip6Tables["nat"] = map[string][][]string{"PREROUTING": nil}
	m := New(k, &fakeSysctl{}, DefaultOptions())
	p := Policy{StandaloneDNS: true}
	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatal(err)
	}
	st, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{PluginID: "proxy", RedirectTCPPort: 7789})
	if err != nil {
		t.Fatal(err)
	}
	protected := map[string]string{
		"ZTEPLUS_PLUG_WIREGUARD_NAT": "POSTROUTING",
		"ZTEPLUS_PLUG_TAILSCALE_NAT": "POSTROUTING",
		"ZTEPLUS_PLUG_LOCAL":         "INPUT",
		"ZTEPLUS_PLUG_SHARED":        "OUTPUT",
	}
	tables := []map[string][][]string{k.tables["nat"], k.ip6Tables["nat"]}
	for _, nat := range tables {
		for chain, hook := range protected {
			nat[hook] = append(nat[hook], []string{"-j", chain})
			nat[chain] = [][]string{{"-j", "MASQUERADE"}}
		}
		nat["PREROUTING"] = append(nat["PREROUTING"], []string{"-j", "ZTEPLUS_PLUG_SHARED"}, []string{"-j", "ZTEPLUS_PLUG_STALE"})
		nat["ZTEPLUS_PLUG_STALE"] = [][]string{{"-j", "REDIRECT", "--to-ports", "7777"}}
		nat["ZTEPLUS_PLUG_ORPHAN"] = nil
	}
	check := func(active bool) {
		t.Helper()
		for _, nat := range tables {
			for chain, hook := range protected {
				if rules := nat[chain]; len(rules) != 1 || jumpTarget(rules[0]) != "MASQUERADE" {
					t.Fatalf("changed privileged chain %s: %v", chain, rules)
				}
				found := false
				for _, rule := range nat[hook] {
					found = found || jumpTarget(rule) == chain
				}
				if !found {
					t.Fatalf("lost %s jump to %s", hook, chain)
				}
			}
			for _, name := range []string{"ZTEPLUS_PLUG_STALE", "ZTEPLUS_PLUG_ORPHAN"} {
				if _, ok := nat[name]; ok {
					t.Fatalf("left %s", name)
				}
			}
			jumps := 0
			for _, rule := range nat["PREROUTING"] {
				switch jumpTarget(rule) {
				case st.Chain:
					jumps++
				case "ZTEPLUS_PLUG_STALE":
					t.Fatal("stale PREROUTING jump")
				}
			}
			if _, exists := nat[st.Chain]; exists != active || (active && jumps != 1) || (!active && jumps != 0) {
				t.Fatalf("redirect active=%v exists=%v jumps=%d", active, exists, jumps)
			}
		}
	}
	if err := m.Apply(ctx, model.ModeBypass, p); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := m.Bypass(ctx); err != nil {
		t.Fatal(err)
	}
	check(false)
	// A slug can also collide with a privileged chain during targeted cleanup.
	if err := m.DetachPluginRedirect(ctx, "wireguard-nat"); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestAttachPluginRedirectScopedCIDRs(t *testing.T) {
	ctx := t.Context()
	k := newFakeKernel()
	k.ip6Enabled = true
	k.ip6Tables["nat"] = map[string][][]string{"PREROUTING": nil}
	m := New(k, &fakeSysctl{}, DefaultOptions())
	if err := m.Apply(ctx, model.ModeBypass, Policy{StandaloneDNS: true}); err != nil {
		t.Fatal(err)
	}
	st, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
		PluginID:        "scoped-net",
		Scope:           "lan",
		RedirectTCPPort: 7892,
		RedirectCIDRs:   []string{"198.18.0.5/15"},
	})
	if err != nil {
		t.Fatalf("AttachPluginRedirect: %v", err)
	}
	if !st.Active || st.IPv6NAT {
		t.Fatalf("IPv4-only redirect_cidrs should not attach ip6tables NAT: %+v", st)
	}
	rules := k.tables["nat"][st.Chain]
	foundScoped := false
	for _, r := range rules {
		joined := strings.Join(r, " ")
		if strings.Contains(joined, "-j REDIRECT") {
			if !strings.Contains(joined, "-d 198.18.0.0/15") {
				t.Fatalf("expected destination-scoped REDIRECT rule, got %q", joined)
			}
			foundScoped = true
		}
	}
	if !foundScoped {
		t.Fatalf("missing scoped REDIRECT rule in %v", rules)
	}
	if _, hasV6 := k.ip6Tables["nat"][st.Chain]; hasV6 {
		t.Fatalf("unexpected ip6tables chain created for IPv4-only redirect_cidrs")
	}
	if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
		PluginID:        "bad-cidr",
		RedirectTCPPort: 7892,
		RedirectCIDRs:   []string{"0.0.0.0/0"},
	}); err == nil {
		t.Fatal("expected /0 redirect_cidrs to be rejected")
	}
}

func TestAttachPluginRedirectIPv6Only(t *testing.T) {
	t.Run("with_ipv6_nat_does_not_rebuild_on_reconcile", func(t *testing.T) {
		ctx := t.Context()
		k := newFakeKernel()
		k.ip6Enabled = true
		k.ip6Tables["nat"] = map[string][][]string{"PREROUTING": nil}
		m := New(k, &fakeSysctl{}, DefaultOptions())
		if err := m.Apply(ctx, model.ModeBypass, Policy{StandaloneDNS: true}); err != nil {
			t.Fatal(err)
		}
		st, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID:        "v6-only",
			Scope:           "lan",
			RedirectTCPPort: 7892,
			RedirectCIDRs:   []string{"2001:db8:1::1/48"},
		})
		if err != nil {
			t.Fatalf("AttachPluginRedirect IPv6-only failed: %v", err)
		}
		if !st.Active || !st.IPv6NAT {
			t.Fatalf("unexpected status: %+v", st)
		}
		if _, hasV4 := k.tables["nat"][st.Chain]; hasV4 {
			t.Fatalf("unexpected iptables chain created for IPv6-only redirect_cidrs")
		}
		if _, hasV6 := k.ip6Tables["nat"][st.Chain]; !hasV6 {
			t.Fatalf("missing ip6tables chain for IPv6-only redirect_cidrs")
		}

		// Record call count before Reconcile; checkRedirectsLocked must skip iptables and NOT rebuild ip6tables.
		k.mu.Lock()
		before := len(k.calls)
		k.mu.Unlock()
		if err := m.Reconcile(ctx); err != nil {
			t.Fatalf("Reconcile failed: %v", err)
		}
		k.mu.Lock()
		afterCalls := append([]string(nil), k.calls[before:]...)
		k.mu.Unlock()
		for _, call := range afterCalls {
			if strings.Contains(call, st.Chain) && (strings.Contains(call, " -N ") || strings.Contains(call, " -X ") || strings.Contains(call, " -D ")) {
				t.Fatalf("Reconcile unexpectedly rebuilt IPv6-only chain: %v", afterCalls)
			}
		}

		if err := m.DetachPluginRedirect(ctx, "v6-only"); err != nil {
			t.Fatalf("DetachPluginRedirect IPv6-only failed: %v", err)
		}
		if _, exists := k.ip6Tables["nat"][st.Chain]; exists {
			t.Fatal("ip6tables chain left behind after detach")
		}
	})

	t.Run("without_ipv6_nat_returns_error", func(t *testing.T) {
		ctx := t.Context()
		k := newFakeKernel()
		k.failHook = func(name string, args []string) error {
			if name == "ip6tables" {
				return errors.New("ip6table_nat missing")
			}
			return nil
		}
		m := New(k, &fakeSysctl{}, DefaultOptions())
		if err := m.Apply(ctx, model.ModeBypass, Policy{StandaloneDNS: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID:        "v6-only-fail",
			Scope:           "lan",
			RedirectTCPPort: 7892,
			RedirectCIDRs:   []string{"2001:db8:1::/48"},
		}); err == nil || !strings.Contains(err.Error(), "IPv6 NAT") {
			t.Fatalf("expected IPv6 NAT unsupported error, got %v", err)
		}
		if got := m.PluginRedirectState("v6-only-fail"); got.Active {
			t.Fatalf("expected inactive redirect state on error, got %+v", got)
		}
	})
}

func ruleIndex(rules [][]string, exact string) int {
	for i, r := range rules {
		if strings.Join(r, " ") == exact {
			return i
		}
	}
	return -1
}

func TestPluginScopedQuicRejectInFwdGuard(t *testing.T) {
	ctx := t.Context()

	t.Run("no_plugin_or_dual_proto_or_v6_only_skips_fwd_guard", func(t *testing.T) {
		k := newFakeKernel()
		k.ip6Enabled = true
		k.ip6Tables["nat"] = map[string][][]string{"PREROUTING": nil}
		o := DefaultOptions()
		o.AntiDOT = false
		o.QuicReject = true
		m := New(k, fakeSysctl{k}, o)

		pol := Policy{DefaultRole: model.RoleAdblockOnly, StandaloneDNS: true, AdblockFiltering: true}
		if err := m.Apply(ctx, model.ModeBypass, pol); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) {
			t.Fatalf("standalone adblock-only router must not install %s: %v", ChainFwdGuard, k.chainRules("filter", ChainFwdGuard))
		}
		// Attach TCP+UDP plugin -> still no FWD_GUARD.
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "dual-proto", Scope: "lan", RedirectTCPPort: 7892, RedirectUDPPort: 7893,
		}); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) {
			t.Fatalf("TCP+UDP plugin must not install %s: %v", ChainFwdGuard, k.chainRules("filter", ChainFwdGuard))
		}
		// Attach IPv6-only TCP-only plugin -> still no IPv4 FWD_GUARD.
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "v6-tcp", Scope: "lan", RedirectTCPPort: 7894, RedirectCIDRs: []string{"2001:db8:2::/48"},
		}); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) {
			t.Fatalf("IPv6-only TCP plugin must not install IPv4 %s: %v", ChainFwdGuard, k.chainRules("filter", ChainFwdGuard))
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check failed: %+v", chk)
		}
	})

	t.Run("lan_scope_fake_ip_and_direct_clean_and_compat_scan", func(t *testing.T) {
		k := newFakeKernel()
		o := DefaultOptions()
		o.AntiDOT = false
		o.QuicReject = true
		m := New(k, fakeSysctl{k}, o)
		pol := Policy{
			DefaultRole:      model.RoleAdblockOnly,
			StandaloneDNS:    true,
			AdblockFiltering: true,
			Devices: []DeviceRule{
				{MAC: "AA:BB:CC:DD:EE:03", Role: model.RoleDirectClean},
				{MAC: "02:00:00:00:00:02", Role: model.RoleAdblockOnly, AdblockBypass: true},
			},
		}
		if err := m.Apply(ctx, model.ModeBypass, pol); err != nil {
			t.Fatal(err)
		}
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "tcp-lan", Scope: "lan", RedirectTCPPort: 7892, RedirectCIDRs: []string{"198.18.0.0/15"},
		}); err != nil {
			t.Fatal(err)
		}
		fg := k.chainRules("filter", ChainFwdGuard)
		if ruleHas(fg, "-d", "198.18.0.0/15", "-j", "RETURN") || ruleHas(fg, "-d", "198.18.0.0/16", "-j", "RETURN") {
			t.Fatalf("198.18.0.0/15 must not be skipped before QUIC REJECT: %v", fg)
		}
		dcIdx := ruleIndex(fg, "-p udp -m mac --mac-source aa:bb:cc:dd:ee:03 --dport 443 -j RETURN")
		rejIdx := ruleIndex(fg, "-d 198.18.0.0/15 -p udp --dport 443 -j REJECT")
		if dcIdx < 0 || rejIdx < 0 || dcIdx >= rejIdx {
			t.Fatalf("expected direct_clean RETURN before 198.18.0.0/15 UDP 443 REJECT (dc=%d rej=%d): %v", dcIdx, rejIdx, fg)
		}
		if ruleHas(fg, "--mac-source", "02:00:00:00:00:02", "-p", "udp", "--dport", "443", "-j", "RETURN") {
			t.Fatalf("adblock_bypass device must not be exempted from plugin QUIC guard: %v", fg)
		}
		if ruleHas(fg, "-p", "tcp", "--dport", "853") {
			t.Fatalf("AntiDOT disabled must not emit TCP 853 rules: %v", fg)
		}
		if ruleHas(fg, "--reject-with") || ruleHas(fg, "ipset") || ruleHas(fg, "nft") {
			t.Fatalf("forbidden iptables 1.4.x flag emitted in %s: %v", ChainFwdGuard, fg)
		}
		if !ruleHas(k.chainRules("filter", "FORWARD"), "-i", "br0", "-j", ChainFwdGuard) {
			t.Fatalf("missing FORWARD jump to %s", ChainFwdGuard)
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check failed with active plugin QUIC guard: %+v", chk)
		}
		// Simulate real iptables v1.4.13 -S output ordering (-d, -p, -m mac, -m udp, --dport, --reject-with, 0x0, uppercase MAC):
		// Reconcile must stay silent and perform zero rule mutations.
		k.mu.Lock()
		k.tables["filter"][ChainFwdGuard][0] = []string{"-m", "mark", "!", "--mark", "0x0", "-j", "RETURN"}
		k.tables["filter"][ChainFwdGuard][dcIdx] = []string{"-p", "udp", "-m", "mac", "--mac-source", "AA:BB:CC:DD:EE:03", "-m", "udp", "--dport", "443", "-j", "RETURN"}
		k.tables["filter"][ChainFwdGuard][rejIdx] = []string{"-d", "198.18.0.0/15", "-p", "udp", "-m", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"}
		before := len(k.calls)
		k.mu.Unlock()
		if err := m.Reconcile(ctx); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		for _, call := range k.callList()[before:] {
			if strings.Contains(call, " -A ") || strings.Contains(call, " -D ") || strings.Contains(call, " -I ") {
				t.Fatalf("Reconcile spuriously mutated canonical-equivalent FWD_GUARD: %s", call)
			}
		}

		// Adding a second direct_clean device via Apply updates FWD_GUARD immediately.
		pol.Devices = append(pol.Devices, DeviceRule{MAC: "02:00:00:00:00:09", Role: model.RoleDirectClean})
		if err := m.Apply(ctx, model.ModeBypass, pol); err != nil {
			t.Fatal(err)
		}
		fg = k.chainRules("filter", ChainFwdGuard)
		dc2Idx := ruleIndex(fg, "-p udp -m mac --mac-source 02:00:00:00:00:09 --dport 443 -j RETURN")
		rejIdx = ruleIndex(fg, "-d 198.18.0.0/15 -p udp --dport 443 -j REJECT")
		if dc2Idx < 0 || dc2Idx >= rejIdx {
			t.Fatalf("updated direct_clean RETURN missing before REJECT: %v", fg)
		}
	})

	t.Run("devices_scope_deterministic_ordering_and_all_direct_clean_skipped", func(t *testing.T) {
		k := newFakeKernel()
		o := DefaultOptions()
		o.AntiDOT = false
		o.QuicReject = true
		m := New(k, fakeSysctl{k}, o)
		pol := Policy{
			DefaultRole:   model.RoleAdblockOnly,
			StandaloneDNS: true,
			Devices:       []DeviceRule{{MAC: "02:00:00:00:00:cc", Role: model.RoleDirectClean}},
		}
		if err := m.Apply(ctx, model.ModeBypass, pol); err != nil {
			t.Fatal(err)
		}
		// Plugin with only a direct_clean MAC must not install FWD_GUARD.
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "only-clean", Scope: "devices", MACs: []string{"02:00:00:00:00:cc"}, RedirectTCPPort: 7890,
		}); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) {
			t.Fatalf("all-direct_clean devices plugin must not install %s: %v", ChainFwdGuard, k.chainRules("filter", ChainFwdGuard))
		}
		// Attach z-plug before a-plug to verify sorted plugin ID order and sorted MAC order.
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "z-plug", Scope: "devices", MACs: []string{"02:00:00:00:00:bb", "02:00:00:00:00:aa", "02:00:00:00:00:cc"},
			RedirectTCPPort: 7892, RedirectCIDRs: []string{"203.0.113.0/24"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "a-plug", Scope: "devices", MACs: []string{"02:00:00:00:00:dd"},
			RedirectTCPPort: 7894,
		}); err != nil {
			t.Fatal(err)
		}
		fg := k.chainRules("filter", ChainFwdGuard)
		cgnatIdx := ruleIndex(fg, "-d 100.64.0.0/10 -p udp --dport 443 -j RETURN")
		aIdx := ruleIndex(fg, "-p udp -m mac --mac-source 02:00:00:00:00:dd --dport 443 -j REJECT")
		z1Idx := ruleIndex(fg, "-d 203.0.113.0/24 -p udp -m mac --mac-source 02:00:00:00:00:aa --dport 443 -j REJECT")
		z2Idx := ruleIndex(fg, "-d 203.0.113.0/24 -p udp -m mac --mac-source 02:00:00:00:00:bb --dport 443 -j REJECT")
		if cgnatIdx < 0 || aIdx < 0 || z1Idx < 0 || z2Idx < 0 || !(cgnatIdx < aIdx && aIdx < z1Idx && z1Idx < z2Idx) {
			t.Fatalf("unexpected deterministic order (cgnat=%d a=%d z1=%d z2=%d): %v", cgnatIdx, aIdx, z1Idx, z2Idx, fg)
		}
		if ruleHas(fg, "--mac-source", "02:00:00:00:00:cc") {
			t.Fatalf("direct_clean MAC must be skipped in devices scope: %v", fg)
		}
		if ruleIndex(fg, "-p udp --dport 443 -j REJECT") >= 0 {
			t.Fatalf("devices scope must not emit catch-all UDP 443 REJECT: %v", fg)
		}
		// Detach a-plug -> z-plug remains guarded.
		if err := m.DetachPluginRedirect(ctx, "a-plug"); err != nil {
			t.Fatal(err)
		}
		fg = k.chainRules("filter", ChainFwdGuard)
		if ruleHas(fg, "02:00:00:00:00:dd") || !ruleHas(fg, "02:00:00:00:00:aa") {
			t.Fatalf("expected only z-plug rules after detaching a-plug: %v", fg)
		}
		// DetachAll tears down FWD_GUARD completely.
		if err := m.DetachAllPluginRedirects(ctx); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) || ruleHas(k.chainRules("filter", "FORWARD"), "-j", ChainFwdGuard) {
			t.Fatalf("DetachAll must tear down %s cleanly", ChainFwdGuard)
		}
	})

	t.Run("set_bypass_guards_toggle_and_rollback_and_antidot_coexistence", func(t *testing.T) {
		k := newFakeKernel()
		o := DefaultOptions()
		o.AntiDOT = false
		o.QuicReject = true
		m := New(k, fakeSysctl{k}, o)
		pol := Policy{DefaultRole: model.RoleAdblockOnly, StandaloneDNS: true}
		if err := m.Apply(ctx, model.ModeBypass, pol); err != nil {
			t.Fatal(err)
		}
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "tcp-only", Scope: "lan", RedirectTCPPort: 7892, RedirectCIDRs: []string{"198.18.0.0/15"},
		}); err != nil {
			t.Fatal(err)
		}
		if !k.hasChain("filter", ChainFwdGuard) {
			t.Fatal("expected FWD_GUARD active")
		}
		// Toggle QuicReject off -> tears down FWD_GUARD completely when AntiDOT=false.
		if err := m.SetBypassGuards(ctx, false, false); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) || ruleHas(k.chainRules("filter", "FORWARD"), "-j", ChainFwdGuard) {
			t.Fatalf("FWD_GUARD must be torn down when both AntiDOT and QuicReject are false")
		}
		// Toggle QuicReject back on with injected failure -> rolls back QuicReject to false cleanly.
		injected := errors.New("filter add failed")
		failOnce := true
		k.failHook = func(name string, args []string) error {
			if failOnce && name == "iptables" && strings.Contains(strings.Join(args, " "), "-t filter -A "+ChainFwdGuard+" -d 198.18.0.0/15 -p udp --dport 443 -j REJECT") {
				failOnce = false
				return injected
			}
			return nil
		}
		if err := m.SetBypassGuards(ctx, false, true); !errors.Is(err, injected) {
			t.Fatalf("expected injected error, got %v", err)
		}
		k.failHook = nil
		if m.o.QuicReject || k.hasChain("filter", ChainFwdGuard) {
			t.Fatalf("failed SetBypassGuards did not roll back state (QuicReject=%v hasChain=%v)", m.o.QuicReject, k.hasChain("filter", ChainFwdGuard))
		}
		// Toggle both AntiDOT and QuicReject on -> both TCP 853 and UDP 443 present.
		if err := m.SetBypassGuards(ctx, true, true); err != nil {
			t.Fatal(err)
		}
		fg := k.chainRules("filter", ChainFwdGuard)
		if !ruleHas(fg, "-p", "tcp", "--dport", "853", "-j", "REJECT") || !ruleHas(fg, "-d", "198.18.0.0/15", "-p", "udp", "--dport", "443", "-j", "REJECT") {
			t.Fatalf("expected both AntiDOT and QUIC rules: %v", fg)
		}
		// Toggle QuicReject off while AntiDOT stays on -> TCP 853 remains, UDP 443 removed.
		if err := m.SetBypassGuards(ctx, true, false); err != nil {
			t.Fatal(err)
		}
		fg = k.chainRules("filter", ChainFwdGuard)
		if !ruleHas(fg, "-p", "tcp", "--dport", "853", "-j", "REJECT") || ruleHas(fg, "-p", "udp", "--dport", "443", "-j", "REJECT") {
			t.Fatalf("expected only AntiDOT rule after disabling QuicReject: %v", fg)
		}
		// Toggle AntiDOT off -> FWD_GUARD torn down cleanly.
		if err := m.SetBypassGuards(ctx, false, false); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) {
			t.Fatal("expected FWD_GUARD torn down when AntiDOT and QuicReject both disabled")
		}
	})

	t.Run("reconcile_repairs_in_place_and_supports_non_standalone_bypass", func(t *testing.T) {
		k := newFakeKernel()
		o := DefaultOptions()
		o.AntiDOT = false
		o.QuicReject = true
		m := New(k, fakeSysctl{k}, o)
		// Plain bypass (StandaloneDNS: false) with TCP-only plugin still manages FWD_GUARD cleanly.
		if err := m.Apply(ctx, model.ModeBypass, Policy{StandaloneDNS: false}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "bypass-tcp", Scope: "lan", RedirectTCPPort: 7892, RedirectCIDRs: []string{"198.18.0.0/15"},
		}); err != nil {
			t.Fatal(err)
		}
		if !k.hasChain("filter", ChainFwdGuard) || ruleHas(k.chainRules("filter", ChainFwdGuard), "--dport", "853") {
			t.Fatalf("unexpected bypass FWD_GUARD rules: %v", k.chainRules("filter", ChainFwdGuard))
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check in plain bypass with TCP-only plugin must be OK: %+v", chk)
		}
		// Delete FWD_GUARD externally -> Check detects it, Reconcile restores it.
		k.mu.Lock()
		delete(k.tables["filter"], ChainFwdGuard)
		k.tables["filter"]["FORWARD"] = nil
		k.mu.Unlock()
		if chk := m.Check(ctx); chk.OK {
			t.Fatal("Check must detect deleted FWD_GUARD in plain bypass mode")
		}
		if err := m.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if chk := m.Check(ctx); !chk.OK {
			t.Fatalf("Check failed after Reconcile restored FWD_GUARD: %+v", chk)
		}

		// Standalone DNS mode with AntiDOT=false and no plugin: stale FWD_GUARD is flagged and
		// torn down in place without tearing down ZTEPLUS_DNS_REDIR.
		if err := m.DetachAllPluginRedirects(ctx); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(ctx, model.ModeBypass, Policy{DefaultRole: model.RoleAdblockOnly, StandaloneDNS: true}); err != nil {
			t.Fatal(err)
		}
		k.seedChain("filter", ChainFwdGuard, []string{"-p", "udp", "--dport", "443", "-j", "REJECT"})
		k.seedRule("filter", "FORWARD", []string{"-i", "br0", "-j", ChainFwdGuard})
		if chk := m.Check(ctx); chk.OK {
			t.Fatal("Check must detect stale FWD_GUARD when AntiDOT=false and no TCP-only plugin")
		}
		before := len(k.callList())
		if err := m.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if k.hasChain("filter", ChainFwdGuard) || ruleHas(k.chainRules("filter", "FORWARD"), "-j", ChainFwdGuard) {
			t.Fatal("Reconcile left stale FWD_GUARD")
		}
		for _, call := range k.callList()[before:] {
			if strings.Contains(call, ChainDNSRedir) && (strings.Contains(call, " -D ") || strings.Contains(call, " -X ")) {
				t.Fatalf("Reconcile tore down healthy %s while removing stale %s: %s", ChainDNSRedir, ChainFwdGuard, call)
			}
		}
	})

	t.Run("attach_rolls_back_nat_chain_when_fwd_guard_sync_fails", func(t *testing.T) {
		k := newFakeKernel()
		o := DefaultOptions()
		o.AntiDOT = false
		o.QuicReject = true
		m := New(k, fakeSysctl{k}, o)
		if err := m.Apply(ctx, model.ModeBypass, Policy{StandaloneDNS: true}); err != nil {
			t.Fatal(err)
		}
		injected := errors.New("fwd guard failed")
		k.failHook = func(name string, args []string) error {
			if name == "iptables" && strings.Join(args, " ") == "-t filter -N "+ChainFwdGuard {
				return injected
			}
			return nil
		}
		if _, err := m.AttachPluginRedirect(ctx, PluginRedirectSpec{
			PluginID: "rollback-tcp", Scope: "lan", RedirectTCPPort: 7892,
		}); !errors.Is(err, injected) {
			t.Fatalf("expected injected FWD_GUARD error, got %v", err)
		}
		if _, exists := k.tables["nat"][PluginChainName("rollback-tcp")]; exists {
			t.Fatal("nat plugin chain leaked after FWD_GUARD sync failure")
		}
		if got := m.PluginRedirectState("rollback-tcp"); got.Active {
			t.Fatalf("plugin state remained active after FWD_GUARD failure: %+v", got)
		}
	})
}
