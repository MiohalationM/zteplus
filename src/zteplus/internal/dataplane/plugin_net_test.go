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
