package core

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"zteplus/internal/model"
)

// nameserverLines returns the nameserver entries of the generated document.
func nameserverLines(t *testing.T, doc string) []string {
	t.Helper()
	return sectionList(t, doc, "  nameserver:", 4)
}

// sectionList returns the "- " entries under key at the given indentation.
func sectionList(t *testing.T, doc, key string, indent int) []string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	pad := strings.Repeat(" ", indent)
	var out []string
	in := false
	for _, line := range lines {
		if line == key {
			in = true
			continue
		}
		if !in {
			continue
		}
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if !strings.HasPrefix(line, pad+"- ") {
			// A sibling key or a dedent ends the list.
			if !strings.HasPrefix(line, pad) || strings.HasSuffix(trim, ":") {
				break
			}
			break
		}
		out = append(out, strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, pad+"- ")), `"`))
	}
	return out
}

func TestBuildConfigMultipleDomesticUpstreams(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		DNSUpstreams: []string{
			"https://223.5.5.5/dns-query",
			"tls://1.12.12.12:853",
			"192.168.5.1:53",
		},
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	got := nameserverLines(t, doc)
	want := []string{"https://223.5.5.5/dns-query", "tls://1.12.12.12:853", "192.168.5.1:53"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("nameserver=%v want %v\n%s", got, want, doc)
	}
	// Stock fallback must not duplicate the explicit entry.
	count := 0
	for _, ns := range got {
		if ns == "192.168.5.1:53" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("stock duplicated: %v", got)
	}
}

func TestBuildConfigAppendsStockWhenFallbackEnabled(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query"},
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := nameserverLines(t, string(raw))
	if len(got) != 2 || got[1] != "192.168.5.1:53" {
		t.Fatalf("nameserver=%v", got)
	}
	// With the fallback disabled only the encrypted resolver remains.
	raw, err = BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		DNSUpstreams: []string{"https://223.5.5.5/dns-query"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got = nameserverLines(t, string(raw))
	if len(got) != 1 || got[0] != "https://223.5.5.5/dns-query" {
		t.Fatalf("nameserver=%v", got)
	}
}

func TestBuildConfigDefaultNameserverIsPureIPLiteral(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		DNSUpstreams: []string{
			"https://223.5.5.5/dns-query",
			"tls://dns.alidns.com:853",
			"tls://1.12.12.12:853",
			"192.168.5.1:53",
		},
		DNSFallback:      []string{"https://1.1.1.1/dns-query"},
		DNSAntiPollution: true,
		Subscription:     "/run/sub.yaml", SubscriptionReady: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, key := range []string{"  default-nameserver:", "  proxy-server-nameserver:"} {
		entries := sectionList(t, doc, key, 4)
		if len(entries) == 0 {
			t.Fatalf("%s empty\n%s", key, doc)
		}
		for _, e := range entries {
			if !isIPLiteral(e) {
				t.Fatalf("%s contains a non-literal %q\n%s", key, e, doc)
			}
			if strings.Contains(e, "#") {
				t.Fatalf("%s contains a dial tag: %q", key, e)
			}
		}
		if entries[0] != "192.168.5.1:53" {
			t.Fatalf("%s must start with the stock resolver: %v", key, entries)
		}
	}
	// The hostname DoT resolver must never leak into the bootstrap list.
	for _, e := range sectionList(t, doc, "  default-nameserver:", 4) {
		if strings.Contains(e, "dns.alidns.com") {
			t.Fatalf("hostname leaked into default-nameserver: %v", e)
		}
	}
}

// policyEntries parses the `  nameserver-policy:` mapping entries in YAML
// order and fails the test if any duplicate YAML key is emitted.
func policyEntries(t *testing.T, doc string) ([]string, map[string]string) {
	t.Helper()
	lines := strings.Split(doc, "\n")
	in := false
	var keys []string
	vals := make(map[string]string)
	for _, line := range lines {
		if line == "  nameserver-policy:" {
			in = true
			continue
		}
		if !in {
			continue
		}
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if !strings.HasPrefix(line, "    ") {
			break
		}
		k, v, ok := splitMapping(trim)
		if !ok {
			t.Fatalf("malformed nameserver-policy line %q", line)
		}
		key := strings.Trim(k, `"`)
		if _, dup := vals[key]; dup {
			t.Fatalf("duplicate nameserver-policy key %q in:\n%s", key, doc)
		}
		keys = append(keys, key)
		vals[key] = v
	}
	return keys, vals
}

func TestBuildConfigAntiPollutionFallback(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		Subscription: "/run/sub.yaml", SubscriptionReady: true,
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query"},
		DNSFallback:      []string{"https://1.1.1.1/dns-query", "tls://8.8.8.8:853"},
		DNSAntiPollution: true,
		DNSProxyDomains:  []string{"google.com", "YouTube.com.", "+.google.com", "*.openai.com", ".github.com"},
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, want := range []string{
		"  direct-nameserver:\n",
		"  nameserver:\n",
		"  fallback:\n",
		`"https://1.1.1.1/dns-query?proxy=PROXY"`,
		`"tls://8.8.8.8:853?proxy=PROXY"`,
		"  fallback-filter:\n",
		"    geoip: false",
		`"0.0.0.0/8"`, `"127.0.0.0/8"`, `"240.0.0.0/4"`,
		"  nameserver-policy:\n",
		`"+.google.com"`, `"+.youtube.com"`, `"+.openai.com"`, `"+.github.com"`,
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("missing %q\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "#PROXY") {
		t.Fatalf("encrypted fallback must use ?proxy=PROXY, not #PROXY:\n%s", doc)
	}
	if strings.Contains(doc, "geoip: true") {
		t.Fatalf("geoip must stay disabled on BE5100\n%s", doc)
	}
	if strings.Contains(doc, "youtube.com.") {
		t.Fatal("trailing dot not normalized")
	}
	// Mode B: domestic nameserver, overseas fallback, and nameserver-policy routes proxy domains to overseas.
	domWant := []string{"https://223.5.5.5/dns-query", "192.168.5.1:53"}
	ovsWant := []string{"https://1.1.1.1/dns-query?proxy=PROXY", "tls://8.8.8.8:853?proxy=PROXY"}
	if got := sectionList(t, doc, "  direct-nameserver:", 4); !slices.Equal(got, domWant) {
		t.Fatalf("direct-nameserver=%v want %v", got, domWant)
	}
	if got := sectionList(t, doc, "  nameserver:", 4); !slices.Equal(got, domWant) {
		t.Fatalf("nameserver=%v want %v", got, domWant)
	}
	if got := sectionList(t, doc, "  fallback:", 4); !slices.Equal(got, ovsWant) {
		t.Fatalf("fallback=%v want %v", got, ovsWant)
	}
	keys, vals := policyEntries(t, doc)
	wantKeys := []string{
		"+.lan", "+.local", "+.localdomain", "+.home.arpa",
		"+.google.com", "+.youtube.com", "+.openai.com", "+.github.com",
	}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("nameserver-policy keys=%v, want %v", keys, wantKeys)
	}
	for _, k := range []string{"+.google.com", "+.youtube.com", "+.openai.com", "+.github.com"} {
		if vals[k] != yamlFlowStringList(ovsWant) {
			t.Fatalf("policy[%q]=%s want %s", k, vals[k], yamlFlowStringList(ovsWant))
		}
	}
}

func TestBuildConfigSplitDNSModeAChinaDomainAndGFWPrecedence(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(sub, []byte("proxies:\n  - {name: hk1, type: ss, server: node1.sub.example.com, port: 443}\n  - {name: ip1, type: ss, server: 1.2.3.4, port: 443}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingSmart,
		DNSUpstream: "127.0.0.1:53", BindAddress: "192.168.5.1", APISecret: "x",
		Subscription: sub, SubscriptionReady: true, MultiSource: false,
		ChinaDomainRulesPath:  "/run/china-domain.mrs",
		ChinaDomainRulesReady: true,
		GFWRulesPath:          "/run/gfw.mrs",
		GFWRulesReady:         true,
		ChinaIPRules:          "/run/china-ip.mrs",
		ChinaIPRulesReady:     true,
		CustomRuleSets: []CustomRuleSetSpec{
			{ID: "corp-direct", Behavior: "domain", Path: "/run/custom-corp-direct.mrs", Ready: true, Target: "DIRECT"},
			{ID: "ai", Behavior: "domain", Path: "/run/custom-ai.mrs", Ready: true, Target: "PROXY"},
			{ID: "tiktok", Behavior: "domain", Path: "/run/custom-tiktok.mrs", Ready: true, Target: RouteName(0)},
			{ID: "corp-ip", Behavior: "ipcidr", Path: "/run/custom-corp-ip.mrs", Ready: true, Target: "DIRECT"},
		},
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query"},
		DNSFallback:      []string{"https://1.1.1.1/dns-query", "tls://8.8.8.8:853"},
		DNSAntiPollution: true,
		DNSDirectDomains: []string{"github.com", "apple.com.cn", "lan"}, // lan overlaps LocalDomains; github.com overrides DNSProxyDomains
		DNSProxyDomains:  []string{"github.com", "google.com", "store.steampowered.com", "lan"},
		DNSStockFallback: true,
	}
	raw, err := BuildConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if err := ValidateYAMLStructure(doc); err != nil {
		t.Fatalf("ValidateYAMLStructure: %v\n%s", err, doc)
	}
	if err := ValidateRuntimeInvariants(doc, "hybrid"); err != nil {
		t.Fatalf("ValidateRuntimeInvariants: %v\n%s", err, doc)
	}

	domWant := []string{"https://223.5.5.5/dns-query", "192.168.5.1:53"}
	ovsWant := []string{"https://1.1.1.1/dns-query?proxy=PROXY", "tls://8.8.8.8:853?proxy=PROXY"}
	bootWant := []string{"192.168.5.1:53"}

	// Mode A: overseas default nameserver, domestic fallback + direct-nameserver.
	if got := sectionList(t, doc, "  direct-nameserver:", 4); !slices.Equal(got, domWant) {
		t.Fatalf("direct-nameserver=%v want %v", got, domWant)
	}
	if got := sectionList(t, doc, "  nameserver:", 4); !slices.Equal(got, ovsWant) {
		t.Fatalf("Mode A nameserver=%v want %v", got, ovsWant)
	}
	if got := sectionList(t, doc, "  fallback:", 4); !slices.Equal(got, domWant) {
		t.Fatalf("Mode A fallback=%v want %v", got, domWant)
	}
	if got := sectionList(t, doc, "    ipcidr:", 6); !slices.Equal(got, []string{"0.0.0.0/8"}) {
		t.Fatalf("Mode A fallback-filter.ipcidr=%v want [0.0.0.0/8]", got)
	}

	keys, vals := policyEntries(t, doc)
	wantOrder := []string{
		"+.lan", "+.local", "+.localdomain", "+.home.arpa",
		"node1.sub.example.com",
		"+.github.com", "+.apple.com.cn",
		"+.google.com", "+.store.steampowered.com",
		"rule-set:custom-corp-direct",
		"rule-set:custom-ai",
		"rule-set:custom-tiktok",
		"rule-set:gfw",
		"rule-set:china-domain",
	}
	if !slices.Equal(keys, wantOrder) {
		t.Fatalf("Mode A nameserver-policy keys=%v\nwant=%v\n%s", keys, wantOrder, doc)
	}
	// ipcidr custom ruleset must never be emitted in nameserver-policy.
	if _, ok := vals["rule-set:custom-corp-ip"]; ok {
		t.Fatal("ipcidr custom ruleset leaked into nameserver-policy")
	}
	if vals["+.lan"] != yamlFlowStringList(domWant) {
		t.Fatalf("+.lan=%s want domestic", vals["+.lan"])
	}
	if vals["node1.sub.example.com"] != yamlFlowStringList(bootWant) {
		t.Fatalf("proxy server bypass=%s want bootstrap %s", vals["node1.sub.example.com"], yamlFlowStringList(bootWant))
	}
	// Direct override must win over Proxy for github.com.
	if vals["+.github.com"] != yamlFlowStringList(domWant) {
		t.Fatalf("+.github.com=%s want domestic override", vals["+.github.com"])
	}
	if vals["+.google.com"] != yamlFlowStringList(ovsWant) {
		t.Fatalf("+.google.com=%s want overseas", vals["+.google.com"])
	}
	if vals["rule-set:custom-corp-direct"] != yamlFlowStringList(domWant) {
		t.Fatalf("custom-corp-direct=%s want domestic", vals["rule-set:custom-corp-direct"])
	}
	if vals["rule-set:custom-ai"] != yamlFlowStringList(ovsWant) || vals["rule-set:custom-tiktok"] != yamlFlowStringList(ovsWant) {
		t.Fatalf("proxy custom rulesets wrong: ai=%s tiktok=%s", vals["rule-set:custom-ai"], vals["rule-set:custom-tiktok"])
	}
	if vals["rule-set:gfw"] != yamlFlowStringList(ovsWant) {
		t.Fatalf("rule-set:gfw=%s want overseas", vals["rule-set:gfw"])
	}
	if vals["rule-set:china-domain"] != yamlFlowStringList(domWant) {
		t.Fatalf("rule-set:china-domain=%s want domestic", vals["rule-set:china-domain"])
	}
	// Verify gfw strictly precedes china-domain.
	if slices.Index(keys, "rule-set:gfw") >= slices.Index(keys, "rule-set:china-domain") {
		t.Fatalf("rule-set:gfw must precede rule-set:china-domain: %v", keys)
	}
	// Verify changing nameserver-policy / direct-nameserver remains hot-reloadable.
	spec2 := spec
	spec2.DNSDirectDomains = append(spec2.DNSDirectDomains, "mybank.example")
	raw2, err := BuildConfig(spec2)
	if err != nil {
		t.Fatal(err)
	}
	if !CanHotReloadConfig(raw, raw2) {
		t.Fatal("nameserver-policy change should remain hot-reloadable")
	}
}

func TestBuildConfigSplitDNSModeAGlobalRouting(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingGlobal,
		DNSUpstream: "127.0.0.1:53", BindAddress: "192.168.5.1", APISecret: "x",
		Subscription: "/run/sub.yaml", SubscriptionReady: true,
		ChinaDomainRulesPath:  "/run/china-domain.mrs",
		ChinaDomainRulesReady: true, // ignored in Global routing
		GFWRulesPath:          "/run/gfw.mrs",
		GFWRulesReady:         true, // ignored in Global routing
		DNSUpstreams:          []string{"https://223.5.5.5/dns-query"},
		DNSFallback:           []string{"https://1.1.1.1/dns-query"},
		DNSAntiPollution:      true,
		DNSDirectDomains:      []string{"mybank.cn"},
		DNSProxyDomains:       []string{"google.com"},
		DNSStockFallback:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	domWant := []string{"https://223.5.5.5/dns-query", "192.168.5.1:53"}
	ovsWant := []string{"https://1.1.1.1/dns-query?proxy=PROXY"}
	if got := sectionList(t, doc, "  nameserver:", 4); !slices.Equal(got, ovsWant) {
		t.Fatalf("Global Mode A nameserver=%v want %v", got, ovsWant)
	}
	if got := sectionList(t, doc, "  fallback:", 4); !slices.Equal(got, domWant) {
		t.Fatalf("Global Mode A fallback=%v want %v", got, domWant)
	}
	keys, vals := policyEntries(t, doc)
	if _, ok := vals["rule-set:china-domain"]; ok {
		t.Fatal("Global routing must not emit rule-set:china-domain")
	}
	if _, ok := vals["rule-set:gfw"]; ok {
		t.Fatal("Global routing must not emit rule-set:gfw")
	}
	if vals["+.mybank.cn"] != yamlFlowStringList(domWant) || vals["+.lan"] != yamlFlowStringList(domWant) {
		t.Fatalf("Global routing dropped direct/local policy: keys=%v vals=%v", keys, vals)
	}
}

func TestBuildConfigSplitDNSModeBSelectiveWithGFWAndCustom(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingSelective,
		DNSUpstream: "127.0.0.1:53", BindAddress: "192.168.5.1", APISecret: "x",
		Subscription: "/run/sub.yaml", SubscriptionReady: true,
		ChinaDomainRulesPath:  "/run/china-domain.mrs",
		ChinaDomainRulesReady: true, // inactive in Selective routing -> Mode B
		GFWRulesPath:          "/run/gfw.mrs",
		GFWRulesReady:         true,
		CustomRuleSets: []CustomRuleSetSpec{
			{ID: "ai", Behavior: "domain", Path: "/run/custom-ai.mrs", Ready: true, Target: "PROXY"},
			{ID: "local-direct", Behavior: "domain", Path: "/run/custom-local.mrs", Ready: true, Target: "DIRECT"},
		},
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query"},
		DNSFallback:      []string{"https://1.1.1.1/dns-query"},
		DNSAntiPollution: true,
		DNSDirectDomains: []string{"corp.example"},
		DNSProxyDomains:  []string{"corp.example", "openai.com"},
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	domWant := []string{"https://223.5.5.5/dns-query", "192.168.5.1:53"}
	ovsWant := []string{"https://1.1.1.1/dns-query?proxy=PROXY"}
	if got := sectionList(t, doc, "  nameserver:", 4); !slices.Equal(got, domWant) {
		t.Fatalf("Mode B nameserver=%v want %v", got, domWant)
	}
	if got := sectionList(t, doc, "  fallback:", 4); !slices.Equal(got, ovsWant) {
		t.Fatalf("Mode B fallback=%v want %v", got, ovsWant)
	}
	if got := sectionList(t, doc, "    ipcidr:", 6); !slices.Equal(got, []string{"0.0.0.0/8", "127.0.0.0/8", "240.0.0.0/4"}) {
		t.Fatalf("Mode B fallback-filter.ipcidr=%v", got)
	}
	_, vals := policyEntries(t, doc)
	if _, ok := vals["rule-set:china-domain"]; ok {
		t.Fatal("Mode B must not reference inactive rule-set:china-domain")
	}
	if vals["rule-set:gfw"] != yamlFlowStringList(ovsWant) || vals["rule-set:custom-ai"] != yamlFlowStringList(ovsWant) {
		t.Fatalf("Mode B missing overseas ruleset policies: %v", vals)
	}
	if vals["rule-set:custom-local-direct"] != yamlFlowStringList(domWant) || vals["+.corp.example"] != yamlFlowStringList(domWant) {
		t.Fatalf("Mode B missing domestic policies: %v", vals)
	}
	if vals["+.openai.com"] != yamlFlowStringList(ovsWant) {
		t.Fatalf("Mode B missing +.openai.com overseas policy: %v", vals)
	}
}

func TestBuildConfigAntiPollutionBlankFallbackSuppressed(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingGlobal,
		DNSUpstream: "127.0.0.1:53", BindAddress: "192.168.5.1", APISecret: "x",
		Subscription: "/run/sub.yaml", SubscriptionReady: true,
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query"},
		DNSFallback:      []string{"", "   "},
		DNSAntiPollution: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if strings.Contains(doc, "nameserver-policy:") || strings.Contains(doc, "fallback:") || strings.Contains(doc, "direct-nameserver:") {
		t.Fatalf("blank fallback emitted broken anti-pollution block:\n%s", doc)
	}
	if got := nameserverLines(t, doc); !slices.Equal(got, []string{"https://223.5.5.5/dns-query"}) {
		t.Fatalf("nameserver=%v want domestic", got)
	}
}

func TestBuildConfigAntiPollutionRequiresSubscription(t *testing.T) {
	base := Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query"},
		DNSFallback:      []string{"https://1.1.1.1/dns-query"},
		DNSAntiPollution: true,
	}
	raw, err := BuildConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "fallback:") || strings.Contains(string(raw), "fallback-filter:") {
		t.Fatalf("fallback emitted without a subscription:\n%s", raw)
	}
	// Anti-pollution off must also suppress the block even with a subscription.
	off := base
	off.Subscription, off.SubscriptionReady = "/run/sub.yaml", true
	off.DNSAntiPollution = false
	raw, err = BuildConfig(off)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "fallback-filter:") {
		t.Fatalf("fallback-filter emitted while anti-pollution is off:\n%s", raw)
	}
}

func TestBuildConfigLegacyShapeUnchanged(t *testing.T) {
	spec := Spec{
		Core: "meow-rs", Mode: "hybrid", MixedPort: 7890, RedirPort: 7892,
		APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "127.0.0.1:53",
		FakeIPCIDR: "198.18.0.0/16", BindAddress: "192.168.5.1", AllowLAN: true,
		APISecret: "s3cret", TunStack: "system", IPv6: true,
	}
	raw, err := BuildConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if got := nameserverLines(t, doc); len(got) != 1 || got[0] != "192.168.5.1:53" {
		t.Fatalf("legacy nameserver changed: %v", got)
	}
	if strings.Contains(doc, "fallback") {
		t.Fatalf("legacy document gained a fallback block:\n%s", doc)
	}
	if !strings.Contains(doc, "default-nameserver:\n    - \"192.168.5.1:53\"\n") {
		t.Fatalf("legacy bootstrap changed:\n%s", doc)
	}
}

func TestWithProxyTag(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"https://1.1.1.1/dns-query", "https://1.1.1.1/dns-query?proxy=PROXY"},
		{"https://dns.adguard-dns.com/dns-query", "https://dns.adguard-dns.com/dns-query?proxy=PROXY"},
		{"https://1.1.1.1/dns-query?h3=true", "https://1.1.1.1/dns-query?h3=true&proxy=PROXY"},
		{"https://1.1.1.1/dns-query?proxy=PROXY", "https://1.1.1.1/dns-query?proxy=PROXY"},
		{"https://1.1.1.1/dns-query?proxy=DIRECT", "https://1.1.1.1/dns-query?proxy=DIRECT"},
		{"https://1.1.1.1/dns-query#cloudflare-dns.com", "https://1.1.1.1/dns-query?proxy=PROXY#cloudflare-dns.com"},
		{"https://1.1.1.1/dns-query#PROXY", "https://1.1.1.1/dns-query?proxy=PROXY"},
		{"tls://8.8.8.8:853", "tls://8.8.8.8:853?proxy=PROXY"},
		{"tls://8.8.8.8:853#dns.google", "tls://8.8.8.8:853?proxy=PROXY#dns.google"},
		{"tls://8.8.8.8:853?proxy=PROXY", "tls://8.8.8.8:853?proxy=PROXY"},
		{"tls://8.8.8.8:853#PROXY", "tls://8.8.8.8:853?proxy=PROXY"},
		{"192.168.5.1:53", "192.168.5.1:53#PROXY"},
		{"192.168.5.1:53#DIRECT", "192.168.5.1:53#DIRECT"},
	} {
		if got := withProxyTag(tc.in); got != tc.want {
			t.Fatalf("withProxyTag(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateDNSUpstreamAcceptsDoT(t *testing.T) {
	for _, ok := range []string{
		"tls://1.12.12.12:853",
		"tls://dns.alidns.com:853",
		"tls://dns.alidns.com",
		"tls://8.8.8.8:853?proxy=PROXY",
		"tls://8.8.8.8:853?proxy=PROXY#dns.google",
		"https://223.5.5.5/dns-query",
		"https://1.1.1.1/dns-query?proxy=PROXY",
		"https://1.1.1.1/dns-query?h3=true&proxy=PROXY",
		"https://1.1.1.1/dns-query?proxy=PROXY#cloudflare-dns.com",
		"192.168.5.1:53#PROXY",
	} {
		if err := ValidateDNSUpstream(ok); err != nil {
			t.Fatalf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"tls://", "tls://:853", "tls://host:0", "tls://host:70000",
		"tls://host/path", "tls://host?x=1", "tls://8.8.8.8:853#PROXY", "tls://8.8.8.8:853?",
		"https://1.1.1.1", "https://u:p@1.1.1.1/q",
		"https://1.1.1.1/q#", "https://1.1.1.1/q#PROXY", "https://1.1.1.1/q?",
		"https://1.1.1.1/q?proxy=EVIL", "https://1.1.1.1/q?foo=bar",
		"192.168.5.1:53?proxy=PROXY", "192.168.5.1:53#EVIL", "udp://1.1.1.1:53",
	} {
		if err := ValidateDNSUpstream(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// TestGeneratedAntiPollutionConfigIsStructurallyValid keeps the YAML
// pre-check in step with the new blocks.
func TestGeneratedAntiPollutionConfigIsStructurallyValid(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		BindAddress: "192.168.5.1", APISecret: "x",
		Subscription: "/run/sub.yaml", SubscriptionReady: true,
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query", "tls://1.12.12.12:853"},
		DNSFallback:      []string{"https://1.1.1.1/dns-query"},
		DNSAntiPollution: true,
		DNSProxyDomains:  []string{"google.com"},
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateYAMLStructure(string(raw)); err != nil {
		t.Fatalf("generated YAML rejected: %v", err)
	}
	if err := ValidateRuntimeInvariants(string(raw), "hybrid"); err != nil {
		t.Fatalf("runtime invariants rejected: %v", err)
	}
}
