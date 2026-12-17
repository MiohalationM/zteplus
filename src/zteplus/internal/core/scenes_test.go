package core

import (
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestSceneRulesDefaults(t *testing.T) {
	rules := SceneRules(Scenes{})
	joined := strings.Join(rules, "\n")
	for _, want := range []string{
		"DOMAIN-SUFFIX,icloud.com.cn,DIRECT",
		"DOMAIN-SUFFIX,apple.com.cn,DIRECT",
		"DOMAIN-SUFFIX,windowsupdate.com,DIRECT",
		"DOMAIN-SUFFIX,msn.cn,DIRECT",
		"DOMAIN-SUFFIX,store.steampowered.com,PROXY",
		"DOMAIN-SUFFIX,steamcommunity.com,PROXY",
		"DOMAIN-SUFFIX,steamcontent.com,DIRECT",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing default scene rule %q:\n%s", want, joined)
		}
	}
	// Default Apple must not send the bare apple.com to the proxy.
	if strings.Contains(joined, "DOMAIN-SUFFIX,apple.com,PROXY") {
		t.Fatal("default Apple scene leaked a proxy rule")
	}
}

func TestSceneRulesProxyOverrides(t *testing.T) {
	all := Scenes{Apple: "proxy", Microsoft: "proxy", Steam: "proxy"}
	joined := strings.Join(SceneRules(all), "\n")
	for _, want := range []string{
		"DOMAIN-SUFFIX,apple.com,PROXY",
		"DOMAIN-SUFFIX,me.com,PROXY",
		"DOMAIN-SUFFIX,bing.com,PROXY",
		"DOMAIN-SUFFIX,onedrive.com,PROXY",
		"DOMAIN-SUFFIX,steampowered.com,PROXY",
		"DOMAIN-SUFFIX,steamstatic.com,PROXY",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing proxy scene rule %q:\n%s", want, joined)
		}
	}
	for _, banned := range []string{"DOMAIN-SUFFIX,icloud.com.cn,DIRECT", "DOMAIN-SUFFIX,steamcontent.com,DIRECT"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("proxy scene still emitted %q", banned)
		}
	}
}

func TestSceneProxyDomainsTrackActiveScenes(t *testing.T) {
	def := SceneProxyDomains(Scenes{})
	for _, domain := range []string{"store.steampowered.com", "steamcommunity.com"} {
		if !containsString(def, domain) {
			t.Fatalf("default proxy domain %q missing: %v", domain, def)
		}
	}
	if containsString(def, "icloud.com.cn") || containsString(def, "steamcontent.com") {
		t.Fatalf("direct scene domain leaked into anti-pollution list: %v", def)
	}
	proxy := SceneProxyDomains(Scenes{Apple: "proxy", Microsoft: "proxy", Steam: "proxy"})
	for _, domain := range []string{"apple.com", "microsoft.com", "steampowered.com"} {
		if !containsString(proxy, domain) {
			t.Fatalf("proxy scene domain %q missing: %v", domain, proxy)
		}
	}
}

func TestSceneDirectDomainsTrackActiveScenes(t *testing.T) {
	def := SceneDirectDomains(Scenes{})
	for _, domain := range []string{"icloud.com.cn", "apple.com.cn", "windowsupdate.com", "steamcontent.com"} {
		if !containsString(def, domain) {
			t.Fatalf("default direct domain %q missing: %v", domain, def)
		}
	}
	if containsString(def, "store.steampowered.com") || containsString(def, "steamcommunity.com") {
		t.Fatalf("proxy scene domain leaked into direct list: %v", def)
	}
	appleProxy := SceneDirectDomains(Scenes{Apple: "proxy"})
	if containsString(appleProxy, "icloud.com.cn") || containsString(appleProxy, "apple.com.cn") {
		t.Fatalf("apple proxy mode kept direct apple domains: %v", appleProxy)
	}
	if !containsString(appleProxy, "windowsupdate.com") || !containsString(appleProxy, "steamcontent.com") {
		t.Fatalf("apple proxy mode dropped unrelated direct scenes: %v", appleProxy)
	}
	allProxy := SceneDirectDomains(Scenes{Apple: "proxy", Microsoft: "proxy", Steam: "proxy"})
	if len(allProxy) != 0 {
		t.Fatalf("all-proxy scenes should have no direct domains, got %v", allProxy)
	}
}

func TestSceneDescriptorsMirrorRules(t *testing.T) {
	for _, sc := range []Scenes{{}, {Apple: "proxy"}, {Microsoft: "proxy"}, {Steam: "proxy"}} {
		rules := SceneRules(sc)
		var fromDescriptors []string
		for _, scene := range SceneDescriptors(sc) {
			if scene.Target != "PROXY" && scene.Target != "DIRECT" {
				t.Fatalf("bad target %q", scene.Target)
			}
			for _, domain := range scene.Domains {
				fromDescriptors = append(fromDescriptors, "DOMAIN-SUFFIX,"+domain+","+scene.Target)
			}
		}
		if strings.Join(rules, "\n") != strings.Join(fromDescriptors, "\n") {
			t.Fatalf("descriptors drifted for %+v", sc)
		}
	}
}

// The waterfall order is what keeps Fake-IP clean and the LAN safe.
func TestBuildConfigRuleWaterfall(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingSmart,
		DNSUpstream: "127.0.0.1:53", APISecret: "x",
		AdsRules: "/run/ads.mrs", AdsEnabled: true, AdsRulesReady: true,
		ChinaIPRules: "/run/china-ip.mrs", ChinaIPRulesReady: true,
		Scenes:     Scenes{Steam: "proxy"},
		ExtraRules: []string{"DOMAIN-SUFFIX,mybank.example,DIRECT"},
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	order := []string{
		"RULE-SET,ads,REJECT",
		"DOMAIN-SUFFIX,lan,DIRECT",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,mybank.example,DIRECT",
		"DOMAIN-SUFFIX,steampowered.com,PROXY",
		"DOMAIN-SUFFIX,google.com,PROXY",
		"IP-CIDR,192.168.0.0/16,DIRECT\n",
		"RULE-SET,china-ip,DIRECT",
		"MATCH,PROXY",
	}
	last := -1
	for _, rule := range order {
		index := strings.Index(doc, rule)
		if index < 0 {
			t.Fatalf("missing %q:\n%s", rule, doc)
		}
		if index <= last {
			t.Fatalf("%q out of waterfall order:\n%s", rule, doc)
		}
		last = index
	}
}

func TestBuildConfigGlobalKeepsLANDirect(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingGlobal,
		DNSUpstream: "127.0.0.1:53", APISecret: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if !strings.Contains(doc, "DOMAIN-SUFFIX,lan,DIRECT") ||
		!strings.Contains(doc, "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve") {
		t.Fatalf("global mode dropped the LAN short-circuit:\n%s", doc)
	}
	if !strings.HasSuffix(doc, "  - MATCH,PROXY\n") {
		t.Fatalf("global mode must end in MATCH,PROXY:\n%s", doc)
	}
	if strings.Contains(doc, "RULE-SET,china-ip") {
		t.Fatalf("global mode must not consult china-ip:\n%s", doc)
	}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
