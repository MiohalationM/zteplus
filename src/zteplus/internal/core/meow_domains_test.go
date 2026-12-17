package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/model"
)

// TestMeowRSValidatesFullDailyDomainFallback uses the complete built-in daily
// domain list (what the app actually renders) so a size or syntax limit in
// nameserver-policy surfaces here.
func TestMeowRSValidatesFullDailyDomainFallback(t *testing.T) {
	binary, emulator := meowBinary(t)
	if binary == "" {
		t.Skip("meow-rs reference binary not available")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(sub, []byte("proxies: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	domains := append(DailyDomains(), "mybank.example", "corp.example")
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", MixedPort: 7890, RedirPort: 7892,
		APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "127.0.0.1:53",
		FakeIPCIDR: "198.18.0.0/16", TunName: "tun0", TunStack: "system",
		BindAddress: "192.168.5.1", AllowLAN: true, APISecret: "test-secret",
		Subscription: sub, SubscriptionReady: true, MultiSource: true, IPv6: true,
		DNSUpstreams:     []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"},
		DNSFallback:      []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
		DNSAntiPollution: true,
		DNSProxyDomains:  domains,
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runMeowTest(binary, emulator, dir, cfg)
	if err != nil || !strings.Contains(string(out), "Configuration test passed") {
		t.Fatalf("meow-rs rejected the full domain list: %v\n%s", err, out)
	}
}

// mrsFixture copies a real .mrs artifact into dir. The lab checkouts under
// work/ are developer-only (gitignored), so a missing fixture is reported to
// the caller instead of failing the build.
func mrsFixture(dir, name string, candidates []string) (string, bool) {
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		raw, err := os.ReadFile(candidate)
		if err != nil || len(raw) < 8 {
			continue
		}
		dest := filepath.Join(dir, name)
		if err := os.WriteFile(dest, raw, 0o600); err != nil {
			continue
		}
		return dest, true
	}
	return "", false
}

func runMeowTest(binary, emulator, dir, cfg string) ([]byte, error) {
	args := []string{"-d", dir, "-t", "-f", cfg}
	name := binary
	if emulator != "" {
		args = append([]string{binary}, args...)
		name = emulator
	}
	return exec.Command(name, args...).CombinedOutput()
}

// TestMeowRSValidatesSmartScenesConfig exercises the real meow-rs parser over
// the complete smart-routing waterfall: ads, literal LAN ranges, user
// exceptions, grey-zone scenes, the overseas fast path, resolving private
// CIDRs and china-ip.
//
// The rule providers need genuine .mrs payloads; when the lab artifacts are
// absent the same waterfall is still validated without the provider blocks so
// the rule syntax is always checked.
func TestMeowRSValidatesSmartScenesConfig(t *testing.T) {
	binary, emulator := meowBinary(t)
	if binary == "" {
		t.Skip("meow-rs reference binary not available")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(sub, []byte("proxies: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ads, adsOK := mrsFixture(dir, "ads.mrs", []string{
		findWorkArtifact("ZTEPLUS_ADS_MRS", "work/lab0012/category-ads-all.mrs"),
	})
	china, chinaOK := mrsFixture(dir, "china-ip.mrs", []string{
		findWorkArtifact("ZTEPLUS_CHINA_IP_MRS",
			"work/route-validation/cn.mrs",
			"work/cspd-field/china-ip.mrs",
		),
	})
	withProviders := adsOK && chinaOK
	if !withProviders {
		t.Log("real .mrs fixtures unavailable; validating the rule waterfall without rule-providers")
	}

	cases := []struct {
		name   string
		scenes Scenes
	}{
		{"default", Scenes{}},
		{"proxy", Scenes{Apple: "proxy", Microsoft: "proxy", Steam: "proxy"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := Spec{
				Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingSmart,
				MixedPort: 7890, RedirPort: 7892, APIPort: 9090, FakeDNSPort: 1053,
				DNSUpstream: "127.0.0.1:53", FakeIPCIDR: "198.18.0.0/16",
				TunName: "tun0", TunStack: "system", BindAddress: "192.168.5.1",
				AllowLAN: true, APISecret: "test-secret", IPv6: true,
				Subscription: sub, SubscriptionReady: true, MultiSource: true,
				ExtraRules:       []string{"DOMAIN-SUFFIX,mybank.example,DIRECT", "DOMAIN-SUFFIX,shop.example.org,PROXY"},
				Scenes:           tc.scenes,
				DNSUpstreams:     []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"},
				DNSFallback:      []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
				DNSAntiPollution: true,
				DNSProxyDomains:  append(DailyDomains(), SceneProxyDomains(tc.scenes)...),
				DNSDirectDomains: SceneDirectDomains(tc.scenes),
				DNSStockFallback: true,
			}
			if withProviders {
				spec.AdsRules, spec.AdsEnabled, spec.AdsRulesReady = ads, true, true
				spec.ResponseRule = true
				spec.ChinaIPRules, spec.ChinaIPRulesReady = china, true
			}
			raw, err := BuildConfig(spec)
			if err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, "config-"+tc.name+".yaml")
			if err := os.WriteFile(cfg, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := runMeowTest(binary, emulator, dir, cfg)
			if err != nil || !strings.Contains(string(out), "Configuration test passed") {
				t.Fatalf("meow-rs rejected the smart scenes config: %v\n%s\n--- config ---\n%s", err, out, raw)
			}
		})
	}
}
