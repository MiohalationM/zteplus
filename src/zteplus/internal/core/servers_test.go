package core

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"zteplus/internal/model"
)

func TestExtractProxyServerRulesParsingAndFiltering(t *testing.T) {
	dir := t.TempDir()
	sub1 := filepath.Join(dir, "sub.yaml")
	sub2 := filepath.Join(dir, "sub2.yaml")
	sub3 := filepath.Join(dir, "sub3.yaml") // intentionally missing
	fallback := filepath.Join(dir, "fallback.yaml")

	yaml1 := `# Subscription 1 with flow and block YAML forms
proxies:
  - { name: "HK 01", type: vless, server: hk1.example.com, port: 443, servername: sni-only.example.com }
  - { name: "server: decoy1.example.com", type: trojan, password: "a, server: decoy2.example.com", server: "JP-Node.Example.COM.", port: 443 }
  - { name: "IPv4", type: ss, server: '1.1.1.1', port: 8388, ws-opts: { path: "/", headers: { server: nested-flow.example.com } } }
  - { name: "IPv6", type: vmess, server: '2606:4700:4700::1111', port: 443 }
  - { name: "IPv6 bracket", type: vmess, server: "[2001:4860:4860::8888]", port: 443 }
  - { name: "Private LAN", type: ss, server: 192.168.5.1, port: 443 }
  - { name: "Loopback", type: ss, server: 127.0.0.1, port: 443 }
  - { name: "Loopback6", type: ss, server: "::1", port: 443 }
  - { name: "CGNAT", type: ss, server: 100.64.0.10, port: 443 }
  - { name: "FakeIP", type: ss, server: 198.18.0.5, port: 443 }
  - { name: "LinkLocal", type: ss, server: "fe80::1", port: 443 }
  - { name: "ULA", type: ss, server: "fd00::1", port: 443 }
  - { name: "LocalDomain", type: ss, server: router.lan, port: 443 }
  - { name: "InvalidHost", type: ss, server: "bad:443", port: 443 }
  - { name: "MalformedIP", type: ss, server: "1.2.3.999", port: 443 }
proxy-groups:
  - name: PROXY
    server: ignored-section.example.com
`
	yaml2 := `proxies:
  - name: "Block Node 1"
    type: hysteria2
    server: sg.example.org # inline comment
    port: 443
    ws-opts:
      headers:
        server: nested-block.example.com
  - server: "8.8.8.8"
    name: "Server First Key"
    type: ss
  -
    name: "Bare Dash Node"
    server: 'us.example.net'
  - name: "Duplicate HK"
    server: hk1.example.com
`
	yamlFallback := `proxies: [{name: "FB", type: ss, server: 9.9.9.9, port: 443}]`

	if err := os.WriteFile(sub1, []byte(yaml1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sub2, []byte(yaml2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fallback, []byte(yamlFallback), 0o600); err != nil {
		t.Fatal(err)
	}

	got := ExtractProxyServerRules([]string{sub1, sub2, sub3, fallback})
	want := []string{
		"DOMAIN,hk1.example.com,DIRECT",
		"DOMAIN,jp-node.example.com,DIRECT",
		"DOMAIN,sg.example.org,DIRECT",
		"DOMAIN,us.example.net,DIRECT",
		"IP-CIDR,1.1.1.1/32,DIRECT,no-resolve",
		"IP-CIDR,8.8.8.8/32,DIRECT,no-resolve",
		"IP-CIDR,9.9.9.9/32,DIRECT,no-resolve",
		"IP-CIDR6,2001:4860:4860::8888/128,DIRECT,no-resolve",
		"IP-CIDR6,2606:4700:4700::1111/128,DIRECT,no-resolve",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtractProxyServerRules mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestExtractProxyServerRulesCap512(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "huge.yaml")
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	for i := 0; i < 600; i++ {
		sb.WriteString(fmt.Sprintf("  - { name: n%d, type: ss, server: n%04d.example.com, port: 443 }\n", i, i))
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	got := ExtractProxyServerRules([]string{path})
	if len(got) != maxProxyServerBypassRules {
		t.Fatalf("len=%d want %d", len(got), maxProxyServerBypassRules)
	}
	if got[0] != "DOMAIN,n0000.example.com,DIRECT" || got[511] != "DOMAIN,n0511.example.com,DIRECT" {
		t.Fatalf("unexpected deterministic ordering: first=%q last=%q", got[0], got[511])
	}
}

func TestBuildConfigRuleOrderWithProxyServersAndChinaDomain(t *testing.T) {
	dir := t.TempDir()
	subPath := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(subPath, []byte("proxies:\n  - { name: HK, type: vless, server: edge.provider.example, port: 443 }\n  - { name: IP, type: ss, server: 1.2.3.4, port: 443 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chinaIP := filepath.Join(dir, "china-ip.mrs")
	chinaDomain := filepath.Join(dir, "china-domain.mrs")
	if err := os.WriteFile(chinaIP, []byte("fixture-ip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chinaDomain, []byte("fixture-domain"), 0o600); err != nil {
		t.Fatal(err)
	}

	spec := Spec{
		Daily:                true,
		Routing:              model.RoutingSmart,
		Core:                 "meow-rs",
		Mode:                 "hybrid",
		RedirPort:            7892,
		DNSUpstream:          "192.168.5.1:53",
		BindAddress:          "192.168.5.1",
		APISecret:            "secret",
		Subscription:         subPath,
		MultiSource:          true,
		ChinaIPRules:         chinaIP,
		ChinaDomainRulesPath: chinaDomain,
		ExtraRules:           []string{"DOMAIN-SUFFIX,forced-proxy.example,PROXY"},
	}
	raw, err := BuildConfig(spec)
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	doc := string(raw)

	// Verify rule-providers has china-domain (behavior: domain, format: mrs).
	if !strings.Contains(doc, "  china-domain:\n    type: file\n    behavior: domain\n    format: mrs\n") {
		t.Fatalf("missing china-domain rule-provider:\n%s", doc)
	}
	// Verify strict rule waterfall ordering.
	ordered := []string{
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"DOMAIN,edge.provider.example,DIRECT",
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		`"DOMAIN-SUFFIX,forced-proxy.example,PROXY"`,
		"DOMAIN-SUFFIX,apple.com.cn,DIRECT",
		"DOMAIN-SUFFIX,github.com,PROXY",
		"RULE-SET,china-domain,DIRECT",
		"IP-CIDR,192.168.0.0/16,DIRECT\n",
		"RULE-SET,china-ip,DIRECT",
		"MATCH,PROXY",
	}
	prev := -1
	for _, needle := range ordered {
		idx := strings.Index(doc, needle)
		if idx < 0 {
			t.Fatalf("missing expected rule %q in:\n%s", needle, doc)
		}
		if idx <= prev {
			t.Fatalf("rule %q appeared out of order (idx=%d <= prev=%d) in:\n%s", needle, idx, prev, doc)
		}
		prev = idx
	}

	// Omitting china-domain file produces clean config without china-domain provider/rule
	// and transitioning between the two stays hot-reloadable.
	specNoDomain := spec
	specNoDomain.ChinaDomainRulesPath = filepath.Join(dir, "missing-china-domain.mrs")
	rawNoDomain, err := BuildConfig(specNoDomain)
	if err != nil {
		t.Fatalf("BuildConfig without china-domain: %v", err)
	}
	if strings.Contains(string(rawNoDomain), "china-domain") {
		t.Fatalf("unexpected china-domain in config when file is missing:\n%s", rawNoDomain)
	}
	if !CanHotReloadConfig(rawNoDomain, raw) {
		t.Fatal("adding china-domain provider must be hot-reloadable via PUT /configs?force=true")
	}
}

func TestBuildConfigEmitForQEMU(t *testing.T) {
	outDir := os.Getenv("ZTEPLUS_QEMU_DIR")
	if outDir == "" {
		t.Skip("set ZTEPLUS_QEMU_DIR to emit core.yaml for external QEMU validation")
	}
	raw, err := BuildConfig(Spec{
		Daily:                true,
		Routing:              model.RoutingSmart,
		Core:                 "meow-rs",
		Mode:                 "hybrid",
		MixedPort:            17890,
		RedirPort:            17892,
		APIPort:              19090,
		FakeDNSPort:          11053,
		DNSUpstream:          "127.0.0.1:53",
		BindAddress:          "127.0.0.1",
		APISecret:            "qemu-test-secret",
		Subscription:         filepath.Join(outDir, "rules", "sub.yaml"),
		MultiSource:          true,
		ChinaIPRules:         filepath.Join(outDir, "rules", "china-ip.mrs"),
		ChinaDomainRulesPath: filepath.Join(outDir, "rules", "china-domain.mrs"),
		GFWRulesPath:         filepath.Join(outDir, "rules", "gfw.mrs"),
		CustomRuleSets: []CustomRuleSetSpec{
			{ID: "ai", Behavior: "domain", Path: filepath.Join(outDir, "rules", "custom-ai.mrs"), Target: CustomRuleGroup("ai"), Group: CustomRuleGroup("ai")},
		},
		ExtraRules: []string{"DOMAIN-SUFFIX,forced-proxy.example,PROXY"},
	})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "core.yaml"), raw, 0o600); err != nil {
		t.Fatalf("write core.yaml: %v", err)
	}
}
