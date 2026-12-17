package core

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/model"
)

// findRepoRoot walks upward from this test file and the current working
// directory to locate the repository root containing src/zteplus/go.mod.
func findRepoRoot() string {
	var starts []string
	if _, file, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(file))
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	for _, start := range starts {
		dir := filepath.Clean(start)
		for {
			if _, err := os.Stat(filepath.Join(dir, "src", "zteplus", "go.mod")); err == nil {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return ""
}

// findWorkArtifact locates an optional developer-only artifact under the
// repository's gitignored work/ tree, allowing an explicit env var override.
func findWorkArtifact(envVar string, relPaths ...string) string {
	if envVar != "" {
		if p := strings.TrimSpace(os.Getenv(envVar)); p != "" {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
			return ""
		}
	}
	root := findRepoRoot()
	if root == "" {
		return ""
	}
	for _, rel := range relPaths {
		cand := filepath.Join(root, filepath.FromSlash(rel))
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// meowBinary locates the reference meow-rs binary and an emulator, so the
// generated anti-pollution document can be checked against the real parser.
// It returns "" when either piece is missing (CI, developer laptops).
func meowBinary(t *testing.T) (binary, emulator string) {
	t.Helper()
	binary = findWorkArtifact("ZTEPLUS_MEOW_RAW", "work/lab0012/out/meow-raw")
	if binary == "" {
		return "", ""
	}
	if _, err := exec.LookPath("qemu-aarch64"); err == nil {
		return binary, "qemu-aarch64"
	}
	// A native amd64 build can run directly.
	return binary, ""
}

// TestMeowRSValidatesAntiPollutionConfig runs the real meow-rs parser over the
// generated document.  This is the highest-value check: a YAML shape that only
// our own pre-check likes would still brick the router on reload.
func TestMeowRSValidatesAntiPollutionConfig(t *testing.T) {
	binary, emulator := meowBinary(t)
	if binary == "" {
		t.Skip("meow-rs reference binary not available")
	}
	dir := t.TempDir()
	// Providers must live inside the core's -d directory.
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(sub, []byte("proxies: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", MixedPort: 7890, RedirPort: 7892,
		APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "127.0.0.1:53",
		FakeIPCIDR: "198.18.0.0/16", TunName: "tun0", TunStack: "system",
		BindAddress: "192.168.5.1", AllowLAN: true, APISecret: "test-secret",
		Subscription: sub, SubscriptionReady: true, MultiSource: true, IPv6: true,
		DNSUpstreams: []string{
			// Domestic encrypted (12)
			"https://223.5.5.5/dns-query",
			"https://223.6.6.6/dns-query",
			"tls://223.5.5.5:853",
			"tls://223.6.6.6:853",
			"https://1.12.12.12/dns-query",
			"https://120.53.53.53/dns-query",
			"tls://1.12.12.12:853",
			"tls://120.53.53.53:853",
			"https://doh.360.cn/dns-query",
			"tls://dot.360.cn:853",
			"https://doh-pure.onedns.net/dns-query",
			"tls://dot.onedns.net:853",
			// Domestic UDP (13)
			"114.114.114.114:53",
			"114.114.115.115:53",
			"114.114.114.119:53",
			"180.184.1.1:53",
			"180.184.2.2:53",
			"180.76.76.76:53",
			"223.5.5.5:53",
			"223.6.6.6:53",
			"119.29.29.29:53",
			"101.226.4.6:53",
			"123.125.81.6:53",
			"117.50.10.10:53",
			"117.50.11.11:53",
			"192.168.5.1:53",
		},
		DNSFallback: []string{
			// Overseas DoH & DoT (14)
			"https://1.1.1.1/dns-query",
			"https://1.0.0.1/dns-query",
			"tls://1.1.1.1:853",
			"tls://1.0.0.1:853",
			"https://8.8.8.8/dns-query",
			"https://8.8.4.4/dns-query",
			"tls://8.8.8.8:853",
			"https://9.9.9.9/dns-query",
			"tls://9.9.9.9:853",
			"https://dns.adguard-dns.com/dns-query",
			"tls://dns.adguard-dns.com:853",
			"https://doh.opendns.com/dns-query",
			"https://freedns.controld.com/p0",
			"https://dns.nextdns.io/dns-query",
		},
		DNSAntiPollution: true,
		DNSProxyDomains:  []string{"google.com", "youtube.com", "openai.com"},
		DNSStockFallback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"+.google.com"`) || !strings.Contains(string(raw), "  nameserver-policy:\n") || !strings.Contains(string(raw), "  direct-nameserver:\n") {
		t.Fatalf("expected direct-nameserver and +.google.com in nameserver-policy:\n%s", raw)
	}
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-d", dir, "-t", "-f", cfg}
	name := binary
	if emulator != "" {
		args = append([]string{binary}, args...)
		name = emulator
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("meow-rs rejected the generated config: %v\n%s\n--- config ---\n%s", err, out, raw)
	}
	if !strings.Contains(string(out), "Configuration test passed") {
		t.Fatalf("meow-rs did not report success:\n%s", out)
	}
	if strings.Contains(string(out), "meow_dns") || strings.Contains(string(out), "did you mean '?proxy=") {
		t.Fatalf("meow-rs emitted DNS warnings:\n%s\n--- config ---\n%s", out, raw)
	}
}

func startStaticMockUDP(t *testing.T, replyIP string) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ip4 := net.ParseIP(replyIP).To4()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[:n]...)
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
			resp = append(resp, ip4...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func freeLocalTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeLocalUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

// TestMeowRSFallbackFilterMatchesSubdomains launches real meow-rs under QEMU
// with generated "+." nameserver-policy entries (Mode B) and verifies live via
// /dns/query that both apex domains (google.com) and subdomains (www.google.com,
// a.b.google.com, api.github.com) route to overseas DNS while non-matching domains
// (notgoogle.com, www.baidu.com) stay on domestic DNS with zero warnings.
func TestMeowRSFallbackFilterMatchesSubdomains(t *testing.T) {
	binary, emulator := meowBinary(t)
	if binary == "" {
		t.Skip("meow-rs reference binary not available")
	}
	domPort := startStaticMockUDP(t, "10.10.10.10")
	fbPort := startStaticMockUDP(t, "20.20.20.20")
	apiPort := freeLocalTCPPort(t)
	mixedPort := freeLocalTCPPort(t)
	dnsPort := freeLocalUDPPort(t)

	dir := t.TempDir()
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.WriteFile(sub, []byte("proxies: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	domAddr := fmt.Sprintf("127.0.0.1:%d", domPort)
	fbAddr := fmt.Sprintf("127.0.0.1:%d#DIRECT", fbPort)
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "explicit", MixedPort: mixedPort,
		APIPort: apiPort, FakeDNSPort: dnsPort, DNSUpstream: domAddr,
		FakeIPCIDR: "198.18.0.0/16", BindAddress: "127.0.0.1", AllowLAN: false,
		APISecret: "test-secret", Subscription: sub, SubscriptionReady: true,
		DNSUpstreams:     []string{domAddr},
		DNSFallback:      []string{fbAddr},
		DNSAntiPollution: true,
		DNSProxyDomains:  []string{"google.com", "github.com"},
		DNSStockFallback: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	args := []string{"-d", dir, "-f", cfg}
	name := binary
	if emulator != "" {
		args = append([]string{binary}, args...)
		name = emulator
	}
	logPath := filepath.Join(dir, "meow.log")
	lf, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = lf.Close()
	})

	hc := &http.Client{Timeout: 3 * time.Second}
	apiBase := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	ready := false
	for i := 0; i < 40; i++ {
		req, _ := http.NewRequest(http.MethodGet, apiBase+"/version", nil)
		req.Header.Set("Authorization", "Bearer test-secret")
		if r, e := hc.Do(req); e == nil {
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		b, _ := os.ReadFile(logPath)
		t.Fatalf("meow-rs API did not become ready:\n%s", b)
	}

	cases := []struct {
		domain string
		wantIP string
	}{
		{"google.com", "20.20.20.20"},
		{"www.google.com", "20.20.20.20"},
		{"a.b.google.com", "20.20.20.20"},
		{"github.com", "20.20.20.20"},
		{"api.github.com", "20.20.20.20"},
		{"notgoogle.com", "10.10.10.10"},
		{"www.baidu.com", "10.10.10.10"},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(http.MethodGet, apiBase+"/dns/query?type=A&name="+tc.domain, nil)
		req.Header.Set("Authorization", "Bearer test-secret")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("query %s: %v", tc.domain, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var parsed struct {
			Answer []struct{ Data string }
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("decode %s: %v (%s)", tc.domain, err, body)
		}
		if len(parsed.Answer) == 0 || parsed.Answer[0].Data != tc.wantIP {
			t.Fatalf("%s resolved to %+v, want %s (raw=%s)", tc.domain, parsed.Answer, tc.wantIP, body)
		}
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "WARN meow_dns") || strings.Contains(string(b), "ERROR") {
		t.Fatalf("meow-rs logged DNS warnings/errors:\n%s", b)
	}
}

type countingMockUDP struct {
	port    int
	mu      sync.Mutex
	queries int
}

func (m *countingMockUDP) reset() {
	m.mu.Lock()
	m.queries = 0
	m.mu.Unlock()
}

func (m *countingMockUDP) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.queries
}

func startCountingMockUDP(t *testing.T, replyIP string, servfail bool) *countingMockUDP {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	m := &countingMockUDP{port: pc.LocalAddr().(*net.UDPAddr).Port}
	var ip4 net.IP
	if !servfail {
		ip4 = net.ParseIP(replyIP).To4()
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			m.mu.Lock()
			m.queries++
			m.mu.Unlock()
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[:n]...)
			resp[2] = 0x81
			if servfail {
				resp[3] = 0x82 // RCODE=SERVFAIL
				binary.BigEndian.PutUint16(resp[6:8], 0)
			} else {
				resp[3] = 0x80
				binary.BigEndian.PutUint16(resp[6:8], 1)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
				resp = append(resp, ip4...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return m
}

// Tiny genuine MRS v1 domain fixtures generated via mihomo convert-ruleset and
// round-trip verified with meow-raw so live split-DNS tests stay hermetic.
const (
	testGFWMRSBase64          = "KLUv/QQA5QEApAJNUlMBAAIqIAAAAAEAAAatVVVVVBVtbm9jYy4ucGNhYmxici5lK3ZvLisGADTTgzYrGGoSYCGXzGkBn0dXTw==" // +.bbc.com, +.overlap.cn
	testChinaDomainMRSBase64  = "KLUv/QQA9QEAxAJNUlMBAAKyAAEAAG1VVVVVVAAAABdtbm9jYy4ucHVhZGxpcmFlYnYubysuKwYAIKBOcisjahJgIZfMaQGzmbeH" // +.baidu.com, +.overlap.cn
	testCustomAIMRSBase64     = "KLUv/QQANQEAVAFNUlMBAAKAAAaqqgltb2MuZW9wLisGACDPzAHAGJoZsEyA67RIhOyJ"                                 // +.poe.com
	testCustomDirectMRSBase64 = "KLUv/QQAVQEApAFNUlMBAFAaqqqqAA5lbHBtYXhlLnByb2MuKwUAYKCd52hmwTIBrtMCAPmaSw=="                         // +.corp.example
)

func writeEmbeddedMRS(t *testing.T, dir, name, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode embedded %s: %v", name, err)
	}
	mrs := filepath.Join(dir, name+".mrs")
	if err := os.WriteFile(mrs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return mrs
}

// TestMeowRSSplitDNSModeALivePolicyAndFailover boots real ARM64 meow-rs under
// QEMU with genuine .mrs rule-providers (gfw, china-domain, custom-ai,
// custom-direct) and verifies live via /dns/query:
//  1. rule-set:gfw beats rule-set:china-domain on CN∩GFW overlap domains.
//  2. Enabled custom domain .mrs rulesets route DIRECT->domestic, PROXY->overseas.
//  3. Explicit DNSDirectDomains / DNSProxyDomains override rule-sets.
//  4. Proxy server bypass hostnames resolve through bootstrap DNS.
//  5. Unlisted overseas domains incur 0 domestic queries when proxy is healthy,
//     and automatically fail over to domestic DNS when overseas returns SERVFAIL.
func TestMeowRSSplitDNSModeALivePolicyAndFailover(t *testing.T) {
	binary, emulator := meowBinary(t)
	if binary == "" {
		t.Skip("meow-rs reference binary not available")
	}

	runInstance := func(t *testing.T, ovsServfail bool) (apiBase string, dom, ovs, boot *countingMockUDP, logPath string) {
		t.Helper()
		dom = startCountingMockUDP(t, "10.10.10.10", false)
		ovs = startCountingMockUDP(t, "20.20.20.20", ovsServfail)
		boot = startCountingMockUDP(t, "30.30.30.30", false)
		apiPort := freeLocalTCPPort(t)
		mixedPort := freeLocalTCPPort(t)
		dnsPort := freeLocalUDPPort(t)

		dir := t.TempDir()
		sub := filepath.Join(dir, "sub.yaml")
		if err := os.WriteFile(sub, []byte("proxies:\n  - {name: hk1, type: ss, server: node1.sub.example.com, port: 443, cipher: aes-128-gcm, password: p}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gfwMRS := writeEmbeddedMRS(t, dir, "gfw", testGFWMRSBase64)
		cnMRS := writeEmbeddedMRS(t, dir, "china-domain", testChinaDomainMRSBase64)
		aiMRS := writeEmbeddedMRS(t, dir, "custom-ai", testCustomAIMRSBase64)
		dirMRS := writeEmbeddedMRS(t, dir, "custom-direct", testCustomDirectMRSBase64)

		domAddr := fmt.Sprintf("127.0.0.1:%d", dom.port)
		ovsAddr := fmt.Sprintf("127.0.0.1:%d#DIRECT", ovs.port)
		bootAddr := fmt.Sprintf("127.0.0.1:%d", boot.port)

		raw, err := BuildConfig(Spec{
			Core: "meow-rs", Mode: "explicit", Daily: true, Routing: model.RoutingSmart,
			MixedPort: mixedPort, APIPort: apiPort, FakeDNSPort: dnsPort,
			DNSUpstream: bootAddr, FakeIPCIDR: "198.18.0.0/16",
			BindAddress: "127.0.0.1", AllowLAN: false, APISecret: "test-secret",
			Subscription: sub, SubscriptionReady: true, MultiSource: false,
			GFWRulesPath:          gfwMRS,
			GFWRulesReady:         true,
			ChinaDomainRulesPath:  cnMRS,
			ChinaDomainRulesReady: true,
			CustomRuleSets: []CustomRuleSetSpec{
				{ID: "ai", Behavior: "domain", Path: aiMRS, Ready: true, Target: "PROXY"},
				{ID: "direct", Behavior: "domain", Path: dirMRS, Ready: true, Target: "DIRECT"},
			},
			DNSUpstreams:     []string{domAddr},
			DNSFallback:      []string{ovsAddr},
			DNSAntiPollution: true,
			DNSDirectDomains: []string{"direct-override.bbc.com"},
			DNSProxyDomains:  []string{"proxy-override.baidu.com"},
			DNSStockFallback: false,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Keep default-nameserver/proxy-server-nameserver distinct from domestic so
		// proxy server bypass resolution through bootstrap is directly observable.
		cfg := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(cfg, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		args := []string{"-d", dir, "-f", cfg}
		name := binary
		if emulator != "" {
			args = append([]string{binary}, args...)
			name = emulator
		}
		logPath = filepath.Join(dir, "meow.log")
		lf, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(name, args...)
		cmd.Stdout = lf
		cmd.Stderr = lf
		if err := cmd.Start(); err != nil {
			_ = lf.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			_ = lf.Close()
		})

		hc := &http.Client{Timeout: 3 * time.Second}
		apiBase = fmt.Sprintf("http://127.0.0.1:%d", apiPort)
		ready := false
		for i := 0; i < 60; i++ {
			req, _ := http.NewRequest(http.MethodGet, apiBase+"/version", nil)
			req.Header.Set("Authorization", "Bearer test-secret")
			if r, e := hc.Do(req); e == nil {
				_ = r.Body.Close()
				if r.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ready {
			b, _ := os.ReadFile(logPath)
			t.Fatalf("meow-rs API did not become ready:\n%s", b)
		}
		return apiBase, dom, ovs, boot, logPath
	}

	queryA := func(t *testing.T, apiBase, domain string) string {
		t.Helper()
		hc := &http.Client{Timeout: 5 * time.Second}
		req, _ := http.NewRequest(http.MethodGet, apiBase+"/dns/query?type=A&name="+domain, nil)
		req.Header.Set("Authorization", "Bearer test-secret")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("query %s: %v", domain, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var parsed struct {
			Status int
			Answer []struct{ Data string }
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("decode %s: %v (%s)", domain, err, body)
		}
		if parsed.Status != 0 || len(parsed.Answer) == 0 {
			t.Fatalf("%s returned status=%d answer=%+v (raw=%s)", domain, parsed.Status, parsed.Answer, body)
		}
		return parsed.Answer[0].Data
	}

	t.Run("healthy_proxy_zero_leak_and_precedence", func(t *testing.T) {
		apiBase, dom, ovs, boot, logPath := runInstance(t, false)
		cases := []struct {
			domain    string
			wantIP    string
			wantNoDom bool
			wantNoOvs bool
		}{
			{"www.baidu.com", "10.10.10.10", false, true},
			{"www.bbc.com", "20.20.20.20", true, false},
			{"overlap.cn", "20.20.20.20", true, false}, // CN∩GFW: rule-set:gfw beats china-domain
			{"www.overlap.cn", "20.20.20.20", true, false},
			{"poe.com", "20.20.20.20", true, false},
			{"intranet.corp.example", "10.10.10.10", false, true},
			{"direct-override.bbc.com", "10.10.10.10", false, true},
			{"proxy-override.baidu.com", "20.20.20.20", true, false},
			{"router.lan", "10.10.10.10", false, true},
			{"unlisted-overseas.example", "20.20.20.20", true, false},
		}
		for _, tc := range cases {
			dom.reset()
			ovs.reset()
			boot.reset()
			got := queryA(t, apiBase, tc.domain)
			if got != tc.wantIP {
				t.Fatalf("%s resolved to %s, want %s (dom=%d ovs=%d boot=%d)", tc.domain, got, tc.wantIP, dom.count(), ovs.count(), boot.count())
			}
			if tc.wantNoDom && dom.count() != 0 {
				t.Fatalf("%s leaked %d query to domestic DNS", tc.domain, dom.count())
			}
			if tc.wantNoOvs && ovs.count() != 0 {
				t.Fatalf("%s leaked %d query to overseas DNS", tc.domain, ovs.count())
			}
		}
		// Proxy server bypass hostname resolves via bootstrap (or domestic, never overseas).
		ovs.reset()
		got := queryA(t, apiBase, "node1.sub.example.com")
		if got != "30.30.30.30" && got != "10.10.10.10" {
			t.Fatalf("proxy server node1.sub.example.com resolved to %s, want bootstrap/domestic", got)
		}
		if ovs.count() != 0 {
			t.Fatalf("proxy server hostname leaked %d query to overseas DNS", ovs.count())
		}
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), "WARN meow_dns") || strings.Contains(string(b), "ERROR") {
			t.Fatalf("meow-rs logged DNS warnings/errors:\n%s", b)
		}
	})

	t.Run("dead_proxy_domestic_failover", func(t *testing.T) {
		apiBase, dom, ovs, _, _ := runInstance(t, true)
		// Domestic domain continues resolving directly without touching dead overseas.
		dom.reset()
		ovs.reset()
		if got := queryA(t, apiBase, "www.baidu.com"); got != "10.10.10.10" {
			t.Fatalf("www.baidu.com=%s want 10.10.10.10", got)
		}
		if ovs.count() != 0 {
			t.Fatalf("www.baidu.com hit dead overseas %d times", ovs.count())
		}
		// Unlisted overseas domain hits dead overseas nameserver and automatically fails over to domestic fallback.
		dom.reset()
		ovs.reset()
		if got := queryA(t, apiBase, "unlisted-failover.example"); got != "10.10.10.10" {
			t.Fatalf("dead-proxy failover=%s want 10.10.10.10", got)
		}
		if dom.count() == 0 {
			t.Fatal("dead-proxy failover did not query domestic fallback")
		}
	})
}
