package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestNodeDelayControllerStatus(t *testing.T) {
	for _, tc := range []struct{ code, want int }{{200, 42}, {503, 0}, {504, 0}, {401, -1}, {500, -1}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			fmt.Fprint(w, `{"delay":42}`)
		}))
		d := New(DriverConfig{Name: "meow-rs", APIPort: portOf(t, srv.URL)})
		got := d.NodeDelay(t.Context(), "[S1] sample", false)
		srv.Close()
		if got != tc.want {
			t.Errorf("status %d: delay %d, want %d", tc.code, got, tc.want)
		}
	}
}

func TestDNSAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns/query" || r.URL.Query().Get("name") != "cdn.example.com" {
			t.Error(r.URL)
		}
		fmt.Fprint(w, `{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"},{"type":1,"data":"192.0.2.1"},{"type":5,"data":"alias.example.com"},{"type":1,"data":"192.0.2.2"}]}`)
	}))
	defer srv.Close()
	d := New(DriverConfig{Name: "meow-rs", APIPort: portOf(t, srv.URL)})
	if ips, err := d.DNSAnswers(t.Context(), "cdn.example.com"); err != nil || strings.Join(ips, ",") != "192.0.2.1,192.0.2.2" {
		t.Fatal(ips, err)
	}
}

func TestChinaIPRuleCount(t *testing.T) {
	for _, tc := range []struct {
		body   string
		count  int
		failed bool
	}{
		{`{"providers":{"china-ip":{"ruleCount":5431},"ads":{"ruleCount":10}}}`, 5431, false},
		{`{"providers":{}}`, 0, false},
		{`{}`, 0, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/providers/rules" {
				t.Error(r.URL.Path)
			}
			fmt.Fprint(w, tc.body)
		}))
		d := New(DriverConfig{APIPort: portOf(t, srv.URL)})
		n, err := d.ChinaIPRuleCount(t.Context())
		srv.Close()
		if n != tc.count || (err != nil) != tc.failed {
			t.Fatal(tc.body, n, err)
		}
	}
}

func TestBuildConfigHybrid(t *testing.T) {
	cfg, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", MixedPort: 7890, RedirPort: 7892,
		APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "127.0.0.1:53",
		FakeIPCIDR: "198.18.0.0/16", BindAddress: "192.168.5.1", AllowLAN: true,
		APISecret: "s3cret", Subscription: "/run/sub.yaml", AdsRules: "/run/ads.mrs",
		AdsEnabled: true, ResponseRule: true, TunStack: "system",
		SubscriptionReady: true, AdsRulesReady: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{
		"mixed-port: 7890", "redir-port: 7892", "external-controller: \"127.0.0.1:9090\"",
		"secret: \"s3cret\"", "enhanced-mode: fake-ip", "fake-ip-range: \"198.18.0.0/16\"",
		"nameserver:", "response-rules:", "action: refused",
		"proxy-providers:", "path: \"/run/sub.yaml\"", "rule-providers:",
		"format: mrs", "RULE-SET,ads,REJECT", "MATCH,PROXY",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("config missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "tun:") {
		t.Fatal("hybrid must not enable TUN")
	}
	if strings.Contains(s, "  ipv6: false\n  enhanced-mode:") {
		t.Fatal("meow-rs must not receive the unsupported dns.ipv6 key")
	}
	if strings.Contains(strings.ToLower(s), "gvisor") {
		t.Fatal("gVisor must never be emitted")
	}
}

func TestBuildConfigGeoIPOptional(t *testing.T) {
	base := Spec{Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		APISecret: "x", AdsEnabled: false}
	raw, err := BuildConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "GEOIP,CN") || strings.Contains(s, "geodata:") {
		t.Fatalf("GEOIP emitted without a database:\n%s", s)
	}
	if !strings.Contains(s, "proxies:\n      - DIRECT") {
		t.Fatalf("PROXY group must stay valid without a subscription:\n%s", s)
	}
	withDB := base
	withDB.GeoIPPath = "/var/run/zteplus/core/Country.mmdb"
	raw, err = BuildConfig(withDB)
	if err != nil {
		t.Fatal(err)
	}
	s = string(raw)
	if !strings.Contains(s, "geodata:\n  mmdb-path: \"/var/run/zteplus/core/Country.mmdb\"") ||
		!strings.Contains(s, "GEOIP,CN,DIRECT") {
		t.Fatalf("configured GeoIP missing:\n%s", s)
	}
}

func TestBuildConfigChinaIPRoutingIsOptInUntilArtifactIsReady(t *testing.T) {
	base := Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true,
		DNSUpstream: "127.0.0.1:53", APISecret: "x",
		ChinaIPRules: "/run/china-ip.mrs",
	}
	raw, err := BuildConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "china-ip:") || !strings.HasSuffix(s, "  - MATCH,DIRECT\n") {
		t.Fatalf("missing rule set must keep the safe direct fallback:\n%s", s)
	}

	base.ChinaIPRulesReady = true
	raw, err = BuildConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	s = string(raw)
	for _, want := range []string{
		"  china-ip:\n", "behavior: ipcidr", "format: mrs",
		"path: \"/run/china-ip.mrs\"", "RULE-SET,china-ip,DIRECT",
		"  - MATCH,PROXY\n", "IP-CIDR,192.168.0.0/16,DIRECT\n", "DOMAIN-SUFFIX,home.arpa,DIRECT",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("ready rule set missing %q:\n%s", want, s)
		}
	}
}

func TestBuildConfigTunOnlyUsesSystemStack(t *testing.T) {
	cfg, err := BuildConfig(Spec{
		Core: "mihomo-lite", Mode: "tun_only", MixedPort: 7890, RedirPort: 7892,
		APIPort: 9090, FakeDNSPort: 1053, DNSUpstream: "https://dns.alidns.com/dns-query",
		TunName: "tun0", TunStack: "system", APISecret: "x", AdsEnabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	if !strings.Contains(s, "tun:\n  enable: true\n  stack: system\n  device: \"tun0\"") {
		t.Fatalf("tun block wrong:\n%s", s)
	}
	if strings.Contains(s, "response-rules") {
		t.Fatal("mihomo must not emit meow-only response-rules")
	}
	if !strings.Contains(s, "default-nameserver:\n    - \"127.0.0.1:53\"") {
		t.Fatal("DoH must bootstrap through stock dnsmasq")
	}
	if !strings.Contains(s, "dns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  ipv6: false\n") {
		t.Fatal("mihomo dns IPv6 setting missing")
	}
}

func TestBuildConfigRejectsGVisorAndBadDNS(t *testing.T) {
	base := Spec{Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53", APISecret: "x"}
	bad := base
	bad.TunStack = "gvisor"
	if _, err := BuildConfig(bad); err == nil {
		t.Fatal("gVisor accepted")
	}
	bad = base
	bad.DNSUpstream = "8.8.8.8:53"
	if _, err := BuildConfig(bad); err == nil {
		t.Fatal("public plaintext DNS accepted")
	}
}

func TestExplicitOmitsRedirPort(t *testing.T) {
	cfg, err := BuildConfig(Spec{Core: "meow-rs", Mode: "explicit", DNSUpstream: "127.0.0.1:53", APISecret: "x", MixedPort: 7890})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), "redir-port") {
		t.Fatal("explicit mode must not expose redir-port")
	}
}

func TestValidateDNSUpstream(t *testing.T) {
	ok := []string{
		"127.0.0.1:53", "192.168.5.1:53", "10.0.0.1:53", "[::1]:53",
		"114.114.114.114:53", "180.184.1.1:53", "223.5.5.5:53", "[2400:3200::1]:53",
		"https://dns.alidns.com/dns-query",
	}
	for _, s := range ok {
		if err := ValidateDNSUpstream(s); err != nil {
			t.Fatalf("%s rejected: %v", s, err)
		}
	}
	bad := []string{
		"", "8.8.8.8:5353", "223.5.5.5:8053", "0.0.0.0:53", "[::]:53",
		"255.255.255.255:53", "224.0.0.1:53", "1.1.1.1", "http://x/dns", "https://", "dns.example:53",
	}
	for _, s := range bad {
		if err := ValidateDNSUpstream(s); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
}

func TestValidateDNSUpstreamPortRange(t *testing.T) {
	bad := []string{"127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:99999", "127.0.0.1:-1"}
	for _, s := range bad {
		if err := ValidateDNSUpstream(s); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
	for _, s := range []string{"127.0.0.1:1", "127.0.0.1:65535"} {
		if err := ValidateDNSUpstream(s); err != nil {
			t.Fatalf("%q rejected: %v", s, err)
		}
	}
}

func TestBuildConfigSkipsMissingProviders(t *testing.T) {
	raw, err := BuildConfig(Spec{
		Core: "meow-rs", Mode: "hybrid", DNSUpstream: "127.0.0.1:53",
		APISecret: "x", AdsEnabled: true,
		Subscription: "/does/not/exist/sub.yaml",
		AdsRules:     "/does/not/exist/ads.mrs",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, banned := range []string{"proxy-providers:", "rule-providers:", "RULE-SET,ads", "use:"} {
		if strings.Contains(s, banned) {
			t.Fatalf("missing artifact still emitted %q:\n%s", banned, s)
		}
	}
	if !strings.Contains(s, "MATCH,PROXY") {
		t.Fatalf("rules truncated:\n%s", s)
	}
}

func TestValidateRuntimeInvariants(t *testing.T) {
	good := "mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\n" +
		"dns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n" +
		"tun:\n  enable: true\n  stack: system\n"
	if err := ValidateRuntimeInvariants(good, "tun_only"); err != nil {
		t.Fatalf("valid tun_only YAML rejected: %v", err)
	}
	cases := []struct{ yaml, mode string }{
		{"redir-port: 7892\ndns:\n  listen: \"0.0.0.0:1053\"\n", "hybrid"},                                    // no controller
		{"external-controller: \"127.0.0.1:9090\"\ndns:\n  listen: \"0.0.0.0:1053\"\n", "hybrid"},             // no redir
		{"external-controller: \"127.0.0.1:9090\"\nredir-port: 7892\ndns:\n  enable: true\n", "hybrid"},       // no listen
		{"external-controller: \"127.0.0.1:9090\"\nredir-port: 7892\ndns:\n  listen: \"x:53\"\n", "tun_only"}, // no tun
		{"external-controller: \"127.0.0.1:9090\"\nredir-port: 7892\ndns:\n  listen: \"x:53\"\ntun:\n  enable: true\n  stack: gvisor\n", "tun_only"},
	}
	for i, c := range cases {
		if err := ValidateRuntimeInvariants(c.yaml, c.mode); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestYAMLQuoteEscapes(t *testing.T) {
	got := yamlQuote("a\"b\\c\n")
	if got != `"a\"b\\c\n"` {
		t.Fatalf("got %s", got)
	}
}

func TestPrepareVerifiesAndReuses(t *testing.T) {
	dir := t.TempDir()
	xz := filepath.Join(dir, "core.xz")
	payload := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(xz, []byte("compressed"), 0o644); err != nil {
		t.Fatal(err)
	}
	xzSum := sha256Hex([]byte("compressed"))
	rawSum := sha256Hex(payload)
	dc := &fakeDecompressor{payload: payload}
	d := New(DriverConfig{
		Name: "meow-rs", XZPath: xz, XZSHA256: xzSum, RawSHA256: rawSum,
		BinDir: filepath.Join(dir, "bin"), ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: filepath.Join(dir, "log"), RuntimeDir: dir,
		Decompressor: dc, APISecret: "x",
	})
	if err := d.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dc.calls != 1 {
		t.Fatalf("calls=%d", dc.calls)
	}
	st, err := os.Stat(d.BinaryPath())
	if err != nil || st.Size() != int64(len(payload)) {
		t.Fatalf("binary missing: %v", err)
	}
	if err := d.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dc.calls != 1 {
		t.Fatal("prepare did not reuse verified binary")
	}
	d.cfg.XZSHA256 = strings.Repeat("0", 64)
	if err := d.Prepare(context.Background()); err == nil {
		t.Fatal("cached binary accepted after expected archive digest changed")
	}
	d.cfg.XZSHA256 = xzSum
	if err := os.Remove(xz); err != nil {
		t.Fatal(err)
	}
	if err := d.Prepare(context.Background()); err == nil {
		t.Fatal("cached binary accepted after configured archive disappeared")
	}
}

func TestPrepareReextractsWhenSourceXZChanges(t *testing.T) {
	dir := t.TempDir()
	xz := filepath.Join(dir, "core.xz")
	if err := os.WriteFile(xz, []byte("archive-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	dc := &fakeDecompressor{payload: []byte("binary-v1")}
	d := New(DriverConfig{
		Name: "meow-rs", XZPath: xz, // deliberately no RawSHA256
		BinDir: filepath.Join(dir, "bin"), ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: filepath.Join(dir, "log"), RuntimeDir: dir,
		Decompressor: dc, APISecret: "x",
	})
	if err := d.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := d.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dc.calls != 1 {
		t.Fatalf("unchanged archive re-extracted: calls=%d", dc.calls)
	}
	// Replacing /Plugin/.../<core>.xz must invalidate the tmpfs binary even
	// though RawSHA256 is empty.
	if err := os.WriteFile(xz, []byte("archive-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	dc.payload = []byte("binary-v2")
	if err := d.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dc.calls != 2 {
		t.Fatalf("replaced archive not re-extracted: calls=%d", dc.calls)
	}
	got, err := os.ReadFile(d.BinaryPath())
	if err != nil || string(got) != "binary-v2" {
		t.Fatalf("stale binary: %q %v", got, err)
	}
}

func TestPrepareRejectsHashMismatch(t *testing.T) {
	dir := t.TempDir()
	xz := filepath.Join(dir, "core.xz")
	_ = os.WriteFile(xz, []byte("data"), 0o644)
	d := New(DriverConfig{
		Name: "meow-rs", XZPath: xz, XZSHA256: "deadbeef", RawSHA256: strings.Repeat("0", 64),
		BinDir: filepath.Join(dir, "bin"), ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: filepath.Join(dir, "log"), RuntimeDir: dir,
		Decompressor: &fakeDecompressor{payload: []byte("x")}, APISecret: "x",
	})
	if err := d.Prepare(context.Background()); err == nil {
		t.Fatal("xz hash mismatch accepted")
	}
	if _, err := os.Stat(d.BinaryPath()); !os.IsNotExist(err) {
		t.Fatal("binary left behind after mismatch")
	}
}

func TestPrepareRejectsRawMismatch(t *testing.T) {
	dir := t.TempDir()
	xz := filepath.Join(dir, "core.xz")
	_ = os.WriteFile(xz, []byte("data"), 0o644)
	d := New(DriverConfig{
		Name: "meow-rs", XZPath: xz, RawSHA256: strings.Repeat("1", 64),
		BinDir: filepath.Join(dir, "bin"), ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: filepath.Join(dir, "log"), RuntimeDir: dir,
		Decompressor: &fakeDecompressor{payload: []byte("tampered")}, APISecret: "x",
	})
	if err := d.Prepare(context.Background()); err == nil {
		t.Fatal("raw hash mismatch accepted")
	}
}

func TestCgroupLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "zteplus-core")
	cg := NewCgroup(root)
	if err := cg.Create(16); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "memory.limit_in_bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) != strconv.Itoa(16*1024*1024) {
		t.Fatalf("limit=%q", b)
	}
	if err := cg.Attach(4242); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(root, "cgroup.procs"))
	if strings.TrimSpace(string(b)) != "4242" {
		t.Fatalf("procs=%q", b)
	}
	cg.Detach(4242)
	// Detach must move the task to the PARENT group, never rewrite our own.
	parent, err := os.ReadFile(filepath.Join(filepath.Dir(root), "cgroup.procs"))
	if err != nil || !strings.Contains(string(parent), "4242") {
		t.Fatalf("detach wrote to the wrong file: %q %v", parent, err)
	}
	if err := cg.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("cgroup not removed")
	}
}

func TestCgroupDisabledIsNoop(t *testing.T) {
	cg := NewCgroup("")
	if err := cg.Create(128); err != nil {
		t.Fatal(err)
	}
	if err := cg.Attach(1); err != nil {
		t.Fatal(err)
	}
	if err := cg.Remove(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateUsesDashTDashF(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "meow-rs"), []byte("x"), 0o755)
	fr := &fakeRunner{}
	d := New(DriverConfig{
		Name: "meow-rs", BinDir: binDir, ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: filepath.Join(dir, "log"), RuntimeDir: dir, Runner: fr, APISecret: "x",
	})
	if err := d.Validate(context.Background(), []byte("a: b\n")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(fr.args, " ") != "-d "+dir+" -t -f "+fr.lastFile {
		t.Fatalf("args=%v", fr.args)
	}
}

func TestValidateIgnoresWarningThatContainsFailed(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "meow-rs"), []byte("x"), 0o755)
	fr := &fakeRunner{warn: "WARN Failed to parse proxy group 'PROXY': no providers\n" +
		"INFO Configuration test passed\n"}
	d := New(DriverConfig{
		Name: "meow-rs", BinDir: binDir, ConfigDir: filepath.Join(dir, "cfg"),
		LogDir: filepath.Join(dir, "log"), RuntimeDir: dir, Runner: fr, APISecret: "x",
	})
	if err := d.Validate(context.Background(), []byte("a: b\n")); err != nil {
		t.Fatalf("valid config rejected on a WARN line: %v", err)
	}
	fr.warn = "ERROR Configuration test failed\n"
	if err := d.Validate(context.Background(), []byte("a: b\n")); err == nil {
		t.Fatal("explicit configuration test failure was accepted")
	}
}

func TestProbeNormalisesMeowAndMihomo(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		stack   string
		driver  string
	}{
		{"meow", `{"version":"v0.31.1","meta":true}`, "system", "meow-rs"},
		{"mihomo", `{"meta":true,"version":"v1.19.34"}`, "System", "mihomo-lite"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer sekret" {
					t.Errorf("missing bearer: %q", r.Header.Get("Authorization"))
				}
				switch r.URL.Path {
				case "/version":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.version))
				case "/configs":
					_ = json.NewEncoder(w).Encode(map[string]any{"tun": map[string]any{"stack": tc.stack}})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			port := portOf(t, srv.URL)
			d := New(DriverConfig{Name: tc.driver, APIPort: port, APISecret: "sekret"})
			info, err := d.Probe(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if info.TunStack != "system" {
				t.Fatalf("stack=%q", info.TunStack)
			}
			if info.Version == "" || !info.Meta {
				t.Fatalf("info=%+v", info)
			}
			if info.SupportsResponseRules != (tc.driver == "meow-rs") {
				t.Fatalf("response rules flag=%v", info.SupportsResponseRules)
			}
		})
	}
}

func TestProbeRequiresConfigs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"version":"v1","meta":true}`))
			return
		}
		http.Error(w, "boom", 500)
	}))
	defer srv.Close()
	d := New(DriverConfig{Name: "meow-rs", APIPort: portOf(t, srv.URL)})
	if _, err := d.Probe(context.Background()); err == nil {
		t.Fatal("configs failure ignored")
	}
}

func TestStatusInfoOnlyReusesSuccessfulRecentProbes(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			calls.Add(1)
			if fail.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprint(w, `{"version":"v1"}`)
			return
		}
		fmt.Fprint(w, `{"tun":{"stack":"System"}}`)
	}))
	defer srv.Close()
	now := time.Unix(100, 0)
	d := New(DriverConfig{APIPort: portOf(t, srv.URL), Now: func() time.Time { return now }})
	ctx := context.Background()
	if _, err := d.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(want int32) {
		t.Helper()
		info, err := d.StatusInfo(ctx)
		if err != nil || info.TunStack != "system" || calls.Load() != want {
			t.Fatalf("info=%v error=%v calls=%d want=%d", info, err, calls.Load(), want)
		}
	}
	check(1)
	now = now.Add(5 * time.Second)
	check(2)
	d.SetReadiness(Readiness{Mode: "explicit"})
	check(3)
	fail.Store(true)
	if _, err := d.Probe(ctx); err == nil {
		t.Fatal("watchdog used a cached result")
	}
	fail.Store(false)
	check(5)
}

func portOf(t *testing.T, rawURL string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(rawURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	return n
}

type fakeDecompressor struct {
	payload []byte
	calls   int
	err     error
}

func (f *fakeDecompressor) Decompress(_ context.Context, _, dst string) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	return os.WriteFile(dst, f.payload, 0o600)
}

type fakeRunner struct {
	args     []string
	lastFile string
	fail     bool
	warn     string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.args = args
	for i, a := range args {
		if a == "-f" && i+1 < len(args) {
			f.lastFile = args[i+1]
		}
	}
	if f.fail {
		return []byte("bad config"), []byte("line 1: invalid"), fmt.Errorf("exit status 1")
	}
	if f.warn != "" {
		return []byte(f.warn), nil, nil
	}
	return []byte("Configuration test passed"), nil, nil
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestReloadConfigRequestAndError(t *testing.T) {
	var gotMethod, gotURI, gotAuth, gotPath string
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotURI = r.URL.RequestURI()
		gotAuth = r.Header.Get("Authorization")
		var payload map[string]string
		_ = json.NewDecoder(r.Body).Decode(&payload)
		gotPath = payload["path"]
		w.WriteHeader(status)
		if status >= 400 {
			_, _ = w.Write([]byte(`{"message":"bad yaml"}`))
		}
	}))
	defer srv.Close()

	d := New(DriverConfig{Name: "meow-rs", APIPort: portOf(t, srv.URL), APISecret: "sekret"})
	if err := d.ReloadConfig(t.Context(), "/var/run/zteplus/core/core.yaml"); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	if gotMethod != http.MethodPut || gotURI != "/configs?force=true" || gotAuth != "Bearer sekret" || gotPath != "/var/run/zteplus/core/core.yaml" {
		t.Fatalf("method=%s uri=%s auth=%q path=%q", gotMethod, gotURI, gotAuth, gotPath)
	}

	status = http.StatusBadRequest
	err := d.ReloadConfig(t.Context(), "/tmp/bad.yaml")
	if err == nil || !strings.Contains(err.Error(), "bad yaml") {
		t.Fatalf("expected error detail from controller, got %v", err)
	}
}

func TestCanHotReloadConfig(t *testing.T) {
	baseSpec := Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true,
		MixedPort: 7890, RedirPort: 7892, APIPort: 9090, FakeDNSPort: 1053,
		DNSUpstream: "127.0.0.1:53", BindAddress: "192.168.5.1", AllowLAN: true,
		APISecret: "s3cret", Subscription: "/run/sub.yaml", SubscriptionReady: true,
		MultiSource: true, IPv6: true,
	}
	prev, err := BuildConfig(baseSpec)
	if err != nil {
		t.Fatal(err)
	}

	// Changing DNS upstreams, anti-pollution, rules, chains, or china-ip rules
	// keeps all listeners/bindings identical -> hot-reload safe.
	dnsAndRules := baseSpec
	dnsAndRules.DNSUpstreams = []string{"https://223.5.5.5/dns-query", "tls://1.12.12.12:853"}
	dnsAndRules.DNSFallback = []string{"https://1.1.1.1/dns-query"}
	dnsAndRules.DNSAntiPollution = true
	dnsAndRules.DNSProxyDomains = []string{"google.com"}
	dnsAndRules.ExtraRules = []string{"DOMAIN-SUFFIX,example.org,PROXY"}
	dnsAndRules.Chains = [4]bool{true, false, false, false}
	dnsAndRules.ChinaIPRules = "/run/china-ip.mrs"
	dnsAndRules.ChinaIPRulesReady = true
	nextHot, err := BuildConfig(dnsAndRules)
	if err != nil {
		t.Fatal(err)
	}
	if !CanHotReloadConfig(prev, nextHot) {
		t.Fatal("DNS/rules/chain change should be hot-reloadable")
	}

	// Adding listeners (subscription transitions false -> true) must require restart.
	noSub := baseSpec
	noSub.SubscriptionReady = false
	prevNoSub, err := BuildConfig(noSub)
	if err != nil {
		t.Fatal(err)
	}
	if CanHotReloadConfig(prevNoSub, prev) {
		t.Fatal("adding listeners block must not hot-reload")
	}

	// Changing redir-port, mixed-port, dns.listen, secret, or tun must require restart.
	for name, mutate := range map[string]func(*Spec){
		"redir-port": func(s *Spec) { s.RedirPort = 7893 },
		"mixed-port": func(s *Spec) { s.MixedPort = 7891 },
		"dns.listen": func(s *Spec) { s.FakeDNSPort = 1054 },
		"secret":     func(s *Spec) { s.APISecret = "other" },
		"tun-mode":   func(s *Spec) { s.Mode = "tun_only" },
		"bind-addr":  func(s *Spec) { s.BindAddress = "127.0.0.1" },
	} {
		changed := baseSpec
		mutate(&changed)
		cand, err := BuildConfig(changed)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if CanHotReloadConfig(prev, cand) {
			t.Fatalf("%s change must require full restart", name)
		}
	}

	if CanHotReloadConfig(nil, prev) || CanHotReloadConfig(prev, nil) {
		t.Fatal("empty config must not hot-reload")
	}
}

func TestBuildConfigGFWAndCustomRuleSetsWaterfall(t *testing.T) {
	base := Spec{
		Core: "meow-rs", Mode: "hybrid", Daily: true, Routing: model.RoutingSmart,
		MixedPort: 7890, RedirPort: 7892, APIPort: 9090, FakeDNSPort: 1053,
		DNSUpstream: "127.0.0.1:53", APISecret: "s3cret",
		Subscription: "/run/sub.yaml", SubscriptionReady: true, MultiSource: true,
		Chains:                [4]bool{true, false, false, false},
		ChinaIPRules:          "/run/china-ip.mrs",
		ChinaIPRulesReady:     true,
		ChinaDomainRulesPath:  "/run/china-domain.mrs",
		ChinaDomainRulesReady: true,
		GFWRulesPath:          "/run/gfw.mrs",
		GFWRulesReady:         true,
		ExtraRules:            []string{"DOMAIN-SUFFIX,override.example.com,DIRECT"},
		CustomRuleSets: []CustomRuleSetSpec{
			{ID: "ai", Behavior: "domain", Path: "/run/custom-ai.mrs", Ready: true, Target: CustomRuleGroup("ai"), Group: CustomRuleGroup("ai")},
			{ID: "tiktok", Behavior: "domain", Path: "/run/custom-tiktok.mrs", Ready: true, Target: RouteName(0)},
			{ID: "corp-ip", Behavior: "ipcidr", Path: "/run/custom-corp-ip.mrs", Ready: true, Target: "DIRECT"},
			{ID: "missing", Behavior: "domain", Path: "/does/not/exist/missing.mrs", Target: "PROXY"},
		},
	}
	raw, err := BuildConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		"  - name: ZTEPLUS-RS-ai\n    type: select\n",
		"  gfw:\n    type: file\n    behavior: domain\n    format: mrs\n    path: \"/run/gfw.mrs\"\n",
		"  custom-ai:\n    type: file\n    behavior: domain\n    format: mrs\n    path: \"/run/custom-ai.mrs\"\n",
		"  custom-tiktok:\n    type: file\n    behavior: domain\n    format: mrs\n    path: \"/run/custom-tiktok.mrs\"\n",
		"  custom-corp-ip:\n    type: file\n    behavior: ipcidr\n    format: mrs\n    path: \"/run/custom-corp-ip.mrs\"\n",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing expected block %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "custom-missing") {
		t.Fatalf("missing custom ruleset must not be emitted:\n%s", s)
	}
	// Verify exact rule waterfall order:
	// ExtraRules < SceneRules < custom domain < DailyDomains < gfw < china-domain < resolving privateCIDRs < custom ipcidr < china-ip < MATCH
	order := []string{
		`  - "DOMAIN-SUFFIX,override.example.com,DIRECT"`,
		"  - RULE-SET,custom-ai,ZTEPLUS-RS-ai",
		"  - RULE-SET,custom-tiktok,ZTEPLUS-R1",
		"  - DOMAIN-SUFFIX,google.com,PROXY",
		"  - RULE-SET,gfw,PROXY",
		"  - RULE-SET,china-domain,DIRECT",
		"  - IP-CIDR,192.168.0.0/16,DIRECT\n",
		"  - RULE-SET,custom-corp-ip,DIRECT",
		"  - RULE-SET,china-ip,DIRECT",
		"  - MATCH,PROXY",
	}
	prev := -1
	for _, marker := range order {
		idx := strings.Index(s, marker)
		if idx < 0 {
			t.Fatalf("missing rule %q:\n%s", marker, s)
		}
		if idx <= prev {
			t.Fatalf("rule %q out of order (idx=%d <= prev=%d):\n%s", marker, idx, prev, s)
		}
		prev = idx
	}

	// Selective routing must keep gfw + custom rulesets + MATCH,DIRECT, and omit china-domain/china-ip.
	sel := base
	sel.Routing = model.RoutingSelective
	rawSel, err := BuildConfig(sel)
	if err != nil {
		t.Fatal(err)
	}
	ss := string(rawSel)
	for _, want := range []string{"RULE-SET,custom-ai,ZTEPLUS-RS-ai", "RULE-SET,gfw,PROXY", "RULE-SET,custom-corp-ip,DIRECT", "MATCH,DIRECT\n"} {
		if !strings.Contains(ss, want) {
			t.Fatalf("selective mode missing %q:\n%s", want, ss)
		}
	}
	for _, banned := range []string{"china-domain", "china-ip"} {
		if strings.Contains(ss, banned) {
			t.Fatalf("selective mode must not emit %q:\n%s", banned, ss)
		}
	}

	// Global routing must omit gfw/china-domain/china-ip, keep custom rulesets, and end with MATCH,PROXY.
	glob := base
	glob.Routing = model.RoutingGlobal
	rawGlob, err := BuildConfig(glob)
	if err != nil {
		t.Fatal(err)
	}
	sg := string(rawGlob)
	if !strings.Contains(sg, "RULE-SET,custom-ai,ZTEPLUS-RS-ai") || !strings.HasSuffix(sg, "  - MATCH,PROXY\n") {
		t.Fatalf("global mode wrong:\n%s", sg)
	}
	if strings.Contains(sg, "RULE-SET,gfw") {
		t.Fatalf("global mode must not emit gfw:\n%s", sg)
	}
}

func TestConnectionsSnapshotAndCloseConnection(t *testing.T) {
	var deletedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			fmt.Fprint(w, `{
				"uploadTotal": 12345,
				"downloadTotal": 67890,
				"memory": 13365248,
				"connections": [
					{
						"id": "c1",
						"upload": 100,
						"download": 200,
						"start": "2026-12-17T01:00:00Z",
						"chains": ["HK-01", "PROXY"],
						"rule": "RuleSet",
						"rulePayload": "gfw",
						"metadata": {
							"network": "tcp",
							"type": "Redir",
							"inboundName": "redir",
							"sourceIP": "192.168.5.10",
							"sourcePort": "51001",
							"destinationIP": "142.250.1.1",
							"destinationPort": "443",
							"host": "www.google.com",
							"sniffHost": "www.google.com",
							"dnsMode": "fake-ip"
						}
					},
					{
						"id": "c2",
						"upload": 50,
						"download": 80,
						"start": "2026-12-17T01:00:05Z",
						"chains": ["DIRECT"],
						"rule": "RuleSet",
						"rulePayload": "china-domain",
						"metadata": {
							"network": "tcp",
							"type": "Redir",
							"inbound": "redir",
							"sourceIP": "192.168.5.20",
							"sourcePort": 51002,
							"destinationIP": "223.5.5.5",
							"destinationPort": 443,
							"host": "www.baidu.com",
							"dnsMode": "normal"
						}
					},
					{
						"id": "c3",
						"upload": 10,
						"download": 20,
						"start": "2026-12-17T01:00:06Z",
						"chains": ["HK-01", "PROXY"],
						"rule": "Match",
						"rulePayload": "",
						"metadata": {
							"network": "udp",
							"sourceIP": "192.168.5.10",
							"sourcePort": "52000",
							"destinationIP": "1.1.1.1",
							"destinationPort": "443",
							"host": "",
							"sniffHost": "api.openai.com"
						}
					}
				]
			}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections"):
			deletedPaths = append(deletedPaths, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	d := New(DriverConfig{Name: "meow-rs", APIPort: portOf(t, srv.URL), APISecret: "tok"})
	ctx := context.Background()

	// Unfiltered snapshot with limit=2 verifies totals, counts, truncation, and numeric ports.
	snap, err := d.ConnectionsSnapshot(ctx, ConnectionFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if snap.UploadTotal != 12345 || snap.DownloadTotal != 67890 || snap.MemoryBytes != 13365248 {
		t.Fatalf("totals mismatch: %+v", snap)
	}
	if snap.TotalCount != 3 || snap.MatchedCount != 3 || !snap.Truncated || len(snap.Connections) != 2 {
		t.Fatalf("counts mismatch: %+v", snap)
	}
	if snap.Connections[0].Inbound != "redir" || snap.Connections[1].SourcePort != "51002" || snap.Connections[1].DestPort != "443" {
		t.Fatalf("parsed fields mismatch: %+v", snap.Connections)
	}

	// Filtered by client + chain + sniffHost.
	snap2, err := d.ConnectionsSnapshot(ctx, ConnectionFilter{
		ClientIP:      "192.168.5.10",
		HostContains:  "OPENAI",
		ChainContains: "hk-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap2.TotalCount != 3 || snap2.MatchedCount != 1 || snap2.Truncated || len(snap2.Connections) != 1 || snap2.Connections[0].ID != "c3" {
		t.Fatalf("filtered snapshot mismatch: %+v", snap2)
	}

	// Filtered by rule.
	snap3, err := d.ConnectionsSnapshot(ctx, ConnectionFilter{RuleContains: "china-domain"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap3.Connections) != 1 || snap3.Connections[0].ID != "c2" {
		t.Fatalf("rule filter mismatch: %+v", snap3)
	}

	// Existing Connections(ctx, query) remains intact.
	rawConns, err := d.Connections(ctx, "192.168.5.10")
	if err != nil || len(rawConns) != 2 {
		t.Fatalf("legacy Connections broken: len=%d err=%v", len(rawConns), err)
	}

	// CloseConnection single and all.
	if err := d.CloseConnection(ctx, "c1"); err != nil {
		t.Fatal(err)
	}
	if err := d.CloseConnection(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Join(deletedPaths, ",") != "/connections/c1,/connections" {
		t.Fatalf("deleted paths=%v", deletedPaths)
	}
}

func TestCoreObservabilityMethods(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			fmt.Fprint(w, `{"rules":[
				{"index":0,"type":"RuleSet","payload":"ads-mrs","proxy":"REJECT","size":1673,"extra":{"disabled":false,"hitCount":12,"hitAt":"2026-12-17T01:02:03Z","missCount":5}},
				{"index":1,"type":"Match","payload":"","proxy":"PROXY","size":-1,"extra":{"disabled":false,"hitCount":0,"hitAt":"1970-01-01T00:00:00Z","missCount":0}}
			]}`)
		case "/providers/rules":
			fmt.Fprint(w, `{"providers":{
				"ads-mrs":{"name":"ads-mrs","type":"Rule","behavior":"Domain","format":"MrsRule","ruleCount":1673,"updatedAt":"2026-12-12T23:04:37Z"},
				"china-ip":{"behavior":"IPCIDR","format":"MrsRule","ruleCount":5431}
			}}`)
		case "/statistics":
			fmt.Fprint(w, `{"proxies":{"DIRECT":{"upload":100,"download":200},"HK-01":{"upload":300,"download":400}}}`)
		case "/dns/query":
			qtype := r.URL.Query().Get("type")
			name := r.URL.Query().Get("name")
			if name == "nx.example" {
				fmt.Fprint(w, `{"Status":3}`)
				return
			}
			if qtype == "AAAA" {
				fmt.Fprint(w, `{"Status":0,"Answer":[{"type":28,"data":"2001:db8::1"},{"type":28,"data":"2001:db8::1"}]}`)
				return
			}
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":5,"data":"alias.example"},{"type":1,"data":"198.18.0.5"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	d := New(DriverConfig{Name: "meow-rs", APIPort: portOf(t, srv.URL)})
	ctx := context.Background()

	rules, err := d.Rules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || rules[0].HitCount != 12 || rules[0].MissCount != 5 || rules[0].HitAt != "2026-12-17T01:02:03Z" || rules[0].Size != 1673 {
		t.Fatalf("rules[0] unexpected: %+v", rules)
	}
	if rules[1].Index != 1 || rules[1].Size != 0 || rules[1].HitAt != "" {
		t.Fatalf("rules[1] unexpected: %+v", rules[1])
	}

	provs, err := d.RuleProviders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(provs) != 2 || provs["ads-mrs"].RuleCount != 1673 || provs["ads-mrs"].Format != "MrsRule" || provs["china-ip"].Name != "china-ip" {
		t.Fatalf("providers unexpected: %+v", provs)
	}

	traffic, err := d.ProxyTraffic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if traffic["HK-01"].Upload != 300 || traffic["HK-01"].Download != 400 || traffic["DIRECT"].Download != 200 {
		t.Fatalf("traffic unexpected: %+v", traffic)
	}

	dnsA, err := d.DNSQuery(ctx, "app.example", "")
	if err != nil || dnsA.Status != 0 || strings.Join(dnsA.Answers, ",") != "alias.example,198.18.0.5" {
		t.Fatalf("DNSQuery A unexpected: %+v err=%v", dnsA, err)
	}
	dnsAAAA, err := d.DNSQuery(ctx, "app.example", "aaaa")
	if err != nil || dnsAAAA.Status != 0 || strings.Join(dnsAAAA.Answers, ",") != "2001:db8::1" {
		t.Fatalf("DNSQuery AAAA unexpected: %+v err=%v", dnsAAAA, err)
	}
	dnsNX, err := d.DNSQuery(ctx, "nx.example", "A")
	if err != nil || dnsNX.Status != 3 || len(dnsNX.Answers) != 0 {
		t.Fatalf("DNSQuery NXDOMAIN unexpected: %+v err=%v", dnsNX, err)
	}
}
