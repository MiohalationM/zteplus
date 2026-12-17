package app

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/core"
	"zteplus/internal/dataplane"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// Run only on an idle field unit with no existing access chain.
func TestFieldAccess(t *testing.T) {
	if os.Getenv("ZTEPLUS_TEST_ACCESS") != "1" {
		t.Skip("requires SR7100 dual-stack filter")
	}
	ctx := context.Background()
	p := dataplane.New(dataplane.ExecRunner{}, nil, dataplane.DefaultOptions())
	const mac = "02:ee:14:de:ad:01"
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, _, err := (commandRunner{}).Run(ctx, tool, "-S", "ZTEPLUS_PAUSED"); err == nil {
			t.Fatal("existing access policy")
		}
	}
	defer p.SyncAccess(ctx, nil)
	for i := 0; i < 2; i++ {
		if err := p.SyncAccess(ctx, []string{mac}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, _, err := (commandRunner{}).Run(ctx, tool, "-C", "ZTEPLUS_PAUSED", "-m", "mac", "--mac-source", mac, "-j", "DROP"); err != nil {
			t.Fatal(tool, err)
		}
	}
	if err := p.SyncAccess(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFieldCoverage(t *testing.T) {
	if os.Getenv("ZTEPLUS_TEST_LINKS") != "1" {
		t.Skip("requires SR7100 live counters")
	}
	registry := stewards.NewDeviceRegistry("/proc/net/arp", "/tmp/dhcp.leases", nil, time.Now)
	registry.SetCommandRunner(commandRunner{})
	var links stewards.LinkMeter
	links.Sample(registry.Refresh(), commandRunner{})
	time.Sleep(6 * time.Second)
	devices := registry.Refresh()
	links.Sample(devices, commandRunner{})
	sources := make(map[string]int)
	online := 0
	for _, d := range devices {
		if d.Internal || !d.Online {
			continue
		}
		online++
		sources[d.RateSource]++
	}
	t.Logf("online=%d wifi=%d port=%d fallback=%d", online, sources["wifi"], sources["port"], sources[""])
	if registry.Summary().Online != online {
		t.Fatal("summary includes internal devices")
	}
}

// Opt-in integration with the pinned binary. All files are private to TempDir.
// Run the generated configuration through meow's provider directory checks
// with a read-only source outside the disposable runtime tree.
func TestFieldChinaIPProvider(t *testing.T) {
	bin, source := os.Getenv("ZTEPLUS_TEST_MEOW"), os.Getenv("ZTEPLUS_TEST_CHINA_IP")
	if bin == "" || source == "" {
		t.Skip("set ZTEPLUS_TEST_MEOW and ZTEPLUS_TEST_CHINA_IP to absolute paths")
	}
	a := newTestApp(t)
	cfg := a.store.Get()
	cfg.Core.ChinaIPRulesPath = source
	cfg.Proxy.Mode = "explicit"
	cfg.Proxy.BindAddress, cfg.Proxy.AllowLAN = "127.0.0.1", false
	cfg.Proxy.APIPort, cfg.Proxy.MixedPort, cfg.Proxy.FakeDNSPort = 19091, 17891, 11054
	a.restoreFeeds(cfg)
	if err := a.stageChinaIPRules(cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("0.0.0.0:11054"), []byte("127.0.0.1:11054"))
	d := core.New(core.DriverConfig{
		Name: cfg.Core.Driver, BinDir: filepath.Dir(bin), RuntimeDir: cfg.RuntimeDir,
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		PinCPU: -1, APIPort: cfg.Proxy.APIPort, APISecret: cfg.Core.APISecret,
	})
	ctx := t.Context()
	if err := d.Validate(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(ctx, raw); err != nil {
		t.Fatal(err)
	}
	defer d.Stop(ctx)
	if _, err := d.WaitReady(ctx, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	n, err := d.ChinaIPRuleCount(ctx)
	if err != nil || n <= 0 {
		t.Fatalf("china-ip provider: count=%d err=%v", n, err)
	}
	t.Logf("china-ip rules loaded: %d", n)
}

func TestFieldProvider(t *testing.T) {
	bin := os.Getenv("ZTEPLUS_TEST_MEOW")
	if bin == "" {
		t.Skip("set ZTEPLUS_TEST_MEOW to the absolute path of meow-rs")
	}
	a := newTestApp(t)
	cfg := a.Store().Get()
	a.restoreFeeds(cfg)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	dir := cfg.RuntimeDir
	a.drv = core.New(core.DriverConfig{Name: "meow-rs", RuntimeDir: dir, ConfigDir: filepath.Join(dir, "core"), LogDir: filepath.Join(dir, "logs"), BinDir: filepath.Dir(bin), PinCPU: -1, APIPort: port, APISecret: cfg.Core.APISecret})
	raw, err := core.BuildConfig(core.Spec{
		MultiSource: true, Daily: true, Core: "meow-rs", Mode: "explicit",
		APIPort: port, APISecret: cfg.Core.APISecret, DNSUpstream: "127.0.0.1:53",
		Subscription: filepath.Join(dir, "rules", "sub.yaml"), BindAddress: "127.0.0.1",
		MixedPort: 17890, FakeDNSPort: 11053,
		// Route the loopback test origin through the selector before MATCH,DIRECT.
		ExtraRules: []string{"IP-CIDR,127.0.0.1/32,PROXY,no-resolve"},
	})
	raw = bytes.ReplaceAll(raw, []byte("0.0.0.0:11053"), []byte("127.0.0.1:11053"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	start := func() {
		if err := a.drv.Validate(ctx, raw); err != nil {
			t.Fatal(err)
		}
		if err := a.drv.Start(ctx, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := a.drv.WaitReady(ctx, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	defer a.drv.Stop(ctx)
	start()
	a.restoreOutlet(ctx)
	call := func(r server.FeedRequest) (server.FeedStatus, error) { return a.Feed(ctx, "proxy", r) }
	p, err := call(server.FeedRequest{Action: "preview", Text: "proxies: [{name: sample, type: socks5, server: 127.0.0.1, port: 55555}]\n"})
	if err != nil || p.Count != 1 {
		t.Fatal(p, err)
	}
	if _, err = call(server.FeedRequest{Action: "apply", Preview: p.Preview}); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{emptyProvider, "proxies: [{name: bad, type: garbage}]"} {
		if _, err := call(server.FeedRequest{Action: "preview", Text: text}); err == nil {
			t.Fatal("invalid feed accepted")
		}
	}
	check := func(n int, now string) {
		t.Helper()
		s, err := a.drv.Selector(ctx)
		if err != nil || len(s.All) != n || s.Now != now {
			t.Fatal(s, err)
		}
	}
	check(3, "DIRECT")
	if _, err := a.Outlet(ctx, server.OutletRequest{Action: "select", Name: "[S1] sample"}); err != nil {
		t.Fatal(err)
	}
	second, err := a.Feed(ctx, "proxy2", server.FeedRequest{Action: "preview", Text: "proxies: [{name: sample, type: socks5, server: 127.0.0.1, port: 55556}]\n"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Feed(ctx, "proxy2", server.FeedRequest{Action: "apply", Preview: second.Preview}); err != nil {
		t.Fatal(err)
	}
	check(4, "[S1] sample")
	if st, err := call(server.FeedRequest{Action: "disable"}); err != nil || !st.Disabled {
		t.Fatal("disable", err)
	}
	check(3, "REJECT")
	if err := a.drv.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "rules", "sub.yaml")); err != nil {
		t.Fatal(err)
	}
	a.restoreFeeds(cfg)
	start()
	check(3, "REJECT")
	a.restoreOutlet(ctx)
	check(3, "REJECT")
	if st, err := call(server.FeedRequest{Action: "enable"}); err != nil || st.Disabled {
		t.Fatal("enable", err)
	}
	check(4, "[S1] sample")
	if s, err := a.drv.Selector(ctx); err != nil || s.Now != "[S1] sample" {
		t.Fatal("selection not restored")
	}
	// Bypass Go's readback/repair step to inspect meow's own fallback.
	if err := os.WriteFile(filepath.Join(dir, "rules", "sub.yaml"), []byte(emptyProvider), 0600); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, a.drv.APIBaseURL()+"/providers/proxies/subscription", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Core.APISecret)
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatal(resp.StatusCode)
	}
	check(3, "REJECT")
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	proxyURL, _ := url.Parse("http://127.0.0.1:17890")
	client.Transport = &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	request := func() {
		r, err := client.Get(origin.URL)
		if err == nil {
			r.Body.Close()
		}
	}
	request()
	if hits.Load() != 0 {
		t.Fatal("proxy request reached origin after provider disappeared")
	}
	if err := a.drv.Select(ctx, "DIRECT"); err != nil {
		t.Fatal(err)
	}
	request()
	if hits.Load() != 1 {
		t.Fatal("DIRECT positive control failed")
	}
	if err := a.drv.Select(ctx, "REJECT"); err != nil {
		t.Fatal(err)
	}
	if _, err = call(server.FeedRequest{Action: "remove"}); err != nil {
		t.Fatal(err)
	}
	check(3, "REJECT")
	if a.store.Get().Proxy.Selected != "REJECT" {
		t.Fatal("removed provider still selected")
	}
}
