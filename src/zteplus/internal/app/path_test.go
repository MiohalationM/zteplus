package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/server"
)

func connectHop(t *testing.T, target string, hits *atomic.Int32) int {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != target {
			http.Error(w, "wrong path", 400)
			return
		}
		remote, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			return
		}
		defer remote.Close()
		local, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer local.Close()
		hits.Add(1)
		io.WriteString(local, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { io.Copy(remote, buf); remote.Close() }()
		io.Copy(local, remote)
	}))
	t.Cleanup(proxy.Close)
	return proxy.Listener.Addr().(*net.TCPAddr).Port
}

func TestFieldChain(t *testing.T) {
	bin := os.Getenv("ZTEPLUS_TEST_MEOW")
	if bin == "" {
		t.Skip("requires pinned core")
	}
	var first, last, received atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	exit := connectHop(t, origin.Listener.Addr().String(), &last)
	front := connectHop(t, fmt.Sprintf("127.0.0.1:%d", exit), &first)
	a := newTestApp(t)
	cfg := a.store.Get()
	a.restoreFeeds(cfg)
	dir := cfg.RuntimeDir
	path := filepath.Join(dir, "rules", "sub.yaml")
	text := fmt.Sprintf("proxies:\n  - {name: front, type: http, server: 127.0.0.1, port: %d}\n  - {name: exit, type: http, server: 127.0.0.1, port: %d}\n", front, exit)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{Name: "meow-rs", RuntimeDir: dir, ConfigDir: filepath.Join(dir, "core"), LogDir: filepath.Join(dir, "logs"), BinDir: filepath.Dir(bin), PinCPU: -1, APIPort: 19094, APISecret: cfg.Core.APISecret})
	raw, err := core.BuildConfig(core.Spec{MultiSource: true, Daily: true, Chains: [4]bool{true}, Core: "meow-rs", Mode: "hybrid", RedirPort: 17895, APIPort: 19094, APISecret: cfg.Core.APISecret, DNSUpstream: "127.0.0.1:53", Subscription: path, BindAddress: "127.0.0.1", MixedPort: 17894, FakeDNSPort: 11059, ExtraRules: []string{"IP-CIDR,127.0.0.1/32,PROXY,no-resolve"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.drv.Start(ctx, raw); err != nil {
		t.Fatal(err)
	}
	defer a.drv.Stop(ctx)
	if _, err := a.drv.WaitReady(ctx, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	ports, err := a.drv.DevicePorts(ctx)
	if err != nil || ports[1] == 0 || ports[4] == 0 || ports[1] == ports[4] {
		t.Fatal(ports, err)
	}
	cfg.Devices = map[string]config.DeviceOverride{"02:00:00:00:00:01": {Route: "[S1] exit", RouteSlot: 1}, "02:00:00:00:00:02": {Route: "ZTEPLUS-R1", RouteSlot: 2}, "02:00:00:00:00:03": {Route: "[S1] removed", RouteSlot: 3}}
	if _, err := a.syncDeviceRoutes(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	for slot, want := range map[int]string{1: "[S1] exit", 2: "ZTEPLUS-R1", 3: "REJECT"} {
		g, e := a.drv.Group(ctx, core.DeviceGroup(slot))
		if e != nil || g.Now != want {
			t.Fatal(slot, g.Now, e)
		}
	}
	if err := a.drv.Select(ctx, "ZTEPLUS-R1"); err != nil {
		t.Fatal(err)
	}
	request := func(port int, f, l, n int32) {
		t.Helper()
		u, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
		c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}
		r, e := c.Get(origin.URL)
		if e == nil {
			r.Body.Close()
		}
		if first.Load() != f || last.Load() != l || received.Load() != n {
			t.Fatalf("hops %d %d origin %d err=%v", first.Load(), last.Load(), received.Load(), e)
		}
	}
	request(17894, 0, 0, 0)
	if err := a.applyRoute(ctx, 0, server.RouteState{Front: "[S1] front", Exit: "[S1] exit"}); err != nil {
		t.Fatal(err)
	}
	request(17894, 1, 1, 1)
	port, err := a.drv.SpeedPort(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.drv.SelectGroup(ctx, "ZTEPLUS-SPEED", "[S1] exit"); err != nil {
		t.Fatal(err)
	}
	request(port, 1, 2, 2)
	request(17894, 2, 3, 3)
	if err := a.applyRoute(ctx, 0, server.RouteState{Exit: "[S1] exit"}); err != nil {
		t.Fatal(err)
	}
	request(17894, 2, 4, 4)
}

func TestAdSources(t *testing.T) {
	a := newTestApp(t)
	change := func(kind, action, text string) server.FeedStatus {
		t.Helper()
		req := server.FeedRequest{Action: action, Text: text, Domain: "ads.example.org"}
		st, err := a.Feed(t.Context(), kind, req)
		if err != nil {
			t.Fatal(err)
		}
		if action == "preview" {
			if _, err = a.Feed(t.Context(), kind, server.FeedRequest{Action: "apply", Preview: st.Preview}); err != nil {
				t.Fatal(err)
			}
		}
		return st
	}
	change("adblock", "preview", "ads.example.org")
	if got := change("adblock2", "preview", "ads.example.org\nfoo.example.org"); got.Added != 1 || got.Merged != 2 {
		t.Fatal(got)
	}
	if got := change("adblock", "lookup", ""); len(got.Matches) != 2 {
		t.Fatal(got)
	}
	change("adblock3", "preview", "@@||ads.example.org^\nbar.example.org")
	a.restoreFeeds(a.store.Get())
	if got := change("adblock", "lookup", ""); got.Decision != "whitelisted" {
		t.Fatal(got)
	}
	change("adblock3", "disable", "")
	if got := change("adblock", "lookup", ""); got.Decision != "blocked" {
		t.Fatal(got)
	}
	change("adblock", "undo", "")
	if got := change("adblock", "lookup", ""); got.Decision != "whitelisted" {
		t.Fatal(got)
	}
}

func TestRouteRecoveryRequiresSamePath(t *testing.T) {
	var m chainMonitor
	route := config.Chain{Exit: "primary", Backup: "secondary"}
	live := server.RouteState{Exit: "secondary"}
	target := server.RouteState{Exit: "primary", Front: "A"}
	if m.ready(0, route, live, target, true) {
		t.Fatal("early return")
	}
	target.Front = "B"
	for i := 1; i <= 3; i++ {
		if m.ready(0, route, live, target, true) != (i == 3) {
			t.Fatal("recovery", i)
		}
	}
	if !m.ready(0, route, target, live, true) {
		t.Fatal("failover delayed")
	}
}

func TestRuleCacheExactAndSuffix(t *testing.T) {
	a := newTestApp(t)
	s := snapshot{Text: "0.0.0.0 ad.example.org\n||block.example.org^\n@@||ok.block.example.org^\n! ignored"}
	if err := a.commitAd(3, &s, true, false); err != nil {
		t.Fatal(err)
	}
	a.restoreFeeds(a.store.Get())
	for name, want := range map[string]string{"ad.example.org": "blocked", "x.ad.example.org": "allowed", "x.block.example.org": "blocked", "ok.block.example.org": "whitelisted"} {
		st, err := a.lookupAd(name)
		if err != nil || st.Decision != want {
			t.Fatal(name, st, err)
		}
	}
}
