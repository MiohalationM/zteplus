package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/devmock"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/supervisor"
)

type testOutlet struct {
	current      string
	failSelect   string
	latency      map[string]int
	beforeResult func(string)
}

func (d *testOutlet) Alive() bool { return true }

type timedOutlet struct {
	*testOutlet
	probes []timedProbe
}

type timedProbe struct {
	at        time.Time
	alternate bool
}

func (d *timedOutlet) NodeDelay(ctx context.Context, name string, alternate bool) int {
	if name == "first" {
		d.probes = append(d.probes, timedProbe{time.Now(), alternate})
	}
	return d.testOutlet.NodeDelay(ctx, name, alternate)
}

func TestOutletTimerUnderPressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		if err := a.store.Update(func(c *config.Config) error { c.Proxy.Mode = model.ModeExplicit; c.Proxy.Automatic = true; return nil }); err != nil {
			t.Fatal(err)
		}
		a.condition("memory_low", "test", true)
		d := &timedOutlet{testOutlet: &testOutlet{current: "first", latency: map[string]int{"second": 73}}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.runOutletLoop(ctx, d)
		}()
		synctest.Wait()
		time.Sleep(31 * time.Second)
		cancel()
		<-done
		if len(d.probes) != 2 || d.probes[0].alternate || !d.probes[1].alternate || d.current != "second" {
			t.Fatal("missing alternate retry", d.probes, d.current)
		}
		if elapsed := d.probes[1].at.Sub(d.probes[0].at); elapsed != 15*time.Second {
			t.Fatalf("retry interval = %s", elapsed)
		}
	})
}

func TestOutletInconclusiveAndCancelled(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error { c.Proxy.Mode = model.ModeExplicit; c.Proxy.Automatic = true; return nil }); err != nil {
		t.Fatal(err)
	}
	d := &testOutlet{current: "first", latency: map[string]int{"first": -1, "second": 40}}
	req := server.OutletRequest{Action: "auto"}
	if err := a.selectOutlet(t.Context(), d, req, true); !errors.Is(err, errProbeUnavailable) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	d.beforeResult = func(string) { cancel() }
	d.latency["first"] = 0
	if err := a.selectOutlet(ctx, d, req, true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if d.current != "first" || len(a.outlet.history) != 0 || a.outletStatus().Failures != 0 {
		t.Fatal("inconclusive probe affected selection")
	}
}
func (d *testOutlet) Selector(context.Context) (core.Selector, error) {
	return core.Selector{Now: d.current, All: []string{"DIRECT", "first", "second"}}, nil
}
func (d *testOutlet) Select(_ context.Context, name string) error {
	d.current = name
	if name == d.failSelect {
		return errors.New("readback failed")
	}
	return nil
}
func (d *testOutlet) NodeDelay(_ context.Context, name string, _ bool) int {
	if d.beforeResult != nil {
		d.beforeResult(name)
	}
	return d.latency[name]
}

func TestOutletSkipsProviderNotices(t *testing.T) {
	var m outletMonitor
	d := &testOutlet{latency: map[string]int{
		"剩余流量：1 GB": 1, "下次重置": 2, "套餐到期": 3, "first": 50, "second": 70,
	}}
	all := []string{"DIRECT", "剩余流量：1 GB", "下次重置", "套餐到期", "first", "second"}
	name, delay := m.pick(t.Context(), d, 0, all, "first", false, config.OutletPolicy{})
	if name != "second" || delay != 70 {
		t.Fatal("selected a quota notice or the failed node", name, delay)
	}
	if name, _ := m.pick(t.Context(), d, 0, all[:4], "", false, config.OutletPolicy{}); name != "" {
		t.Fatal("no real nodes", name)
	}
}

func TestOutletFailoverAndLock(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error { c.Proxy.Mode = model.ModeExplicit; return nil }); err != nil {
		t.Fatal(err)
	}
	d := &testOutlet{current: "DIRECT", latency: map[string]int{"first": 30, "second": 70}}
	auto := func(background bool) error {
		return a.selectOutlet(t.Context(), d, server.OutletRequest{Action: "auto"}, background)
	}
	if err := auto(false); err != nil || d.current != "first" {
		t.Fatal("initial selection", err)
	}
	before, err := os.Stat(a.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	d.latency["first"] = 0
	if err := auto(true); err != nil || d.current != "first" || a.outletStatus().Failures != 1 {
		t.Fatal("premature switch", err)
	}
	if err := auto(true); err != nil || d.current != "second" || a.outletStatus().Switches != 1 {
		t.Fatal("failover", err)
	}
	after, err := os.Stat(a.store.Path())
	if err != nil || !os.SameFile(before, after) || a.store.Get().Proxy.Selected != "first" {
		t.Fatal("failover wrote config")
	}
	d.beforeResult = func(name string) {
		if name == "second" {
			a.outlet.reset()
		}
	}
	d.latency["second"] = 0
	if err := auto(true); err != nil || a.outletStatus().Checked != 0 {
		t.Fatal("old probe survived provider reset", err)
	}
	d.beforeResult = nil
	d.failSelect = "first"
	req := server.OutletRequest{Action: "select", Name: "first"}
	if err := a.selectOutlet(t.Context(), d, req, false); err == nil || d.current != "second" || !a.store.Get().Proxy.Automatic {
		t.Fatal("failed to roll back selection")
	}
	d.failSelect = ""
	if err := a.selectOutlet(t.Context(), d, req, false); err != nil {
		t.Fatal(err)
	}
	if err := auto(true); err != nil || a.outletStatus().Automatic || a.outletStatus().Checked != 0 {
		t.Fatal("manual lock ignored", err)
	}
}

func TestDailyAndHealthControl(t *testing.T) {
	a := newTestApp(t)
	c := a.store.Get()
	raw, err := a.buildCoreConfig(c)
	if err != nil || !strings.Contains(string(raw), "DOMAIN-SUFFIX,github.com,PROXY\n") || !strings.HasSuffix(string(raw), "MATCH,DIRECT\n") {
		t.Fatal("daily rules", err)
	}
	if strings.Contains(string(raw), "china-ip:") || a.outletStatus().ChinaIPRulesReady {
		t.Fatal("missing China IP rules changed the legacy-compatible fallback")
	}
	c.Proxy.Daily = false
	raw, err = a.buildCoreConfig(c)
	if err != nil || !strings.HasSuffix(string(raw), "MATCH,PROXY\n") {
		t.Fatal("legacy rules", err)
	}
	for _, bad := range []bool{true, true, false, false} {
		a.condition("memory_low", "sensitive example", bad)
	}
	if events := a.alerts.Snapshot(); len(events) != 2 || events[1].Code != "memory_low_recovered" {
		t.Fatal("health transitions")
	}
	for _, path := range []string{"status", "doctor", "metrics", "adblock", "plugins", "devices"} {
		w := httptest.NewRecorder()
		a.control(w, httptest.NewRequest("GET", "/"+path, nil))
		if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
			t.Fatal(path, w.Code)
		}
		for _, secret := range []string{"sensitive example", c.Core.APISecret, c.Auth.HAToken, "selected", "mac_address"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal(path, "private data exposed")
			}
		}
	}
}

func TestScenePolicyChangesConfig(t *testing.T) {
	a := newTestApp(t)
	a.chinaIPRules = filepath.Join(t.TempDir(), "china-ip.mrs")
	if err := os.WriteFile(a.chinaIPRules, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := a.store.Get()
	c.Proxy.Sites.Routing = model.RoutingSmart
	before, err := a.buildCoreConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(before), "DOMAIN-SUFFIX,apple.com.cn,DIRECT") {
		t.Fatalf("default Apple scene missing:\n%s", before)
	}
	// Flipping a scene must produce a different document so updateDaily sees it.
	next := c
	next.Proxy.Sites.Scenes = config.SiteScenes{Apple: "proxy"}
	after, err := a.buildCoreConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) || !strings.Contains(string(after), "DOMAIN-SUFFIX,apple.com,PROXY") {
		t.Fatalf("Apple proxy scene did not change the document:\n%s", after)
	}
	// The DNS anti-pollution filter must follow the scene choice.
	domains := a.dnsProxyDomains(next)
	found := false
	for _, d := range domains {
		if d == "apple.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("scene proxy domain missing from anti-pollution list: %v", domains)
	}
}

func TestPresetControlPreservesWebFeed(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	preview, err := a.Feed(ctx, "adblock", server.FeedRequest{Action: "preview", Text: "||ads.example^"})
	if err != nil {
		t.Fatal(err)
	}
	install := func(id string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		a.control(w, httptest.NewRequest("POST", "/adblock/"+id, nil))
		if w.Code != want || strings.Contains(w.Body.String(), "https://") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	install("easylistchina", 400)
	if _, err := a.Feed(ctx, "adblock", server.FeedRequest{Action: "apply", Preview: preview.Preview}); err != nil {
		t.Fatal(err)
	}
	install("easyprivacy", 400)
	// Model a saved preset and check that rerunning the shortcut is read-only.
	preset, ok := server.AdPresetRequest("easylistchina")
	if !ok || preset.Hours != 24 || server.AdPresetID(preset.URL) != "easylistchina" {
		t.Fatal("missing preset")
	}
	a.feeds[1].url = preset.URL
	before, err := os.Stat(a.feedPath("adblock"))
	if err != nil {
		t.Fatal(err)
	}
	install("easylistchina", 200)
	install("easyprivacy", 400)
	after, err := os.Stat(a.feedPath("adblock"))
	if err != nil || !os.SameFile(before, after) || a.Adblock().BlocklistDomains != 1 {
		t.Fatal("saved list changed", err)
	}
}

func TestOutletReportsChinaIPRulesReady(t *testing.T) {
	a := newTestApp(t)
	path := filepath.Join(t.TempDir(), "china-ip.mrs")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Core.ChinaIPRulesPath = path
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.store.Get()
	if err := a.stageChinaIPRules(cfg); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(cfg.RuntimeDir, "rules", "china-ip.mrs")
	if data, err := os.ReadFile(staged); err != nil || string(data) != "fixture" {
		t.Fatal("runtime provider copy", err)
	}
	status := a.outletStatus()
	if !status.ChinaIPRulesReady {
		t.Fatal("installed rule file is not reported ready")
	}
	raw, err := a.buildCoreConfig(a.store.Get())
	if err != nil || !strings.Contains(string(raw), "RULE-SET,china-ip,DIRECT\n") ||
		!strings.HasSuffix(string(raw), "  - MATCH,PROXY\n") {
		t.Fatal("ready China IP rules do not enable proxy-by-default routing", err)
	}
	if !strings.Contains(string(raw), fmt.Sprintf("path: %q", staged)) || strings.Contains(string(raw), path) {
		t.Fatal("provider must be inside the core runtime directory")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := a.stageChinaIPRules(cfg); err != nil || a.outletStatus().ChinaIPRulesReady {
		t.Fatal("stale provider after restart", err)
	}
	raw, err = a.buildCoreConfig(cfg)
	if err != nil || strings.Contains(string(raw), "china-ip:") || !strings.HasSuffix(string(raw), "MATCH,DIRECT\n") {
		t.Fatal("missing provider fallback", err)
	}
}

func TestRoutingStrategies(t *testing.T) {
	a := newTestApp(t)
	a.chinaIPRules = filepath.Join(t.TempDir(), "china-ip.mrs")
	if err := os.WriteFile(a.chinaIPRules, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	c := a.store.Get()
	c.Proxy.Chains[0] = config.Chain{Label: "test", Exit: "exit"}
	c.Proxy.Sites = config.SiteRules{Proxy: "example.org", Direct: "shop.example.org", Routes: [4]string{"docs.example.org"}}
	for _, tc := range []struct {
		routing model.Routing
		last    string
	}{
		{model.RoutingSmart, "PROXY"},
		{model.RoutingGlobal, "PROXY"},
		{model.RoutingSelective, "DIRECT"},
	} {
		c.Proxy.Sites.Routing = tc.routing
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		raw, err := a.buildCoreConfig(c)
		yaml := string(raw)
		if err != nil || !strings.HasSuffix(yaml, "MATCH,"+tc.last+"\n") {
			t.Fatalf("wrong default for %q: %v", tc.routing, err)
		}
		for _, rule := range []string{"shop.example.org,DIRECT", "docs.example.org,ZTEPLUS-R1", "example.org,PROXY"} {
			if !strings.Contains(yaml, rule) {
				t.Fatalf("missing %s for %q", rule, tc.routing)
			}
		}
		for _, rule := range []string{"china-ip:", "RULE-SET,china-ip,DIRECT", "DOMAIN-SUFFIX,github.com,PROXY"} {
			if strings.Contains(yaml, rule) != (tc.routing == model.RoutingSmart) {
				t.Fatalf("unexpected %s state for %q", rule, tc.routing)
			}
		}
	}
	c.Proxy.Sites.Routing = "typo"
	if c.Validate() == nil {
		t.Fatal("invalid strategy accepted")
	}
}

func TestSiteOverrides(t *testing.T) {
	a := newTestApp(t)
	sites := config.SiteRules{Proxy: " Example.org.\ncdn.shop.example.org ", Direct: "shop.example.org github.COM"}
	if err := a.store.Update(func(c *config.Config) error {
		c.Proxy.Sites = sites
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reopened, err := config.Open(a.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	c := reopened.Get()
	raw, err := a.buildCoreConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, rule := range []string{",cdn.shop.example.org,PROXY", ",shop.example.org,DIRECT", ",example.org,PROXY", ",github.com,DIRECT", ",github.com,PROXY", "MATCH,DIRECT"} {
		index := strings.Index(string(raw), rule)
		if index <= last {
			t.Fatalf("missing or out-of-order %s", rule)
		}
		last = index
	}
	st, err := json.Marshal(a.outletStatus())
	if err != nil || strings.Contains(string(st), "example.org") {
		t.Fatal("private domains in diagnostics", err)
	}
	c.Proxy.Daily = false
	raw, err = a.buildCoreConfig(c)
	if err != nil || strings.Contains(string(raw), "example.org") {
		t.Fatal("daily overrides active on legacy profile", err)
	}
	var overLimit strings.Builder
	for i := range 257 {
		fmt.Fprintf(&overLimit, "site%d.example\n", i)
	}
	for _, input := range []string{"EXAMPLE.ORG.", "localhost", "a..b", "*.org", "||a.test^", "127.0.0.1", "example.net,DIRECT", "https://a.test", overLimit.String(), strings.Repeat(" ", 16385)} {
		if _, err := (config.SiteRules{Proxy: "example.org", Direct: input}).Normalize(); err == nil {
			t.Errorf("accepted invalid or conflicting input %.32q", input)
		}
	}
}

func TestRestoreOutletUnconfiguredProxyStaysDirectWithoutAlert(t *testing.T) {
	for _, selected := range []string{"", "DIRECT"} {
		t.Run("selected="+selected, func(t *testing.T) {
			a := newTestApp(t)
			a.outlet.providerLoadWait = 40 * time.Millisecond
			a.outlet.providerPollInterval = 10 * time.Millisecond
			if err := a.Store().Update(func(c *config.Config) error {
				c.Proxy.Mode = model.ModeHybrid
				c.Proxy.Daily = true
				c.Proxy.Automatic = true
				c.Proxy.Selected = selected
				c.Core.Driver = "meow-rs"
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			cfg := a.Store().Get()

			var mu sync.Mutex
			nowSel := "REJECT"
			var delayCalls atomic.Int32
			ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"all": []string{"REJECT", "DIRECT"}, "now": nowSel,
					})
				case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
					var body struct{ Name string }
					_ = json.NewDecoder(r.Body).Decode(&body)
					nowSel = body.Name
					w.WriteHeader(http.StatusNoContent)
				case strings.HasSuffix(r.URL.Path, "/delay"):
					delayCalls.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer ctrl.Close()

			var port int
			if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
				t.Fatal(err)
			}
			a.drv = core.New(core.DriverConfig{
				Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
				ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
				RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
				PinCPU: -1, HTTPClient: ctrl.Client(),
			})

			a.restoreOutlet(context.Background())

			mu.Lock()
			got := nowSel
			mu.Unlock()
			if got != "DIRECT" {
				t.Fatalf("PROXY=%q want DIRECT for unconfigured proxy", got)
			}
			if delayCalls.Load() != 0 {
				t.Fatalf("delayCalls=%d want 0", delayCalls.Load())
			}
			if alerts := a.alerts.Snapshot(); len(alerts) != 0 {
				t.Fatalf("unexpected alerts for unconfigured proxy: %+v", alerts)
			}
		})
	}
}

func TestHotReloadUnconfiguredProxyStaysDirectWithoutAlert(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX /bin/sh dummy helper process")
	}
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Daily = true
		c.Proxy.Automatic = true
		c.Proxy.Selected = ""
		c.Core.Driver = "meow-rs"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get()

	var mu sync.Mutex
	nowSel := "DIRECT"
	var delayCalls atomic.Int32
	var reloadCalls atomic.Int32
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"v0.31.1","meta":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"tun":{"stack":"system"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			reloadCalls.Add(1)
			nowSel = "REJECT"
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"all": []string{"REJECT", "DIRECT"}, "now": nowSel,
			})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			nowSel = body.Name
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/delay"):
			delayCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(cfg.RuntimeDir, "bin", "meow-rs")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
		PinCPU: -1, Runner: noopCoreRunner{}, HTTPClient: ctrl.Client(),
	})
	a.sup = supervisor.New(supervisor.Options{
		Runtime: &runtimeAdapter{drv: a.drv}, Dataplane: &dataplaneAdapter{dp: a.dp, a: a},
		RuntimeDir: cfg.RuntimeDir, ConfigDir: filepath.Join(cfg.RuntimeDir, "core"),
		ConfirmWindow: 80 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
		CoreVersion: "meow-rs", SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = a.sup.Stop(context.Background()) })

	baseYAML := []byte("mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"x\"\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"127.0.0.1:53\"\nrules:\n  - MATCH,DIRECT\n")
	if err := a.sup.Start(context.Background(), baseYAML); err != nil {
		t.Fatal(err)
	}
	nextYAML := []byte("mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"x\"\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"https://223.5.5.5/dns-query\"\nrules:\n  - MATCH,DIRECT\n")
	a.modeMu.Lock()
	err := a.applyCoreConfigLocked(context.Background(), nextYAML)
	a.modeMu.Unlock()
	if err != nil {
		t.Fatalf("hot-reload failed: %v", err)
	}
	if reloadCalls.Load() != 1 {
		t.Fatalf("reloadCalls=%d want 1", reloadCalls.Load())
	}
	mu.Lock()
	got := nowSel
	mu.Unlock()
	if got != "DIRECT" {
		t.Fatalf("PROXY=%q want DIRECT after hot-reload", got)
	}
	if delayCalls.Load() != 0 {
		t.Fatalf("delayCalls=%d want 0", delayCalls.Load())
	}
	if alerts := a.alerts.Snapshot(); len(alerts) != 0 {
		t.Fatalf("unexpected alerts after hot-reload: %+v", alerts)
	}
}

func TestRestoreOutletFailClosedWhenProxyConfigured(t *testing.T) {
	cases := []struct {
		name  string
		all   []string
		setup func(*App, *config.Config)
	}{
		{
			name: "configured_subscription_vanished",
			all:  []string{"REJECT", "DIRECT"},
			setup: func(a *App, c *config.Config) {
				c.Core.SubscriptionURL = "https://sub.example.com/feed"
			},
		},
		{
			name: "feed_source_disabled_or_errored",
			all:  []string{"REJECT", "DIRECT"},
			setup: func(a *App, c *config.Config) {
				f := a.sourceFeed(0)
				f.statusMu.Lock()
				f.status.Disabled = true
				f.status.Count = 3
				f.statusMu.Unlock()
			},
		},
		{
			name: "all_nodes_disabled_in_policy",
			all:  []string{"REJECT", "DIRECT", "[S1] HK-01"},
			setup: func(a *App, c *config.Config) {
				c.Proxy.Policy.Nodes = map[string]config.NodePreference{
					"[S1] HK-01": {Disabled: true},
				}
			},
		},
		{
			name: "selected_reject_after_remove",
			all:  []string{"REJECT", "DIRECT"},
			setup: func(a *App, c *config.Config) {
				c.Proxy.Selected = "REJECT"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			a.outlet.providerLoadWait = 40 * time.Millisecond
			a.outlet.providerPollInterval = 10 * time.Millisecond
			if err := a.Store().Update(func(c *config.Config) error {
				c.Proxy.Mode = model.ModeHybrid
				c.Proxy.Daily = true
				c.Proxy.Automatic = true
				c.Core.Driver = "meow-rs"
				tc.setup(a, c)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			cfg := a.Store().Get()

			var mu sync.Mutex
			nowSel := "DIRECT"
			ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
					_ = json.NewEncoder(w).Encode(map[string]any{"all": tc.all, "now": nowSel})
				case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
					var body struct{ Name string }
					_ = json.NewDecoder(r.Body).Decode(&body)
					nowSel = body.Name
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer ctrl.Close()

			var port int
			if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
				t.Fatal(err)
			}
			a.drv = core.New(core.DriverConfig{
				Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
				ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
				RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
				PinCPU: -1, HTTPClient: ctrl.Client(),
			})

			a.restoreOutlet(context.Background())

			mu.Lock()
			got := nowSel
			mu.Unlock()
			if got != "REJECT" {
				t.Fatalf("PROXY=%q want fail-closed REJECT", got)
			}
			alerts := a.alerts.Snapshot()
			if len(alerts) == 0 || alerts[len(alerts)-1].Code != "node_missing" {
				t.Fatalf("expected node_missing alert, got %+v", alerts)
			}
		})
	}
}

func TestRecoverNodeSurvivesColdStartBeyondThreeSeconds(t *testing.T) {
	if recoverNodeTimeout < 6*time.Second {
		t.Fatalf("recoverNodeTimeout=%s want >= 6s", recoverNodeTimeout)
	}
	a := newTestApp(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Daily = true
		c.Proxy.Automatic = true
		c.Core.Driver = "meow-rs"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get()

	var mu sync.Mutex
	nowSel := "REJECT"
	nodes := []string{"REJECT", "DIRECT", "[S1] dead-1", "[S1] dead-2", "[S1] dead-3", "[S1] live-4"}
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
			mu.Lock()
			cur := nowSel
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"all": nodes, "now": cur})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			nowSel = body.Name
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/delay"):
			// Batch 1 (dead-1..3) takes 1.6s and fails; Batch 2 (live-4) takes 1.6s
			// and succeeds (~3.2s total, exceeding the old 3s timeout but within 6s).
			nameEsc := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
			name, _ := url.PathUnescape(nameEsc)
			select {
			case <-r.Context().Done():
				return
			case <-time.After(1600 * time.Millisecond):
			}
			if name == "[S1] live-4" {
				_, _ = w.Write([]byte(`{"delay":120}`))
				return
			}
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
		PinCPU: -1, HTTPClient: ctrl.Client(),
	})

	a.restoreOutlet(context.Background())

	mu.Lock()
	got := nowSel
	mu.Unlock()
	if got != "[S1] live-4" {
		t.Fatalf("PROXY=%q want [S1] live-4 after multi-batch cold recovery", got)
	}
	if alerts := a.alerts.Snapshot(); len(alerts) != 0 {
		t.Fatalf("unexpected alert on successful cold recovery: %+v", alerts)
	}
}

func TestRestoreOutletWaitsForAsyncProviderLoad(t *testing.T) {
	if defaultProviderLoadWait != 5*time.Second || defaultProviderPollInterval != 200*time.Millisecond {
		t.Fatalf("defaults=%s/%s want 5s/200ms", defaultProviderLoadWait, defaultProviderPollInterval)
	}
	a := newTestApp(t)
	a.outlet.providerLoadWait = 2 * time.Second
	a.outlet.providerPollInterval = 15 * time.Millisecond
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Daily = true
		c.Proxy.Automatic = true
		c.Proxy.Selected = "[S1] HK-01"
		c.Core.Driver = "meow-rs"
		c.Core.SubscriptionURL = "https://sub.example.com/feed"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f := a.sourceFeed(0)
	f.statusMu.Lock()
	f.url = "https://sub.example.com/feed"
	f.status.Count = 2
	f.statusMu.Unlock()
	cfg := a.Store().Get()

	var mu sync.Mutex
	nowSel := "REJECT"
	var selectorCalls atomic.Int32
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
			n := selectorCalls.Add(1)
			all := []string{"REJECT", "DIRECT"}
			if n >= 3 {
				all = []string{"REJECT", "DIRECT", "[S1] HK-01", "[S1] JP-01"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"all": all, "now": nowSel})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			nowSel = body.Name
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
		PinCPU: -1, HTTPClient: ctrl.Client(),
	})

	a.restoreOutlet(context.Background())

	if got := selectorCalls.Load(); got < 3 {
		t.Fatalf("selectorCalls=%d want >=3 polls while waiting for provider", got)
	}
	mu.Lock()
	gotSel := nowSel
	mu.Unlock()
	if gotSel != "[S1] HK-01" {
		t.Fatalf("PROXY=%q want [S1] HK-01 after async provider load", gotSel)
	}
	if alerts := a.alerts.Snapshot(); len(alerts) != 0 {
		t.Fatalf("unexpected alerts during async provider load: %+v", alerts)
	}
}

func TestRestoreOutletSkipsWaitAndAlertForUnhydratedOnlineFeed(t *testing.T) {
	cases := []struct {
		name      string
		automatic bool
		selected  string
		wantSel   string
	}{
		{name: "auto_unhydrated_online_feed", automatic: true, selected: "[S1] HK-01", wantSel: "REJECT"},
		{name: "manual_node_unhydrated_online_feed", automatic: false, selected: "[S1] HK-01", wantSel: "REJECT"},
		{name: "explicit_direct_preserved", automatic: false, selected: "DIRECT", wantSel: "DIRECT"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			a.outlet.providerLoadWait = 2 * time.Second
			a.outlet.providerPollInterval = 20 * time.Millisecond
			if err := a.Store().Update(func(c *config.Config) error {
				c.Proxy.Mode = model.ModeHybrid
				c.Proxy.Daily = true
				c.Proxy.Automatic = tc.automatic
				c.Proxy.Selected = tc.selected
				c.Core.Driver = "meow-rs"
				c.Core.SubscriptionURL = "https://sub.example.com/feed"
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// Mirror restoreFeeds() for a saved URL-only online subscription:
			// url != "", Count == 0, Error == "", Disabled == false.
			f := a.sourceFeed(0)
			f.statusMu.Lock()
			f.url = "https://sub.example.com/feed"
			f.status.Count = 0
			f.status.Error = ""
			f.status.Disabled = false
			f.statusMu.Unlock()

			cfg := a.Store().Get()
			if !a.awaitingInitialProxyFeed(cfg) {
				t.Fatal("awaitingInitialProxyFeed=false want true for unhydrated online subscription")
			}

			var mu sync.Mutex
			nowSel := "DIRECT"
			var pollsBeforeSelect atomic.Int32
			var selectPuts atomic.Int32
			ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
					if selectPuts.Load() == 0 {
						pollsBeforeSelect.Add(1)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"all": []string{"REJECT", "DIRECT"}, "now": nowSel})
				case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
					var body struct{ Name string }
					_ = json.NewDecoder(r.Body).Decode(&body)
					nowSel = body.Name
					selectPuts.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer ctrl.Close()

			var port int
			if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
				t.Fatal(err)
			}
			a.drv = core.New(core.DriverConfig{
				Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
				ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
				RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
				PinCPU: -1, HTTPClient: ctrl.Client(),
			})

			start := time.Now()
			a.restoreOutlet(context.Background())
			elapsed := time.Since(start)

			if elapsed > 500*time.Millisecond {
				t.Fatalf("restoreOutlet waited %s for unhydrated online feed; should return immediately", elapsed)
			}
			if calls := pollsBeforeSelect.Load(); calls != 1 {
				t.Fatalf("pollsBeforeSelect=%d want 1 (no 5s polling)", calls)
			}
			mu.Lock()
			gotSel := nowSel
			mu.Unlock()
			if gotSel != tc.wantSel {
				t.Fatalf("PROXY=%q want %q", gotSel, tc.wantSel)
			}
			if alerts := a.alerts.Snapshot(); len(alerts) != 0 {
				t.Fatalf("unexpected alerts for unhydrated online feed: %+v", alerts)
			}
		})
	}

	// If an online subscription already has a restore/download error, it is NOT
	// awaiting initial hydration and must still fail closed with an alert.
	t.Run("errored_online_feed_still_alerts", func(t *testing.T) {
		a := newTestApp(t)
		f := a.sourceFeed(0)
		f.statusMu.Lock()
		f.url = "https://sub.example.com/feed"
		f.status.Count = 0
		f.status.Error = "download failed"
		f.statusMu.Unlock()
		if a.awaitingInitialProxyFeed(a.Store().Get()) {
			t.Fatal("awaitingInitialProxyFeed=true want false when feed already errored")
		}
	})
}

func TestAppHATokenRotateDeleteAndReloadPersistence(t *testing.T) {
	a := newTestApp(t)
	initSt := a.HATokenStatus()
	if !initSt.Configured || initSt.Masked == "" || initSt.Token != "" {
		t.Fatalf("initial status=%+v want configured masked without plaintext", initSt)
	}
	rot, err := a.RotateHAToken()
	if err != nil || !rot.Configured || len(rot.Token) < 40 || rot.Masked == "" {
		t.Fatalf("rotate=%+v err=%v", rot, err)
	}
	if got := a.HAToken(); got != rot.Token {
		t.Fatalf("HAToken mismatch after rotate")
	}
	afterRot := a.HATokenStatus()
	if !afterRot.Configured || afterRot.Token != "" || afterRot.Masked != rot.Masked {
		t.Fatalf("status after rotate=%+v", afterRot)
	}
	if err := a.DeleteHAToken(); err != nil {
		t.Fatalf("DeleteHAToken: %v", err)
	}
	if got := a.HAToken(); got != "" {
		t.Fatalf("HAToken=%q want empty after delete", got)
	}
	if st := a.HATokenStatus(); st.Configured || st.Masked != "" || st.Token != "" {
		t.Fatalf("status after delete=%+v", st)
	}
	// An unrelated Store.Update and a full config.Load (simulating reboot) must
	// NOT regenerate the explicitly deleted HA token.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Daily = !c.Proxy.Daily
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := a.HAToken(); got != "" {
		t.Fatalf("HAToken regenerated after unrelated update: %q", got)
	}
	reloaded, err := config.Open(a.Store().Path())
	if err != nil {
		t.Fatalf("config.Open: %v", err)
	}
	if reloaded.Get().Auth.HAToken != "" || !reloaded.Get().Auth.HATokenDisabled {
		t.Fatalf("reboot regenerated deleted HA token: %+v", reloaded.Get().Auth)
	}
}

func TestAppIPv6RulePatchAndValidation(t *testing.T) {
	a := newTestApp(t)
	orig := config.IPv6Rule{
		ID: "v6-nas", Name: "NAS", Suffix: "::1a2b:3c4d", Ports: []int{443}, Proto: "tcp", Enabled: true,
	}
	if err := a.Store().Update(func(c *config.Config) error {
		c.IPv6 = []config.IPv6Rule{orig}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Unknown ID returns ErrIPv6RuleNotFound.
	if _, err := a.UpdateIPv6Rule(context.Background(), "missing", server.IPv6RulePatch{}); !errors.Is(err, server.ErrIPv6RuleNotFound) {
		t.Fatalf("missing id err=%v want ErrIPv6RuleNotFound", err)
	}
	// Invalid suffix is rejected without mutating the store.
	badSuffix := "2001:db8::1"
	if _, err := a.UpdateIPv6Rule(context.Background(), "v6-nas", server.IPv6RulePatch{Suffix: &badSuffix}); err == nil {
		t.Fatal("expected full IPv6 address to be rejected")
	}
	if got := a.IPv6Rules(); len(got) != 1 || got[0].Suffix != "::1a2b:3c4d" {
		t.Fatalf("store mutated on invalid patch: %+v", got)
	}
	// Valid partial patch updates only specified fields (note alias -> Name).
	note := "Media Server"
	disabled := false
	ports := []int{8443, 443}
	got, err := a.UpdateIPv6Rule(context.Background(), "v6-nas", server.IPv6RulePatch{
		Note: &note, Ports: &ports, Enabled: &disabled,
	})
	if err != nil {
		t.Fatalf("UpdateIPv6Rule: %v", err)
	}
	if got.Name != "Media Server" || got.Enabled || got.Proto != "tcp" || len(got.Ports) != 2 || got.Ports[0] != 443 || got.Ports[1] != 8443 {
		t.Fatalf("unexpected patched rule: %+v", got)
	}
}

func TestAppResetCoreConfigAndAdblockToggle(t *testing.T) {
	a := newTestApp(t)
	// Bypass mode rejects ResetCoreConfig.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.ResetCoreConfig(context.Background()); err == nil {
		t.Fatal("expected ResetCoreConfig to reject bypass mode")
	}

	// Adblock disable -> re-enable updates persisted config and status cleanly.
	st, err := a.SetAdblockEnabled(context.Background(), false)
	if err != nil || st.Enabled {
		t.Fatalf("disable adblock: st=%+v err=%v", st, err)
	}
	if a.Store().Get().Adblock.Enabled {
		t.Fatal("adblock disable was not persisted")
	}
	// Bind dnsguard on an ephemeral loopback port so the test never collides on :1054.
	a.dns = dnsguard.New(dnsguard.Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	st, err = a.SetAdblockEnabled(context.Background(), true)
	if err != nil || !st.Enabled || !st.RealRunning {
		t.Fatalf("enable adblock: st=%+v err=%v", st, err)
	}
	if !a.Store().Get().Adblock.Enabled {
		t.Fatal("adblock enable was not persisted")
	}
}

// TestOutletCustomRuleGroupCursorsNoPanic guards against the cursor OOB panic
// when config.MaxCustomRuleSets exceeds the legacy hardcoded [finalTier+12]
// array (idx >= 7).
func TestOutletCustomRuleGroupCursorsNoPanic(t *testing.T) {
	a := newTestApp(t)
	if got, want := len(a.outlet.cursor), finalTier+5+config.MaxCustomRuleSets; got < want {
		t.Fatalf("outlet cursor len=%d want >= %d (finalTier=%d, MaxCustomRuleSets=%d)", got, want, finalTier, config.MaxCustomRuleSets)
	}
	cfg := a.Store().Get()
	var mu sync.Mutex
	selected := map[string]string{}
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/ZTEPLUS-RS-"):
			group := strings.TrimPrefix(r.URL.Path, "/proxies/")
			now := selected[group]
			if now == "" {
				now = "REJECT"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"all": []string{"REJECT", "DIRECT", "[S1] US-01", "[S1] US-02"},
				"now": now,
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/ZTEPLUS-RS-"):
			group := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			selected[group] = body.Name
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/delay"):
			_, _ = w.Write([]byte(`{"delay":45}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
		PinCPU: -1, HTTPClient: ctrl.Client(),
	})

	// Exercise every slot up to MaxCustomRuleSets (and beyond 7 when MaxCustomRuleSets > 7)
	// plus invalidate() to ensure cursor indexing never panics.
	slots := max(config.MaxCustomRuleSets, 16)
	for i := 0; i < slots; i++ {
		id := fmt.Sprintf("rs-%02d", i)
		rs := config.CustomRuleSet{ID: id, Name: id, Behavior: "domain", Action: "region:US", Enabled: true}
		a.syncCustomRuleGroup(context.Background(), i, rs, config.OutletPolicy{}, false)
		mu.Lock()
		got := selected[core.CustomRuleGroup(id)]
		mu.Unlock()
		if got != "[S1] US-01" && got != "[S1] US-02" {
			t.Fatalf("slot %d selected %q, want US node", i, got)
		}
	}
	a.outlet.invalidate(-1)
	for i, v := range a.outlet.cursor {
		if v != 0 {
			t.Fatalf("cursor[%d]=%d after invalidate, want 0", i, v)
		}
	}
}

func TestOutletOfflineReadAndConfigMutations(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	initSites := config.SiteRules{
		Routing: model.RoutingSmart,
		Proxy:   "openai.com",
		Direct:  "internal.example",
		Scenes:  config.SiteScenes{Apple: "proxy"},
	}
	initChain := config.Chain{Label: "港美双跳", Front: "[S1] HK", Exit: "[S2] US"}
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
		c.Proxy.Daily = true
		c.Proxy.Automatic = true
		c.Proxy.Sites = initSites
		c.Proxy.Chains[0] = initChain
		c.Proxy.Policy = config.OutletPolicy{
			Regions: "HK JP",
			Strict:  true,
			Sources: [4]config.SourcePreference{{Label: "主力订阅", Priority: 1, Usage: "daily"}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if a.drv.Alive() {
		t.Fatal("expected core stopped in ModeBypass")
	}
	// Seed a stale live delay to ensure offline Outlet() zeroes live metrics.
	a.outlet.mu.Lock()
	a.outlet.status.Delay = 88
	a.outlet.mu.Unlock()

	// 1. GET /api/v1/proxy/outlet (action "") succeeds with full persisted config and no live nodes/delay.
	st, err := a.Outlet(ctx, server.OutletRequest{})
	if err != nil {
		t.Fatalf("offline Outlet status failed: %v", err)
	}
	if !st.Daily || !st.Automatic || st.Custom {
		t.Fatalf("flags wrong: daily=%v auto=%v custom=%v", st.Daily, st.Automatic, st.Custom)
	}
	if st.Delay != 0 || len(st.Nodes) != 0 || st.ChinaIPRulesLoaded != nil {
		t.Fatalf("expected empty live metrics when offline, got delay=%d nodes=%v loaded=%v", st.Delay, st.Nodes, st.ChinaIPRulesLoaded)
	}
	if st.Sites != initSites {
		t.Fatalf("sites=%+v want %+v", st.Sites, initSites)
	}
	if st.Chains[0] != initChain {
		t.Fatalf("chains[0]=%+v want %+v", st.Chains[0], initChain)
	}
	if st.Policy.Regions != "HK JP" || !st.Policy.Strict || st.Policy.Sources[0].Label != "主力订阅" {
		t.Fatalf("policy=%+v", st.Policy)
	}

	// Verify HTTP handler also serializes Domains, SceneRules, NoticeMarkers, Chains, Sites, Policy while offline.
	srv := server.New(a, server.Config{Listen: "127.0.0.1:0"})
	setupReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", strings.NewReader(`{"password":"test-outlet-pass"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setupW, setupReq)
	if setupW.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/setup status=%d body=%s", setupW.Code, setupW.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/proxy/outlet", nil)
	for _, ck := range setupW.Result().Cookies() {
		req.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/proxy/outlet status=%d body=%s", w.Code, w.Body.String())
	}
	var wire struct {
		Daily         bool                   `json:"daily"`
		Automatic     bool                   `json:"automatic"`
		Custom        bool                   `json:"custom"`
		DelayMS       int                    `json:"delay_ms"`
		Nodes         map[string]any         `json:"nodes"`
		Domains       []string               `json:"domains"`
		NoticeMarkers []string               `json:"notice_markers"`
		Sites         config.SiteRules       `json:"sites"`
		Chains        [4]config.Chain        `json:"chains"`
		Policy        config.OutletPolicy    `json:"policy"`
		SceneRules    []server.SceneRuleView `json:"scene_rules"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &wire); err != nil {
		t.Fatalf("unmarshal outlet response: %v", err)
	}
	if !wire.Daily || !wire.Automatic || wire.Custom || wire.DelayMS != 0 || len(wire.Nodes) != 0 {
		t.Fatalf("unexpected wire state: %+v", wire)
	}
	if len(wire.Domains) == 0 || len(wire.NoticeMarkers) == 0 || len(wire.SceneRules) == 0 {
		t.Fatalf("missing static/scene metadata: domains=%d markers=%d scenes=%d", len(wire.Domains), len(wire.NoticeMarkers), len(wire.SceneRules))
	}
	if wire.Sites != initSites || wire.Chains[0] != initChain || wire.Policy.Regions != "HK JP" {
		t.Fatalf("wire persisted fields mismatch: sites=%+v chains=%+v policy=%+v", wire.Sites, wire.Chains, wire.Policy)
	}

	// 2. Updating Sites while ModeBypass validates strictly and persists to config.json.
	badSites := initSites
	badSites.Proxy = "127.0.0.1"
	if _, err := a.Outlet(ctx, server.OutletRequest{Action: "sites", Previous: &initSites, Sites: &badSites}); err == nil {
		t.Fatal("expected invalid site domain to be rejected while offline")
	}
	stalePrev := config.SiteRules{Proxy: "other.example"}
	if _, err := a.Outlet(ctx, server.OutletRequest{Action: "sites", Previous: &stalePrev, Sites: &initSites}); err == nil {
		t.Fatal("expected stale previous sites to be rejected while offline")
	}
	nextSites := config.SiteRules{
		Routing: model.RoutingSelective,
		Proxy:   "Claude.AI\nopenai.com",
		Direct:  "corp.example.com",
		Scenes:  config.SiteScenes{Apple: "proxy", Steam: "proxy"},
	}
	st, err = a.Outlet(ctx, server.OutletRequest{Action: "sites", Previous: &initSites, Sites: &nextSites})
	if err != nil {
		t.Fatalf("offline sites update failed: %v", err)
	}
	wantSites, err := nextSites.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if st.Sites != wantSites {
		t.Fatalf("returned sites=%+v want %+v", st.Sites, wantSites)
	}
	reopened, err := config.Open(a.Store().Path())
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Get().Proxy.Sites != wantSites {
		t.Fatalf("persisted sites=%+v want %+v", reopened.Get().Proxy.Sites, wantSites)
	}

	// 3. Updating Daily while ModeBypass persists to config.json.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Daily = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st, err := a.Outlet(ctx, server.OutletRequest{Action: "daily"}); err != nil || !st.Daily {
		t.Fatalf("offline daily update: st=%+v err=%v", st, err)
	}
	if reopened, err = config.Open(a.Store().Path()); err != nil || !reopened.Get().Proxy.Daily {
		t.Fatalf("daily not persisted on disk: err=%v daily=%v", err, reopened.Get().Proxy.Daily)
	}

	// 4. Updating Auto & Policy while ModeBypass validates and persists to config.json.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Automatic = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Outlet(ctx, server.OutletRequest{
		Action: "auto",
		Policy: &config.OutletPolicy{Regions: "BAD", Strict: true},
	}); err == nil {
		t.Fatal("expected invalid region policy to be rejected on offline auto")
	}
	st, err = a.Outlet(ctx, server.OutletRequest{
		Action: "auto",
		Policy: &config.OutletPolicy{Regions: "SG JP", Strict: false},
	})
	if err != nil || !st.Automatic || st.Policy.Regions != "SG JP" || st.Policy.Strict {
		t.Fatalf("offline auto update: st=%+v err=%v", st, err)
	}
	st, err = a.Outlet(ctx, server.OutletRequest{
		Action: "policy",
		Policy: &config.OutletPolicy{Regions: "JP", Strict: true},
	})
	if err != nil || st.Policy.Regions != "JP" || !st.Policy.Strict || st.Policy.Sources[0].Label != "主力订阅" {
		t.Fatalf("offline policy update: st=%+v err=%v", st, err)
	}

	// 5. Updating Source settings via both action="source" and action="nodes" persists while offline.
	if _, err := a.Outlet(ctx, server.OutletRequest{
		Action: "source",
		Name:   "proxy",
		Source: &config.SourcePreference{Label: "bad", Priority: 99, Usage: "daily"},
	}); err == nil {
		t.Fatal("expected invalid source priority to be rejected while offline")
	}
	st, err = a.Outlet(ctx, server.OutletRequest{
		Action: "source",
		Name:   "proxy",
		Source: &config.SourcePreference{Label: "离线保存名称", Priority: 2, Usage: "backup", ManualRefresh: true},
	})
	if err != nil || st.Policy.Sources[0].Label != "离线保存名称" || st.Policy.Sources[0].Priority != 2 || !st.Policy.Sources[0].ManualRefresh {
		t.Fatalf("offline source update: st=%+v err=%v", st, err)
	}
	st, err = a.Outlet(ctx, server.OutletRequest{
		Action: "nodes",
		Name:   "proxy2",
		Source: &config.SourcePreference{Label: "备用订阅", Priority: 1, Usage: "daily"},
	})
	if err != nil || st.Policy.Sources[1].Label != "备用订阅" {
		t.Fatalf("offline nodes(source) update: st=%+v err=%v", st, err)
	}
	if reopened, err = config.Open(a.Store().Path()); err != nil {
		t.Fatal(err)
	}
	if p := reopened.Get().Proxy; !p.Automatic || p.Policy.Regions != "JP" || !p.Policy.Strict ||
		p.Policy.Sources[0].Label != "离线保存名称" || p.Policy.Sources[1].Label != "备用订阅" {
		t.Fatalf("offline policy/source not persisted: %+v", p)
	}

	// 6. Live node actions cleanly refuse with friendly offline message when core is stopped.
	liveReqs := []server.OutletRequest{
		{Action: "select", Name: "[S1] HK"},
		{Action: "probe", Name: "[S1] HK"},
		{Action: "test", Name: "[S1] HK"},
		{Action: "speed"},
		{Action: "download", Names: []string{"[S1] HK"}, Size: 2},
		{Action: "test-chain", Chain: &initChain},
		{Action: "chain", Slot: 1, PreviousChain: &config.Chain{}, Chain: &initChain},
		{Action: "nodes", Names: []string{"[S1] HK"}, Disabled: ptrBool(true)},
	}
	for _, r := range liveReqs {
		if _, err := a.Outlet(ctx, r); err == nil || err.Error() != errProxyOfflineLiveAction {
			t.Fatalf("action=%q offline err=%v want %q", r.Action, err, errProxyOfflineLiveAction)
		}
	}
	if _, err := a.Outlet(ctx, server.OutletRequest{Action: "diagnose", Name: "example.com", Resolve: true}); err == nil {
		t.Fatal("expected diagnose to refuse cleanly when offline")
	}

	// Deleting an unused chain while offline is config-only and succeeds.
	empty := config.Chain{}
	if st, err := a.Outlet(ctx, server.OutletRequest{Action: "chain", Slot: 0, PreviousChain: &initChain, Chain: &empty}); err != nil || st.Chains[0] != empty {
		t.Fatalf("offline chain delete: st=%+v err=%v", st, err)
	}

	// 7. When ModeHybrid but core is stopped (!drv.Alive()), Outlet read & sites edit still work cleanly.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st, err = a.Outlet(ctx, server.OutletRequest{})
	if err != nil || !st.Daily || st.Custom || len(st.Nodes) != 0 || st.Delay != 0 {
		t.Fatalf("hybrid core-stopped status: st=%+v err=%v", st, err)
	}
	hybridSites := wantSites
	hybridSites.Routing = model.RoutingGlobal
	if st, err := a.Outlet(ctx, server.OutletRequest{Action: "sites", Previous: &wantSites, Sites: &hybridSites}); err != nil || st.Sites.Routing != model.RoutingGlobal {
		t.Fatalf("hybrid core-stopped sites update: st=%+v err=%v", st, err)
	}
}

func TestDevMockOutletOfflineBehavior(t *testing.T) {
	b, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx := context.Background()

	// Seed a chain while online, then turn Proxy OFF.
	chain := config.Chain{Label: "测试双跳", Front: "香港 01", Exit: "日本 02"}
	if _, err := b.Outlet(ctx, server.OutletRequest{Action: "chain", Slot: 0, Chain: &chain}); err != nil {
		t.Fatalf("seed chain: %v", err)
	}
	if err := b.SetMode(ctx, model.ModeBypass); err != nil {
		t.Fatalf("SetMode(bypass): %v", err)
	}

	// Offline GET succeeds with full persisted config and empty live nodes/delay.
	st, err := b.Outlet(ctx, server.OutletRequest{})
	if err != nil {
		t.Fatalf("devmock offline Outlet: %v", err)
	}
	if !st.Daily || st.Custom || len(st.Nodes) != 0 || st.Delay != 0 || st.ChinaIPRulesLoaded != nil {
		t.Fatalf("devmock offline status wrong: %+v", st)
	}
	if st.Chains[0] != chain {
		t.Fatalf("devmock offline chain missing: %+v", st.Chains)
	}

	// Config-only mutations succeed while Proxy is OFF.
	prevSites := st.Sites
	nextSites := config.SiteRules{
		Routing: model.RoutingSelective,
		Proxy:   "openai.com",
		Direct:  "lan.example",
		Scenes:  config.SiteScenes{Apple: "proxy"},
	}
	st, err = b.Outlet(ctx, server.OutletRequest{Action: "sites", Previous: &prevSites, Sites: &nextSites})
	if err != nil || st.Sites.Routing != model.RoutingSelective || st.Sites.Proxy != "openai.com" {
		t.Fatalf("devmock offline sites: st=%+v err=%v", st, err)
	}
	st, err = b.Outlet(ctx, server.OutletRequest{Action: "auto", Policy: &config.OutletPolicy{Regions: "JP HK", Strict: true}})
	if err != nil || !st.Automatic || st.Policy.Regions != "JP HK" || !st.Policy.Strict {
		t.Fatalf("devmock offline auto: st=%+v err=%v", st, err)
	}
	st, err = b.Outlet(ctx, server.OutletRequest{Action: "policy", Policy: &config.OutletPolicy{Regions: "SG", Strict: false}})
	if err != nil || st.Policy.Regions != "SG" || st.Policy.Strict {
		t.Fatalf("devmock offline policy: st=%+v err=%v", st, err)
	}
	st, err = b.Outlet(ctx, server.OutletRequest{Action: "source", Name: "proxy", Source: &config.SourcePreference{Label: "演示订阅", Priority: 1, Usage: "daily"}})
	if err != nil || st.Policy.Sources[0].Label != "演示订阅" {
		t.Fatalf("devmock offline source: st=%+v err=%v", st, err)
	}

	// Live actions cleanly refuse while Proxy is OFF.
	for _, r := range []server.OutletRequest{
		{Action: "select", Name: "香港 01"},
		{Action: "probe", Name: "香港 01"},
		{Action: "test", Name: "香港 01"},
		{Action: "speed"},
		{Action: "download", Names: []string{"香港 01"}, Size: 2},
		{Action: "test-chain", Chain: &chain},
		{Action: "nodes", Names: []string{"香港 01"}, Disabled: ptrBool(true)},
	} {
		if _, err := b.Outlet(ctx, r); err == nil || err.Error() != errProxyOfflineLiveAction {
			t.Fatalf("devmock offline action=%q err=%v want %q", r.Action, err, errProxyOfflineLiveAction)
		}
	}

	// Turn Proxy back ON: live nodes return and offline edits are preserved.
	if err := b.SetMode(ctx, model.ModeHybrid); err != nil {
		t.Fatalf("SetMode(hybrid): %v", err)
	}
	st, err = b.Outlet(ctx, server.OutletRequest{})
	if err != nil || len(st.Nodes) == 0 || st.Sites.Proxy != "openai.com" || st.Policy.Regions != "SG" {
		t.Fatalf("devmock online after offline edit: st=%+v err=%v", st, err)
	}
}

func TestSetModeBypassResetsOutletAndReconcilesFeed(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	// Seed stale live outlet metrics and a transient core-stopped proxy feed error + retry timer.
	a.outlet.mu.Lock()
	a.outlet.status.Delay = 123
	a.outlet.mu.Unlock()
	f := a.sourceFeed(0)
	f.statusMu.Lock()
	f.url = "https://sub.example.com/feed"
	f.status.Error = "请先启动核心，再验证节点"
	f.next = time.Now().Add(5 * time.Minute)
	f.statusMu.Unlock()

	if err := a.SetMode(ctx, model.ModeBypass); err != nil {
		t.Fatalf("SetMode(bypass): %v", err)
	}
	if delay := a.outletStatus().Delay; delay != 0 {
		t.Fatalf("outlet delay=%d after SetMode(bypass), want 0", delay)
	}
	f.statusMu.RLock()
	gotErr, gotNext := f.status.Error, f.next
	f.statusMu.RUnlock()
	if gotErr != "" || !gotNext.IsZero() {
		t.Fatalf("onProxyModeChanged not wired in SetMode(bypass): err=%q next=%v", gotErr, gotNext)
	}
}

func ptrBool(v bool) *bool { return &v }
