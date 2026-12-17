package stewards

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
)

// ---- WOL LAN directed broadcast ----

func TestWOLBroadcastFromCIDR(t *testing.T) {
	cases := []struct {
		cidr string
		want string
	}{
		{"192.168.5.0/24", "192.168.5.255"},
		{"192.168.5.1/24", "192.168.5.255"},
		{"10.0.0.1/8", "10.255.255.255"},
		{"192.168.5.1/25", "192.168.5.127"},
		{"192.168.5.129/25", "192.168.5.255"},
		{"192.168.5.42/32", "192.168.5.42"},
	}
	for _, tc := range cases {
		got, err := BroadcastFromCIDR(tc.cidr)
		if err != nil || got != tc.want {
			t.Fatalf("BroadcastFromCIDR(%q) = (%q, %v), want (%q, nil)", tc.cidr, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "not-a-cidr", "192.168.5.1", "fe80::/64", "2001:db8::1/64"} {
		if got, err := BroadcastFromCIDR(bad); err == nil {
			t.Fatalf("BroadcastFromCIDR(%q) unexpectedly succeeded with %q", bad, got)
		}
	}
}

func TestWOLDefaultBroadcastUsedWhenEmpty(t *testing.T) {
	fs := &fakeSender{}
	w := NewWOLPro(fs)
	if err := w.SetDefaultBroadcast("192.168.5.1/24"); err != nil {
		t.Fatal(err)
	}
	if got := w.DefaultBroadcast(); got != "192.168.5.255" {
		t.Fatalf("DefaultBroadcast=%q", got)
	}
	if err := w.Wake("aa:bb:cc:dd:ee:ff", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := w.WakeDevice(config.WOLDevice{ID: "pc", MAC: "aa:bb:cc:dd:ee:ff", Port: 9}); err != nil {
		t.Fatal(err)
	}
	// Explicit broadcast overrides the configured default.
	if err := w.Wake("aa:bb:cc:dd:ee:ff", "192.168.5.50", 7); err != nil {
		t.Fatal(err)
	}
	if len(fs.addrs) != 3 ||
		fs.addrs[0] != "192.168.5.255:9" ||
		fs.addrs[1] != "192.168.5.255:9" ||
		fs.addrs[2] != "192.168.5.50:7" {
		t.Fatalf("addrs=%v", fs.addrs)
	}
	// Direct IPv4 address works; invalid value preserves prior setting.
	if err := w.SetDefaultBroadcast("192.168.5.127"); err != nil {
		t.Fatal(err)
	}
	if err := w.SetDefaultBroadcast("not-an-ip"); err == nil {
		t.Fatal("accepted invalid broadcast")
	}
	if got := w.DefaultBroadcast(); got != "192.168.5.127" {
		t.Fatalf("failed SetDefaultBroadcast mutated state: %q", got)
	}
	// Clearing reverts to 255.255.255.255.
	if err := w.SetDefaultBroadcast(""); err != nil {
		t.Fatal(err)
	}
	if got := w.DefaultBroadcast(); got != "255.255.255.255" {
		t.Fatalf("cleared default=%q", got)
	}
}

func TestWOLSetDefaultBroadcastConcurrent(t *testing.T) {
	var mu sync.Mutex
	var count int
	sender := senderFunc(func(_ []byte, _ string) error {
		mu.Lock()
		count++
		mu.Unlock()
		return nil
	})
	w := NewWOLPro(sender)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = w.SetDefaultBroadcast("192.168.5.0/24")
				_ = w.SetDefaultBroadcast("10.0.0.1/24")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = w.Wake("aa:bb:cc:dd:ee:ff", "", 9)
			}
		}()
	}
	wg.Wait()
	if count != 80 {
		t.Fatalf("count=%d", count)
	}
}

type senderFunc func([]byte, string) error

func (f senderFunc) Send(p []byte, addr string) error { return f(p, addr) }

// ---- Netmon CPU underflow & lock release ----

func TestMonitorCPUUnderflowGuarded(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(0, 0),
		"/proc/meminfo":   "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
		// total=1000, idle=800+50=850
		"/proc/stat": "cpu 100 0 50 800 50 0 0 0 0 0\n",
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.Tick()

	// Normal tick: total=1100 (+100), idle=850+50=900 (+50) -> 50%
	now = now.Add(2 * time.Second)
	proc.set("/proc/stat", "cpu 130 0 70 850 50 0 0 0 0 0\n")
	s := m.Tick()
	if s.CPUPercent < 49.9 || s.CPUPercent > 50.1 {
		t.Fatalf("normal cpuPct=%f want 50", s.CPUPercent)
	}

	// Linux iowait jitter: cur.idle decreases (900 -> 890) while total increases (1100 -> 1110).
	now = now.Add(2 * time.Second)
	proc.set("/proc/stat", "cpu 150 0 70 850 40 0 0 0 0 0\n")
	s = m.Tick()
	if s.CPUPercent < 0 || s.CPUPercent > 100 {
		t.Fatalf("iowait rollback produced out-of-range cpuPct=%f", s.CPUPercent)
	}

	// Idle delta > total delta (e.g. counter jitter where di=20 > dt=10): must clamp to 0%, never uint64-underflow.
	now = now.Add(2 * time.Second)
	proc.set("/proc/stat", "cpu 140 0 70 870 40 0 0 0 0 0\n")
	s = m.Tick()
	if s.CPUPercent != 0 {
		t.Fatalf("di>dt produced cpuPct=%f want 0", s.CPUPercent)
	}

	// Total counter regression: must not underflow.
	now = now.Add(2 * time.Second)
	proc.set("/proc/stat", "cpu 100 0 50 800 30 0 0 0 0 0\n")
	s = m.Tick()
	if s.CPUPercent < 0 || s.CPUPercent > 100 {
		t.Fatalf("total regression produced out-of-range cpuPct=%f", s.CPUPercent)
	}
}

func TestMonitorPCDNAlertReleasesLockBeforeCallback(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(0, 0),
		"/proc/meminfo":   "MemTotal: 1 kB\nMemAvailable: 1 kB\n",
		"/proc/stat":      "cpu 1 0 0 1 0 0 0 0 0 0\n",
	}}
	var m *Monitor
	var gotAlert bool
	var wanInCallback model.WANStatus
	m = NewMonitor(proc, "ppp0", func() time.Time { return now }, func(e model.Event) {
		gotAlert = true
		// Calling Monitor methods synchronously inside alert would deadlock if m.mu were still held.
		wanInCallback = m.WAN()
		_, _ = m.Snapshot()
		_ = m.History()
	})
	m.SetPCDN(PCDNConfig{Enabled: true, RatioThreshold: 0.8, MinUploadMiB: 1, WindowMinutes: 60})
	m.mu.Lock()
	m.buckets.Add(model.TrafficBucket{Time: now.Add(-time.Minute), RxBytes: 1 << 20, TxBytes: 2 << 20})
	m.mu.Unlock()

	done := make(chan struct{})
	go func() {
		m.Tick()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Monitor.Tick deadlocked while holding m.mu across alert callback")
	}
	if !gotAlert || !wanInCallback.PCDNAlert {
		t.Fatalf("alert=%v wanInCallback=%+v", gotAlert, wanInCallback)
	}
}

// ---- Telegram proxy fallback & SSRF redirect guard ----

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNotifyTelegramFallsBackToProxyOnTransportError(t *testing.T) {
	var proxyHits atomic.Int32
	var gotPath, gotChat string
	proxyTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		gotPath = r.URL.Path
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotChat, _ = body["chat_id"].(string)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxyTarget.Close()

	var directHits atomic.Int32
	directClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			directHits.Add(1)
			return nil, errors.New("dial tcp 149.154.167.220:443: connection reset by peer")
		}),
	}
	cfg := config.NotificationConfig{
		CooldownMinutes: 5,
		Telegram:        config.ChannelConfig{Enabled: true, Token: "TG_SUPER_SECRET", ChatID: "12345"},
	}
	c := NewCenter(cfg, directClient, Endpoints{Telegram: proxyTarget.URL + "/"}, time.Now)
	c.SetProxyClient(func(_ context.Context) *http.Client {
		return proxyTarget.Client()
	})
	if err := c.SendTest(context.Background(), "telegram"); err != nil {
		t.Fatalf("SendTest via proxy fallback failed: %v", err)
	}
	if directHits.Load() != 1 || proxyHits.Load() != 1 {
		t.Fatalf("directHits=%d proxyHits=%d", directHits.Load(), proxyHits.Load())
	}
	if gotPath != "/botTG_SUPER_SECRET/sendMessage" || gotChat != "12345" {
		t.Fatalf("path=%q chat=%q", gotPath, gotChat)
	}
}

func TestNotifyTelegramDoesNotRetryProxyOnHTTPStatus(t *testing.T) {
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer directSrv.Close()

	var proxyCalled atomic.Int32
	cfg := config.NotificationConfig{
		Telegram: config.ChannelConfig{Enabled: true, Token: "BADTOKEN", ChatID: "1"},
	}
	c := NewCenter(cfg, directSrv.Client(), Endpoints{Telegram: directSrv.URL + "/"}, time.Now)
	c.SetProxyClient(func(_ context.Context) *http.Client {
		proxyCalled.Add(1)
		return directSrv.Client()
	})
	err := c.SendTest(context.Background(), "telegram")
	if err == nil || !strings.Contains(err.Error(), "http 401") {
		t.Fatalf("err=%v want http 401", err)
	}
	if proxyCalled.Load() != 0 {
		t.Fatalf("proxy fallback should not run on HTTP 401, calls=%d", proxyCalled.Load())
	}
}

func TestNotifyTelegramFallbackErrorsNeverLeakToken(t *testing.T) {
	failClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("post " + r.URL.String() + ": connection refused")
		}),
	}
	cfg := config.NotificationConfig{
		Telegram: config.ChannelConfig{Enabled: true, Token: "SECRET_BOT_KEY_999", ChatID: "1"},
	}
	c := NewCenter(cfg, failClient, Endpoints{Telegram: "https://api.telegram.org/"}, time.Now)

	// Nil proxy client fallback.
	c.SetProxyClient(func(context.Context) *http.Client { return nil })
	err := c.SendTest(context.Background(), "telegram")
	if err == nil || strings.Contains(err.Error(), "SECRET_BOT_KEY_999") {
		t.Fatalf("nil-proxy error leaked secret or was nil: %v", err)
	}

	// Failing proxy client fallback.
	c.SetProxyClient(func(context.Context) *http.Client { return failClient })
	err = c.SendTest(context.Background(), "telegram")
	if err == nil || strings.Contains(err.Error(), "SECRET_BOT_KEY_999") {
		t.Fatalf("failing-proxy error leaked secret or was nil: %v", err)
	}
}

func TestNotifyRejectsRedirectsSSRF(t *testing.T) {
	var internalHits atomic.Int32
	internalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		internalHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer internalSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internalSrv.URL+"/configs", http.StatusFound)
	}))
	defer redirectSrv.Close()

	// Both direct client (with CheckRedirect nil) and proxy client must refuse redirects.
	cfg := config.NotificationConfig{
		Webhook:  config.ChannelConfig{Enabled: true, URL: redirectSrv.URL},
		Telegram: config.ChannelConfig{Enabled: true, Token: "TOK", ChatID: "1"},
	}
	c := NewCenter(cfg, &http.Client{Timeout: 2 * time.Second}, Endpoints{Telegram: redirectSrv.URL + "/"}, time.Now)
	if err := c.SendTest(context.Background(), "webhook"); err == nil || !strings.Contains(err.Error(), "http 302") {
		t.Fatalf("webhook redirect not blocked: %v", err)
	}
	// Force Telegram through proxy client that also has CheckRedirect == nil.
	c.client = &http.Client{
		Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("direct blocked")
		}),
	}
	c.SetProxyClient(func(context.Context) *http.Client {
		return &http.Client{Timeout: 2 * time.Second}
	})
	if err := c.SendTest(context.Background(), "telegram"); err == nil || !strings.Contains(err.Error(), "http 302") {
		t.Fatalf("telegram proxy redirect not blocked: %v", err)
	}
	if internalHits.Load() != 0 {
		t.Fatalf("redirect reached internal target %d times", internalHits.Load())
	}
}

func TestNotifyPushPlusTopicForwarding(t *testing.T) {
	var mu sync.Mutex
	var gotBodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		mu.Lock()
		gotBodies = append(gotBodies, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.NotificationConfig{
		CooldownMinutes: 5,
		PushPlus:        config.ChannelConfig{Enabled: true, Token: "PP_TOKEN", Topic: "ops-group"},
	}
	c := NewCenter(cfg, srv.Client(), Endpoints{PushPlus: srv.URL}, time.Now)
	if err := c.SendTest(context.Background(), "pushplus"); err != nil {
		t.Fatalf("SendTest with topic failed: %v", err)
	}

	// Clearing Topic must omit the "topic" key from the PushPlus payload.
	cfg.PushPlus.Topic = ""
	c.Update(cfg)
	if err := c.SendTest(context.Background(), "pushplus"); err != nil {
		t.Fatalf("SendTest without topic failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotBodies) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(gotBodies))
	}
	if gotBodies[0]["token"] != "PP_TOKEN" || gotBodies[0]["topic"] != "ops-group" || gotBodies[0]["template"] != "txt" {
		t.Fatalf("first PushPlus payload missing topic: %+v", gotBodies[0])
	}
	if _, hasTopic := gotBodies[1]["topic"]; hasTopic {
		t.Fatalf("second PushPlus payload should omit empty topic: %+v", gotBodies[1])
	}
}

// ---- IPv6Guard BE5100 4B8 FORWARD ordering ----

func TestIPv6GuardInsertsBeforeFWForwardAndRelocatesLegacy(t *testing.T) {
	f := newCmdFake()
	// Mirror real BE5100 4B8 stock ip6tables filter FORWARD chain where fwforward
	// drops all new inbound WAN IPv6 traffic ("-A fwforward -m devwl -j DROP").
	f.tables["filter"]["FORWARD"] = [][]string{
		{"-j", "IsolateLocalForward"},
		{"-j", "fwforward_pre"},
		{"-j", "fwforward"},
	}
	g := NewIPv6Guard(f)
	ctx := context.Background()
	rules := []config.IPv6Rule{
		{ID: "nas", Name: "NAS", Suffix: "::abcd:1234", Ports: []int{443}, Proto: "tcp", Enabled: true},
	}
	if err := g.Apply(ctx, rules); err != nil {
		t.Fatal(err)
	}
	fwd := f.rules("FORWARD")
	idxAllow, idxFW := -1, -1
	for i, r := range fwd {
		target := jumpTo(append([]string{"-A", "FORWARD"}, r...))
		if target == IPv6Chain {
			idxAllow = i
		}
		if target == "fwforward" {
			idxFW = i
		}
	}
	if idxAllow == -1 || idxFW == -1 || idxAllow >= idxFW {
		t.Fatalf("ZTEPLUS_IPV6_ALLOW (idx=%d) must precede fwforward (idx=%d): %v", idxAllow, idxFW, fwd)
	}

	// Second Apply must be idempotent (no duplicate jump).
	if err := g.Apply(ctx, rules); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range f.rules("FORWARD") {
		if jumpTo(append([]string{"-A", "FORWARD"}, r...)) == IPv6Chain {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected 1 FORWARD jump, got %d: %v", count, f.rules("FORWARD"))
	}

	// Simulate an upgraded router with a legacy trailing "-A FORWARD -j ZTEPLUS_IPV6_ALLOW"
	// placed AFTER fwforward. Apply must delete it by exact spec and re-insert before fwforward.
	f.mu.Lock()
	f.tables["filter"]["FORWARD"] = [][]string{
		{"-j", "IsolateLocalForward"},
		{"-j", "fwforward"},
		{"-j", IPv6Chain},
	}
	f.mu.Unlock()
	if err := g.Apply(ctx, rules); err != nil {
		t.Fatal(err)
	}
	if f.numeric {
		t.Fatal("numeric deletion used while relocating legacy jump")
	}
	fwd = f.rules("FORWARD")
	idxAllow, idxFW = -1, -1
	count = 0
	for i, r := range fwd {
		target := jumpTo(append([]string{"-A", "FORWARD"}, r...))
		if target == IPv6Chain {
			idxAllow = i
			count++
		}
		if target == "fwforward" {
			idxFW = i
		}
	}
	if count != 1 || idxAllow >= idxFW {
		t.Fatalf("legacy jump not relocated before fwforward: count=%d allow=%d fw=%d rules=%v", count, idxAllow, idxFW, fwd)
	}
}
