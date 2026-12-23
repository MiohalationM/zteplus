package dnsguard

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startDoHServer serves RFC 8484 POSTs over TLS with the test CA.
func startDoHServer(t *testing.T, ca *testCA, handler func(query []byte) []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("DoH method=%s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("DoH content-type=%q", ct)
		}
		if acc := r.Header.Get("Accept"); acc != "application/dns-message" {
			t.Errorf("DoH accept=%q", acc)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		resp := handler(body)
		if resp == nil {
			http.Error(w, "boom", 502)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// startDoTServer serves length-prefixed DNS over TLS.
func startDoTServer(t *testing.T, ca *testCA, handler func(query []byte) []byte) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{ca.cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				resp := handler(query)
				if resp == nil {
					return
				}
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func doHClient(ca *testCA) *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: ca.pool, ServerName: "127.0.0.1"},
			ForceAttemptHTTP2: true,
		},
	}
}

func TestDoHTransport(t *testing.T) {
	ca := newTestCA(t)
	srv := startDoHServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	s := New(Config{
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "fastest",
			Upstreams: []ResolverUpstream{
				{ID: "doh", Name: "test DoH", Address: srv.URL + "/dns-query", Role: "domestic"},
			},
		},
		HTTPClient: doHClient(ca),
		RootCAs:    ca.pool,
	})
	resp := s.Process(makeQuery("doh.example", typeA, 0x11), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
	health := s.UpstreamHealth()
	if len(health) != 1 || health[0].Queries != 1 || health[0].Errors != 0 {
		t.Fatalf("health=%+v", health)
	}
	if health[0].EWMAMS <= 0 {
		t.Fatalf("ewma not recorded: %+v", health[0])
	}
}

func TestDoTTransport(t *testing.T) {
	ca := newTestCA(t)
	addr := startDoTServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	s := New(Config{
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "fastest",
			Upstreams: []ResolverUpstream{
				{ID: "dot", Name: "test DoT", Address: "tls://" + addr, Role: "domestic"},
			},
		},
		RootCAs: ca.pool,
	})
	resp := s.Process(makeQuery("dot.example", typeA, 0x12), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
}

// TestCAFileIsPreferredOverSystemRoots proves the BE5100 bundle path is used.
func TestCAFileIsPreferredOverSystemRoots(t *testing.T) {
	ca := newTestCA(t)
	srv := startDoHServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	// No injected pool: the resolver must load caFile itself.
	s := New(Config{
		Upstream: "127.0.0.1:53",
		CAFile:   ca.caFile,
		Resolver: &ResolverConfig{
			Upstreams: []ResolverUpstream{
				{ID: "doh", Name: "test DoH", Address: srv.URL + "/dns-query", Role: "domestic"},
			},
		},
	})
	if s.getResolver().roots == nil {
		t.Fatal("ca-certificates.crt was not loaded")
	}
	resp := s.Process(makeQuery("ca.example", typeA, 0x13), "127.0.0.1", "udp")
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("CA-file DoH failed: rcode=%d", ResponseRCode(resp))
	}
}

func TestUDPTransportWithResolver(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s := New(Config{
		Upstream: up,
		Resolver: &ResolverConfig{
			Upstreams: []ResolverUpstream{{ID: "udp", Name: "plain", Address: up, Role: "domestic"}},
		},
	})
	resp := s.Process(makeQuery("udp.example", typeA, 0x14), "127.0.0.1", "udp")
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v rcode=%d", ip, ok, ResponseRCode(resp))
	}
}

// flakyUpstream answers with a fixed delay or fails outright.
type flakyUpstream struct {
	addr  string
	delay time.Duration
	fail  atomic.Bool
	calls atomic.Int32
	stop  func()
}

func startFlakyUpstream(t *testing.T, delay time.Duration) *flakyUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &flakyUpstream{addr: pc.LocalAddr().String(), delay: delay, stop: func() { _ = pc.Close() }}
	t.Cleanup(f.stop)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.calls.Add(1)
			if f.fail.Load() {
				continue // never answer
			}
			query := append([]byte(nil), buf[:n]...)
			delay := f.delay
			go func() {
				if delay > 0 {
					time.Sleep(delay)
				}
				_, _ = pc.WriteTo(answerFor(query, net.ParseIP(realIP)), addr)
			}()
		}
	}()
	return f
}

func TestFastestPrefersLowestEWMA(t *testing.T) {
	fast := startFlakyUpstream(t, 0)
	slow := startFlakyUpstream(t, 120*time.Millisecond)
	s := New(Config{
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "fastest",
			Upstreams: []ResolverUpstream{
				{ID: "slow", Name: "slow", Address: slow.addr, Role: "domestic"},
				{ID: "fast", Name: "fast", Address: fast.addr, Role: "domestic"},
			},
		},
	})
	for i := 0; i < 6; i++ {
		resp := s.Process(makeQuery("rank.example", typeA, uint16(i+1)), "127.0.0.1", "udp")
		if rc := ResponseRCode(resp); rc != 0 {
			t.Fatalf("rcode=%d", rc)
		}
	}
	health := s.UpstreamHealth()
	byID := map[string]Health{}
	for _, h := range health {
		byID[h.ID] = h
	}
	if byID["fast"].EWMAMS > byID["slow"].EWMAMS {
		t.Fatalf("fast not preferred: %+v", health)
	}
	if fast.calls.Load() == 0 || slow.calls.Load() == 0 {
		t.Fatalf("both upstreams should have been used: fast=%d slow=%d", fast.calls.Load(), slow.calls.Load())
	}
}

func TestFastestFailsOverOnError(t *testing.T) {
	dead := startFlakyUpstream(t, 0)
	dead.fail.Store(true)
	good := startFlakyUpstream(t, 0)
	s := New(Config{
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "fastest",
			Upstreams: []ResolverUpstream{
				{ID: "dead", Name: "dead", Address: dead.addr, Role: "domestic"},
				{ID: "good", Name: "good", Address: good.addr, Role: "domestic"},
			},
		},
	})
	// Give the dead upstream the best EWMA so it is tried first.
	s.getResolver().upstreams[0].metrics.recordSuccess(time.Millisecond, time.Now())
	resp := s.Process(makeQuery("failover.example", typeA, 0x21), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if good.calls.Load() == 0 {
		t.Fatal("fallback upstream never used")
	}
}

func TestRaceStrategy(t *testing.T) {
	a := startFlakyUpstream(t, 90*time.Millisecond)
	b := startFlakyUpstream(t, 5*time.Millisecond)
	s := New(Config{
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "race",
			Upstreams: []ResolverUpstream{
				{ID: "a", Name: "a", Address: a.addr, Role: "domestic"},
				{ID: "b", Name: "b", Address: b.addr, Role: "domestic"},
			},
		},
	})
	start := time.Now()
	resp := s.Process(makeQuery("race.example", typeA, 0x31), "127.0.0.1", "udp")
	elapsed := time.Since(start)
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if elapsed > 80*time.Millisecond {
		t.Fatalf("race waited for the slow candidate: %v", elapsed)
	}
	if a.calls.Load() == 0 || b.calls.Load() == 0 {
		t.Fatalf("race did not fan out: a=%d b=%d", a.calls.Load(), b.calls.Load())
	}
}

func TestFailoverFollowsConfigOrder(t *testing.T) {
	first := startFlakyUpstream(t, 0)
	second := startFlakyUpstream(t, 0)
	s := New(Config{
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "failover",
			Upstreams: []ResolverUpstream{
				{ID: "first", Name: "first", Address: first.addr, Role: "domestic"},
				{ID: "second", Name: "second", Address: second.addr, Role: "domestic"},
			},
		},
	})
	// Make the second candidate look faster: failover must still use #1.
	s.getResolver().upstreams[1].metrics.recordSuccess(time.Millisecond, time.Now())
	for i := 0; i < 3; i++ {
		s.Process(makeQuery("order.example", typeA, uint16(i+1)), "127.0.0.1", "udp")
	}
	if first.calls.Load() == 0 || second.calls.Load() != 0 {
		t.Fatalf("failover order violated: first=%d second=%d", first.calls.Load(), second.calls.Load())
	}
}

func TestCircuitBreakerTripsAfterThreeFailuresAndRecovers(t *testing.T) {
	bad := startFlakyUpstream(t, 0)
	bad.fail.Store(true)
	good := startFlakyUpstream(t, 0)
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	s := New(Config{
		Now:      clock,
		Upstream: "127.0.0.1:53",
		Resolver: &ResolverConfig{
			Strategy: "failover",
			Upstreams: []ResolverUpstream{
				{ID: "bad", Name: "bad", Address: bad.addr, Role: "domestic"},
				{ID: "good", Name: "good", Address: good.addr, Role: "domestic"},
			},
		},
	})
	s.now = clock
	r := s.getResolver()
	r.now = clock
	for i := 0; i < 3; i++ {
		s.Process(makeQuery("breaker.example", typeA, uint16(i+1)), "127.0.0.1", "udp")
	}
	badHealth := findHealth(t, s.UpstreamHealth(), "bad")
	if !badHealth.Tripped || badHealth.ConsecutiveFails < failThreshold {
		t.Fatalf("breaker did not trip: %+v", badHealth)
	}
	before := bad.calls.Load()
	// While tripped, failover must skip the bad upstream entirely.
	for i := 0; i < 3; i++ {
		s.Process(makeQuery("breaker.example", typeA, uint16(10+i)), "127.0.0.1", "udp")
	}
	if got := bad.calls.Load(); got != before {
		t.Fatalf("tripped upstream was still queried: %d -> %d", before, got)
	}
	// Advance past the cooldown: the breaker must let it try again.
	mu.Lock()
	now = now.Add(cooldownPeriod + time.Second)
	mu.Unlock()
	bad.fail.Store(false)
	s.Process(makeQuery("breaker.example", typeA, 0x40), "127.0.0.1", "udp")
	badHealth = findHealth(t, s.UpstreamHealth(), "bad")
	if badHealth.Tripped {
		t.Fatalf("breaker did not reset after cooldown: %+v", badHealth)
	}
}

func TestAllTrippedStillUsesStockFallback(t *testing.T) {
	dead1 := startFlakyUpstream(t, 0)
	dead1.fail.Store(true)
	dead2 := startFlakyUpstream(t, 0)
	dead2.fail.Store(true)
	stock, stop := startUpstream(t, "udp")
	defer stop()
	s := New(Config{
		Upstream: stock,
		Resolver: &ResolverConfig{
			Strategy:      "fastest",
			StockFallback: true,
			StockAddress:  stock,
			Upstreams: []ResolverUpstream{
				{ID: "d1", Name: "d1", Address: dead1.addr, Role: "domestic"},
				{ID: "d2", Name: "d2", Address: dead2.addr, Role: "domestic"},
			},
		},
	})
	resp := s.Process(makeQuery("allbad.example", typeA, 0x51), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("stock fallback failed: rcode=%d", rc)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q", ip)
	}
}

func findHealth(t *testing.T, list []Health, id string) Health {
	t.Helper()
	for _, h := range list {
		if h.ID == id {
			return h
		}
	}
	t.Fatalf("upstream %s missing from %+v", id, list)
	return Health{}
}

func TestBootstrapResolverAvoidsResolvConf(t *testing.T) {
	// The bootstrap hook must be used for a hostname DoT upstream.
	ca := newTestCA(t)
	addr := startDoTServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	s := New(Config{
		Upstream: "127.0.0.1:53",
		RootCAs:  ca.pool,
		Bootstrap: func(_ context.Context, host string) ([]string, error) {
			calls.Add(1)
			if host != "dns.test" {
				t.Errorf("bootstrap host=%q", host)
			}
			return []string{"127.0.0.1"}, nil
		},
		Resolver: &ResolverConfig{
			Upstreams: []ResolverUpstream{
				{ID: "dot", Name: "dot", Address: "tls://dns.test:" + port, Role: "domestic"},
			},
		},
	})
	resp := s.Process(makeQuery("boot.example", typeA, 0x61), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("bootstrap DoT failed: rcode=%d", rc)
	}
	if calls.Load() == 0 {
		t.Fatal("bootstrap resolver was never consulted")
	}
}

func TestAnswerIPs(t *testing.T) {
	resp := answerFor(makeQuery("ips.example", typeA, 1), net.ParseIP("192.0.2.7"))
	if got := AnswerIPs(resp); len(got) != 1 || got[0] != "192.0.2.7" {
		t.Fatalf("answers=%v", got)
	}
	if got := AnswerIPs([]byte{1, 2}); got != nil {
		t.Fatalf("short message answers=%v", got)
	}
}

func TestParseUpstreamShapes(t *testing.T) {
	for _, tc := range []struct {
		addr string
		kind int
	}{
		{"https://223.5.5.5/dns-query", kindDoH},
		{"tls://1.12.12.12:853", kindDoT},
		{"tls://1.12.12.12", kindDoT},
		{"192.168.5.1:53", kindPlain},
	} {
		u, err := parseUpstream(ResolverUpstream{ID: "x", Address: tc.addr})
		if err != nil || u.kind != tc.kind {
			t.Fatalf("%s: kind=%d err=%v", tc.addr, u.kind, err)
		}
	}
	if _, err := parseUpstream(ResolverUpstream{ID: "x", Address: "not-an-endpoint"}); err == nil {
		t.Fatal("garbage upstream accepted")
	}
}

func TestApplyResolverConfigSwapsAndClearsCache(t *testing.T) {
	up1, stop1 := startUpstream(t, "udp")
	defer stop1()
	s := New(Config{
		Upstream: up1,
		Resolver: &ResolverConfig{
			CacheEnabled: true, CacheSize: 64, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "a", Name: "a", Address: up1, Role: "domestic"}},
		},
	})
	s.Process(makeQuery("swap.example", typeA, 1), "127.0.0.1", "udp")
	if got := s.CacheStats().Entries; got != 1 {
		t.Fatalf("cache entries=%d", got)
	}
	up2, stop2 := startUpstream(t, "udp")
	defer stop2()
	if err := s.ApplyResolverConfig(ResolverConfig{
		Strategy: "race", CacheEnabled: false,
		Upstreams: []ResolverUpstream{{ID: "b", Name: "b", Address: up2, Role: "domestic"}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.CacheStats().Entries; got != 0 {
		t.Fatalf("cache not cleared on swap: %d", got)
	}
	health := s.UpstreamHealth()
	if len(health) != 1 || health[0].ID != "b" {
		t.Fatalf("health=%+v", health)
	}
	resp := s.Process(makeQuery("swap.example", typeA, 2), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if err := s.ApplyResolverConfig(ResolverConfig{Strategy: "bogus"}); err == nil {
		t.Fatal("invalid strategy accepted")
	}
	if err := s.ApplyResolverConfig(ResolverConfig{Upstreams: []ResolverUpstream{{ID: "x", Address: "garbage"}}}); err == nil {
		t.Fatal("invalid address accepted")
	}
	if !strings.Contains(s.UpstreamHealth()[0].Address, up2) {
		t.Fatal("failed swap clobbered the running config")
	}
}

func TestFastestRanksFailingUnmeasuredBehindHealthy(t *testing.T) {
	r, err := newResolver(ResolverConfig{
		Strategy: "fastest",
		Upstreams: []ResolverUpstream{
			{ID: "failing", Name: "failing", Address: "127.0.0.1:10001", Role: "domestic"},
			{ID: "healthy", Name: "healthy", Address: "127.0.0.1:10002", Role: "domestic"},
		},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// One failure without any prior success must not outrank a measured healthy upstream.
	r.upstreams[0].metrics.recordFailure(errors.New("timeout"), now)
	r.upstreams[1].metrics.recordSuccess(15*time.Millisecond, now)
	ord := r.ordered()
	if len(ord) != 2 || ord[0].id != "healthy" {
		t.Fatalf("expected healthy first, got %q then %q", ord[0].id, ord[1].id)
	}
}

func TestApplyResolverConfigConcurrentRace(t *testing.T) {
	up1, stop1 := startUpstream(t, "udp")
	defer stop1()
	up2, stop2 := startUpstream(t, "udp")
	defer stop2()
	s := New(Config{
		Upstream: up1,
		Resolver: &ResolverConfig{
			Strategy: "fastest", CacheEnabled: true, CacheSize: 64, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "a", Name: "a", Address: up1, Role: "domestic"}},
		},
	})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					resp := s.Process(makeQuery("race-swap.example", typeA, uint16(id*100+i)), "127.0.0.1", "udp")
					if ResponseRCode(resp) != 0 {
						t.Errorf("unexpected rcode=%d", ResponseRCode(resp))
						return
					}
				}
			}
		}(g)
	}
	for i := 0; i < 12; i++ {
		addr := up1
		uid := "a"
		if i%2 == 1 {
			addr = up2
			uid = "b"
		}
		if err := s.ApplyResolverConfig(ResolverConfig{
			Strategy: "fastest", CacheEnabled: true, CacheSize: 64, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: uid, Name: uid, Address: addr, Role: "domestic"}},
		}); err != nil {
			t.Fatalf("ApplyResolverConfig #%d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
}
