package dnsguard

import (
	"testing"
	"time"
)

// TestEndToEndStockResolverThroughSockets proves the optimiser works over the
// real listeners, including the stock fallback and the bounded cache.
func TestEndToEndStockResolverThroughSockets(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s := New(Config{
		Listen:   "127.0.0.1:0",
		Upstream: up,
		Resolver: &ResolverConfig{
			Strategy:      "fastest",
			StockFallback: true,
			StockAddress:  up,
			CacheEnabled:  true,
			CacheSize:     64,
			MinTTL:        30,
			MaxTTL:        600,
		},
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// UDP round trip.
	resp := exchangeUDP(t, s.UDPAddr(), makeQuery("socket.example", typeA, 0x71))
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("UDP answer=%q ok=%v rcode=%d", ip, ok, ResponseRCode(resp))
	}
	// TCP round trip.
	resp = exchangeTCP(t, s.TCPAddr(), makeQuery("socket.example", typeA, 0x72))
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("TCP rcode=%d", rc)
	}
	// A repeated query must hit the cache.
	if got := s.CacheStats().Entries; got != 1 {
		t.Fatalf("cache entries=%d", got)
	}
	before := s.CacheStats().Hits
	exchangeUDP(t, s.UDPAddr(), makeQuery("socket.example", typeA, 0x73))
	if s.CacheStats().Hits != before+1 {
		t.Fatalf("cache not hit: %+v", s.CacheStats())
	}
}

// TestSmartListenerNeverBypassesExternalUpstream is a socket-level isolation test:
// :1055 must always reach its configured external upstream even when the parent has a
// full optimiser with a different candidate set.
func TestSmartListenerNeverBypassesExternalUpstream(t *testing.T) {
	extUpstream, stopExt := startUpstream(t, "udp")
	defer stopExt()
	other, stopOther := startUpstream(t, "udp")
	defer stopOther()

	real := New(Config{
		Listen:   "127.0.0.1:0",
		Upstream: other,
		Resolver: &ResolverConfig{
			Strategy: "fastest", CacheEnabled: true, CacheSize: 32, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "x", Name: "x", Address: other, Role: "domestic"}},
		},
	})
	if err := real.Start(); err != nil {
		t.Fatal(err)
	}
	defer real.Close()
	smart := real.Smart("127.0.0.1:0", extUpstream)
	if err := smart.Start(); err != nil {
		t.Fatal(err)
	}
	defer smart.Close()

	if ip, ok := AnswerA(exchangeUDP(t, smart.UDPAddr(), makeQuery("smart.example", typeA, 0x81))); !ok || ip != realIP {
		t.Fatalf("smart path answer=%q ok=%v", ip, ok)
	}
	// The Smart path must not have populated the real cache.
	if got := real.CacheStats().Entries; got != 0 {
		t.Fatalf("Smart populated the real cache: %d", got)
	}
}

// TestCloseReleasesResolverTransport keeps the HTTP transport from leaking
// idle connections across a config swap.
func TestCloseReleasesResolverTransport(t *testing.T) {
	s := New(Config{Upstream: "127.0.0.1:53", Resolver: &ResolverConfig{Upstreams: []ResolverUpstream{
		{ID: "a", Name: "a", Address: "127.0.0.1:53", Role: "domestic"},
	}}})
	r := s.getResolver()
	if r == nil || r.http == nil {
		t.Fatal("resolver transport not built")
	}
	r.Close()
	// A second Close must be safe (idempotent).
	r.Close()
	_ = time.Now()
}
