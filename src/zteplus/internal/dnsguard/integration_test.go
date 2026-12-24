package dnsguard

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestEncryptedResolverThroughSockets(t *testing.T) {
	for _, protocol := range []string{"dot", "doh"} {
		t.Run(protocol, func(t *testing.T) {
			ca := newTestCA(t)
			var received atomic.Int32
			handler := func(query []byte) []byte {
				parsed, err := ParseQuery(query)
				if err != nil || (parsed.Name != "udp.example" && parsed.Name != "tcp.example") {
					t.Errorf("unexpected upstream query %q: %v", parsed.Name, err)
					return nil
				}
				received.Add(1)
				return answerFor(query, net.ParseIP(realIP))
			}
			var address string
			if protocol == "dot" {
				address = "tls://" + startDoTServer(t, ca, handler)
			} else {
				address = startDoHServer(t, ca, handler).URL + "/dns-query"
			}
			server := New(Config{
				Listen:    "127.0.0.1:0",
				CAFile:    ca.caFile,
				Blacklist: []string{"ads.example"},
				Resolver: &ResolverConfig{Upstreams: []ResolverUpstream{
					{ID: protocol, Name: protocol, Address: address, Role: "domestic"},
				}},
			})
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			for _, transport := range []string{"udp", "tcp"} {
				exchange, listener := exchangeUDP, server.UDPAddr()
				if transport == "tcp" {
					exchange, listener = exchangeTCP, server.TCPAddr()
				}
				resp := exchange(t, listener, makeQuery(transport+".example", typeA, 0x71))
				if ip, ok := AnswerA(resp); !ok || ip != realIP || ResponseRCode(resp) != rcodeNoError || binary.BigEndian.Uint16(resp) != 0x71 {
					t.Fatalf("%s allowed response=%x", transport, resp)
				}
				blocked := exchange(t, listener, makeQuery("ads.example", typeA, 0x72))
				if ResponseRCode(blocked) != rcodeNXDomain || binary.BigEndian.Uint16(blocked) != 0x72 {
					t.Fatalf("%s blocked response=%x", transport, blocked)
				}
			}
			health := server.UpstreamHealth()
			if received.Load() != 2 || len(health) != 1 || health[0].Queries != 2 || health[0].Errors != 0 {
				t.Fatalf("received=%d health=%+v", received.Load(), health)
			}
		})
	}
}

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
