package dnsguard

import (
	"net"
	"testing"
)

func startFakeDNS(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseQueryView(buf[:n])
			if err != nil {
				continue
			}
			resp := buildDualWANStaticA(q, net.ParseIP(answerIP).To4(), 120)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func buildDualWANStaticA(q Query, ip4 net.IP, ttl uint32) []byte {
	base := BuildResponse(q, rcodeNoError)
	// Set ANCOUNT = 1.
	base[6] = 0
	base[7] = 1
	rr := []byte{
		0xc0, 0x0c, // pointer to QNAME at offset 12
		0x00, 0x01, // TYPE A
		0x00, 0x01, // CLASS IN
		byte(ttl >> 24), byte(ttl >> 16), byte(ttl >> 8), byte(ttl),
		0x00, 0x04, // RDLENGTH 4
		ip4[0], ip4[1], ip4[2], ip4[3],
	}
	return append(base, rr...)
}

func TestDualWANResolverIsolatesAnswersAndCache(t *testing.T) {
	wan1Upstream := startFakeDNS(t, "198.51.100.11")
	wan2Upstream := startFakeDNS(t, "203.0.113.22")

	s := New(Config{
		Upstream: wan1Upstream,
		Resolver: &ResolverConfig{
			Strategy:     "fastest",
			CacheEnabled: true,
			CacheSize:    64,
			MinTTL:       30,
			MaxTTL:       300,
			Upstreams: []ResolverUpstream{
				{ID: "wan1-up", Name: "WAN1 Up", Address: wan1Upstream, Role: "domestic"},
			},
		},
	})
	if err := s.ApplyWAN2ResolverConfig(&ResolverConfig{
		Strategy:     "fastest",
		CacheEnabled: true,
		CacheSize:    64,
		MinTTL:       30,
		MaxTTL:       300,
		Upstreams: []ResolverUpstream{
			{ID: "wan2-up", Name: "WAN2 Up", Address: wan2Upstream, Role: "domestic"},
		},
	}, []string{"192.0.2.50"}); err != nil {
		t.Fatalf("ApplyWAN2ResolverConfig: %v", err)
	}

	query, err := bootstrapQuery("cdn.example.com", 0x1234)
	if err != nil {
		t.Fatalf("bootstrapQuery: %v", err)
	}

	// WAN1 client resolves to WAN1 CDN IP.
	resp1 := s.Process(query, "192.0.2.10", "udp")
	ips1 := AnswerIPs(resp1)
	if len(ips1) != 1 || ips1[0] != "198.51.100.11" {
		t.Fatalf("WAN1 client got %v, want [198.51.100.11]", ips1)
	}

	// WAN2 client resolves the same domain to WAN2 CDN IP without reading WAN1 cache.
	resp2 := s.Process(query, "192.0.2.50", "udp")
	ips2 := AnswerIPs(resp2)
	if len(ips2) != 1 || ips2[0] != "203.0.113.22" {
		t.Fatalf("WAN2 client got %v, want [203.0.113.22]", ips2)
	}

	// Second query from WAN2 hits WAN2 cache, not WAN1 cache.
	_ = s.Process(query, "192.0.2.50", "udp")
	if st := s.WAN2CacheStats(); st.Entries != 1 || st.Hits != 1 {
		t.Fatalf("WAN2 cache stats = %+v, want entries=1 hits=1", st)
	}
	if st := s.CacheStats(); st.Entries != 1 || st.Hits != 0 {
		t.Fatalf("WAN1 cache stats = %+v, want entries=1 hits=0", st)
	}

	// Query logs tag WAN2 queries clearly (Entries returns chronological order):
	// [0] WAN1 upstream, [1] WAN2 upstream, [2] WAN2 cache hit.
	logs := s.Entries(5)
	if len(logs) != 3 || logs[0].Upstream != "wan1-up" || logs[1].Upstream != "wan2:wan2-up" || logs[2].Upstream != "wan2:cache" {
		t.Fatalf("unexpected log upstreams: %+v", logs)
	}

	// ClearCache frees both caches.
	if cleared := s.ClearCache(); cleared != 2 {
		t.Fatalf("ClearCache() = %d, want 2", cleared)
	}
}
