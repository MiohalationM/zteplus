package dnsguard

import "testing"

func BenchmarkDNSBlocked(b *testing.B) {
	s := New(Config{Blacklist: []string{"ads.example"}})
	query := makeQuery("img.cdn.ads.example", typeA, 123)
	b.ReportAllocs()
	for b.Loop() {
		if ResponseRCode(s.Process(query, "192.0.2.10", "udp")) != rcodeNXDomain {
			b.Fatal("expected NXDOMAIN")
		}
	}
}
