package dnsguard

import (
	"testing"
)

// TestStockOnlyInstallDoesNotReportRetries guards the recovered-today counter:
// a fresh install with only the factory resolver must not mark every answer as
// "retried".
func TestStockOnlyInstallDoesNotReportRetries(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s := New(Config{
		Upstream: up,
		Resolver: &ResolverConfig{
			Strategy:      "fastest",
			StockFallback: true,
			StockAddress:  up,
			CacheEnabled:  true, CacheSize: 32, MinTTL: 30, MaxTTL: 600,
		},
	})
	s.Process(makeQuery("stockonly.example", typeA, 1), "127.0.0.1", "udp")
	entries := s.Entries(1)
	if len(entries) != 1 || entries[0].Retried {
		t.Fatalf("stock-only query marked retried: %+v", entries)
	}
	if st := s.Stats(); st.RecoveredToday != 0 {
		t.Fatalf("recovered counter inflated: %d", st.RecoveredToday)
	}
}

// TestStockRetryIsReportedWhenUpstreamsFail proves the counter still works when
// a configured upstream really did fail first.
func TestStockRetryIsReportedWhenUpstreamsFail(t *testing.T) {
	dead := startFlakyUpstream(t, 0)
	dead.fail.Store(true)
	stock, stop := startUpstream(t, "udp")
	defer stop()
	s := New(Config{
		Upstream: stock,
		Resolver: &ResolverConfig{
			Strategy:      "fastest",
			StockFallback: true,
			StockAddress:  stock,
			CacheEnabled:  false,
			Upstreams:     []ResolverUpstream{{ID: "dead", Name: "dead", Address: dead.addr, Role: "domestic"}},
		},
	})
	s.Process(makeQuery("retry.example", typeA, 2), "127.0.0.1", "udp")
	entries := s.Entries(1)
	if len(entries) != 1 || !entries[0].Retried {
		t.Fatalf("stock fallback not reported as a retry: %+v", entries)
	}
}
