package dnsguard

import (
	"net"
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

// TestStockAnswersAfterUpstreamsUseUpBudget covers a race that times out and a
// third upstream that spends the rest of queryBudget: stock must still answer.
func TestStockAnswersAfterUpstreamsUseUpBudget(t *testing.T) {
	stock, stop := startUpstream(t, "udp")
	defer stop()
	cfg := ResolverConfig{Strategy: "race", StockFallback: true, StockAddress: stock}
	for _, id := range []string{"a", "b", "c"} {
		silent, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		cfg.Upstreams = append(cfg.Upstreams, ResolverUpstream{ID: id, Address: silent.LocalAddr().String(), Role: "domestic"})
	}
	s := New(Config{Upstream: stock, Resolver: &cfg})
	s.Process(makeQuery("budget.example", typeA, 3), "127.0.0.1", "udp")
	if e := s.Entries(1); len(e) != 1 || e[0].Upstream != "stock" || !e[0].Retried {
		t.Fatalf("stock did not answer after upstream timeouts: %+v", e)
	}
}
