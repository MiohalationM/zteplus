package dnsguard

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// startDropUpstream binds a UDP socket that reads every datagram and never
// answers, so a plain upstream attempt can only finish when it is cancelled or
// hits its own deadline.
func startDropUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

// startBlockingDoHServer serves DoH but never answers: it blocks until the
// request context is cancelled, then reports that on `cancelled` and closes
// `entered` as soon as a request arrives.
func startBlockingDoHServer(t *testing.T, ca *testCA) (url string, entered <-chan struct{}, cancelled <-chan time.Duration) {
	t.Helper()
	enteredCh := make(chan struct{}, 1)
	cancelledCh := make(chan time.Duration, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		select {
		case enteredCh <- struct{}{}:
		default:
		}
		start := time.Now()
		<-r.Context().Done()
		select {
		case cancelledCh <- time.Since(start):
		default:
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query", enteredCh, cancelledCh
}

// startGatedUpstream answers UDP only after gate is closed, so a test can make
// the race/hedge winner finish strictly after the loser is in flight.
func startGatedUpstream(t *testing.T, gate <-chan struct{}) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			go func() {
				<-gate
				_, _ = pc.WriteTo(answerFor(query, net.ParseIP(realIP)), addr)
			}()
		}
	}()
	return pc.LocalAddr().String()
}

// TestRaceCancelsLoser proves the losing plain upstream is cancelled as soon as
// the winner answers, instead of lingering until the 2.5 s attempt deadline.
func TestRaceCancelsLoser(t *testing.T) {
	drop := startDropUpstream(t)
	good := startFlakyUpstream(t, 0)
	r, err := newResolver(ResolverConfig{
		Strategy: "race",
		Upstreams: []ResolverUpstream{
			{ID: "drop", Name: "drop", Address: drop, Role: "domestic"},
			{ID: "good", Name: "good", Address: good.addr, Role: "domestic"},
		},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	query := makeQuery("race-cancel.example", typeA, 0x91)
	loser := make(chan error, 2)
	try := func(ctx context.Context, u *upstream) ([]byte, error) {
		resp, err := r.attempt(ctx, u, query, "udp")
		if err != nil {
			loser <- err
		}
		return resp, err
	}
	start := time.Now()
	resp, err := r.race(context.Background(), r.upstreams, try)
	if err != nil {
		t.Fatalf("race failed: %v", err)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("race answer=%q ok=%v", ip, ok)
	}
	select {
	case err := <-loser:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("loser error=%v want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("loser cancelled too late: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("losing upstream was never cancelled")
	}
	dropHealth := findHealth(t, r.Health(), "drop")
	if dropHealth.Errors != 0 || dropHealth.ConsecutiveFails != 0 || dropHealth.Tripped {
		t.Fatalf("cancelled loser was penalised: %+v", dropHealth)
	}
	if dropHealth.Queries != 0 {
		t.Fatalf("cancelled loser recorded a query: %+v", dropHealth)
	}
}

// TestHedgeCancelsLoser proves the same for the hedge duplicate.
func TestHedgeCancelsLoser(t *testing.T) {
	drop := startDropUpstream(t)
	good := startFlakyUpstream(t, 0)
	r, err := newResolver(ResolverConfig{
		Strategy: "fastest",
		Upstreams: []ResolverUpstream{
			{ID: "drop", Name: "drop", Address: drop, Role: "domestic"},
			{ID: "good", Name: "good", Address: good.addr, Role: "domestic"},
		},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	query := makeQuery("hedge-cancel.example", typeA, 0x92)
	loser := make(chan error, 2)
	try := func(ctx context.Context, u *upstream) ([]byte, error) {
		resp, err := r.attempt(ctx, u, query, "udp")
		if err != nil {
			loser <- err
		}
		return resp, err
	}
	resp, err := r.hedge(context.Background(), r.upstreams[0], r.upstreams[1], try)
	if err != nil {
		t.Fatalf("hedge failed: %v", err)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("hedge answer=%q ok=%v", ip, ok)
	}
	select {
	case err := <-loser:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("loser error=%v want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("hedge loser was never cancelled")
	}
	dropHealth := findHealth(t, r.Health(), "drop")
	if dropHealth.Errors != 0 || dropHealth.ConsecutiveFails != 0 || dropHealth.Tripped {
		t.Fatalf("cancelled hedge loser was penalised: %+v", dropHealth)
	}
}

// TestRaceStrategyCancelsLoserEndToEnd drives the real exchange path: a blocked
// DoH request must be cancelled when the plain winner answers, and it must not
// trip the circuit breaker across repeated queries.
func TestRaceStrategyCancelsLoserEndToEnd(t *testing.T) {
	ca := newTestCA(t)
	dohURL, entered, cancelled := startBlockingDoHServer(t, ca)
	gate := make(chan struct{})
	good := startGatedUpstream(t, gate)
	s := New(Config{
		Upstream:   "127.0.0.1:53",
		RootCAs:    ca.pool,
		HTTPClient: doHClient(ca),
		Resolver: &ResolverConfig{
			Strategy: "race",
			Upstreams: []ResolverUpstream{
				{ID: "doh", Name: "doh", Address: dohURL, Role: "domestic"},
				{ID: "plain", Name: "plain", Address: good, Role: "domestic"},
			},
		},
	})
	// Hold the plain winner back so the blocked DoH request is definitely in
	// flight before the race resolves.
	time.AfterFunc(250*time.Millisecond, func() { close(gate) })
	resp := s.Process(makeQuery("race-e2e.example", typeA, 0xa0), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("DoH request never reached the blocking upstream")
	}
	select {
	case at := <-cancelled:
		if at > time.Second {
			t.Fatalf("DoH loser cancelled %v after the winner", at)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DoH loser request was never cancelled")
	}
	dohHealth := findHealth(t, s.UpstreamHealth(), "doh")
	if dohHealth.Errors != 0 || dohHealth.ConsecutiveFails != 0 || dohHealth.Tripped {
		t.Fatalf("cancelled DoH loser was penalised: %+v", dohHealth)
	}
	// A second query must still work and must still not trip the breaker.
	resp = s.Process(makeQuery("race-e2e.example", typeA, 0xa1), "127.0.0.1", "udp")
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("second rcode=%d", rc)
	}
	dohHealth = findHealth(t, s.UpstreamHealth(), "doh")
	if dohHealth.Errors != 0 || dohHealth.Tripped {
		t.Fatalf("repeated cancellation tripped the breaker: %+v", dohHealth)
	}
}

// TestAttemptRecordsRealTimeout keeps the cancellation exemption narrow: a
// parent deadline that expires on its own is still a genuine failure.
func TestAttemptRecordsRealTimeout(t *testing.T) {
	drop := startDropUpstream(t)
	r, err := newResolver(ResolverConfig{
		Upstreams: []ResolverUpstream{{ID: "drop", Name: "drop", Address: drop, Role: "domestic"}},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if _, err := r.attempt(ctx, r.upstreams[0], makeQuery("timeout.example", typeA, 0x93), "udp"); err == nil {
		t.Fatal("deadline attempt reported success")
	}
	h := findHealth(t, r.Health(), "drop")
	if h.Errors != 1 || h.ConsecutiveFails != 1 {
		t.Fatalf("real timeout not recorded: %+v", h)
	}
}

// TestAttemptIgnoresCallerCancellation proves an already-cancelled caller is not
// counted against the upstream.
func TestAttemptIgnoresCallerCancellation(t *testing.T) {
	drop := startDropUpstream(t)
	r, err := newResolver(ResolverConfig{
		Upstreams: []ResolverUpstream{{ID: "drop", Name: "drop", Address: drop, Role: "domestic"}},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.attempt(ctx, r.upstreams[0], makeQuery("cancel.example", typeA, 0x94), "udp"); err == nil {
		t.Fatal("cancelled attempt reported success")
	}
	h := findHealth(t, r.Health(), "drop")
	if h.Errors != 0 || h.ConsecutiveFails != 0 || h.Queries != 0 {
		t.Fatalf("caller cancellation was counted: %+v", h)
	}
}

// TestDoHTransportUnchangedByCancellation makes sure a normal DoH round trip
// still works after the race/cancel plumbing change.
func TestDoHStillWorksAfterCancellationChanges(t *testing.T) {
	ca := newTestCA(t)
	srv := startDoHServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := newResolver(ResolverConfig{
			Upstreams: []ResolverUpstream{{ID: "doh", Name: "doh", Address: srv.URL + "/dns-query", Role: "domestic"}},
		}, time.Now)
		if err != nil {
			t.Error(err)
			return
		}
		r.roots = ca.pool
		r.setup()
		defer r.Close()
		resp, err := r.exchangeDoH(context.Background(), r.upstreams[0], makeQuery("doh-ok.example", typeA, 0x95))
		if err != nil {
			t.Errorf("exchangeDoH: %v", err)
			return
		}
		if ip, ok := AnswerA(resp); !ok || ip != realIP {
			t.Errorf("answer=%q ok=%v", ip, ok)
		}
	}()
	wg.Wait()
}
