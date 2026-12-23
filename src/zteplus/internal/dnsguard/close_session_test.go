package dnsguard

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startSessionDoTServer serves DoT and counts full handshakes versus resumed
// ones, so a test can prove the client session cache is actually used.
func startSessionDoTServer(t *testing.T, ca *testCA) (addr string, full, resumed *atomic.Int32) {
	t.Helper()
	full, resumed = &atomic.Int32{}, &atomic.Int32{}
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if err := tc.Handshake(); err != nil {
					return
				}
				if tc.ConnectionState().DidResume {
					resumed.Add(1)
				} else {
					full.Add(1)
				}
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				resp := answerFor(query, net.ParseIP(realIP))
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return ln.Addr().String(), full, resumed
}

// TestDoTReusesTLSSession proves applyTLS installs the session cache and that a
// repeated DoT query resumes instead of doing a full handshake.
func TestDoTReusesTLSSession(t *testing.T) {
	ca := newTestCA(t)
	addr, full, resumed := startSessionDoTServer(t, ca)
	s := New(Config{
		Upstream: "127.0.0.1:53",
		RootCAs:  ca.pool,
		Resolver: &ResolverConfig{
			Upstreams: []ResolverUpstream{
				{ID: "dot", Name: "dot", Address: "tls://" + addr, Role: "domestic"},
			},
		},
	})
	r := s.getResolver()
	if r.tlsSessions == nil {
		t.Fatal("resolver has no TLS session cache")
	}
	cfg := &tls.Config{}
	r.applyTLS(cfg, "dns.test")
	if cfg.ClientSessionCache != r.tlsSessions {
		t.Fatal("applyTLS did not install the session cache")
	}
	for i := 0; i < 3; i++ {
		resp := s.Process(makeQuery("dot-session.example", typeA, uint16(0xc0+i)), "127.0.0.1", "udp")
		if rc := ResponseRCode(resp); rc != 0 {
			t.Fatalf("query %d rcode=%d", i, rc)
		}
	}
	if full.Load() == 0 {
		t.Fatal("no full handshake ever happened")
	}
	if resumed.Load() == 0 {
		t.Fatalf("TLS session was never resumed: full=%d resumed=%d", full.Load(), resumed.Load())
	}
}

// TestResolverTLSConfigSharedAcrossQueries proves the cache instance is created
// once per resolver, not per handshake.
func TestResolverTLSConfigSharedAcrossQueries(t *testing.T) {
	r, err := newResolver(ResolverConfig{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	a := &tls.Config{}
	b := &tls.Config{}
	r.applyTLS(a, "one.example")
	r.applyTLS(b, "two.example")
	if a.ClientSessionCache == nil || a.ClientSessionCache != b.ClientSessionCache {
		t.Fatal("session cache is not shared across configs")
	}
}

// TestServerCloseReleasesResolverTransport proves Close() drains the DoH
// transport's idle pool and stays idempotent.
func TestServerCloseReleasesResolverTransport(t *testing.T) {
	ca := newTestCA(t)
	var closed atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answerFor(body, net.ParseIP(realIP)))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed.Add(1)
		}
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.cert}}
	srv.StartTLS()
	defer srv.Close()

	s := New(Config{
		Listen:     "127.0.0.1:0",
		Upstream:   "127.0.0.1:53",
		HTTPClient: doHClient(ca),
		RootCAs:    ca.pool,
		Resolver: &ResolverConfig{
			Strategy: "fastest",
			Upstreams: []ResolverUpstream{
				{ID: "doh", Name: "doh", Address: srv.URL + "/dns-query", Role: "domestic"},
			},
		},
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if ip, ok := AnswerA(exchangeUDP(t, s.UDPAddr(), makeQuery("close.example", typeA, 0xd1))); !ok || ip != realIP {
		t.Fatalf("DoH query failed: %q", ip)
	}
	// Wait for the connection to land in the client's idle pool.
	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if closed.Load() == 0 {
		t.Fatal("Close did not close the idle DoH connection")
	}
	// Idempotent: a second Close must not panic, block or double-close.
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// TestServerCloseConcurrentWithApplyResolverConfig races Close against config
// swaps so the resolver snapshot is exercised under the race detector.
func TestServerCloseConcurrentWithApplyResolverConfig(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s := New(Config{
		Listen:   "127.0.0.1:0",
		Upstream: up,
		Resolver: &ResolverConfig{
			Strategy: "fastest",
			Upstreams: []ResolverUpstream{
				{ID: "a", Name: "a", Address: up, Role: "domestic"},
			},
		},
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = s.ApplyResolverConfig(ResolverConfig{
				Strategy: "fastest",
				Upstreams: []ResolverUpstream{
					{ID: "a", Name: "a", Address: up, Role: "domestic"},
				},
			})
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = s.Close()
	}()
	wg.Wait()
	_ = s.Close()
}

// TestServerCloseWithoutResolverIsSafe covers the legacy (:1055) path where no
// resolver was ever installed.
func TestServerCloseWithoutResolverIsSafe(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
