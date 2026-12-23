package dnsguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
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

func TestProbeUpstreamsMeasuresAndSorts(t *testing.T) {
	fast := startFlakyUpstream(t, 0)
	slow := startFlakyUpstream(t, 60*time.Millisecond)
	dead := startFlakyUpstream(t, 0)
	dead.fail.Store(true)

	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "dead", Name: "dead", Address: dead.addr, Role: "domestic"},
		{ID: "slow", Name: "slow", Address: slow.addr, Role: "domestic"},
		{ID: "fast", Name: "fast", Address: fast.addr, Role: "overseas"},
	}, ProbeOptions{Timeout: 500 * time.Millisecond, ProbeDomain: "probe.example"})

	if len(results) != 3 {
		t.Fatalf("results=%d", len(results))
	}
	if results[0].ID != "dead" || results[1].ID != "slow" || results[2].ID != "fast" {
		t.Fatalf("results not in input order: %+v", results)
	}
	if results[0].OK || results[0].Error == "" {
		t.Fatalf("dead upstream reported ok: %+v", results[0])
	}
	for _, r := range results[1:] {
		if !r.OK || r.RTTMS < 0 || len(r.Answers) == 0 {
			t.Fatalf("probe result=%+v", r)
		}
	}
	if results[1].Answers[0] != realIP {
		t.Fatalf("answers=%v", results[1].Answers)
	}
	if results[1].RCode != rcodeNoError {
		t.Fatalf("rcode=%d", results[1].RCode)
	}
	sorted := SortByLatency(results)
	if sorted[0].ID != "fast" || sorted[len(sorted)-1].ID != "dead" {
		t.Fatalf("sorted=%+v", sorted)
	}
}

func TestProbeConcurrencyIsBounded(t *testing.T) {
	var inFlight, peak atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			cur := inFlight.Add(1)
			for {
				old := peak.Load()
				if cur <= old || peak.CompareAndSwap(old, cur) {
					break
				}
			}
			go func(query []byte, addr net.Addr) {
				time.Sleep(40 * time.Millisecond)
				// Decrement before sending the reply so the client cannot observe
				// completion, release the semaphore, and land the next packet before
				// the previous server handler finishes updating inFlight.
				inFlight.Add(-1)
				_, _ = pc.WriteTo(answerFor(query, net.ParseIP(realIP)), addr)
			}(append([]byte(nil), buf[:n]...), addr)
		}
	}()
	addr := pc.LocalAddr().String()
	targets := make([]ProbeTarget, 0, 24)
	for i := 0; i < 24; i++ {
		targets = append(targets, ProbeTarget{ID: string(rune('a' + i)), Address: addr, Role: "domestic"})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ProbeUpstreams(context.Background(), targets, ProbeOptions{Timeout: 2 * time.Second, ProbeDomain: "c.example"})
	}()
	wg.Wait()
	if peak.Load() > probeConcurrency {
		t.Fatalf("probe concurrency=%d exceeds %d", peak.Load(), probeConcurrency)
	}
	if peak.Load() == 0 {
		t.Fatal("probe never reached the upstream")
	}
}

func TestProbeDoHAndDoT(t *testing.T) {
	ca := newTestCA(t)
	srv := startDoHServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	dotAddr := startDoTServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "doh", Address: srv.URL + "/dns-query", Role: "domestic"},
		{ID: "dot", Address: "tls://" + dotAddr, Role: "domestic"},
	}, ProbeOptions{Timeout: 2 * time.Second, ProbeDomain: "tls.example", RootCAs: ca.pool})
	for _, r := range results {
		if !r.OK {
			t.Fatalf("%s probe failed: %+v", r.ID, r)
		}
	}
}

func TestProbeDoHWarmRTTAndFallback(t *testing.T) {
	ca := newTestCA(t)

	var warmCalls atomic.Int32
	warmSrv := startDoHServer(t, ca, func(query []byte) []byte {
		if warmCalls.Add(1) == 1 {
			time.Sleep(110 * time.Millisecond)
		}
		return answerFor(query, net.ParseIP(realIP))
	})

	var fallbackCalls atomic.Int32
	fallbackSrv := startDoHServer(t, ca, func(query []byte) []byte {
		if fallbackCalls.Add(1) == 1 {
			time.Sleep(40 * time.Millisecond)
			return answerFor(query, net.ParseIP(realIP))
		}
		return nil // fail 2nd query with HTTP 502
	})

	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "warm", Address: warmSrv.URL + "/dns-query", Role: "domestic"},
		{ID: "fallback", Address: fallbackSrv.URL + "/dns-query", Role: "domestic"},
	}, ProbeOptions{Timeout: 2 * time.Second, ProbeDomain: "warm.example", RootCAs: ca.pool})

	if !results[0].OK {
		t.Fatalf("warm DoH failed: %+v", results[0])
	}
	if warmCalls.Load() != 2 {
		t.Fatalf("warm DoH calls=%d, want 2", warmCalls.Load())
	}
	if results[0].ColdMS < 80 {
		t.Fatalf("cold_ms=%d, want >= 80", results[0].ColdMS)
	}
	if results[0].RTTMS >= results[0].ColdMS {
		t.Fatalf("expected warm RTT (%d ms) < cold RTT (%d ms)", results[0].RTTMS, results[0].ColdMS)
	}

	if !results[1].OK {
		t.Fatalf("fallback DoH failed when 2nd query errored: %+v", results[1])
	}
	if fallbackCalls.Load() != 2 {
		t.Fatalf("fallback DoH calls=%d, want 2", fallbackCalls.Load())
	}
	if results[1].RTTMS != results[1].ColdMS {
		t.Fatalf("expected fallback RTT (%d) == ColdMS (%d)", results[1].RTTMS, results[1].ColdMS)
	}
}

func startPersistentDoTServer(t *testing.T, ca *testCA, handler func(query []byte) []byte) (string, *atomic.Int32) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{ca.cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				for {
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
					if _, err := c.Write(lb[:]); err != nil {
						return
					}
					if _, err := c.Write(resp); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), &conns
}

func TestProbeDoTWarmRTTReusesTLSStream(t *testing.T) {
	ca := newTestCA(t)
	var queries atomic.Int32
	dotAddr, conns := startPersistentDoTServer(t, ca, func(query []byte) []byte {
		if queries.Add(1) == 1 {
			time.Sleep(100 * time.Millisecond)
		}
		return answerFor(query, net.ParseIP(realIP))
	})

	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "dot-warm", Address: "tls://" + dotAddr, Role: "domestic"},
	}, ProbeOptions{Timeout: 2 * time.Second, ProbeDomain: "dot.example", RootCAs: ca.pool})

	if len(results) != 1 || !results[0].OK {
		t.Fatalf("dot warm probe=%+v", results)
	}
	if conns.Load() != 1 {
		t.Fatalf("expected 1 reused TLS connection, got %d", conns.Load())
	}
	if queries.Load() != 2 {
		t.Fatalf("expected 2 queries on DoT stream, got %d", queries.Load())
	}
	if results[0].ColdMS < 80 || results[0].RTTMS >= results[0].ColdMS {
		t.Fatalf("expected warm RTT < cold RTT, got rtt=%d cold=%d", results[0].RTTMS, results[0].ColdMS)
	}
}

func TestProbeSkipsOverseasWithoutProxy(t *testing.T) {
	ca := newTestCA(t)
	var overseasHits atomic.Int32
	overseasSrv := startDoHServer(t, ca, func(query []byte) []byte {
		overseasHits.Add(1)
		return answerFor(query, net.ParseIP(realIP))
	})
	domestic := startFlakyUpstream(t, 0)

	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "stock", Name: "原厂", Address: domestic.addr, Role: "domestic", Stock: true},
		{ID: "cf-doh", Name: "CF", Address: overseasSrv.URL + "/dns-query", Role: "overseas"},
	}, ProbeOptions{
		Timeout:                  time.Second,
		ProbeDomain:              "skip.example",
		RootCAs:                  ca.pool,
		SkipOverseasWithoutProxy: true,
	})

	if !results[0].OK || !results[0].Stock || results[0].ViaProxy || results[0].Skipped {
		t.Fatalf("domestic/stock result=%+v", results[0])
	}
	ov := results[1]
	if ov.OK || !ov.Skipped || !ov.ViaProxy || ov.Error != skippedOverseasError {
		t.Fatalf("expected skipped overseas result, got %+v", ov)
	}
	if overseasHits.Load() != 0 {
		t.Fatalf("overseas server was dialed directly %d times", overseasHits.Load())
	}
}

func startTestConnectProxy(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var connects atomic.Int32
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				connects.Add(1)
				up, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, br)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(c, up)
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(client)
		}
	}()
	return "http://" + ln.Addr().String(), &connects
}

func TestProbeOverseasRoutesThroughProxy(t *testing.T) {
	ca := newTestCA(t)
	dohSrv := startDoHServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	dotAddr, dotConns := startPersistentDoTServer(t, ca, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	proxyURL, connects := startTestConnectProxy(t)

	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "ov-doh", Address: dohSrv.URL + "/dns-query", Role: "overseas"},
		{ID: "ov-dot", Address: "tls://" + dotAddr, Role: "overseas"},
	}, ProbeOptions{
		Timeout:                  2 * time.Second,
		ProbeDomain:              "proxy.example",
		RootCAs:                  ca.pool,
		ProxyURL:                 proxyURL,
		SkipOverseasWithoutProxy: true,
	})

	for _, r := range results {
		if r.ID == "ov-doh" && (!r.OK || !r.ViaProxy || r.Skipped) {
			t.Fatalf("overseas proxy DoH probe %s=%+v", r.ID, r)
		}
		if r.ID == "ov-dot" && (!r.Skipped || !r.ViaProxy) {
			t.Fatalf("overseas proxy DoT probe should skip cleanly: %+v", r)
		}
	}
	if connects.Load() < 1 {
		t.Fatalf("expected >= 1 CONNECT tunnel through proxy, got %d", connects.Load())
	}
	if dotConns.Load() != 0 {
		t.Fatalf("expected 0 direct DoT tunnel connections, got %d", dotConns.Load())
	}
}

func TestProbeDoHDoesNotFollowRedirects(t *testing.T) {
	ca := newTestCA(t)
	var targetHits atomic.Int32
	canary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer canary.Close()

	redir := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, canary.URL+"/secret", http.StatusFound)
	}))
	redir.TLS = &tls.Config{Certificates: []tls.Certificate{ca.cert}}
	redir.StartTLS()
	defer redir.Close()

	results := ProbeUpstreams(context.Background(), []ProbeTarget{
		{ID: "redir", Address: redir.URL + "/dns-query", Role: "domestic"},
	}, ProbeOptions{Timeout: 2 * time.Second, ProbeDomain: "redir.example", RootCAs: ca.pool})

	if len(results) != 1 || results[0].OK {
		t.Fatalf("redirecting DoH unexpectedly succeeded: %+v", results)
	}
	if !strings.Contains(results[0].Error, "302") {
		t.Fatalf("expected HTTP 302 error, got %q", results[0].Error)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times (SSRF!)", targetHits.Load())
	}
}

func TestDefaultProbeDomain(t *testing.T) {
	if got := DefaultProbeDomain("overseas"); got != "www.cloudflare.com" {
		t.Fatalf("overseas domain=%q", got)
	}
	if got := DefaultProbeDomain("domestic"); got != "www.baidu.com" {
		t.Fatalf("domestic domain=%q", got)
	}
}

func TestProbeRejectsGarbageAddress(t *testing.T) {
	res := ProbeUpstreams(context.Background(), []ProbeTarget{{ID: "x", Address: "not-an-endpoint"}}, ProbeOptions{Timeout: time.Second})
	if len(res) != 1 || res[0].OK || res[0].Error == "" {
		t.Fatalf("garbage probe=%+v", res)
	}
}
