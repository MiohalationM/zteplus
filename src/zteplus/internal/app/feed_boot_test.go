package app

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startFakeLoopbackDNS serves offline A-record answers over 127.0.0.1:<port>
// so dialFeed's pure-Go loopback resolver fallback can be tested end-to-end.
func startFakeLoopbackDNS(t *testing.T, records map[string]netip.Addr) int {
	t.Helper()
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := ln.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildFakeDNSResponse(buf[:n], records)
			if len(resp) > 0 {
				_, _ = ln.WriteTo(resp, addr)
			}
		}
	}()
	return ln.LocalAddr().(*net.UDPAddr).Port
}

func buildFakeDNSResponse(req []byte, records map[string]netip.Addr) []byte {
	if len(req) < 12 || binary.BigEndian.Uint16(req[4:6]) < 1 {
		return nil
	}
	pos := 12
	var labels []string
	for pos < len(req) {
		l := int(req[pos])
		pos++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || pos+l > len(req) {
			return nil
		}
		labels = append(labels, strings.ToLower(string(req[pos:pos+l])))
		pos += l
	}
	if pos+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[pos : pos+2])
	qend := pos + 4
	host := strings.Join(labels, ".")

	resp := make([]byte, 0, qend+16)
	resp = append(resp, req[0], req[1])   // transaction ID
	resp = append(resp, 0x84, 0x00)       // QR=1, AA=1, RCODE=0
	resp = append(resp, 0x00, 0x01)       // QDCOUNT=1
	resp = append(resp, 0x00, 0x00)       // ANCOUNT (patched below)
	resp = append(resp, 0x00, 0x00, 0, 0) // NSCOUNT=0, ARCOUNT=0
	resp = append(resp, req[12:qend]...)  // question section
	if ip, ok := records[host]; ok && qtype == 1 && ip.Is4() {
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
		resp = append(resp, 0xc0, 0x0c)          // pointer to QNAME
		resp = append(resp, 0x00, 0x01)          // TYPE=A
		resp = append(resp, 0x00, 0x01)          // CLASS=IN
		resp = append(resp, 0, 0, 0, 60)         // TTL=60s
		resp = append(resp, 0x00, 0x04)          // RDLENGTH=4
		v4 := ip.As4()
		resp = append(resp, v4[:]...)
	}
	return resp
}

func saveFeedHooks(t *testing.T) {
	t.Helper()
	feedLookupMu.RLock()
	origPrimary := feedPrimaryLookup
	origFallback := feedFallbackLookup
	origDial := feedDialFunc
	feedLookupMu.RUnlock()
	origPort := getFeedLocalDNSPort()
	t.Cleanup(func() {
		feedLookupMu.Lock()
		feedPrimaryLookup = origPrimary
		feedFallbackLookup = origFallback
		feedDialFunc = origDial
		feedLookupMu.Unlock()
		setFeedLocalDNSPort(origPort)
	})
}

func TestFeedLocalDNSPortDefaultAndValidation(t *testing.T) {
	saveFeedHooks(t)
	if got := getFeedLocalDNSPort(); got != 1054 {
		t.Fatalf("default feed local DNS port = %d, want 1054", got)
	}
	setFeedLocalDNSPort(15353)
	if got := getFeedLocalDNSPort(); got != 15353 {
		t.Fatalf("setFeedLocalDNSPort(15353) => %d, want 15353", got)
	}
	for _, invalid := range []int{0, -1, 65536, 99999} {
		setFeedLocalDNSPort(invalid)
		if got := getFeedLocalDNSPort(); got != 1054 {
			t.Fatalf("setFeedLocalDNSPort(%d) => %d, want fallback 1054", invalid, got)
		}
	}
}

func TestDialFeedLoopbackDNSFallback(t *testing.T) {
	dnsPort := startFakeLoopbackDNS(t, map[string]netip.Addr{
		"feed.example.test": netip.MustParseAddr("1.1.1.1"),
		"fake.example.test": netip.MustParseAddr("198.18.0.1"),
		"lan.example.test":  netip.MustParseAddr("192.168.5.1"),
		"lit.example.test":  netip.MustParseAddr("127.0.0.1"),
	})

	t.Run("public_ip_succeeds", func(t *testing.T) {
		saveFeedHooks(t)
		setFeedLocalDNSPort(dnsPort)
		var primaryCalls atomic.Int32
		var dialed []string
		feedLookupMu.Lock()
		feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			primaryCalls.Add(1)
			return nil, errors.New("dial udp [::1]:53: connect: connection refused")
		}
		feedDialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		feedLookupMu.Unlock()

		conn, err := dialFeed(context.Background(), "tcp", "feed.example.test:443")
		if err != nil {
			t.Fatalf("dialFeed failed: %v", err)
		}
		_ = conn.Close()
		if primaryCalls.Load() != 1 {
			t.Fatalf("primaryCalls = %d, want 1", primaryCalls.Load())
		}
		if !reflect.DeepEqual(dialed, []string{"1.1.1.1:443"}) {
			t.Fatalf("dialed = %v, want [1.1.1.1:443]", dialed)
		}
	})

	for _, tc := range []struct {
		name string
		host string
	}{
		{name: "rejects_loopback", host: "lit.example.test:443"},
		{name: "rejects_rfc1918", host: "lan.example.test:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saveFeedHooks(t)
			setFeedLocalDNSPort(dnsPort)
			var dialed []string
			feedLookupMu.Lock()
			feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return nil, errors.New("dial udp [::1]:53: connect: connection refused")
			}
			feedDialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				return nil, errors.New("must not dial non-public address")
			}
			feedLookupMu.Unlock()

			_, err := dialFeed(context.Background(), "tcp", tc.host)
			if !errors.Is(err, errFeedPolicy) {
				t.Fatalf("dialFeed(%s) err = %v, want errFeedPolicy", tc.host, err)
			}
			if len(dialed) != 0 {
				t.Fatalf("dialed non-public addresses: %v", dialed)
			}
		})
	}

	t.Run("fake_ip_hostname_is_dialed_for_transparent_proxy", func(t *testing.T) {
		saveFeedHooks(t)
		setFeedLocalDNSPort(dnsPort)
		var dialed []string
		feedLookupMu.Lock()
		feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("dial udp [::1]:53: connect: connection refused")
		}
		feedDialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		feedLookupMu.Unlock()
		conn, err := dialFeed(context.Background(), "tcp", "fake.example.test:443")
		if err != nil {
			t.Fatalf("dialFeed(fake-ip) failed: %v", err)
		}
		_ = conn.Close()
		if !reflect.DeepEqual(dialed, []string{"198.18.0.1:443"}) {
			t.Fatalf("dialed = %v, want [198.18.0.1:443]", dialed)
		}
		// Literal Fake-IP URLs remain rejected; only DNS answers are allowed.
		if err := validatePublicFeedURL("https://198.18.0.1/feed.txt"); err == nil {
			t.Fatal("literal 198.18.x.x URL must stay rejected")
		}
	})

	t.Run("mixed_fallback_ips_filters_private_and_fake", func(t *testing.T) {
		saveFeedHooks(t)
		var dialed []string
		feedLookupMu.Lock()
		feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("resolv.conf empty")
		}
		feedFallbackLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("198.18.0.1"),
				netip.MustParseAddr("192.168.5.1"),
				netip.MustParseAddr("1.1.1.1"),
			}, nil
		}
		feedDialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		feedLookupMu.Unlock()

		conn, err := dialFeed(context.Background(), "tcp", "mixed.example.test:443")
		if err != nil {
			t.Fatalf("dialFeed failed: %v", err)
		}
		_ = conn.Close()
		if !reflect.DeepEqual(dialed, []string{"1.1.1.1:443"}) {
			t.Fatalf("dialed = %v, want public IP first [1.1.1.1:443]", dialed)
		}
	})

	t.Run("primary_policy_rejection_does_not_fallback", func(t *testing.T) {
		saveFeedHooks(t)
		var fbCalls atomic.Int32
		feedLookupMu.Lock()
		feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.5.1")}, nil
		}
		feedFallbackLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			fbCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		feedLookupMu.Unlock()

		_, err := dialFeed(context.Background(), "tcp", "blocked.example.test:443")
		if !errors.Is(err, errFeedPolicy) {
			t.Fatalf("err = %v, want errFeedPolicy", err)
		}
		if fbCalls.Load() != 0 {
			t.Fatalf("fallback called %d times when primary succeeded", fbCalls.Load())
		}
	})

	t.Run("canceled_context_skips_fallback", func(t *testing.T) {
		saveFeedHooks(t)
		var fbCalls atomic.Int32
		feedLookupMu.Lock()
		feedPrimaryLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, context.Canceled
		}
		feedFallbackLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			fbCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		feedLookupMu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := dialFeed(ctx, "tcp", "canceled.example.test:443")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if fbCalls.Load() != 0 {
			t.Fatalf("fallback called %d times on canceled ctx", fbCalls.Load())
		}
	})

	t.Run("dial_feed_with_lookup_backward_compat", func(t *testing.T) {
		saveFeedHooks(t)
		var dialed []string
		feedLookupMu.Lock()
		feedDialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		feedLookupMu.Unlock()

		_, err := dialFeedWithLookup(context.Background(), "tcp", "priv.example.test:443", func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.5.1")}, nil
		})
		if !errors.Is(err, errFeedPolicy) {
			t.Fatalf("err = %v, want errFeedPolicy", err)
		}
		conn, err := dialFeedWithLookup(context.Background(), "tcp", "ok.example.test:443", func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		})
		if err != nil {
			t.Fatalf("dialFeedWithLookup failed: %v", err)
		}
		_ = conn.Close()
		if !reflect.DeepEqual(dialed, []string{"1.1.1.1:443"}) {
			t.Fatalf("dialed = %v, want [1.1.1.1:443]", dialed)
		}
	})
}

func TestWaitForWANBeforeFirstFeed(t *testing.T) {
	t.Run("already_up_returns_immediately", func(t *testing.T) {
		var checks atomic.Int32
		start := time.Now()
		waitForWANBeforeFirstFeed(context.Background(), func() bool {
			checks.Add(1)
			return true
		}, 10*time.Second, 10*time.Second, 10*time.Second)
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("already-up waited %v", elapsed)
		}
		if checks.Load() != 1 {
			t.Fatalf("checks = %d, want 1", checks.Load())
		}
	})

	t.Run("releases_early_when_wan_flips_up_with_settle", func(t *testing.T) {
		var checks atomic.Int32
		start := time.Now()
		waitForWANBeforeFirstFeed(context.Background(), func() bool {
			return checks.Add(1) >= 3
		}, 5*time.Millisecond, 5*time.Second, 25*time.Millisecond)
		elapsed := time.Since(start)
		if elapsed < 25*time.Millisecond || elapsed > time.Second {
			t.Fatalf("unexpected wait duration when WAN flipped up: %v", elapsed)
		}
		if checks.Load() < 3 {
			t.Fatalf("checks = %d, want >= 3", checks.Load())
		}
	})

	t.Run("proceeds_after_bounded_timeout_offline", func(t *testing.T) {
		start := time.Now()
		waitForWANBeforeFirstFeed(context.Background(), func() bool {
			return false
		}, 5*time.Millisecond, 40*time.Millisecond, 10*time.Second)
		elapsed := time.Since(start)
		if elapsed < 35*time.Millisecond || elapsed > time.Second {
			t.Fatalf("unexpected bounded timeout duration: %v", elapsed)
		}
	})

	t.Run("cancel_during_poll", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		waitForWANBeforeFirstFeed(ctx, func() bool { return false }, 5*time.Millisecond, 10*time.Second, 10*time.Second)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("cancel during poll took %v", elapsed)
		}
	})

	t.Run("cancel_during_settle", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var checks atomic.Int32
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		waitForWANBeforeFirstFeed(ctx, func() bool {
			return checks.Add(1) >= 2
		}, 5*time.Millisecond, 10*time.Second, 10*time.Second)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("cancel during settle took %v", elapsed)
		}
	})

	t.Run("offline_test_plane_skips_wait", func(t *testing.T) {
		a := newTestApp(t)
		if a.opts.Plane == nil {
			t.Fatal("expected test app to have a fake Plane")
		}
		start := time.Now()
		a.waitForFeedBootWAN(context.Background())
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("test plane waited %v", elapsed)
		}
	})
}

func TestLookupFeedIPsBoundsSilentPrimaryTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	wantIP := netip.MustParseAddr("198.51.100.42")
	primary := func(pCtx context.Context, _, _ string) ([]netip.Addr, error) {
		<-pCtx.Done()
		return nil, pCtx.Err()
	}
	fallback := func(fbCtx context.Context, _, _ string) ([]netip.Addr, error) {
		if fbCtx.Err() != nil {
			return nil, fbCtx.Err()
		}
		return []netip.Addr{wantIP}, nil
	}
	ips, err := lookupFeedIPsWith(ctx, "ip", "feeds.example.com", primary, fallback)
	if err != nil {
		t.Fatalf("expected fallback to succeed after bounded primary timeout, got err=%v", err)
	}
	if len(ips) != 1 || ips[0] != wantIP {
		t.Fatalf("got ips=%v, want [%v]", ips, wantIP)
	}
}
