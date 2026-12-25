package clock

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestClamp1970ForwardThenSNTP(t *testing.T) {
	now := time.Unix(86400, 0).UTC() // 1970-01-02, no-RTC cold-boot baseline
	var sets []time.Time
	sntpTime := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	g := &Guard{
		Now: func() time.Time { return now },
		Set: func(v time.Time) error {
			sets = append(sets, v)
			now = v
			return nil
		},
		SNTP: func(context.Context) (time.Time, error) { return sntpTime, nil },
		Logf: t.Logf,
	}
	res := g.CheckStartup(context.Background())
	if !res.Clamped {
		t.Fatal("1970 clock was not clamped")
	}
	if !res.SNTPOK {
		t.Fatalf("sntp not applied: %+v", res)
	}
	if len(sets) != 2 || !sets[0].Equal(BuildEpoch()) || !sets[1].Equal(sntpTime) {
		t.Fatalf("unexpected setters: %v", sets)
	}
	if res.After.Unix() != sntpTime.Unix() {
		t.Fatalf("after=%v want=%v", res.After, sntpTime)
	}
}

func TestNeverJumpsBackward(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var sets []time.Time
	g := &Guard{
		Now:  func() time.Time { return now },
		Set:  func(v time.Time) error { sets = append(sets, v); now = v; return nil },
		SNTP: func(context.Context) (time.Time, error) { return now.Add(-time.Hour), nil },
	}
	res := g.CheckStartup(context.Background())
	if len(sets) != 0 {
		t.Fatalf("backward SNTP answer applied: %v", sets)
	}
	if res.SNTPOK {
		t.Fatal("backward SNTP answer marked ok")
	}
	if !res.After.Equal(now) {
		t.Fatalf("clock moved: %v", res.After)
	}
}

func TestSNTPFailureKeepsClamp(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	var sets []time.Time
	g := &Guard{
		Now:  func() time.Time { return now },
		Set:  func(v time.Time) error { sets = append(sets, v); now = v; return nil },
		SNTP: func(context.Context) (time.Time, error) { return time.Time{}, errors.New("offline") },
	}
	res := g.CheckStartup(context.Background())
	if !res.Clamped || len(sets) != 1 {
		t.Fatalf("clamp lost: %+v sets=%v", res, sets)
	}
	if res.Error == "" {
		t.Fatal("sntp failure should be recorded")
	}
	if !res.After.Equal(BuildEpoch()) {
		t.Fatalf("after=%v", res.After)
	}
}

func TestSNTPClientQuery(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	want := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		n, addr, err := ln.ReadFrom(buf)
		if err != nil || n < 48 {
			return
		}
		resp := make([]byte, 48)
		resp[0] = 0x24 // mode 4
		resp[1] = 2    // stratum
		fillNTP(resp[40:48], want)
		_, _ = ln.WriteTo(resp, addr)
	}()
	c := &SNTPClient{Servers: []string{ln.LocalAddr().String()}, Timeout: 2 * time.Second}
	got, err := c.Query(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Unix() != want.Unix() {
		t.Fatalf("got %v want %v", got, want)
	}
	<-done
}

func TestSNTPClientRejectsBadResponses(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		buf := make([]byte, 64)
		n, addr, err := ln.ReadFrom(buf)
		if err != nil || n < 48 {
			return
		}
		resp := make([]byte, 48)
		resp[0] = 0x24
		resp[1] = 0 // kiss-of-death/bad stratum
		_, _ = ln.WriteTo(resp, addr)
	}()
	c := &SNTPClient{Servers: []string{ln.LocalAddr().String()}, Timeout: 500 * time.Millisecond}
	if _, err := c.Query(context.Background()); err == nil {
		t.Fatal("bad stratum accepted")
	}
}

func TestBuildEpochFallback(t *testing.T) {
	old := BuildEpochUnix
	defer func() { BuildEpochUnix = old }()
	BuildEpochUnix = "not-a-number"
	if BuildEpoch().Year() != 2026 {
		t.Fatalf("bad fallback %v", BuildEpoch())
	}
}

func TestFillNTPRoundTrip(t *testing.T) {
	buf := make([]byte, 8)
	want := time.Date(2026, 12, 13, 9, 30, 15, 500_000_000, time.UTC)
	fillNTP(buf, want)
	secs := binary.BigEndian.Uint32(buf[0:4])
	frac := binary.BigEndian.Uint32(buf[4:8])
	got := time.Unix(int64(secs)-ntpEpochOffset, int64(frac)*1e9>>32).UTC()
	if got.Unix() != want.Unix() {
		t.Fatalf("seconds mismatch %v vs %v", got, want)
	}
	if d := got.Nanosecond() - want.Nanosecond(); d < -2 || d > 2 {
		t.Fatalf("fraction drift %v", d)
	}
}

func startFakeSNTPServer(t *testing.T, want time.Time) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		n, addr, err := ln.ReadFrom(buf)
		if err != nil || n < 48 {
			return
		}
		resp := make([]byte, 48)
		resp[0] = 0x24 // mode 4
		resp[1] = 2    // stratum
		fillNTP(resp[40:48], want)
		_, _ = ln.WriteTo(resp, addr)
	}()
	return ln.LocalAddr().String(), done
}

func TestDefaultSNTPServersIncludeDirectIPs(t *testing.T) {
	want := []string{
		"ntp.aliyun.com:123",
		"time.cloudflare.com:123",
		"pool.ntp.org:123",
		"203.107.6.88:123",
		"162.159.200.1:123",
	}
	if !reflect.DeepEqual(defaultSNTPServers, want) {
		t.Fatalf("defaultSNTPServers = %v, want %v", defaultSNTPServers, want)
	}
}

func TestSNTPQueryFallsBackToDirectIPOnDNSError(t *testing.T) {
	wantTime := time.Date(2026, 12, 25, 6, 30, 0, 0, time.UTC)
	srvAddr, done := startFakeSNTPServer(t, wantTime)

	var mu sync.Mutex
	var dialed []string
	c := &SNTPClient{
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if net.ParseIP(host) == nil {
				return nil, &net.DNSError{Err: "connection refused", Name: host, Server: "[::1]:53"}
			}
			if address == "203.107.6.88:123" {
				return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
			}
			return nil, errors.New("unexpected server: " + address)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckStartupSNTPTimeout)
	defer cancel()

	start := time.Now()
	got, err := c.Query(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if got.Unix() != wantTime.Unix() {
		t.Fatalf("got %v want %v", got, wantTime)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("fallback took too long: %v", elapsed)
	}
	wantDialed := []string{
		"ntp.aliyun.com:123",
		"time.cloudflare.com:123",
		"pool.ntp.org:123",
		"203.107.6.88:123",
	}
	if !reflect.DeepEqual(dialed, wantDialed) {
		t.Fatalf("dialed = %v, want %v", dialed, wantDialed)
	}
	if len(c.Servers) != 0 {
		t.Fatalf("Query mutated c.Servers to %v", c.Servers)
	}
	<-done
}

func TestSNTPQueryFallsBackToSecondDirectIPWithinBudget(t *testing.T) {
	wantTime := time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)
	srvAddr, done := startFakeSNTPServer(t, wantTime)

	var dialed []string
	c := &SNTPClient{
		Timeout: 150 * time.Millisecond,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			if address == "162.159.200.1:123" {
				return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
			}
			// Simulate hanging DNS lookups and an unreachable first direct IP.
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()

	start := time.Now()
	got, err := c.Query(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query failed to reach second direct-IP fallback: %v (dialed=%v)", err, dialed)
	}
	if got.Unix() != wantTime.Unix() {
		t.Fatalf("got %v want %v", got, wantTime)
	}
	if elapsed > 750*time.Millisecond {
		t.Fatalf("Query exceeded budget: %v", elapsed)
	}
	if !reflect.DeepEqual(dialed, defaultSNTPServers) {
		t.Fatalf("dialed = %v, want %v", dialed, defaultSNTPServers)
	}
	<-done
}

func TestSNTPClientRespectsExplicitTimeout(t *testing.T) {
	wantTimeout := 120 * time.Millisecond
	var gotRemaining time.Duration
	c := &SNTPClient{
		Servers: []string{"192.0.2.1:123"},
		Timeout: wantTimeout,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d, ok := ctx.Deadline()
			if !ok {
				return nil, errors.New("missing deadline")
			}
			gotRemaining = time.Until(d)
			return nil, errors.New("stop")
		},
	}
	if _, err := c.Query(context.Background()); err == nil {
		t.Fatal("expected dial error")
	}
	if gotRemaining < 60*time.Millisecond || gotRemaining > 200*time.Millisecond {
		t.Fatalf("explicit timeout not respected: got %v want ~%v", gotRemaining, wantTimeout)
	}
}

func TestSNTPQueryStopsOnCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	c := &SNTPClient{
		Dial: func(context.Context, string, string) (net.Conn, error) {
			calls++
			return nil, errors.New("should not dial")
		},
	}
	if _, err := c.Query(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if calls != 0 {
		t.Fatalf("dialed %d times on canceled context", calls)
	}
}

func TestCheckStartupBudgetAndForwardOnly(t *testing.T) {
	g := New(nil)
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	var gotBudget time.Duration
	var sets []time.Time
	g.Now = func() time.Time { return now }
	g.Set = func(v time.Time) error {
		sets = append(sets, v)
		now = v
		return nil
	}
	g.SNTP = func(ctx context.Context) (time.Time, error) {
		d, ok := ctx.Deadline()
		if !ok {
			t.Fatal("CheckStartup SNTP context missing deadline")
		}
		gotBudget = time.Until(d)
		return now.Add(-30 * time.Minute), nil
	}
	res := g.CheckStartup(context.Background())
	if gotBudget < 5500*time.Millisecond || gotBudget > 6200*time.Millisecond {
		t.Fatalf("CheckStartup SNTP budget = %v, want ~6s", gotBudget)
	}
	if len(sets) != 0 || res.SNTPOK {
		t.Fatalf("backward SNTP answer applied: sets=%v res=%+v", sets, res)
	}
}

func TestNeverJumpsBackwardAfterSlowSNTPQuery(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	var sets []time.Time
	g := &Guard{
		Now: func() time.Time { return now },
		Set: func(v time.Time) error {
			sets = append(sets, v)
			now = v
			return nil
		},
		SNTP: func(context.Context) (time.Time, error) {
			// Simulate 5s elapsing during DNS/SNTP timeout while the returned
			// timestamp is 2s ahead of the pre-query clock (3s behind liveNow).
			reply := now.Add(2 * time.Second)
			now = now.Add(5 * time.Second)
			return reply, nil
		},
	}
	res := g.CheckStartup(context.Background())
	if len(sets) != 0 {
		t.Fatalf("slow SNTP query jumped live clock backward: sets=%v", sets)
	}
	if res.SNTPOK {
		t.Fatalf("stale SNTP reply marked SNTPOK: %+v", res)
	}
	if !res.After.Equal(now) {
		t.Fatalf("res.After = %v, want liveNow %v", res.After, now)
	}
}

func TestSNTPWithinToleranceMarksSyncedWithoutBackwardJump(t *testing.T) {
	base := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		offset time.Duration
		wantOK bool
	}{
		{"exact", 0, true},
		{"minus 500ms", -500 * time.Millisecond, true},
		{"minus 2s boundary", -2 * time.Second, true},
		{"minus 2s1ns outside tolerance", -2*time.Second - time.Nanosecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			var sets []time.Time
			g := &Guard{
				Now: func() time.Time { return now },
				Set: func(v time.Time) error {
					sets = append(sets, v)
					now = v
					return nil
				},
				SNTP: func(context.Context) (time.Time, error) {
					return base.Add(tc.offset), nil
				},
			}
			res := g.CheckStartup(context.Background())
			if len(sets) != 0 {
				t.Fatalf("clock stepped backward: sets=%v", sets)
			}
			if res.SNTPOK != tc.wantOK {
				t.Fatalf("SNTPOK=%v want %v (res=%+v)", res.SNTPOK, tc.wantOK, res)
			}
			if tc.wantOK && res.Error != "" {
				t.Fatalf("unexpected error when synced within tolerance: %q", res.Error)
			}
			if !res.After.Equal(base) {
				t.Fatalf("After=%v want %v", res.After, base)
			}
		})
	}
}
