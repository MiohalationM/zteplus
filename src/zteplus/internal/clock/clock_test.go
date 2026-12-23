package clock

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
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
