package stewards

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
)

func speedRows(down, up uint64) string {
	return fmt.Sprintf("eth0 rx_bps:%d tx_bps:%d max_rx_bps:0 max_tx_bps:0\neth3 rx_bps:%d tx_bps:%d max_rx_bps:0 max_tx_bps:0\n", down*8, up*8, up*8, down*8)
}

func TestPortSpeedSharedSampling(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{"/proc/net/dev": netdevLine(9000000, 2000)}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	s := testSwitch(nil)
	s.cache = new(portCache)
	m.Switch = s
	links := LinkMeter{Switch: s}
	clients := []model.Device{{Online: true, Interface: "eth3", MAC: "02:00:00:00:00:03"}}
	ports := map[string]int{"eth3": 1}
	var reads [9]int
	hw := netCounters{Rx: 1000000, Tx: 2000000}
	s.direct = func(n byte) (netCounters, bool) { reads[n]++; return hw, true }
	for i := 0; i <= 60; i++ {
		if i > 0 {
			now = now.Add(500 * time.Millisecond)
		}
		// Same firmware snapshot observed twice per update.
		proc.set("/proc/laninfo/portspeed", speedRows(uint64(i/2)*100, uint64(i/2)*10))
		s.cache.poll(proc, now)
		if i%4 != 0 {
			continue
		}
		if i == 60 {
			hw.Rx += 50000
			hw.Tx += 5000
		}
		point := m.Tick()
		links.update(clients, ports, nil, nil, now)
		if i == 4 {
			// The first firmware interval may straddle the hardware read.
			// Both reports contribute to live speed, only the complete one
			// contributes to provisional totals until the next calibration.
			if w := m.WAN(); w.DailyRxBytes != 200 || w.DailyTxBytes != 20 || point.RxTotal != 1000200 {
				t.Fatalf("missing preview: %+v", w)
			}
			if h := m.History(); len(h) != 1 || h[0].RxBytes != 200 || h[0].TxBytes != 20 {
				t.Fatalf("missing current minute: %+v", h)
			}
		}
		if i == 4 && (point.RxBps != 1200 || point.TxBps != 120 || clients[0].RxBps != 1200 || clients[0].TxBps != 120) {
			t.Errorf("expected 300/30 bytes over 2s for WAN and LAN, got %d/%d and %d/%d", point.RxBps, point.TxBps, clients[0].RxBps, clients[0].TxBps)
		}
		if i == 60 && (point.RxBps != 23600 || point.TxBps != 2360) {
			t.Errorf("hardware correction leaked into live rates: %+v", point)
		}
	}
	if reads[0] != 2 || reads[3] != 0 {
		t.Errorf("hardware reads: WAN=%d LAN=%d, want 2/0", reads[0], reads[3])
	}
	if w := m.WAN(); w.DailyRxBytes != 50000 || w.DailyTxBytes != 5000 || w.RxBytesTotal != hw.Rx {
		t.Errorf("uncalibrated totals: %+v", w)
	}
	if h := m.History(); len(h) != 1 || h[0].RxBytes != 50000 || h[0].TxBytes != 5000 {
		t.Errorf("history: %+v", h)
	}
}

func TestPortSpeedParser(t *testing.T) {
	for _, line := range []string{
		"eth0 rx_bps:123 tx_bps:0",
		"eth1 rx_bps:24 max_tx_bps:80",
		"eth2 rx_bps:-8 tx_bps:8",
		"eth3 rx_bps:8 tx_bps:18446744073709551616",
		"eth3 rx_bps:8 rx_bps:16 tx_bps:24",
		"eth0 rx_bps:8 tx_bps: tx_bps:24",
		"eth2 rx_bps:32 tx_bps:16 tx_bps:24",
		"eth0 rx_bps:16 max_tx_bps:40",
		"eth9 rx_bps:0 tx_bps:0",
		"eth3.1 rx_bps:0 tx_bps:0",
	} {
		if _, _, ok := parsePortSpeed([]byte(line)); ok {
			t.Errorf("invalid row accepted: %s", line)
		}
	}
	n, got, ok := parsePortSpeed([]byte("  eth4\tmax_tx_bps:111 tx_bps:0 rx_bps:10000000000  max_rx_bps:1\n"))
	if !ok || n != 4 || got.Rx != 1250000000 || got.Tx != 0 {
		t.Fatalf("10G row: %d %+v %v", n, got, ok)
	}
}

func TestPortSpeedWindowRestart(t *testing.T) {
	p := newPortFixture(time.Unix(180, 0))
	s := p.mon.Switch
	first, ok := s.cached("eth0", p.at)
	if !ok {
		t.Fatal("missing initial snapshot")
	}
	for _, shift := range []time.Duration{-time.Minute, 4 * portPoll} {
		p.poll(shift, speedRows(900, 100))
		fresh, ok := s.cached("eth0", p.at)
		if !ok || fresh.epoch == first.epoch || fresh.sum != (netCounters{}) {
			t.Fatalf("stale baseline after %v: %+v", shift, fresh)
		}
		p.poll(portPoll, speedRows(250, 30))
		next, ok := s.cached("eth0", p.at)
		if !ok || next.epoch != fresh.epoch || next.estimate() != (netCounters{Rx: 250, Tx: 30}) {
			t.Fatalf("new interval lost after %v: %+v", shift, next)
		}
		first = next
	}
}

func TestPortSpeedDoesNotRecountAcrossCheck(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	// The first firmware interval includes a burst before the hardware read.
	p.poll(500*time.Millisecond, speedRows(9000, 3000))
	p.poll(1000*time.Millisecond, speedRows(200, 50))
	p.poll(500*time.Millisecond, speedRows(200, 50))
	first := p.mon.Tick()
	if first.RxTotal != 1200 || first.TxTotal != 550 {
		t.Fatalf("overlapping firmware report counted twice: %+v", first)
	}
	p.poll(time.Second, speedRows(250, 60))
	p.poll(time.Second, speedRows(150, 40))
	next := p.mon.Tick()
	if next.RxBps != 1600 || next.TxBps != 400 {
		t.Fatalf("live sample must divide distinct reports by publication time: %+v", next)
	}
}

type portFixture struct {
	at     time.Time
	proc   *fakeProc
	mon    *Monitor
	actual netCounters
	reads  int
	failed bool
}

func newPortFixture(at time.Time) *portFixture {
	p := &portFixture{at: at, proc: &fakeProc{files: map[string]string{"/proc/net/dev": netdevLine(8000000, 4000000)}}, actual: netCounters{Rx: 1000, Tx: 500}}
	p.mon = NewMonitor(p.proc, "", func() time.Time { return p.at }, nil)
	s := testSwitch(nil)
	s.cache = new(portCache)
	s.direct = func(port byte) (netCounters, bool) { p.reads++; return p.actual, !p.failed }
	p.mon.Switch = s
	p.poll(0, speedRows(999, 999))
	p.mon.Tick()
	return p
}

func (p *portFixture) poll(elapsed time.Duration, rows string) {
	p.at = p.at.Add(elapsed)
	p.proc.set(portSpeedPath, rows)
	p.mon.Switch.cache.poll(p.proc, p.at)
}

func TestPortSpeedReconcileAndRollover(t *testing.T) {
	for _, hour := range []int{12, 23} {
		p := newPortFixture(time.Date(2026, 12, 27, hour, 59, 56, 0, time.UTC))
		p.poll(time.Second, speedRows(200, 20))
		p.poll(time.Second, speedRows(300, 30))
		p.mon.Tick()
		p.poll(time.Second, speedRows(100, 10))
		p.poll(time.Second, speedRows(80, 8))
		p.actual = netCounters{Rx: 1400, Tx: 550}
		got := p.mon.Tick()
		if got.RxBps != 720 || got.TxBps != 72 || got.RxTotal != 1400 || p.reads != 2 {
			t.Errorf("correction as speed: %+v reads=%d", got, p.reads)
		}
		if h := p.mon.History(); len(h) != 1 || h[0].RxBytes != 400 || h[0].TxBytes != 50 || h[0].SampledSeconds != 4 {
			t.Fatalf("incorrect closed minute: %+v", h)
		}
		p.poll(time.Second, speedRows(70, 7))
		p.poll(time.Second, speedRows(60, 6))
		p.mon.Tick()
		want := uint64(460)
		if hour == 23 {
			want = 60
		}
		if w := p.mon.WAN(); w.DailyRxBytes != want || w.RxBytesTotal != 1460 {
			t.Fatalf("hour %d: %+v", hour, w)
		}
		if h := p.mon.History(); len(h) != 2 || h[1].RxBytes != 60 || h[1].TxBytes != 6 {
			t.Fatalf("new minute: %+v", h)
		}
	}
}

func TestPortSpeedFallbackAndRecovery(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	p.poll(time.Second, speedRows(10, 1))
	p.poll(time.Second, speedRows(20, 2))
	p.mon.Tick()
	p.poll(time.Second, "broken")
	p.poll(time.Second, speedRows(1<<24, 1<<23)) // never integrate a new baseline
	p.actual = netCounters{Rx: 1100, Tx: 520}
	got := p.mon.Tick()
	if p.reads != 2 || got.RxBps != 200 || got.TxBps != 40 || p.mon.WAN().DailyRxBytes != 100 {
		t.Fatalf("gap: %+v reads=%d", got, p.reads)
	}
	p.poll(time.Second, speedRows(25, 2))
	p.poll(time.Second, speedRows(15, 3))
	if got := p.mon.Tick(); got.RxBps != 160 || got.TxBps != 20 || p.reads != 2 {
		t.Fatalf("recovery: %+v", got)
	}
	p.at = p.at.Add(2 * time.Second)
	p.failed = true
	if got := p.mon.Tick(); got.RxBps != 0 || p.mon.WAN().DailyRxBytes != 115 || got.RxTotal != 8000000 {
		t.Fatalf("fallback spike: %+v", got)
	}
	p.failed = false
	p.poll(time.Second, speedRows(800000, 600000))
	p.poll(time.Second, speedRows(3, 4))
	if got := p.mon.Tick(); got.RxBps != 0 || p.mon.WAN().DailyRxBytes != 115 {
		t.Fatalf("source switch: %+v", got)
	}
}

func TestPortSpeedFrozenAndIdle(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	for i := 0; i < 4; i++ {
		p.poll(portPoll, speedRows(999, 999))
	}
	p.actual.Rx += 1000
	if got := p.mon.Tick(); got.RxBps != 4000 || p.reads != 2 {
		t.Errorf("stale non-zero counter: %+v reads=%d", got, p.reads)
	}
	for i := 0; i < 16; i++ {
		p.poll(portPoll, speedRows(0, 0))
	}
	p.mon.Tick()
	before := p.reads
	for i := 0; i < 16; i++ {
		p.poll(portPoll, speedRows(0, 0))
	}
	if got := p.mon.Tick(); got.RxBps != 0 || p.reads != before {
		t.Fatalf("idle port polled hardware: %+v", got)
	}
}

func TestPortSpeedStuckZero(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	for i := 1; i <= 60; i++ {
		p.poll(time.Second, speedRows(0, 0))
		if i == 60 {
			p.actual.Rx += 30000
		}
		if i%2 == 0 {
			p.mon.Tick()
		}
	}
	if got := p.mon.WAN(); p.reads != 3 || got.DailyRxBytes != 30000 || got.RxBps != 8000 {
		t.Fatalf("stuck zero hid hardware traffic: %+v reads=%d", got, p.reads)
	}
	for i := 0; i < 4; i++ {
		p.poll(time.Second, speedRows(0, 0))
		if i%2 == 1 {
			p.actual.Rx += 100
			p.mon.Tick()
		}
	}
	if p.reads != 5 || p.mon.WAN().RxBps != 400 {
		t.Fatalf("stuck-zero fallback lost: %+v", p.mon.WAN())
	}
	for i := 1; i <= 4; i++ {
		p.poll(time.Second, speedRows(uint64(i), 0))
		if i%2 == 0 {
			p.mon.Tick()
		}
	}
	if p.reads != 6 || p.mon.WAN().RxBps != 28 {
		t.Fatalf("cache did not recover: %+v", p.mon.WAN())
	}
}

func TestPortSpeedFlushPending(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	p.poll(time.Second, speedRows(30, 3))
	p.poll(time.Second, speedRows(60, 6))
	p.mon.Tick()
	p.mon.Flush()
	p.mon.Flush()
	if p.mon.curSeconds != 0 || p.mon.cache.pending != (netCounters{}) {
		t.Fatal("pending cache not flushed")
	}
	if h := p.mon.History(); len(h) != 1 || h[0].RxBytes != 60 || h[0].TxBytes != 6 {
		t.Fatalf("flush: %+v", h)
	}
}

func TestPortSpeedHardwareReset(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	for i := 1; i <= 30; i++ {
		p.poll(time.Second, speedRows(uint64(i*10), uint64(i)))
		if i%2 == 1 {
			continue
		}
		if i == 30 {
			p.actual = netCounters{Rx: 20, Tx: 1000}
		}
		p.mon.Tick()
	}
	if w := p.mon.WAN(); w.DailyRxBytes != 4640 || w.DailyTxBytes != 500 || w.RxBps != 2360 {
		t.Fatalf("counter reset lost earlier preview or introduced a spike: %+v", w)
	}
}

func TestPortSpeedFailedCheckKeepsFreshRates(t *testing.T) {
	for _, start := range []int64{116, 146} {
		p := newPortFixture(time.Unix(start, 0))
		for i := 1; i <= 34; i++ {
			p.poll(time.Second, speedRows(uint64(i*10), uint64(i)))
			if i%2 != 0 {
				continue
			}
			p.failed = i == 4
			if i == 34 {
				p.actual = netCounters{Rx: 6950, Tx: 1095}
			}
			got := p.mon.Tick()
			if got.RxBps != int64(2*i-1)*40 || got.TxBps != int64(2*i-1)*4 {
				t.Fatalf("lost cached speed at %ds: %+v", i, got)
			}
			if i == 4 && (got.RxTotal != 1090 || got.TxTotal != 509) {
				t.Fatalf("failed check leaked software counters: %+v", got)
			}
		}
		var total uint64
		for _, b := range p.mon.History() {
			total += b.RxBytes
		}
		if p.reads != 3 || p.mon.WAN().DailyRxBytes != 5950 || total != 5950 {
			t.Fatalf("failed calibration: reads=%d history=%d status=%+v", p.reads, total, p.mon.WAN())
		}
	}
}

func TestPortSpeedChangingTopology(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	p.poll(time.Second, speedRows(100, 200))
	p.poll(time.Second, speedRows(300, 400))
	p.mon.Tick()
	p.proc.set("/proc/net/dev", netdevLine(100000, 200000)+"ppp1: 5000 0 0 0 0 0 0 0 5000\n")
	p.at = p.at.Add(2 * time.Second)
	if got := p.mon.Tick(); len(got.WANs) != 2 || got.RxBps != 0 || p.mon.WAN().DailyRxBytes != 300 || p.reads != 1 {
		t.Fatalf("leaked provisional data across WAN change: %+v", got)
	}
	p.proc.set("/proc/net/dev", netdevLine(110000, 200000))
	p.poll(2*time.Second, speedRows(10000, 12000))
	p.actual.Rx += 90000
	if got := p.mon.Tick(); got.RxBps != 0 || p.mon.WAN().DailyRxBytes != 300 || p.reads != 2 {
		t.Fatalf("old anchor reused: %+v", got)
	}
}

func TestPortSpeedConcurrentReaders(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	start := p.at
	s := p.mon.Switch
	var wg sync.WaitGroup
	for _, iface := range []string{"eth0", "eth3"} {
		wg.Go(func() {
			for i := 0; i < 100; i++ {
				s.cached(iface, start.Add(time.Duration(i)*portPoll))
			}
		})
	}
	for i := 0; i < 100; i++ {
		p.poll(portPoll, speedRows(uint64(i), uint64(i+1)))
	}
	wg.Wait()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.WatchPortSpeeds(ctx)
}

func TestPortSpeedPerPortRefreshAndSharing(t *testing.T) {
	p := newPortFixture(time.Unix(120, 0))
	s := p.mon.Switch
	s.lan |= 1 << 1
	links := LinkMeter{Switch: s}
	devs := []model.Device{
		{MAC: "02:00:00:00:00:01", Interface: "eth1", Online: true},
		{MAC: "02:00:00:00:00:03", Interface: "eth3", Online: true},
	}
	n := map[string]int{"eth1": 1, "eth3": 1}
	for i, row := range []string{
		"eth1 rx_bps:0 tx_bps:0\neth3 rx_bps:8 tx_bps:80\n",
		"eth1 rx_bps:80 tx_bps:800\neth3 rx_bps:8 tx_bps:80\n",
		"eth1 rx_bps:80 tx_bps:800\neth3 rx_bps:160 tx_bps:1600\n",
	} {
		p.poll(portPoll, "eth0 rx_bps:0 tx_bps:0\n"+row)
		if i != 1 {
			links.update(devs, n, nil, nil, p.at)
		}
	}
	if p.reads != 1 || devs[0].RxBps != 800 || devs[0].TxBps != 80 || devs[1].RxBps != 1600 || devs[1].TxBps != 160 {
		t.Fatalf("independent refresh: reads=%d devices=%+v", p.reads, devs)
	}
	n["eth3"] = 2
	p.poll(time.Second, "eth1 rx_bps:10 tx_bps:0\neth3 rx_bps:48 tx_bps:80\n")
	links.update(devs, n, nil, nil, p.at)
	if p.reads != 2 || devs[0].RateSource != "" || devs[1].RateSource != "" {
		t.Fatalf("invalid row or shared port attributed: reads=%d devices=%+v", p.reads, devs)
	}
}

func TestPortFileReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portspeed")
	var r portFile
	defer r.close()
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(s string) {
		t.Helper()
		b, err := r.ReadFile(path)
		if err != nil || string(b) != s {
			t.Fatalf("snapshot=%q err=%v", b, err)
		}
	}
	if _, err := r.ReadFile(path); err == nil {
		t.Fatal("missing file accepted")
	}
	a, b := speedRows(101, 5), speedRows(26, 2)
	// Even the widest stock output fits in the reusable buffer.
	var widest string
	for i := 0; i < 9; i++ {
		widest += fmt.Sprintf("eth%d rx_bps:18446744073709551615 tx_bps:18446744073709551615 max_rx_bps:18446744073709551615 max_tx_bps:18446744073709551615\n", i)
	}
	write(widest)
	check(widest)
	write(a)
	check(a)
	first := r.f
	write(b)
	check(b)
	if first != r.f {
		t.Fatal("reopened healthy file")
	}
	write(string(make([]byte, len(r.buf))))
	if _, err := r.ReadFile(path); err == nil {
		t.Fatal("accepted truncated read")
	}
	r.close()
	r.close()
	if _, err := first.Stat(); err == nil {
		t.Fatal("file not closed")
	}
	write(a)
	check(a)
}

func TestTickSingleTimestampAcrossMinuteBoundary(t *testing.T) {
	// If Tick calls m.now() twice on a cache-hit tick, the second read can
	// cross 12:01:00 after sampleSwitchLocked already skipped calibration at
	// 12:00:59.999, double-counting pending bytes into both minute buckets.
	t0 := time.Date(2026, 12, 27, 12, 0, 58, 0, time.UTC)
	cur := t0
	armBoundaryJump := false
	tickNowCalls := 0
	clock := func() time.Time {
		v := cur
		if armBoundaryJump {
			tickNowCalls++
			// Call 1 is refreshDualWANMetaLocked, call 2 is Tick's single
			// sampling timestamp; any 3rd call inside the same cache-hit tick
			// jumps across the 12:01:00 minute boundary.
			if tickNowCalls >= 2 {
				cur = t0.Add(2*time.Second + time.Millisecond)
			}
		}
		return v
	}
	proc := &fakeProc{files: map[string]string{"/proc/net/dev": netdevLine(100, 100)}}
	m := NewMonitor(proc, "", clock, nil)
	s := testSwitch(nil)
	s.cache = new(portCache)
	hw := netCounters{Rx: 10000, Tx: 20000}
	s.direct = func(byte) (netCounters, bool) { return hw, true }
	m.Switch = s

	proc.set(portSpeedPath, speedRows(0, 0))
	s.cache.poll(proc, t0)
	m.Tick()

	// Keep the 500ms/1s portspeed series continuous inside the same [12:00:30, 12:01:00) window.
	tMid := t0.Add(time.Second)
	s.cache.poll(proc, tMid)

	// Cache-hit tick right before 12:01:00: a second post-sample m.now() call
	// would observe 12:01:00.001 and roll the minute prematurely.
	t1 := t0.Add(time.Second + 999*time.Millisecond)
	cur = t1
	armBoundaryJump = true
	proc.set(portSpeedPath, speedRows(5000, 1000))
	s.cache.poll(proc, t1)
	m.Tick()
	armBoundaryJump = false
	if tickNowCalls != 2 {
		t.Fatalf("cache-hit tick called m.now() %d times, want 2 (dualWAN meta + single sample)", tickNowCalls)
	}
	if len(m.History()) != 1 {
		t.Fatalf("cache-hit tick rolled minute early: history=%+v", m.History())
	}

	// Next tick crosses 12:01:00 and triggers hardware calibration with exact total.
	t2 := t0.Add(2*time.Second + 500*time.Millisecond)
	cur = t2
	hw.Rx += 5000
	hw.Tx += 1000
	s.cache.poll(proc, t2)
	m.Tick()
	var sumRx, sumTx uint64
	for _, b := range m.History() {
		sumRx += b.RxBytes
		sumTx += b.TxBytes
	}
	if sumRx != 5000 || sumTx != 1000 {
		t.Fatalf("minute-boundary double count/loss: history sum rx=%d tx=%d, want 5000/1000 (history=%+v)", sumRx, sumTx, m.History())
	}
}

func TestMonitorRound3PrevDeltaSourceSwitchAndMidnightRollover(t *testing.T) {
	// 1. Midnight rollover attributes previous-minute bytes to previous day via PrevDelta*.
	t0 := time.Date(2026, 12, 28, 23, 59, 30, 0, time.UTC)
	p := newPortFixture(t0)
	p.poll(20*time.Second, speedRows(200, 75))
	p.mon.Tick() // accumulates pending bytes at 23:59:50
	prevTS := p.at

	// Advance across midnight to 00:00:10; hardware counter also advances to calibrate.
	p.poll(20*time.Second, speedRows(0, 0))
	p.actual = netCounters{Rx: 5000, Tx: 2000}
	sRoll := p.mon.Tick()
	if sRoll.PrevRxDelta != 4000 || sRoll.PrevTxDelta != 1500 || !sRoll.PrevDeltaTS.Equal(prevTS) {
		t.Fatalf("midnight rollover PrevDelta mismatch: got prev=%d/%d ts=%v want 4000/1500 %v", sRoll.PrevRxDelta, sRoll.PrevTxDelta, sRoll.PrevDeltaTS, prevTS)
	}
	if sRoll.RxDelta != 0 || sRoll.TxDelta != 0 {
		t.Fatalf("midnight rollover double-counted current-day delta: %d/%d", sRoll.RxDelta, sRoll.TxDelta)
	}

	// 2. Source switch (hardware -> netdev fallback) exports settled cache.pending bytes in PrevDelta*.
	t2 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	p2 := newPortFixture(t2)
	p2.poll(time.Second, speedRows(300, 120))
	p2.poll(time.Second, speedRows(600, 240))
	p2.mon.Tick() // accumulates pending estimates
	switchPrevTS := p2.at
	p2.at = p2.at.Add(2 * time.Second)
	p2.mon.Switch = nil // force switch back to /proc/net/dev
	sSwitch := p2.mon.Tick()
	if sSwitch.PrevRxDelta == 0 || sSwitch.PrevTxDelta == 0 || !sSwitch.PrevDeltaTS.Equal(switchPrevTS) {
		t.Fatalf("source switch did not export settled pending bytes: prev=%d/%d ts=%v want ts=%v", sSwitch.PrevRxDelta, sSwitch.PrevTxDelta, sSwitch.PrevDeltaTS, switchPrevTS)
	}
}

func TestPortSpeedBeatFrequencyNormalized(t *testing.T) {
	// Reproduce ZTE stock /proc/laninfo/portspeed refreshing every ~1.12 s
	// while Monitor.Tick runs every 2.00 s and LinkMeter runs every 6.00 s.
	// Without cadence normalization, 2 s ticks oscillate 2:1 between ~1100 Mbps
	// (2 updates) and ~550 Mbps (1 update) on a steady 972 Mbps download.
	const (
		rxBytesPerSec = 121_500_000.0 // 972 Mbps
		txBytesPerSec = 4_900_000.0   // 39.2 Mbps
		fwPeriod      = 1120 * time.Millisecond
		wantRxBps     = int64(rxBytesPerSec * 8)
		wantTxBps     = int64(txBytesPerSec * 8)
	)
	now := time.Date(2027, 1, 1, 15, 42, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{"/proc/net/dev": netdevLine(9_000_000, 200_000)}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	s := testSwitch(nil)
	s.cache = new(portCache)
	hwStart := netCounters{Rx: 10_000_000_000, Tx: 1_000_000_000}
	hwNow := hwStart
	s.direct = func(byte) (netCounters, bool) { return hwNow, true }
	m.Switch = s

	links := LinkMeter{Switch: s}
	clients := []model.Device{{Online: true, Interface: "eth3", MAC: "02:00:00:00:00:03"}}
	ports := map[string]int{"eth3": 1}

	var (
		nextFW      = now
		fwSeq       uint64
		curDown     uint64
		curUp       uint64
		prevUpdates uint64
		sawOne      int
		sawTwo      int
		checkedTick int
		checkedLAN  int
	)
	for step := 0; step <= 120; step++ { // 60 s at 500 ms poll cadence
		if step > 0 {
			now = now.Add(portPoll)
		}
		elapsed := now.Sub(time.Date(2027, 1, 1, 15, 42, 0, 0, time.UTC))
		hwNow = netCounters{
			Rx: hwStart.Rx + uint64(rxBytesPerSec*elapsed.Seconds()),
			Tx: hwStart.Tx + uint64(txBytesPerSec*elapsed.Seconds()),
		}
		for !now.Before(nextFW) {
			// Add tiny deterministic +1/-1 byte variation across refreshes so
			// identical firmware values never deduplicate away a refresh.
			fwSeq++
			curDown = uint64(rxBytesPerSec*fwPeriod.Seconds()) + (fwSeq % 3)
			curUp = uint64(txBytesPerSec*fwPeriod.Seconds()) + (fwSeq % 2)
			nextFW = nextFW.Add(fwPeriod)
		}
		proc.set(portSpeedPath, speedRows(curDown, curUp))
		s.cache.poll(proc, now)

		if step%4 == 0 { // 2.00 s Monitor.Tick
			point := m.Tick()
			curUpdates := m.cache.live.updates
			if step >= 24 { // t >= 12 s (calibrated)
				nUpd := curUpdates - prevUpdates
				if nUpd == 1 {
					sawOne++
				} else if nUpd == 2 {
					sawTwo++
				}
				checkedTick++
				rxDiff := point.RxBps - wantRxBps
				if rxDiff < 0 {
					rxDiff = -rxDiff
				}
				txDiff := point.TxBps - wantTxBps
				if txDiff < 0 {
					txDiff = -txDiff
				}
				if rxDiff > wantRxBps*5/100 {
					t.Fatalf("t=%v (nUpdates=%d, period=%v): RxBps=%d want %d ±5%%", elapsed, nUpd, m.cache.live.period, point.RxBps, wantRxBps)
				}
				if txDiff > wantTxBps*5/100 {
					t.Fatalf("t=%v (nUpdates=%d, period=%v): TxBps=%d want %d ±5%%", elapsed, nUpd, m.cache.live.period, point.TxBps, wantTxBps)
				}
			}
			prevUpdates = curUpdates
		}
		if step%12 == 0 { // 6.00 s LinkMeter sample
			links.update(clients, ports, nil, nil, now)
			if step >= 24 {
				checkedLAN++
				rxDiff := clients[0].RxBps - wantRxBps
				if rxDiff < 0 {
					rxDiff = -rxDiff
				}
				if rxDiff > wantRxBps*5/100 {
					t.Fatalf("t=%v LAN RxBps=%d want %d ±5%%", elapsed, clients[0].RxBps, wantRxBps)
				}
			}
		}
	}
	if sawOne < 3 || sawTwo < 15 || checkedTick < 20 || checkedLAN < 5 {
		t.Fatalf("beat condition not exercised: sawOne=%d sawTwo=%d checkedTick=%d checkedLAN=%d", sawOne, sawTwo, checkedTick, checkedLAN)
	}
	if w := m.WAN(); w.RxBytesTotal != hwNow.Rx || w.TxBytesTotal != hwNow.Tx {
		t.Fatalf("60s hardware reconciliation mismatch: got %d/%d want %d/%d", w.RxBytesTotal, w.TxBytesTotal, hwNow.Rx, hwNow.Tx)
	}
}

func TestPortSpeedIdleGapFallsBackToWallDt(t *testing.T) {
	// Calibrate a ~1.12 s cadence, go idle, then inject a single 1-interval
	// burst inside a 6 s LinkMeter window and a 2 s Monitor window. Idle gaps
	// and trailing silence must fall back to wall dt instead of inflating rates.
	now := time.Date(2027, 1, 1, 16, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{"/proc/net/dev": netdevLine(1_000_000, 100_000)}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	s := testSwitch(nil)
	s.cache = new(portCache)
	hw := netCounters{Rx: 500_000, Tx: 50_000}
	s.direct = func(byte) (netCounters, bool) { return hw, true }
	m.Switch = s
	links := LinkMeter{Switch: s}
	clients := []model.Device{{Online: true, Interface: "eth3", MAC: "02:00:00:00:00:03"}}
	ports := map[string]int{"eth3": 1}

	// Warm up cadence with 8 refreshes at 1.12 s.
	nextFW := now
	var seq uint64
	var cur uint64
	for step := 0; step < 20; step++ {
		if step > 0 {
			now = now.Add(portPoll)
		}
		if !now.Before(nextFW) {
			seq++
			cur = 10_000 + seq
			nextFW = nextFW.Add(1120 * time.Millisecond)
		}
		proc.set(portSpeedPath, speedRows(cur, 100))
		s.cache.poll(proc, now)
		if step%4 == 0 {
			m.Tick()
		}
		if step%12 == 0 {
			links.update(clients, ports, nil, nil, now)
		}
	}
	if p, ok := s.cached("eth0", now); !ok || p.period == 0 {
		t.Fatalf("expected calibrated period, got %+v ok=%v", p, ok)
	}

	// Go idle for 6 s so both Monitor and LinkMeter baseline on (0,0).
	for step := 0; step < 12; step++ {
		now = now.Add(portPoll)
		proc.set(portSpeedPath, speedRows(0, 0))
		s.cache.poll(proc, now)
		if step%4 == 3 {
			m.Tick()
		}
	}
	links.update(clients, ports, nil, nil, now)

	// 4 s more idle, then one 60,000 B burst, then 1.5 s idle -> total LinkMeter dt = 6 s.
	// Wall-dt rate = 60,000 * 8 / 6 = 80,000 bps (NOT 60,000 * 8 / 1.12 = ~428,571 bps).
	for step := 0; step < 12; step++ {
		now = now.Add(portPoll)
		if step == 8 {
			proc.set(portSpeedPath, speedRows(60_000, 0))
		} else {
			proc.set(portSpeedPath, speedRows(0, 0))
		}
		s.cache.poll(proc, now)
		if step == 11 {
			// 2 s Monitor tick (steps 8..11) containing the idle->active gap must use dt=2s -> 240,000 bps.
			pt := m.Tick()
			if pt.RxBps != 240_000 {
				t.Fatalf("post-idle burst in 2s tick inflated: got %d want 240000", pt.RxBps)
			}
		} else if step%4 == 3 {
			m.Tick()
		}
	}
	links.update(clients, ports, nil, nil, now)
	if clients[0].RxBps != 80_000 {
		t.Fatalf("sparse burst in 6s LinkMeter window inflated: got %d want 80000", clients[0].RxBps)
	}
}

func TestDirectSwitchBypassesPortSpeedBeat(t *testing.T) {
	// Verified /dev/switch_dev ioctl models must run in mode=direct without
	// attaching /proc/laninfo/portspeed, giving exact hardware rates on every
	// 2 s Monitor.Tick and 6 s LinkMeter sample from the first tick onward.
	now := time.Date(2027, 1, 1, 16, 10, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/dev": netdevLine(1_000_000, 100_000),
		portSpeedPath:   speedRows(999_999, 999_999),
	}}
	var hwWAN, hwLAN netCounters
	reads := 0
	direct := func(port byte) (netCounters, bool) {
		reads++
		if port == 0 {
			return hwWAN, true
		}
		return hwLAN, true
	}
	hw := hwprofile.Profile{
		BoardType:       "SR7100",
		ExplicitWANPort: true,
		Ports: []hwprofile.EthPort{
			{Name: "eth0", Role: "wan"},
			{Name: "eth3", Role: "lan"},
		},
	}
	cmd := newCmdFake()
	sw := newZTESwitchStats(hw, cmd, direct, proc, nil, now)
	if sw == nil || sw.Mode() != "direct" || sw.cache != nil || len(cmd.calls) != 0 {
		t.Fatalf("expected pure direct mode without portspeed cache, got sw=%+v mode=%q calls=%v", sw, sw.Mode(), cmd.calls)
	}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.Switch = sw
	links := LinkMeter{Switch: sw}
	clients := []model.Device{{Online: true, Interface: "eth3", MAC: "02:00:00:00:00:03"}}
	ports := map[string]int{"eth3": 1}

	m.Tick()
	links.update(clients, ports, nil, nil, now)
	for i := 1; i <= 6; i++ {
		now = now.Add(2 * time.Second)
		hwWAN.Rx += 243_000_000 // 972 Mbps over 2 s
		hwWAN.Tx += 9_800_000   // 39.2 Mbps over 2 s
		hwLAN.Tx += 243_000_000 // AP TX = client RX
		hwLAN.Rx += 9_800_000
		pt := m.Tick()
		if pt.RxBps != 972_000_000 || pt.TxBps != 39_200_000 {
			t.Fatalf("tick %d: direct mode rate mismatch got %d/%d want 972000000/39200000", i, pt.RxBps, pt.TxBps)
		}
		if i%3 == 0 {
			links.update(clients, ports, nil, nil, now)
			if clients[0].RxBps != 972_000_000 || clients[0].TxBps != 39_200_000 {
				t.Fatalf("tick %d: direct mode LAN rate mismatch got %d/%d", i, clients[0].RxBps, clients[0].TxBps)
			}
		}
	}
	if len(cmd.calls) != 0 || reads < 10 {
		t.Fatalf("expected direct ioctl without subprocess calls, calls=%v reads=%d", cmd.calls, reads)
	}
}
