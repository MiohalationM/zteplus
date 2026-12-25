package app

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

const (
	replayMemory     = 67379 << 10 // ~65.8 MiB, typical BE3600 Pro MemAvailable
	compactLowMemory = 36 << 20    // 36 MiB: above 32 MiB memory_low alert, below 40 MiB compactHeavyMemoryFloor
)

type replayProc struct {
	available uint64
	idle      int
}

func (p *replayProc) ReadFile(path string) ([]byte, error) {
	switch path {
	case "/proc/meminfo":
		return fmt.Appendf(nil, "MemTotal: 262144 kB\nMemAvailable: %d kB\n", p.available>>10), nil
	case "/proc/stat":
		p.idle += 100
		return fmt.Appendf(nil, "cpu 0 0 0 %d 0 0 0 0\n", p.idle), nil
	}
	return nil, fs.ErrNotExist
}

func replayWindow(a *App, now time.Time, available uint64) []model.TrafficSample {
	at := now.Add(-healthWindow * 2 * time.Second)
	a.mon = stewards.NewMonitor(&replayProc{available: available}, "offline", func() time.Time { return at }, nil)
	for range healthWindow {
		at = at.Add(2 * time.Second)
		a.mon.Tick()
	}
	return a.Live(healthWindow)
}

func replayApp(t *testing.T, tier hwprofile.Tier, now *time.Time, calls *atomic.Int32) *App {
	t.Helper()
	a := newAutoProbeApp(t, func() time.Time { return *now }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		calls.Add(1)
		return probeResultsFor(targets, nil, nil)
	}, func(o *Options) {
		o.Hardware = &hwprofile.Profile{Tier: tier}
		o.UpdateURLValidator = func(string) error { return nil }
		o.UpdateHTTPClient = &http.Client{Transport: testRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("unexpected feed download")
		})}
	})
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = false
		c.DNS.Upstreams = []config.DNSUpstream{{ID: "offline", Name: "offline", Address: "https://resolver.example.org/dns-query", Role: "domestic", Enabled: true}}
		auto := true
		c.Adblock.AutoRefresh = &auto
		c.Adblock.RefreshHours = 2
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCompactReplayLegacyAndCandidate(t *testing.T) {
	for _, avail := range []uint64{32 << 20, compactLowMemory, (40 << 20) - 1024, 40 << 20, 61952 << 10, replayMemory, 74240 << 10, 96 << 20, 128 << 20} {
		t.Run(fmt.Sprint(avail), func(t *testing.T) {
			now := clock.BuildEpoch().Add(48 * time.Hour)
			var probes atomic.Int32
			a := replayApp(t, hwprofile.TierCompact, &now, &probes)
			window := replayWindow(a, now, avail)
			a.inspectHealth()
			busy := avail < compactHeavyMemoryFloor
			if a.health.busy() != busy {
				t.Fatalf("compact busy = %v, want %v (avail=%d)", a.health.busy(), busy, avail)
			}
			if _, codes := a.health.snapshot(); slices.Contains(codes, "cpu_high") || slices.Contains(codes, "memory_low") {
				t.Fatalf("unexpected overload alert: %v", codes)
			}
			_, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "preview", Text: "ad.example.net\n"})
			if (err != nil) != busy || busy && !strings.Contains(err.Error(), fmt.Sprintf("还差 %s，需可用 40 MiB", formatShortageBytes(compactHeavyMemoryFloor-avail))) {
				t.Fatalf("whole-table preview: %v", err)
			}
			a.runDNSAutoProbeCycle(t.Context())
			st := a.DNS()
			if busy {
				if probes.Load() != 0 || !strings.Contains(st.LastAutoApplySummary, "内存") || st.NextAutoProbeAt != now.Add(30*time.Minute).UTC().Format(time.RFC3339) {
					t.Fatalf("whole-cycle probe unexpectedly ran or missing schedule: %d %q %q", probes.Load(), st.LastAutoApplySummary, st.NextAutoProbeAt)
				}
			} else if probes.Load() != 1 {
				t.Fatalf("whole-cycle probes = %d, status = %s", probes.Load(), st.LastAutoApplySummary)
			}
			if avail != replayMemory {
				return
			}

			// Inject explicit simulated costs on a bounded single-target probe.
			light := compactBudget{memory: taskResource{reserved: 4 << 20, peak: 1 << 20, floor: 32 << 20}}
			heavy := light
			heavy.memory.peak = 40 << 20
			if d := heavy.check(window, now); d.state != "blocked" || d.missing != (76<<20)-avail {
				t.Fatalf("heavy decision: %+v", d)
			}
			var g compactGate
			for range 2 {
				if d := light.check(window, now); d.state != "allowed" {
					t.Fatalf("bounded task: %+v", d)
				}
				if g.reserve(true, now).state == "allowed" {
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					a.runDNSProbe(ctx, []dnsguard.ProbeTarget{{ID: "offline"}}, dnsguard.ProbeOptions{})
					cancel()
					g.release()
				}
			}
			if probes.Load() != 2 {
				t.Fatalf("bounded calls = %d, want 2", probes.Load())
			}
		})
	}
}

func TestCompactIndependentBudgets(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	window := replayWindow(&App{}, now, replayMemory)
	b := compactBudget{memory: taskResource{peak: 1 << 20, floor: 32 << 20}}
	for _, tc := range []struct {
		name, state string
		missing     uint64
		change      func(*compactBudget, []model.TrafficSample)
	}{
		{"missing", "unknown", 0, func(_ *compactBudget, w []model.TrafficSample) { w[len(w)-1] = model.TrafficSample{Time: now} }},
		{"exhausted", "blocked", 33 << 20, func(_ *compactBudget, w []model.TrafficSample) { w[len(w)-1].MemAvailable = 0 }},
		{"duplicate", "unknown", 0, func(_ *compactBudget, w []model.TrafficSample) { w[5].Time = w[4].Time }},
		{"invalid CPU", "unknown", 0, func(_ *compactBudget, w []model.TrafficSample) { w[5].CPUPercent = math.NaN() }},
		{"unsupported", "blocked", 0, func(b *compactBudget, _ []model.TrafficSample) { b.cgroup = &taskResource{unsupported: true} }},
		{"cgroup", "blocked", 1, func(b *compactBudget, _ []model.TrafficSample) {
			b.cgroup = &taskResource{known: true, free: 999, reserved: 100, peak: 800, floor: 100}
		}},
		{"tmpfs", "blocked", 1, func(b *compactBudget, _ []model.TrafficSample) {
			b.cgroup = &taskResource{}
			b.tmpfs = &taskResource{known: true, free: 999, peak: 1000}
		}},
		{"persistent", "blocked", 1, func(b *compactBudget, _ []model.TrafficSample) {
			b.persistent = &taskResource{known: true, free: uint64(config.DefaultFlashFloorBytes), peak: 1, floor: uint64(config.DefaultFlashFloorBytes)}
		}},
		{"unknown cgroup", "unknown", 0, func(b *compactBudget, _ []model.TrafficSample) { b.cgroup = &taskResource{peak: 1} }},
		{"unknown costs", "unknown", 0, func(b *compactBudget, _ []model.TrafficSample) { b.memory = taskResource{} }},
		{"overflow", "unknown", 0, func(b *compactBudget, _ []model.TrafficSample) { b.memory.peak = math.MaxUint64 }},
		{"exact", "allowed", 0, func(b *compactBudget, _ []model.TrafficSample) {
			b.memory.peak = replayMemory - b.memory.floor
			b.tmpfs = &taskResource{known: true, free: 17, peak: 12, reserved: 2, floor: 3}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget, w := b, slices.Clone(window)
			tc.change(&budget, w)
			if d := budget.check(w, now); d.state != tc.state || d.missing != tc.missing || (tc.name == "tmpfs" && !strings.Contains(d.reason, tc.name)) {
				t.Fatalf("decision: %+v", d)
			}
		})
	}
	if b.check(nil, now).state != "unknown" || b.check(window, now.Add(7*time.Second)).state != "unknown" || b.check(window, now.Add(-time.Second)).state != "unknown" {
		t.Fatal("missing, stale or future samples accepted")
	}
}

func TestCompactCPURecoveryAndSingleReservation(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	w := replayWindow(&App{}, now, 128<<20)
	b := compactBudget{memory: taskResource{floor: heavyMemoryFloor}}
	for i := range w {
		w[i].CPUPercent = 70
	}
	w[0].CPUPercent = 71
	if b.check(w, now).state != "deferred" {
		t.Fatal("busy CPU not deferred")
	}
	for _, cpu := range []float64{70, 70, 71, 69, 70, 70} {
		now = now.Add(2 * time.Second)
		w = append(w, model.TrafficSample{Time: now, MemTotal: 256 << 20, MemAvailable: 128 << 20, CPUPercent: cpu})
		want := "deferred"
		if len(w) == healthWindow+6 {
			want = "allowed"
		}
		if got := b.check(w, now); got.state != want {
			t.Fatalf("sample %d: %+v, want %s", len(w), got, want)
		}
	}
	var gate compactGate
	var calls atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if gate.reserve(true, now).state == "allowed" {
				calls.Add(1)
				gate.release()
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 || gate.reserve(true, now.Add(2*time.Second)).state != "allowed" || gate.reserve(false, now).state != "deferred" {
		t.Fatalf("overlapping or duplicate grants: %d", calls.Load())
	}
	gate.release()
}

func TestCompactDeferredFeedPreservesRules(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	a := replayApp(t, hwprofile.TierCompact, &now, &atomic.Int32{})
	var downloads int
	a.opts.UpdateHTTPClient.Transport = testRoundTripFunc(func(*http.Request) (*http.Response, error) {
		downloads++
		// Exhaustion after download, before merging. Existing DNS rules must survive.
		replayWindow(a, now, 0)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("new.example.net\n"))}, nil
	})
	if err := a.commitAd(0, &snapshot{Text: "old.example.net\n", URL: "https://feed.example.org/list"}, true, false); err != nil {
		t.Fatal(err)
	}
	f := a.feedByKind("adblock")
	f.status.Error = "原下载错误"
	f.next = now
	replayWindow(a, now, compactLowMemory)
	for attempt := 1; attempt <= 4; attempt++ {
		a.feedTick(t.Context())
		a.feedTick(t.Context())
		st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "status"})
		wait := time.Minute
		if attempt == 4 {
			wait = 2 * time.Hour
		}
		if err != nil || downloads != 0 || !strings.Contains(st.Error, fmt.Sprintf("原下载错误 · 已延后 %d 次", attempt)) || st.NextRefresh != now.Add(wait).UTC().Format(time.RFC3339) || f.status.Error != "原下载错误" {
			t.Fatalf("attempt %d downloads %d: %+v %v", attempt, downloads, st, err)
		}
		now = now.Add(wait)
		replayWindow(a, now, compactLowMemory)
	}
	replayWindow(a, now, replayMemory)
	a.feedTick(t.Context())
	if downloads != 1 || !strings.Contains(f.delay.message, "内存") {
		t.Fatalf("stage check: downloads=%d, delay=%q", downloads, f.delay.message)
	}
	if st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "old.example.net"}); err != nil || st.Decision != "blocked" {
		t.Fatalf("old rules lost: %+v %v", st, err)
	}
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "disable"}); err != nil || f.delay.message != "" {
		t.Fatalf("cleanup blocked or stale delay: %q %v", f.delay.message, err)
	}
}

func TestCompactDNSScheduleAndStandardIsolation(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	var probes atomic.Int32
	a := replayApp(t, hwprofile.TierCompact, &now, &probes)
	a.dnsAutoNext = now
	for attempt := 1; attempt <= 4; attempt++ {
		replayWindow(a, now, compactLowMemory)
		a.runDNSAutoProbeIfDue(t.Context())
		a.runDNSAutoProbeIfDue(t.Context())
		st := a.DNS()
		wait := 30 * time.Minute
		if attempt == 4 {
			wait = 6 * time.Hour
		}
		if probes.Load() != 0 || st.NextAutoProbeAt != now.Add(wait).UTC().Format(time.RFC3339) || !strings.Contains(st.LastAutoApplySummary, fmt.Sprintf("已延后 %d 次", attempt)) {
			t.Fatalf("attempt %d: calls %d summary %q next %q", attempt, probes.Load(), st.LastAutoApplySummary, st.NextAutoProbeAt)
		}
		now = now.Add(wait)
	}
	replayWindow(a, now, replayMemory)
	a.runDNSAutoProbeIfDue(t.Context())
	a.runDNSAutoProbeIfDue(t.Context())
	if probes.Load() != 1 || a.health.compact.dnsRetry.count != 0 {
		t.Fatalf("recovered DNS probes = %d", probes.Load())
	}

	standard := replayApp(t, hwprofile.TierStandard, &now, &probes)
	standard.runDNSAutoProbeCycle(t.Context()) // no samples at startup
	if probes.Load() != 2 {
		t.Fatal("standard tier inherited compact preflight")
	}
	replayWindow(standard, now, replayMemory)
	standard.inspectHealth()
	standard.runDNSAutoProbeCycle(t.Context())
	if probes.Load() != 2 || standard.DNS().LastAutoApplySummary != "路由器负载较高，30 分钟后重试检测" {
		t.Fatal("standard busy behavior changed")
	}
}

func TestCompactDNSRechecksBeforeConfirmAndApply(t *testing.T) {
	for _, exhaustAfter := range []int{1, 2} {
		t.Run(fmt.Sprint(exhaustAfter), func(t *testing.T) {
			now := clock.BuildEpoch().Add(48 * time.Hour)
			a := replayApp(t, hwprofile.TierCompact, &now, &atomic.Int32{})
			replayWindow(a, now, 128<<20)
			if err := a.Store().Update(func(c *config.Config) error {
				c.DNS.AutoApply = true
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			old := a.Store().Get().DNS.Upstreams
			calls := 0
			a.opts.DNSProbeFunc = func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
				calls++
				if calls == exhaustAfter {
					replayWindow(a, now, 0)
				}
				return probeResultsFor(targets, map[string]int64{"alidns-dot": 15, "dnspod-dot": 18}, nil)
			}
			a.runDNSAutoProbeCycle(t.Context())
			st := a.DNS()
			if calls != exhaustAfter || st.LastAutoApplyStatus != "skipped" || !strings.Contains(st.LastAutoApplySummary, "内存") || !equalUpstreams(old, a.Store().Get().DNS.Upstreams) {
				t.Fatalf("calls=%d, summary=%q, expected original upstreams", calls, st.LastAutoApplySummary)
			}
		})
	}
}

func TestCompactShortageHumanReadableCopy(t *testing.T) {
	const need = 96 << 20
	free := uint64(need - 74551296)
	res := taskResource{known: true, free: free, floor: need}
	d := res.check("整机内存")
	if d.state != "blocked" || d.missing != 74551296 || d.reason != "整机内存还差 71.1 MiB，需可用 96 MiB" {
		t.Fatalf("unexpected shortage decision: %+v", d)
	}
	for _, tc := range []struct {
		bytes uint64
		want  string
	}{
		{74551296, "71.1 MiB"},
		{1 << 20, "1.0 MiB"},
		{2048, "2 KiB"},
		{1024, "1 KiB"},
		{512, "512 B"},
	} {
		if got := formatShortageBytes(tc.bytes); got != tc.want {
			t.Fatalf("formatShortageBytes(%d) = %q, want %q", tc.bytes, got, tc.want)
		}
	}
}
