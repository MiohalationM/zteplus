package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	replayMemory     = 67379 << 10 // ~65.8 MiB, typical idle BE3600 Pro MemAvailable
	compactBusyMem   = 23813120    // ~22.7 MiB, real household BE3600 Pro MemAvailable with plugins
	compactLowMemory = 17 << 20    // 17 MiB: above 16 MiB compact memory_low alert, below 18 MiB compactHeavyMemoryFloor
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
	for _, avail := range []uint64{16 << 20, compactLowMemory, (18 << 20) - 1024, 18 << 20, compactBusyMem, 32 << 20, 40 << 20, 61952 << 10, replayMemory, 96 << 20, 128 << 20} {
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
			if (err != nil) != busy || busy && !strings.Contains(err.Error(), fmt.Sprintf("还差 %s，需可用 18 MiB", formatShortageBytes(compactHeavyMemoryFloor-avail))) {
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

func TestCompactMemoryLowThresholdAndStandardIsolation(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)

	compact := replayApp(t, hwprofile.TierCompact, &now, &atomic.Int32{})
	replayWindow(compact, now, 15<<20)
	compact.inspectHealth()
	if _, codes := compact.health.snapshot(); !slices.Contains(codes, "memory_low") {
		t.Fatalf("compact 15 MiB did not raise memory_low: %v", codes)
	}
	replayWindow(compact, now, compactBusyMem)
	compact.inspectHealth()
	if _, codes := compact.health.snapshot(); slices.Contains(codes, "memory_low") {
		t.Fatalf("compact 22.7 MiB unexpectedly kept memory_low: %v", codes)
	}

	standard := replayApp(t, hwprofile.TierStandard, &now, &atomic.Int32{})
	replayWindow(standard, now, 24<<20)
	standard.inspectHealth()
	if _, codes := standard.health.snapshot(); !slices.Contains(codes, "memory_low") {
		t.Fatalf("standard 24 MiB should still raise 32 MiB memory_low: %v", codes)
	}
}

func TestCompactAdMergeCapHint(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	a := replayApp(t, hwprofile.TierCompact, &now, &atomic.Int32{})
	for _, prev := range []int{0, 8 << 20} {
		a.lastAdDataBytes = prev
		if got := a.adMergeCapHint(8 << 20); got != 4<<20 {
			t.Fatalf("previous size %d: cap hint %d", prev, got)
		}
	}
}

func TestCompactAdBundlesSerialInstallAndPresetFallback(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	a := replayApp(t, hwprofile.TierCompact, &now, &atomic.Int32{})
	a.hwLimits = hwprofile.LimitsForTier(hwprofile.TierCompact)
	replayWindow(a, now, compactBusyMem)
	a.inspectHealth()

	meta := a.AdFeedMeta()
	var ids []string
	var recommended []string
	for _, b := range meta.Bundles {
		ids = append(ids, b.ID)
		if b.Recommended {
			recommended = append(recommended, b.ID)
		}
		if b.RuleHint > a.adblockMaxRules() {
			t.Fatalf("compact bundle %q exceeds maxRules (%d > %d)", b.ID, b.RuleHint, a.adblockMaxRules())
		}
	}
	if !slices.Equal(ids, []string{"ultralight", "minimal", "balanced"}) {
		t.Fatalf("compact bundle IDs = %v, want [ultralight minimal balanced]", ids)
	}
	if !slices.Equal(recommended, []string{"minimal"}) {
		t.Fatalf("compact recommended bundles = %v, want [minimal]", recommended)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if st, err := a.Feed(ctx, "adblock", server.FeedRequest{Action: "install_batch", Presets: []string{"awavenue", "adguard_dns"}}); err != context.Canceled || st.Online || st.Count != 0 {
		t.Fatalf("canceled batch: %+v, err=%v", st, err)
	}

	// Verify serial downloads (maxInFlight == 1) on TierCompact and automatic fallback on adguard_dns.
	var inFlight, maxInFlight atomic.Int32
	var seenURLs []string
	var urlMu sync.Mutex
	a.opts.UpdateHTTPClient.Transport = testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		urlMu.Lock()
		seenURLs = append(seenURLs, r.URL.String())
		urlMu.Unlock()
		if strings.Contains(r.URL.Host, "cdn.jsdelivr.net") && strings.Contains(r.URL.Path, "AdguardSDNSFilter") {
			return nil, fmt.Errorf("simulated cdn failure")
		}
		return &http.Response{
			StatusCode: 200,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("||ads.example.net^\n")),
		}, nil
	})
	st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{
		Action:  "install_batch",
		Presets: []string{"awavenue", "adguard_dns"},
	})
	if err != nil {
		t.Fatalf("compact install_batch with fallback failed: %v", err)
	}
	if !st.Online || st.Count == 0 {
		t.Fatalf("unexpected feed status after batch install: %+v", st)
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("compact batch max in-flight downloads = %d, want 1", got)
	}
	var hitCDN, hitLegacy bool
	for _, u := range seenURLs {
		if strings.Contains(u, "cdn.jsdelivr.net/gh/AdguardTeam/AdguardSDNSFilter@gh-pages/Filters/filter.txt") {
			hitCDN = true
		}
		if strings.Contains(u, "adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt") {
			hitLegacy = true
		}
	}
	if !hitCDN || !hitLegacy {
		t.Fatalf("expected jsDelivr primary then github.io fallback for adguard_dns, got %v", seenURLs)
	}
	if server.AdPresetID("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt") != "adguard_dns" {
		t.Fatal("legacy adguardteam.github.io URL must still resolve to preset adguard_dns")
	}
	if fb := server.AdPresetFallbackURLs("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"); len(fb) == 0 || !strings.Contains(fb[0], "cdn.jsdelivr.net") {
		t.Fatalf("legacy adguard_dns fallback = %v, want jsDelivr mirror first", fb)
	}

	// Verify install_batch error includes preset name for clear troubleshooting.
	a2 := replayApp(t, hwprofile.TierStandard, &now, &atomic.Int32{})
	a2.opts.UpdateHTTPClient.Transport = testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.String(), "AdguardSDNSFilter") || strings.Contains(r.URL.String(), "AdGuardSDNSFilter") {
			return nil, fmt.Errorf("simulated network timeout")
		}
		return &http.Response{
			StatusCode: 200,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("||ads.example.net^\n")),
		}, nil
	})
	_, err = a2.Feed(t.Context(), "adblock", server.FeedRequest{
		Action:  "install_batch",
		Presets: []string{"awavenue", "adguard_dns"},
	})
	if err == nil || !strings.Contains(err.Error(), "AdGuard DNS Filter") {
		t.Fatalf("install_batch error = %v, want preset display name included", err)
	}
}

func TestAdPresetMultiMirrorFallbackDialPriorityAndErrorDiagnosis(t *testing.T) {
	// 1. Every jsDelivr built-in preset must have official multi-mirror fallbacks,
	// with Anti-AD preferring its official anti-ad.net origin first.
	for _, p := range server.AdPresets() {
		if !strings.HasPrefix(p.URL, "https://cdn.jsdelivr.net/gh/") {
			continue
		}
		fb := server.AdPresetFallbackURLs(p.URL)
		if len(fb) < 3 {
			t.Fatalf("preset %s has too few fallbacks: %v", p.ID, fb)
		}
		for _, u := range fb {
			if u == p.URL {
				t.Fatalf("preset %s fallback duplicates primary URL: %v", p.ID, fb)
			}
			if strings.Contains(u, "raw.githubusercontent.com") && strings.Contains(u, "/latest/") {
				t.Fatalf("preset %s raw.githubusercontent.com fallback must map @latest to main: %s", p.ID, u)
			}
		}
		if p.ID == "anti_ad" && fb[0] != "https://anti-ad.net/adguard.txt" {
			t.Fatalf("anti_ad first fallback = %q, want https://anti-ad.net/adguard.txt", fb[0])
		}
	}

	// 2. End-to-end offline install of Anti-AD recovers cleanly when cdn.jsdelivr.net resets.
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	a := replayApp(t, hwprofile.TierStandard, &now, &atomic.Int32{})
	var triedHosts []string
	a.opts.UpdateHTTPClient.Transport = testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		triedHosts = append(triedHosts, r.URL.Host)
		if r.URL.Host == "cdn.jsdelivr.net" {
			return nil, syscall.ECONNRESET
		}
		if r.URL.Host == "anti-ad.net" {
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("||track.example.com^\n||ads.example.com^\n")),
			}, nil
		}
		return nil, errors.New("unexpected mirror host: " + r.URL.Host)
	})
	st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "anti_ad"})
	if err != nil {
		t.Fatalf("anti_ad fallback install failed: %v (hosts=%v)", err, triedHosts)
	}
	if st.Count != 2 || st.Preset != "anti_ad" {
		t.Fatalf("anti_ad status = %+v, want count=2 preset=anti_ad", st)
	}
	if !slices.Equal(triedHosts, []string{"cdn.jsdelivr.net", "anti-ad.net"}) {
		t.Fatalf("triedHosts = %v, want [cdn.jsdelivr.net anti-ad.net]", triedHosts)
	}

	// 3. Error classification gives clear stage hint while keeping fallback advice.
	if got := formatFeedDownloadError(&net.DNSError{Err: "no such host", Name: "cdn.jsdelivr.net"}); !strings.Contains(got, "域名解析失败") {
		t.Fatalf("DNS error classification = %q", got)
	}
	if got := formatFeedDownloadError(x509.UnknownAuthorityError{}); !strings.Contains(got, "HTTPS 证书或握手失败") {
		t.Fatalf("TLS error classification = %q", got)
	}
	if got := formatFeedDownloadError(context.DeadlineExceeded); !strings.Contains(got, "连接或响应超时") {
		t.Fatalf("timeout error classification = %q", got)
	}
	if got := formatFeedDownloadError(syscall.ECONNRESET); !strings.Contains(got, "连接被重置或拒绝") {
		t.Fatalf("reset error classification = %q", got)
	}

	// 4. feedDialIPs + capFeedDialIPs put public IPv4 ahead of public IPv6 ahead of Fake-IP
	// and cap dual-stack serial tries to 4 (2 IPv4 + 2 IPv6).
	mixed := []netip.Addr{
		netip.MustParseAddr("198.18.0.1"),
		netip.MustParseAddr("2606:4700::1"),
		netip.MustParseAddr("2606:4700::2"),
		netip.MustParseAddr("2606:4700::3"),
		netip.MustParseAddr("192.168.5.1"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("9.9.9.9"),
	}
	ordered := feedDialIPs(mixed)
	if len(ordered) != 7 || !ordered[0].Is4() || ordered[0].String() != "1.1.1.1" || ordered[len(ordered)-1].String() != "198.18.0.1" {
		t.Fatalf("feedDialIPs order = %v", ordered)
	}
	capped := capFeedDialIPs(ordered)
	wantCapped := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2606:4700::1"),
		netip.MustParseAddr("2606:4700::2"),
	}
	if !slices.Equal(capped, wantCapped) {
		t.Fatalf("capFeedDialIPs = %v, want %v", capped, wantCapped)
	}

	// 5. UpdateDevice persists manual icon override, allows clearing to auto, and rejects unknown keys.
	nas := "  NAS  "
	dev, err := a.UpdateDevice("aa:bb:cc:dd:ee:42", server.DevicePatch{Icon: &nas})
	if err != nil || dev.Icon != "nas" {
		t.Fatalf("UpdateDevice(icon=nas) = (%+v, %v)", dev, err)
	}
	if saved := a.store.Get().Devices["aa:bb:cc:dd:ee:42"].Icon; saved != "nas" {
		t.Fatalf("persisted device icon = %q, want nas", saved)
	}
	empty := ""
	dev, err = a.UpdateDevice("aa:bb:cc:dd:ee:42", server.DevicePatch{Icon: &empty})
	if err != nil || dev.Icon != "" {
		t.Fatalf("UpdateDevice(icon='') = (%+v, %v)", dev, err)
	}
	bad := "rocket"
	if _, err := a.UpdateDevice("aa:bb:cc:dd:ee:42", server.DevicePatch{Icon: &bad}); err == nil {
		t.Fatal("UpdateDevice accepted invalid icon key")
	}

	// 6. Patching an offline pre-saved device after reboot preserves saved alias/role/known.
	aOffline := replayApp(t, hwprofile.TierStandard, &now, &atomic.Int32{})
	const offlineMAC = "02:aa:bb:cc:dd:55"
	if err := aOffline.store.Update(func(c *config.Config) error {
		c.Devices[offlineMAC] = config.DeviceOverride{
			Alias: "PS5",
			Role:  model.RoleDirectClean,
			Known: true,
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	gp := "gamepad"
	gotOffline, err := aOffline.UpdateDevice(offlineMAC, server.DevicePatch{Icon: &gp})
	if err != nil {
		t.Fatalf("UpdateDevice(offline saved mac): %v", err)
	}
	if gotOffline.Alias != "PS5" || gotOffline.Role != model.RoleDirectClean || !gotOffline.Known || gotOffline.Icon != "gamepad" {
		t.Fatalf("offline UpdateDevice wiped saved policy: %+v", gotOffline)
	}

	// 7. HTTP 200 HTML maintenance page with 0 blocking rules falls back to next mirror,
	// and all-failed error reports mirror attempt count.
	aHTML := replayApp(t, hwprofile.TierStandard, &now, &atomic.Int32{})
	var htmlHosts []string
	aHTML.opts.UpdateHTTPClient.Transport = testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		htmlHosts = append(htmlHosts, r.URL.Host)
		if r.URL.Host == "cdn.jsdelivr.net" {
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("<html><body>Maintenance</body></html>")),
			}, nil
		}
		return &http.Response{
			StatusCode: 200,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("||ad.recovered.test^\n")),
		}, nil
	})
	stHTML, err := aHTML.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "anti_ad"})
	if err != nil || stHTML.Count != 1 || !slices.Equal(htmlHosts, []string{"cdn.jsdelivr.net", "anti-ad.net"}) {
		t.Fatalf("HTML 200 fallback = (%+v, %v, hosts=%v)", stHTML, err, htmlHosts)
	}

	aFail := replayApp(t, hwprofile.TierStandard, &now, &atomic.Int32{})
	aFail.opts.UpdateHTTPClient.Transport = testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, syscall.ECONNRESET
	})
	if _, err := aFail.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "anti_ad"}); err == nil || !strings.Contains(err.Error(), "已自动尝试 4 个备用镜像") {
		t.Fatalf("all-mirrors-failed error = %v, want mirror count suffix", err)
	}

	// 8. interleaveFeedDialIPs interleaves IPv4 and IPv6 so short updater windows reach IPv6 on attempt #2.
	interleaved := interleaveFeedDialIPs(mixed)
	wantInterleaved := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700::1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2606:4700::2"),
	}
	if !slices.Equal(interleaved, wantInterleaved) {
		t.Fatalf("interleaveFeedDialIPs = %v, want %v", interleaved, wantInterleaved)
	}
}
