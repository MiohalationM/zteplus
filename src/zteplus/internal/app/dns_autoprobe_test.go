package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func newAutoProbeApp(t *testing.T, nowFn func() time.Time, probeFn func(context.Context, []dnsguard.ProbeTarget, dnsguard.ProbeOptions) []dnsguard.ProbeResult, extra func(*Options)) *App {
	t.Helper()
	free := &atomic.Int64{}
	free.Store(1 << 30)
	return newFeatureApp(t, free, func(o *Options) {
		o.Now = nowFn
		o.DNSProbeFunc = probeFn
		if extra != nil {
			extra(o)
		}
	})
}

func probeResultsFor(targets []dnsguard.ProbeTarget, rtts map[string]int64, failed map[string]bool) []dnsguard.ProbeResult {
	out := make([]dnsguard.ProbeResult, 0, len(targets))
	for _, tgt := range targets {
		addr := strings.TrimSpace(tgt.Address)
		if failed[addr] || failed[tgt.ID] {
			out = append(out, dnsguard.ProbeResult{
				ID: tgt.ID, Name: tgt.Name, Address: addr, Role: tgt.Role,
				Protocol: tgt.Protocol, Group: tgt.Group, OK: false, Error: "timeout",
			})
			continue
		}
		if rtt, ok := rtts[addr]; ok {
			out = append(out, dnsguard.ProbeResult{
				ID: tgt.ID, Name: tgt.Name, Address: addr, Role: tgt.Role,
				Protocol: tgt.Protocol, Group: tgt.Group, OK: true, RTTMS: rtt,
			})
			continue
		}
		if rtt, ok := rtts[tgt.ID]; ok {
			out = append(out, dnsguard.ProbeResult{
				ID: tgt.ID, Name: tgt.Name, Address: addr, Role: tgt.Role,
				Protocol: tgt.Protocol, Group: tgt.Group, OK: true, RTTMS: rtt,
			})
			continue
		}
		// Default slow healthy response for unmentioned domestic presets, skipped for overseas.
		if tgt.Role == "overseas" {
			out = append(out, dnsguard.ProbeResult{
				ID: tgt.ID, Name: tgt.Name, Address: addr, Role: tgt.Role,
				Protocol: tgt.Protocol, Group: tgt.Group, OK: false, Skipped: true, ViaProxy: true,
			})
		} else {
			out = append(out, dnsguard.ProbeResult{
				ID: tgt.ID, Name: tgt.Name, Address: addr, Role: tgt.Role,
				Protocol: tgt.Protocol, Group: tgt.Group, OK: true, RTTMS: 200,
			})
		}
	}
	return out
}

func TestDNSAutoProbeGuardrails(t *testing.T) {
	baseNow := clock.BuildEpoch().Add(48 * time.Hour)
	var curNow time.Time = baseNow
	var probeCalls atomic.Int32
	a := newAutoProbeApp(t, func() time.Time { return curNow }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		probeCalls.Add(1)
		return probeResultsFor(targets, map[string]int64{"alidns-dot": 10}, nil)
	}, nil)

	// 1. Disabled (AutoProbeHours == 0): never probes.
	a.runDNSAutoProbeCycle(context.Background())
	if probeCalls.Load() != 0 {
		t.Fatalf("probed when disabled: calls=%d", probeCalls.Load())
	}

	// 2. Stock Default (len(Upstreams) == 0): skipped, zero mutation.
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = true
		c.DNS.Upstreams = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if probeCalls.Load() != 0 || st.LastAutoApplyStatus != "skipped" || len(a.Store().Get().DNS.Upstreams) != 0 {
		t.Fatalf("stock default guardrail failed: calls=%d st=%+v", probeCalls.Load(), st)
	}

	// Configure a domestic upstream for remaining guardrail checks.
	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Enabled: true},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Bypass & Explicit proxy modes: domestic auto-probe runs normally (overseas skipped).
	for _, mode := range []model.Mode{model.ModeBypass, model.ModeExplicit} {
		_ = a.Store().Update(func(c *config.Config) error {
			c.Proxy.Mode = mode
			c.DNS.AutoApply = false
			return nil
		})
		beforeCalls := probeCalls.Load()
		a.runDNSAutoProbeCycle(context.Background())
		st = a.DNS()
		if probeCalls.Load() != beforeCalls+1 || st.LastAutoApplyStatus != "probed" || !strings.Contains(st.LastAutoApplySummary, "10 ms") {
			t.Fatalf("mode %s should run domestic auto-probe: calls=%d->%d st=%+v", mode, beforeCalls, probeCalls.Load(), st)
		}
	}
	_ = a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.DNS.AutoApply = true
		return nil
	})
	probeCalls.Store(0)

	// 4. Busy health monitor: skipped + 30m retry.
	a.health.mu.Lock()
	a.health.overloaded = true
	a.health.mu.Unlock()
	a.runDNSAutoProbeCycle(context.Background())
	st = a.DNS()
	if probeCalls.Load() != 0 || st.LastAutoApplyStatus != "skipped" || st.NextAutoProbeAt != baseNow.Add(30*time.Minute).UTC().Format(time.RFC3339) {
		t.Fatalf("busy guardrail failed: calls=%d st=%+v", probeCalls.Load(), st)
	}
	a.health.mu.Lock()
	a.health.overloaded = false
	a.health.mu.Unlock()

	// 5. Suspect clock (before BuildEpoch): skipped + 30m retry.
	curNow = clock.BuildEpoch().Add(-24 * time.Hour)
	a.runDNSAutoProbeCycle(context.Background())
	st = a.DNS()
	if probeCalls.Load() != 0 || st.LastAutoApplyStatus != "skipped" || !strings.Contains(st.LastAutoApplySummary, "系统时间") {
		t.Fatalf("suspect clock guardrail failed: calls=%d st=%+v", probeCalls.Load(), st)
	}
	curNow = baseNow

	// 6. RestorePending flag: skipped.
	a.restorePendingFlag.Store(true)
	a.runDNSAutoProbeCycle(context.Background())
	st = a.DNS()
	if probeCalls.Load() != 0 || st.LastAutoApplyStatus != "skipped" {
		t.Fatalf("restorePending guardrail failed: calls=%d st=%+v", probeCalls.Load(), st)
	}
	a.restorePendingFlag.Store(false)

	// 6b. UpdatePending read-only trial window: skipped without probing or mutating config.
	a.updatePendingFlag.Store(true)
	a.runDNSAutoProbeCycle(context.Background())
	st = a.DNS()
	if probeCalls.Load() != 0 || st.LastAutoApplyStatus != "skipped" || !strings.Contains(st.LastAutoApplySummary, "只读") {
		t.Fatalf("updatePending guardrail failed: calls=%d st=%+v", probeCalls.Load(), st)
	}
	a.updatePendingFlag.Store(false)

	// 7. Custom core YAML: skips auto-apply when hybrid/tun_only core is active.
	a.opts.DNSCoreActive = func() bool { return true }
	a.sup.SetActive([]byte("mixed-port: 7890\n# hand-edited custom yaml\n"))
	a.runDNSAutoProbeCycle(context.Background())
	st = a.DNS()
	if st.LastAutoApplyStatus != "skipped" || !strings.Contains(st.LastAutoApplySummary, "自定义核心配置") {
		t.Fatalf("custom core YAML guardrail failed: st=%+v", st)
	}
	a.opts.DNSCoreActive = nil
	a.sup.SetActive(nil)
	callsBeforeSafe := probeCalls.Load()

	// 8. SafeMode: skipped without probing.
	for range 3 {
		a.sup.SimulateFailure(context.Background(), "test")
	}
	if !a.sup.SafeMode() {
		t.Fatal("expected SafeMode after 3 simulated failures")
	}
	a.runDNSAutoProbeCycle(context.Background())
	st = a.DNS()
	if probeCalls.Load() != callsBeforeSafe || st.LastAutoApplyStatus != "skipped" {
		t.Fatalf("safemode guardrail failed: calls=%d before=%d st=%+v", probeCalls.Load(), callsBeforeSafe, st)
	}
}

func TestDNSAutoProbeWANOutageNoMutation(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	a := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		allFail := map[string]bool{}
		for _, tgt := range targets {
			allFail[tgt.Address] = true
		}
		return probeResultsFor(targets, nil, allFail)
	}, nil)
	orig := []config.DNSUpstream{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
	}
	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 12
		c.DNS.AutoApply = true
		c.DNS.Upstreams = orig
		return nil
	})

	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if st.LastAutoApplyStatus != "failed" || !strings.Contains(st.LastAutoApplySummary, "外网中断") {
		t.Fatalf("WAN outage unexpected status: %+v", st)
	}
	if !equalUpstreams(a.Store().Get().DNS.Upstreams, orig) {
		t.Fatal("WAN outage mutated DNS upstreams")
	}
	if st.NextAutoProbeAt != now.Add(30*time.Minute).UTC().Format(time.RFC3339) {
		t.Fatalf("WAN outage next retry=%s", st.NextAutoProbeAt)
	}
}

func TestDNSAutoProbeProbeOnlyModeAndTmpfsPersistence(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	a := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		return probeResultsFor(targets, map[string]int64{
			"alidns-dot": 11,
			"dnspod-dot": 14,
			"360-doh":    65,
		}, nil)
	}, nil)
	orig := []config.DNSUpstream{
		{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Enabled: true},
	}
	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 12
		c.DNS.AutoApply = false
		c.DNS.Upstreams = orig
		return nil
	})

	cfgStatBefore, err := os.Stat(a.Store().Path())
	if err != nil {
		t.Fatal(err)
	}
	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if st.LastAutoApplyStatus != "probed" || !strings.Contains(st.LastAutoApplySummary, "11 ms") || st.LastAutoApplyAt != "" {
		t.Fatalf("probe-only unexpected status: %+v", st)
	}
	if !equalUpstreams(a.Store().Get().DNS.Upstreams, orig) {
		t.Fatal("probe-only mutated upstreams")
	}
	// Verify zero flash writes on config.json and tmpfs persistence works.
	cfgStatAfter, _ := os.Stat(a.Store().Path())
	if !cfgStatAfter.ModTime().Equal(cfgStatBefore.ModTime()) {
		t.Fatal("probe-only touched config.json on flash")
	}
	stateFile := filepath.Join(a.Store().Get().RuntimeDir, "dns-autoprobe-state.json")
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("tmpfs state missing: %v", err)
	}
	var loaded dnsAutoProbeState
	if err := json.Unmarshal(raw, &loaded); err != nil || loaded.LastAutoApplyStatus != "probed" {
		t.Fatalf("tmpfs state malformed: %s err=%v", raw, err)
	}
}

func TestDNSAutoProbeHysteresisAndConfirmation(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	var mu sync.Mutex
	var domains []string
	var r1RTTs, r2RTTs map[string]int64
	var r2Fail map[string]bool

	a := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, opts dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		mu.Lock()
		domains = append(domains, opts.ProbeDomain)
		d := opts.ProbeDomain
		c1, c2, f2 := r1RTTs, r2RTTs, r2Fail
		mu.Unlock()
		if d == dnsguard.ConfirmProbeDomain("domestic") {
			return probeResultsFor(targets, c2, f2)
		}
		return probeResultsFor(targets, c1, nil)
	}, nil)

	orig := []config.DNSUpstream{
		{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Enabled: true},
		{ID: "onedns-doh", Name: "OneDNS 纯净 (DoH)", Address: "https://doh-pure.onedns.net/dns-query", Role: "domestic", Enabled: true},
	}
	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = true
		c.DNS.Upstreams = orig
		return nil
	})

	// Case A: delta 10ms (< 15ms) -> kept without confirmation probe.
	r1RTTs = map[string]int64{"360-doh": 30, "onedns-doh": 32, "alidns-dot": 20, "dnspod-dot": 22}
	a.runDNSAutoProbeCycle(context.Background())
	if st := a.DNS(); st.LastAutoApplyStatus != "kept" || len(domains) != 1 {
		t.Fatalf("small delta switched or ran confirm: st=%+v domains=%v", st, domains)
	}

	// Case B: delta 18ms (>= 15ms) BUT 82% (> 80%, i.e. < 20% gain) -> kept.
	domains = nil
	r1RTTs = map[string]int64{"360-doh": 100, "onedns-doh": 105, "alidns-dot": 82, "dnspod-dot": 85}
	a.runDNSAutoProbeCycle(context.Background())
	if st := a.DNS(); st.LastAutoApplyStatus != "kept" || len(domains) != 1 {
		t.Fatalf("sub-20pct delta switched: st=%+v domains=%v", st, domains)
	}

	// Case C: round 1 beats threshold, round 2 confirmation fluctuates/fails -> kept, no mutation.
	domains = nil
	r1RTTs = map[string]int64{"360-doh": 50, "onedns-doh": 55, "alidns-dot": 15, "dnspod-dot": 18}
	r2RTTs = map[string]int64{"360-doh": 22, "onedns-doh": 24, "alidns-dot": 25, "dnspod-dot": 26}
	a.runDNSAutoProbeCycle(context.Background())
	if st := a.DNS(); st.LastAutoApplyStatus != "kept" || !strings.Contains(st.LastAutoApplySummary, "二次复测") || len(domains) != 2 || domains[1] != "www.qq.com" {
		t.Fatalf("confirmation fluctuation did not abort: st=%+v domains=%v", st, domains)
	}
	if !equalUpstreams(a.Store().Get().DNS.Upstreams, orig) {
		t.Fatal("confirmation failure mutated upstreams")
	}

	// Case D: round 1 + round 2 both confirm clear win -> applied!
	domains = nil
	r1RTTs = map[string]int64{"360-doh": 50, "onedns-doh": 55, "alidns-dot": 14, "dnspod-dot": 16}
	r2RTTs = map[string]int64{"360-doh": 48, "onedns-doh": 52, "alidns-dot": 15, "dnspod-dot": 17}
	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if st.LastAutoApplyStatus != "applied" || st.LastAutoApplyAt == "" || !strings.Contains(st.LastAutoApplySummary, "50 ms → 14 ms") {
		t.Fatalf("confirmed switch failed: st=%+v", st)
	}
	got := a.Store().Get().DNS.Upstreams
	if len(got) != 2 || got[0].ID != "alidns-dot" || got[1].ID != "dnspod-dot" {
		t.Fatalf("applied upstreams wrong: %+v", got)
	}
}

func TestDNSAutoProbeDegradationRecoveryAndCooldown(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	var curNow = now
	var r1RTTs, r2RTTs map[string]int64
	var r1Fail map[string]bool

	a := newAutoProbeApp(t, func() time.Time { return curNow }, func(_ context.Context, targets []dnsguard.ProbeTarget, opts dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		if opts.ProbeDomain == dnsguard.ConfirmProbeDomain("domestic") {
			return probeResultsFor(targets, r2RTTs, nil)
		}
		return probeResultsFor(targets, r1RTTs, r1Fail)
	}, nil)

	// Initial: alidns-doh (failing) + dnspod-dot (healthy 18ms).
	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = true
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
			{ID: "dnspod-dot", Name: "腾讯 DNSPod (DoT)", Address: "tls://1.12.12.12:853", Role: "domestic", Enabled: true},
		}
		return nil
	})
	r1Fail = map[string]bool{"alidns-doh": true}
	r1RTTs = map[string]int64{"alidns-dot": 14, "dnspod-dot": 18, "360-dot": 22}
	r2RTTs = map[string]int64{"alidns-dot": 14, "dnspod-dot": 18}

	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if st.LastAutoApplyStatus != "applied" || !strings.Contains(st.LastAutoApplySummary, "故障") {
		t.Fatalf("degradation recovery failed: %+v", st)
	}
	got := a.Store().Get().DNS.Upstreams
	if len(got) != 2 || got[0].ID != "alidns-dot" || got[1].ID != "dnspod-dot" {
		t.Fatalf("expected healthy dnspod-dot preserved alongside alidns-dot, got %+v", got)
	}

	// Advance 30 minutes (< 60m cooldown): perf-only switch MUST be blocked.
	curNow = curNow.Add(30 * time.Minute)
	r1Fail = nil
	r1RTTs = map[string]int64{"alidns-dot": 60, "dnspod-dot": 65, "360-dot": 10, "onedns-dot": 12}
	r2RTTs = map[string]int64{"alidns-dot": 60, "dnspod-dot": 65, "360-dot": 10, "onedns-dot": 12}
	a.runDNSAutoProbeCycle(context.Background())
	if st := a.DNS(); st.LastAutoApplyStatus != "kept" || !strings.Contains(st.LastAutoApplySummary, "不足 1 小时") {
		t.Fatalf("cooldown did not block perf switch: %+v", st)
	}

	// Still within 60m cooldown: degradation recovery MUST bypass cooldown and apply!
	r1Fail = map[string]bool{"alidns-dot": true}
	r1RTTs = map[string]int64{"dnspod-dot": 18, "360-dot": 12, "onedns-dot": 20}
	r2RTTs = map[string]int64{"dnspod-dot": 18, "360-dot": 12}
	a.runDNSAutoProbeCycle(context.Background())
	if st := a.DNS(); st.LastAutoApplyStatus != "applied" {
		t.Fatalf("cooldown blocked urgent degradation recovery: %+v", st)
	}
}

func TestDNSAutoProbeProtocolClassAndOfflineOverseasPreservation(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	a := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		// Encrypted DoH is super fast (5ms), UDP candidate is 8ms vs current UDP 45ms.
		return probeResultsFor(targets, map[string]int64{
			"alidns-dot": 5,
			"dnspod-dot": 6,
			"alidns-udp": 8,
			"volc-udp":   10,
			"114dns-udp": 45,
			"baidu-udp":  48,
		}, nil)
	}, nil)

	// User explicitly configured UDP-only domestic + overseas anti-pollution (while proxy is offline).
	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = true
		c.DNS.AntiPollution = true
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "114dns-udp", Name: "114DNS 主 (UDP)", Address: "114.114.114.114:53", Role: "domestic", Enabled: true},
			{ID: "baidu-udp", Name: "百度公共 DNS (UDP)", Address: "180.76.76.76:53", Role: "domestic", Enabled: true},
			{ID: "cf-doh", Name: "Cloudflare (DoH)", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
		}
		return nil
	})

	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if st.LastAutoApplyStatus != "applied" {
		t.Fatalf("UDP protocol-preserving switch failed: %+v", st)
	}
	var domProtos []string
	var hasOverseas bool
	for _, u := range a.Store().Get().DNS.Upstreams {
		if !u.Enabled {
			continue
		}
		if u.Role == "domestic" {
			domProtos = append(domProtos, dnsProtocolFor(u.Address))
		}
		if u.Role == "overseas" && u.ID == "cf-doh" {
			hasOverseas = true
		}
	}
	if len(domProtos) != 2 || domProtos[0] != "udp" || domProtos[1] != "udp" {
		t.Fatalf("UDP-only preference broken, got protocols=%v upstreams=%+v", domProtos, a.Store().Get().DNS.Upstreams)
	}
	if !hasOverseas {
		t.Fatalf("proxy-offline switch dropped overseas upstream: %+v", a.Store().Get().DNS.Upstreams)
	}
}

func TestDNSAutoProbeConcurrentManualEditAndCoreRollback(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	var appRef *App
	var editedOnce atomic.Bool

	a := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, opts dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		if opts.ProbeDomain == dnsguard.ConfirmProbeDomain("domestic") && editedOnce.CompareAndSwap(false, true) {
			// Simulate user manually editing upstreams mid-probe.
			manual := []server.DNSUpstreamView{
				{ID: "onedns-doh", Name: "OneDNS 纯净 (DoH)", Address: "https://doh-pure.onedns.net/dns-query", Role: "domestic", Enabled: true},
			}
			_ = appRef.UpdateDNS(context.Background(), server.DNSPatch{Upstreams: &manual})
		}
		return probeResultsFor(targets, map[string]int64{
			"360-doh":    55,
			"alidns-dot": 12,
			"dnspod-dot": 15,
		}, nil)
	}, nil)
	appRef = a

	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = true
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Enabled: true},
		}
		return nil
	})

	a.runDNSAutoProbeCycle(context.Background())
	st := a.DNS()
	if st.LastAutoApplyStatus != "skipped" || !strings.Contains(st.LastAutoApplySummary, "手动修改") {
		t.Fatalf("concurrent manual edit not detected: %+v", st)
	}
	if got := a.Store().Get().DNS.Upstreams; len(got) != 1 || got[0].ID != "onedns-doh" {
		t.Fatalf("manual edit was overwritten: %+v", got)
	}

	// Now test transactional rollback when core rejects the candidate config.
	b := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		return probeResultsFor(targets, map[string]int64{
			"360-doh":    55,
			"alidns-dot": 12,
			"dnspod-dot": 15,
		}, nil)
	}, func(o *Options) {
		o.DNSCoreActive = func() bool { return true }
		o.DNSValidateCore = func(context.Context, []byte) error { return errors.New("synthetic core reject") }
	})
	orig := []config.DNSUpstream{
		{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Enabled: true},
	}
	_ = b.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = true
		c.DNS.Upstreams = orig
		return nil
	})
	b.runDNSAutoProbeCycle(context.Background())
	if st := b.DNS(); st.LastAutoApplyStatus != "failed" || !strings.Contains(st.LastAutoApplySummary, "已回滚原配置") {
		t.Fatalf("core reject did not record rollback failure: %+v", st)
	}
	if !equalUpstreams(b.Store().Get().DNS.Upstreams, orig) {
		t.Fatal("core reject did not roll back upstreams")
	}
}

func TestDNSAutoProbeSchedulerBackgroundLoop(t *testing.T) {
	var nowUnix atomic.Int64
	base := clock.BuildEpoch().Add(48 * time.Hour)
	nowUnix.Store(base.UnixNano())
	done := make(chan struct{}, 1)
	a := newAutoProbeApp(t, func() time.Time { return time.Unix(0, nowUnix.Load()) }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
		select {
		case done <- struct{}{}:
		default:
		}
		return probeResultsFor(targets, map[string]int64{"alidns-dot": 12}, nil)
	}, func(o *Options) {
		o.DNSAutoProbeInitialDelay = 10 * time.Millisecond
		o.DNSAutoProbeTick = 10 * time.Millisecond
	})
	_ = a.Store().Update(func(c *config.Config) error {
		c.DNS.AutoProbeHours = 6
		c.DNS.AutoApply = false
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "alidns-dot", Name: "阿里 DNS (DoT)", Address: "tls://223.5.5.5:853", Role: "domestic", Enabled: true},
		}
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.maybeStartDNSAutoProbe(ctx)
	// Fast-forward injected clock past initial delay so runDNSAutoProbeIfDue fires.
	nowUnix.Store(base.Add(time.Minute).UnixNano())
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("background DNS auto-probe loop did not fire")
	}
	cancel()
	// Wait for the in-flight probe goroutine to finish writing state before TempDir cleanup.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !a.DNS().AutoProbeRunning {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDNSAutoProbeBypassAndExplicitApplyDomesticWithStaleCustomYAML(t *testing.T) {
	now := clock.BuildEpoch().Add(48 * time.Hour)
	for _, mode := range []model.Mode{model.ModeBypass, model.ModeExplicit} {
		t.Run(string(mode), func(t *testing.T) {
			a := newAutoProbeApp(t, func() time.Time { return now }, func(_ context.Context, targets []dnsguard.ProbeTarget, _ dnsguard.ProbeOptions) []dnsguard.ProbeResult {
				return probeResultsFor(targets, map[string]int64{
					"360-doh":    60,
					"alidns-dot": 10,
					"dnspod-dot": 12,
				}, nil)
			}, nil)
			// Stale hand-edited active.yaml on disk must NOT block domestic auto-apply
			// when proxy transparent capture is off.
			a.sup.SetActive([]byte("mixed-port: 7890\n# stale hand-edited custom yaml\n"))
			if err := a.Store().Update(func(c *config.Config) error {
				c.Proxy.Mode = mode
				c.DNS.AutoProbeHours = 6
				c.DNS.AutoApply = true
				c.DNS.AntiPollution = true
				c.DNS.Upstreams = []config.DNSUpstream{
					{ID: "360-doh", Name: "360 安全 DNS (DoH)", Address: "https://doh.360.cn/dns-query", Role: "domestic", Enabled: true},
					{ID: "cf-doh", Name: "Cloudflare (DoH)", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			a.runDNSAutoProbeCycle(context.Background())
			st := a.DNS()
			if st.LastAutoApplyStatus != "applied" {
				t.Fatalf("mode %s expected applied, got st=%+v", mode, st)
			}
			got := a.Store().Get().DNS.Upstreams
			var domIDs []string
			var hasOverseas bool
			for _, u := range got {
				if !u.Enabled {
					continue
				}
				if u.Role == "domestic" {
					domIDs = append(domIDs, u.ID)
				} else if u.Role == "overseas" && u.ID == "cf-doh" {
					hasOverseas = true
				}
			}
			if len(domIDs) != 2 || domIDs[0] != "alidns-dot" || domIDs[1] != "dnspod-dot" {
				t.Fatalf("mode %s domestic upstreams=%v, want [alidns-dot dnspod-dot]", mode, domIDs)
			}
			if !hasOverseas {
				t.Fatalf("mode %s dropped overseas upstream: %+v", mode, got)
			}
		})
	}
}
