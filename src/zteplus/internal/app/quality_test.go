package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func TestManualChoiceDuringSlowProbe(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeExplicit
		c.Proxy.Automatic = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	d := &testOutlet{current: "first", latency: map[string]int{"first": 150, "second": 20}}
	d.beforeResult = func(name string) {
		if name == "first" {
			close(started)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { done <- a.selectOutlet(t.Context(), d, server.OutletRequest{Action: "auto"}, true) }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("background check never started", err)
	}
	err := a.selectOutlet(t.Context(), d, server.OutletRequest{Action: "select", Name: "second"}, false)
	close(release)
	if backgroundErr := <-done; backgroundErr != nil || err != nil {
		t.Fatal(err, backgroundErr)
	}
	p := a.store.Get().Proxy
	if p.Automatic || p.Selected != "second" || d.current != p.Selected || a.outletStatus().Checked != 0 || len(a.outlet.history) != 0 {
		t.Fatal("stale check overrode manual selection")
	}
}

func TestTrafficIntervals(t *testing.T) {
	var h history
	now := time.Now()
	h.sampleTraffic(core.NodeBytes{Download: 100, Upload: 200}, now)
	if h.quality(now).TrafficReady {
		t.Fatal("missing baseline")
	}
	now = now.Add(time.Minute)
	h.sampleTraffic(core.NodeBytes{Download: 6100, Upload: 800}, now)
	if q := h.quality(now); !q.TrafficReady || q.DownBPS != 100 || q.UpBPS != 10 {
		t.Fatal(q)
	}
	if h.quality(now.Add(3 * time.Minute)).TrafficReady {
		t.Fatal("stale rates")
	}
	now = now.Add(time.Minute)
	h.sampleTraffic(core.NodeBytes{Download: 40, Upload: 5}, now)
	if h.quality(now).TrafficReady {
		t.Fatal("rollback spike")
	}
	now = now.Add(3 * time.Minute)
	h.sampleTraffic(core.NodeBytes{Download: 300, Upload: 35}, now)
	if h.quality(now).TrafficReady {
		t.Fatal("sample gap")
	}
	now = now.Add(time.Minute)
	h.sampleTraffic(core.NodeBytes{Download: 300, Upload: 35}, now)
	if q := h.quality(now); !q.TrafficReady || q.DownBPS != 0 || q.UpBPS != 0 {
		t.Fatal(q)
	}
}

type retryOutlet struct{ *testOutlet }

func (d retryOutlet) NodeDelay(_ context.Context, name string, alternate bool) int {
	if alternate {
		return d.latency[name]
	}
	return 0
}

func TestRetryCountsOneObservation(t *testing.T) {
	var m outletMonitor
	d := retryOutlet{&testOutlet{latency: map[string]int{"working": 80}}}
	for _, name := range []string{"working", "failed"} {
		delay, retried := m.probeWithRetry(t.Context(), d, 0, name)
		q := m.history[name].quality(time.Now())
		if !retried || delay != d.latency[name] || q.Samples != 1 || (q.Passed == 1) != (name == "working") {
			t.Fatal(name, q)
		}
	}
}

func TestFirstBatchUsesRecentHistoryAndMeasuredSpeed(t *testing.T) {
	var m outletMonitor
	names := []string{"a", "b", "c", "d", "stable"}
	d := &testOutlet{latency: map[string]int{"a": 100, "b": 195, "c": 300, "d": 220, "stable": 110}}
	for range 3 {
		m.observe("stable", 110)
	}
	for name, rate := range map[string]int64{"a": 1000000, "b": 8000000, "stable": 3000000} {
		h := m.historyFor(name)
		h.speedAt, h.speedBPS = time.Now(), rate
	}
	name, delay, batches := m.pickTier(t.Context(), d, 0, 0, names, 3, false)
	if name != "stable" || delay != 110 || batches != 1 || m.history["c"] != nil {
		t.Fatal(name, delay, batches)
	}
	m.history["stable"].speedAt = time.Now().Add(-time.Hour)
	m.cursor[0] = 0
	if name, _, _ := m.pickTier(t.Context(), d, 0, 0, names, 3, false); name != "a" {
		t.Fatal("stale speed", name)
	}
}

func TestPeerRotation(t *testing.T) {
	var m outletMonitor
	now := time.Now()
	s := core.Selector{Now: "HK 1", All: []string{"DIRECT", "REJECT", "HK 1", "JP", "HK 2", "HK 3", "HK 4", "HK 5"}}
	d := &testOutlet{current: s.Now, latency: map[string]int{"HK 2": 1}}
	for _, minute := range []int{0, 1, 2} {
		m.checkPeers(t.Context(), d, 0, s, config.OutletPolicy{Regions: "HK", Strict: true}, now.Add(time.Duration(minute)*time.Minute))
		want := 2
		if minute == 2 {
			want = 4
		}
		if len(m.history) != want || m.history["JP"] != nil || m.history[s.Now] != nil || d.current != s.Now {
			t.Fatal("bad peer rotation", minute)
		}
	}
}

func TestRegionPriorityAndFallback(t *testing.T) {
	for name, want := range map[string]string{
		"🇯🇵 日本 东京 01": "JP", "[HK] 01 IEPL": "HK", "SG-02 ×1.5": "SG", "Tokyo BGP 03": "JP",
		"🇩🇪 Frankfurt": "DE", "沪日专线 01": "JP", "🇭🇰 香港 → 🇺🇸 美国": "US", "US HK": "", "RUSH": "", "[S3] 🇮🇩 印度尼西亚": "ID",
	} {
		if got := nodeRegion(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	for _, bad := range []string{"HK HK", "HK JP US SG", "hk", "USA", "HK  SG"} {
		if (config.OutletPolicy{Regions: bad}).Validate() == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	var m outletMonitor
	all := []string{"DIRECT", "REJECT", "[S1] 香港 到期", "[S4] home", "[S3] SG", "[S1] US", "[S1] JP", "[S2] HK", "[S1] HK"}
	d := &testOutlet{latency: map[string]int{}}
	for i, name := range all {
		d.latency[name] = i + 1
	}
	policy := config.OutletPolicy{Regions: "HK JP SG"}
	for _, i := range []int{8, 7, 6, 4, 5, 3} {
		if i == 5 {
			strict := policy
			strict.Strict = true
			if name, _ := m.pick(t.Context(), d, 0, all, "", false, strict); name != all[3] {
				t.Fatal("strict fallback", name)
			}
		}
		name, _ := m.pick(t.Context(), d, 0, all, "", false, policy)
		if name != all[i] {
			t.Fatalf("got %s, want %s", name, all[i])
		}
		d.latency[name] = 0
	}
	if name, _ := m.pick(t.Context(), d, 0, all, "", false, policy); name != "" {
		t.Fatal("failed open", name)
	}
}

func TestPickSecondBatchBeforeBackup(t *testing.T) {
	all := []string{"[S1] HK A", "[S1] HK B", "[S1] HK C", "[S1] HK D", "[S2] HK E"}
	d := &testOutlet{latency: map[string]int{all[3]: 90, all[4]: 40}}
	var m outletMonitor
	policy := config.OutletPolicy{Regions: "HK"}
	if name, _ := m.pick(t.Context(), d, 0, all, "", false, policy); name != all[3] || len(m.history) != 4 || m.history[all[4]] != nil {
		t.Fatalf("skipped fourth primary node: %s", name)
	}
	d.latency[all[3]] = 0
	if name, _ := m.pick(t.Context(), d, 0, all, "", false, policy); name != all[4] {
		t.Fatalf("backup not attempted after exhaustion: %s", name)
	}
}

func TestRegionReturnAndQuality(t *testing.T) {
	var m outletMonitor
	const main = "[S1] HK"
	s := core.Selector{Now: "[S2] JP", All: []string{main, "[S2] JP"}}
	d := &testOutlet{latency: map[string]int{main: 85}}
	policy := config.OutletPolicy{Regions: "HK JP"}
	now := time.Now()
	for _, minute := range []int{0, 9, 10, 11, 12, 14, 16, 18, 20} {
		if minute == 14 {
			d.latency[main] = 0
		} else {
			d.latency[main] = 85
		}
		name, _ := m.preferred(t.Context(), d, 0, s, policy, now.Add(time.Duration(minute)*time.Minute))
		if (minute == 20) != (name == main) {
			t.Fatalf("unexpected return at %d: %s", minute, name)
		}
	}
	s.Now = "[S2] HK"
	for i := range 6 {
		if name, _ := m.preferred(t.Context(), d, 0, s, policy, now.Add(time.Duration(i)*time.Hour)); name != "" {
			t.Fatal("same region preemption")
		}
	}
	for range 21 {
		m.probe(t.Context(), d, 0, main, false)
	}
	if q := m.nodeStatus(s.All)[main]; q.Samples != 20 || q.Passed != 20 || q.Median != 85 {
		t.Fatal(q)
	}
	if m.history[main].quality(now.Add(25*time.Hour)).Samples != 0 {
		t.Fatal("stale samples")
	}
	m.invalidate(1)
	if len(m.history) != 1 || m.probe(t.Context(), d, 0, main, false) != 0 {
		t.Fatal("history isolation")
	}
	m.invalidate(0)
	if len(m.history) != 0 {
		t.Fatal("stale source history")
	}
}

func TestRecoveryWhenFirstRegionStillDown(t *testing.T) {
	const second = "[S2] JP"
	d := &testOutlet{latency: map[string]int{second: 80, "[S1] US": 20}}
	policy := config.OutletPolicy{Regions: "HK JP", Strict: true}
	s := core.Selector{Now: "[S4] home", All: []string{"[S1] HK", second, "[S1] US", "[S4] home"}}
	var m outletMonitor
	now := time.Now()
	for _, minute := range []int{0, 10, 12, 14} {
		name, _ := m.preferred(t.Context(), d, 0, s, policy, now.Add(time.Duration(minute)*time.Minute))
		if minute < 14 && name != "" || minute == 14 && name != second {
			t.Fatalf("unexpected recovery at minute %d: %q", minute, name)
		}
	}
	if m.history["[S1] US"] != nil {
		t.Fatal("probed an excluded region")
	}
}

func TestTailDelayBreaksLowLatencyTie(t *testing.T) {
	var m outletMonitor
	d := &testOutlet{latency: map[string]int{"steady": 95, "fast": 20}}
	now := time.Now()
	for i, ms := range []int{20, 1000, 20, 20} {
		m.historyFor("fast").results[i] = observation{now.Unix(), ms}
		m.historyFor("steady").results[i] = observation{now.Unix(), 95}
	}
	m.history["fast"].next, m.history["steady"].next = 4, 4
	name, _ := m.pick(t.Context(), d, 0, []string{"fast", "steady"}, "", false, config.OutletPolicy{})
	q := m.history["fast"].quality(time.Now())
	if name != "steady" || q.Slow != 1 || q.Median != 20 || q.P90 != 1000 {
		t.Fatal(name, q)
	}
	if q := m.history["fast"].quality(now.Add(25 * time.Hour)); q.P90 != 0 || q.Slow != 0 {
		t.Fatal("expired latency still influences ranking", q)
	}
}

func TestSourceLimitsAndRemoteRestore(t *testing.T) {
	a := newTestApp(t)
	a.restoreFeeds(a.store.Get())
	a.sourceFeed(1).status.Count = 511
	if a.checkCount("proxy", 2) == nil || a.checkCount("proxy2", 512) != nil || a.checkCount("fallback", 2) == nil {
		t.Fatal("source limit")
	}
	a.sourceFeed(1).status.Disabled = true
	if a.checkCount("proxy", 512) != nil || a.checkCount("fallback", 2) == nil {
		t.Fatal("disabled source reserved capacity or bypassed fallback limit")
	}
	const url = "https://example.org/private-subscription"
	candidate := &snapshot{URL: url, Text: "private-payload", Status: server.FeedStatus{Hours: 12, Count: 1}}
	if err := a.publishFeed(t.Context(), "proxy", a.sourceFeed(0), candidate, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(a.feedPath("proxy"))
	if err != nil || strings.Contains(string(data), candidate.Text) {
		t.Fatal("remote payload on flash")
	}
	a.restoreFeeds(a.store.Get())
	f := a.sourceFeed(0)
	if f.url != url || !f.next.IsZero() || f.status.Count != 0 {
		t.Fatal("missing boot refresh")
	}
	if got := savedNode("Tokyo", []string{"[S1] Tokyo", "[S2] Tokyo"}); got != "[S1] Tokyo" {
		t.Fatal(got)
	}
	status, _ := json.Marshal(f.status)
	if strings.Contains(string(status), "private") {
		t.Fatal("private data in status")
	}
}

type testAccess struct {
	*fakePlane
	active []string
	fail   bool
}

func (p *testAccess) SyncAccess(_ context.Context, macs []string) error {
	if p.fail {
		return errors.New("test sync failure")
	}
	p.active = slices.Clone(macs)
	return nil
}

func TestTemporaryPauseAndLabels(t *testing.T) {
	a := newTestApp(t)
	p := &testAccess{fakePlane: &fakePlane{}}
	a.dp = p
	const mac = "02:11:22:33:44:01"
	const other = "02:11:22:33:44:02"
	on, off := true, false
	for _, id := range []string{mac, other} {
		if _, err := a.UpdateDevice(id, server.DevicePatch{Known: &on}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := os.Stat(a.store.Path())
	dev, err := a.UpdateDevice(mac, server.DevicePatch{Paused: &on, PauseMinutes: 15})
	after, _ := os.Stat(a.store.Path())
	if err != nil || !dev.Paused || dev.PauseUntil == 0 || !os.SameFile(before, after) || !slices.Equal(p.active, []string{mac}) {
		t.Fatal("temporary pause", err)
	}
	if err := a.LabelDevices(server.DeviceLabels{MACs: []string{mac, "invalid"}, SmartHome: &on}); err == nil || a.store.Get().Devices[mac].SmartHome {
		t.Fatal("partial update")
	}
	if err := a.LabelDevices(server.DeviceLabels{MACs: []string{mac, other}, SmartHome: &on}); err != nil || a.store.Get().Devices[mac].Paused || !a.store.Get().Devices[other].SmartHome {
		t.Fatal("batch labels", err)
	}
	a.temporary[mac] = time.Now().Add(-time.Second)
	p.fail = true
	a.syncAccess(t.Context(), false)
	if len(a.temporary) != 1 {
		t.Fatal("lost pending expiry")
	}
	p.fail = false
	a.syncAccess(t.Context(), false)
	if len(p.active) != 0 || len(a.temporary) != 0 {
		t.Fatal("last pause not cleared")
	}
	if _, err := a.UpdateDevice(mac, server.DevicePatch{Paused: &on, PauseMinutes: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UpdateDevice(mac, server.DevicePatch{Paused: &off}); err != nil || len(p.active) != 0 || len(a.temporary) != 0 {
		t.Fatal("early resume", err)
	}
}

func TestSlowSwitchAndCooldown(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error { c.Proxy.Mode = model.ModeExplicit; c.Proxy.Automatic = true; return nil }); err != nil {
		t.Fatal(err)
	}
	d := &testOutlet{current: "first", latency: map[string]int{"first": 1300, "second": 250}}
	tick := func() {
		t.Helper()
		if err := a.selectOutlet(t.Context(), d, server.OutletRequest{Action: "auto"}, true); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	tick()
	if d.current != "first" {
		t.Fatal("too early")
	}
	tick()
	if d.current != "second" || a.outletStatus().Switches != 1 {
		t.Fatal("slow node retained", d.current)
	}
	d.latency["first"], d.latency["second"] = 180, 1300
	for range 5 {
		tick()
	}
	if d.current != "second" {
		t.Fatal("performance cooldown ignored")
	}
	d.latency["second"] = 0
	tick()
	tick()
	if d.current != "first" {
		t.Fatal("hard failure blocked by cooldown")
	}
}

func TestNoQualityPenaltyForSharedFailure(t *testing.T) {
	a := newTestApp(t)
	if err := a.store.Update(func(c *config.Config) error { c.Proxy.Mode = model.ModeExplicit; c.Proxy.Automatic = true; return nil }); err != nil {
		t.Fatal(err)
	}
	d := &testOutlet{current: "first", latency: map[string]int{}}
	for range 2 {
		_ = a.selectOutlet(t.Context(), d, server.OutletRequest{Action: "auto"}, true)
	}
	if d.current != "first" {
		t.Fatal("lost working selection")
	}
	for _, q := range a.outlet.nodeStatus([]string{"first", "second"}) {
		if q.Samples != 0 {
			t.Fatal("shared outage counted", q)
		}
	}
}
