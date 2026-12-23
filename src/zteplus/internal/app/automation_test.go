package app

import (
	"slices"
	"testing"
	"time"
	"zteplus/internal/config"
)

func TestAutomation(t *testing.T) {
	a := newTestApp(t)
	a.freeFunc = func(string) (int64, error) { return 20 << 20, nil }
	initial := a.Automation()
	rule := config.Rule{Trigger: "dns_switch", Action: "sample"}
	rules := []config.Rule{rule, {Trigger: "memory_low", Action: "alert"}}
	if err := a.SaveAutomation(initial.Revision, rules); err != nil {
		t.Fatal(err)
	}
	if a.SaveAutomation(initial.Revision, nil) == nil {
		t.Fatal("stale edit")
	}
	cfg := a.store.Get()
	cfg.Automation[0].Action = "bad"
	if !slices.Equal(a.store.Get().Automation, rules) {
		t.Fatal("config alias")
	}
	now := time.Now()
	a.recordEvent("dns.switch", "failed")
	a.runRules(now)
	if a.Automation().Previous != nil {
		t.Fatal("fired on failure")
	}
	a.recordEvent("dns.switch", "success")
	a.recordEvent("dns.switch", "success")
	a.runRules(now)
	a.recordEvent("dns.switch", "success")
	a.runRules(now.Add(20 * time.Second))
	v := a.Automation()
	if len(v.History) != 1 || v.Previous == nil || v.Current.Sequence <= v.Previous.Sequence {
		t.Fatal("lost capture or duplicate action")
	}
	a.condition("memory_low", "local", true)
	a.runRules(now)
	if len(a.Automation().History) != 2 {
		t.Fatal("no alert")
	}
	a.freeFunc = func(string) (int64, error) { return 2621440, nil }
	if a.SaveAutomation(v.Revision, nil) == nil || len(a.Automation().Rules) != 2 {
		t.Fatal("low space")
	}
	if a.SaveAutomation(v.Revision, []config.Rule{{Trigger: "daily", At: "12:00", Action: "deliver", Target: "01234567890123456789012345678901"}}) == nil {
		t.Fatal("unknown plugin")
	}
}
func TestDailyRules(t *testing.T) {
	b := automationState{}
	now := time.Date(2032, 2, 2, 12, 30, 0, 0, time.UTC)
	r := config.Rule{Trigger: "daily", At: "12:30", Action: "sample"}
	if b.due(r, nil, now.Add(-time.Hour)) || !b.due(r, nil, now) || b.due(r, nil, now.Add(time.Second)) || b.due(r, nil, now.Add(-24*time.Hour)) || !b.due(r, nil, now.Add(24*time.Hour)) {
		t.Fatal("daily schedule")
	}
	for _, bad := range [][]config.Rule{{r, r}, {{Trigger: "daily", At: "24:30", Action: "sample"}}, {{Trigger: "startup", Action: "exec"}}, {{Trigger: "private", Action: "alert"}}, {{Trigger: "dns_down", Action: "deliver", Target: "01234567890123456789012345678901"}}, {{Trigger: "dns_down", Action: "deliver", Target: "plugin:lan-speed"}}} {
		if config.ValidateRules(bad, false) == nil {
			t.Fatal("unexpected permission")
		}
	}
	if err := config.ValidateRules([]config.Rule{{Trigger: "dns_down", Action: "deliver", Target: "plugin:lan-speed"}}, true); err != nil {
		t.Fatalf("expected plugin:lan-speed to pass live validation: %v", err)
	}
	for _, badTarget := range []string{"plugin:../bad", "plugin:"} {
		if config.ValidateRules([]config.Rule{{Trigger: "dns_down", Action: "deliver", Target: badTarget}}, true) == nil {
			t.Fatalf("expected invalid target %q to be rejected", badTarget)
		}
	}
}

func TestMaintenanceDoesNotLoseStartupOrReplayPausedEvents(t *testing.T) {
	a := newTestApp(t)
	a.freeFunc = func(string) (int64, error) { return 20 << 20, nil }
	rules := []config.Rule{{Trigger: "startup", Action: "sample"}, {Trigger: "dns_switch", Action: "sample"}}
	if err := a.SaveAutomation(a.Automation().Revision, rules); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.queueTrigger("dns_switch")
	a.updatePendingFlag.Store(true)
	a.runRules(now)
	if len(a.Automation().History) != 0 {
		t.Fatal("ran while update pending")
	}
	a.updatePendingFlag.Store(false)
	a.pluginHost.disabled.Store(true)
	a.queueTrigger("dns_switch")
	a.runRules(now)
	if v := a.Automation(); v.Current.AutomationPause != "maintenance" || v.Current.Skipped != 2 {
		t.Fatal(v)
	}
	a.pluginHost.disabled.Store(false)
	a.runRules(now.Add(time.Minute))
	a.runRules(now.Add(2 * time.Minute))
	if v := a.Automation(); len(v.History) != 1 || v.History[0].Trigger != "startup" {
		t.Fatal(v)
	}
}

func TestDNSDemandAndSampleStates(t *testing.T) {
	a := newTestApp(t)
	for _, paused := range []bool{false, true} {
		a.checkLocalDNS(true, false, false)
		a.checkLocalDNS(paused, paused, false)
		a.checkLocalDNS(true, false, true)
		if p := a.automation.drain(""); p["dns_recovered"] || p["dns_down"] {
			t.Fatal(p)
		}
	}
	a.checkLocalDNS(true, false, false)
	a.checkLocalDNS(true, false, true)
	if !a.automation.drain("")["dns_recovered"] {
		t.Fatal("no listener recovery")
	}
	for _, test := range []struct {
		n, bad int
		want   string
	}{{0, 0, "unknown"}, {1, 1, "errors"}, {3, 3, "failed"}, {2, 0, "answered"}} {
		if dnsState(true, false, true, test.n, test.bad) != test.want {
			t.Fatal(test)
		}
	}
}

func TestPausedMinuteAndExpiredSubscriptionAreNotReplayed(t *testing.T) {
	a := newTestApp(t)
	a.freeFunc = func(string) (int64, error) { return 20 << 20, nil }
	if err := a.SaveAutomation(a.Automation().Revision, []config.Rule{{Trigger: "daily", At: "03:10", Action: "sample"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2032, 12, 31, 3, 10, 5, 0, time.UTC)
	a.updatePendingFlag.Store(true)
	a.runRules(now)
	a.updatePendingFlag.Store(false)
	a.automation.live = []config.Rule{{Trigger: "dns_switch", Action: "deliver", Target: "stale"}}
	a.queueTrigger("dns_switch")
	a.runRules(now.Add(10 * time.Second))
	v := a.Automation()
	if v.Previous != nil || v.Current.Skipped != 2 || v.Current.LastSkip != "expired" || len(v.History) != 2 ||
		v.History[0].Result != "skipped" || v.History[1].Result != "skipped" {
		t.Fatal(v)
	}
}
