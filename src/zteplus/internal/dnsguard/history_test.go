package dnsguard

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestDeviceHistoryRequiresBracketingDiscovery(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := New(Config{Now: func() time.Time { return now }, Blacklist: []string{"ads.example"}})
	one := model.Device{MAC: "02:00:00:00:00:01", IP: "192.0.2.5", Online: true}
	two := model.Device{MAC: "02:00:00:00:00:02", IP: one.IP, Online: true}
	offline := one
	offline.Online = false
	scan := func(devices ...model.Device) {
		now = now.Add(20 * time.Second)
		s.ObserveDevices(devices, now.Add(-time.Second))
	}
	query := func() LogEntry {
		now = now.Add(time.Second)
		s.Process(makeQuery("ads.example", typeA, 1), one.IP, "udp")
		return s.Entries(1)[0]
	}
	before := query()
	scan(one)
	first := query()
	if first.DeviceMAC() != "" {
		t.Fatal("unconfirmed observation returned")
	}
	scan(one)
	gap := query()
	scan(two, offline)
	second := query()
	scan(two, offline)
	if before.DeviceMAC() != "" || first.DeviceMAC() != one.MAC || gap.DeviceMAC() != "" || second.DeviceMAC() != two.MAC {
		t.Fatal("lease handoff rewrote an old query or assigned a query in the gap")
	}
	raw, err := json.Marshal(s.Entries(10))
	if err != nil || bytes.Contains(raw, []byte(one.MAC)) || bytes.Contains(raw, []byte("policy")) {
		t.Fatal("generic log serialization exposed console-only history")
	}

	ambiguous := query()
	scan(one, two)
	afterConflict := query()
	scan(two)
	stale := query()
	now = now.Add(time.Minute)
	scan(two)
	duringScan := query()
	now = now.Add(time.Second)
	s.ObserveDevices([]model.Device{two}, now.Add(-2*time.Second))
	internal := query()
	two.Internal = true
	scan(two)
	for _, entry := range []LogEntry{ambiguous, afterConflict, stale, duringScan, internal} {
		if entry.DeviceMAC() != "" {
			t.Errorf("uncertain query attributed at %s", entry.Time)
		}
	}
}

func TestDecisionHistorySurvivesActivationAndUpstreamError(t *testing.T) {
	rules, err := ParseImport("||ads.example^\n@@||ok.ads.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{})
	s.SetImportVersion(rules, ImportVersion{Sources: 1, Slot: 3, Updated: "2026-01-01T10:00:00Z"})
	s.Process(makeQuery("ads.example", typeA, 1), "192.0.2.1", "udp")
	// Simulate an in-flight lookup while a new version activates. No upstream
	// socket or external resolver is needed.
	inflight, _ := s.queryDecision(Query{Name: "ok.ads.example"}, "192.0.2.1", "real")
	s.SetImportVersion(rules, ImportVersion{Sources: 2, Slot: 3, Updated: "2026-01-02T10:00:00Z"})
	inflight.Action, inflight.Reason = "error", "上游解析失败"
	s.log(inflight)
	s.Smart("", "").Process(makeQuery("ads.example", typeA, 2), "192.0.2.1", "udp")
	s.SetFiltering(false)
	s.SetHosts([]HostEntry{{Domain: "nas.example", IP: netip.MustParseAddr("192.0.2.9")}})
	s.Process(makeQuery("nas.example", typeA, 3), "192.0.2.1", "udp")
	rows := s.Entries(4)
	first, failed, second, local := rows[0].Policy(), rows[1].Policy(), rows[2].Policy(), rows[3].Policy()
	if !first.Filtering || first.Reason != "imported list" || first.List == nil || first.List.Slot != 3 || first.List.Generation != 1 {
		t.Fatal("missing initial source", first)
	}
	if rows[1].Action != "error" || failed.Action != "whitelisted" || failed.Reason != "list exception" || failed.List == nil || *failed.List != *first.List {
		t.Fatal("error or activation overwrote the decision", failed)
	}
	if rows[2].Listener != "smart" || second.List == nil || second.List.Generation != 2 || second.List.Slot != 0 || second.List.Sources != 2 {
		t.Fatal("merged source guessed a slot", second)
	}
	if local.Filtering || local.Reason != "lan host" || local.List != nil {
		t.Fatal("local overrides should not cite a list", local)
	}
	first.List.Slot = 15
	if s.Entries(4)[0].Policy().List.Slot != 3 {
		t.Fatal("history is mutable by callers")
	}
}
