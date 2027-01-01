package stewards

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestWANDailySnapshotRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "wan-daily.json")
	if _, err := ReadWANDailySnapshot(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file err=%v, want fs.ErrNotExist", err)
	}
	snap := WANDailySnapshot{Version: 1, Date: "2026-12-31", RxBytes: 38002634, TxBytes: 34023853, SavedAt: "2026-12-31T06:00:00Z"}
	if err := WriteWANDailySnapshot(path, snap); err != nil {
		t.Fatalf("WriteWANDailySnapshot: %v", err)
	}
	got, err := ReadWANDailySnapshot(path)
	if err != nil {
		t.Fatalf("ReadWANDailySnapshot: %v", err)
	}
	if !reflect.DeepEqual(got, snap) {
		t.Fatalf("snapshot = %+v, want %+v", got, snap)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("temp file left behind: %v", err)
	}
	snap.Date, snap.RxBytes, snap.TxBytes = "2027-01-01", 1, 2
	if err := WriteWANDailySnapshot(path, snap); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if got, err = ReadWANDailySnapshot(path); err != nil || got.Date != "2027-01-01" || got.RxBytes != 1 || got.TxBytes != 2 {
		t.Fatalf("rewritten snapshot = %+v err=%v", got, err)
	}
}

func TestWANDailySnapshotRejectsInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"corrupt.json": "{not json",
		"version.json": `{"version":9,"date":"2026-12-31","rx_bytes":1,"tx_bytes":2}`,
		"baddate.json": `{"version":1,"date":"31/12/2026","rx_bytes":1,"tx_bytes":2}`,
		"empty.json":   ``,
	}
	for name, body := range cases {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadWANDailySnapshot(path); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}

func TestMonitorRestoreDailyWANAcrossRestart(t *testing.T) {
	loc := time.Local
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, loc)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)

	// A previous process saved 5,000 / 2,000 bytes earlier today.
	if !m.RestoreDailyWAN("2026-12-31", 5000, 2000) {
		t.Fatal("same-day checkpoint was not restored")
	}
	m.Tick() // first Tick only establishes the counter baseline
	if w := m.WAN(); w.DailyRxBytes != 5000 || w.DailyTxBytes != 2000 {
		t.Fatalf("baseline tick changed restored daily bytes: %+v", w)
	}
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", netdevLine(4000, 1500))
	m.Tick()
	if w := m.WAN(); w.DailyRxBytes != 8000 || w.DailyTxBytes != 3000 {
		t.Fatalf("daily after traffic = %+v, want 8000/3000", w)
	}
	if date, rx, tx := m.DailyWAN(); date != "2026-12-31" || rx != 8000 || tx != 3000 {
		t.Fatalf("DailyWAN = %s %d %d", date, rx, tx)
	}

	if m.RestoreDailyWAN("2026-12-30", 999, 999) {
		t.Fatal("stale-day checkpoint must be ignored")
	}
	if date, rx, tx := m.DailyWAN(); date != "2026-12-31" || rx != 8000 || tx != 3000 {
		t.Fatalf("stale restore changed counters: %s %d %d", date, rx, tx)
	}

	// Midnight still rolls the day over and clears the restored totals.
	now = time.Date(2027, 1, 1, 0, 0, 10, 0, loc)
	proc.set("/proc/net/dev", netdevLine(4500, 1700))
	m.Tick()
	if date, rx, tx := m.DailyWAN(); date != "2027-01-01" || rx != 500 || tx != 200 {
		t.Fatalf("midnight rollover = %s %d %d, want 2027-01-01 500 200", date, rx, tx)
	}
}

func TestMonitorRestoreDailyWANRefusesUnverifiedClock(t *testing.T) {
	now := time.Date(1970, 1, 1, 0, 0, 10, 0, time.UTC)
	suspect := true
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.SetClockSuspect(func() bool { return suspect })
	if m.RestoreDailyWAN("2026-12-31", 5000, 2000) {
		t.Fatal("restore must be refused while the clock is unverified")
	}
	m.Tick()
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", netdevLine(2000, 800))
	m.Tick()

	// NTP syncs after boot: the deferred checkpoint is added on top of the
	// bytes already accumulated since boot.
	suspect = false
	now = time.Date(2026, 12, 31, 10, 0, 12, 0, time.UTC)
	m.Tick()
	if !m.RestoreDailyWAN("2026-12-31", 5000, 2000) {
		t.Fatal("deferred restore failed after clock sync")
	}
	if w := m.WAN(); w.DailyRxBytes != 6000 || w.DailyTxBytes != 2300 {
		t.Fatalf("deferred restore total = %+v, want 6000/2300", w)
	}
}

func TestWriteWANDailySnapshotWithFloorRejectsLowSpace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "wan-daily.json")
	snap := WANDailySnapshot{Version: 1, Date: "2026-12-31", RxBytes: 100, TxBytes: 50}
	const floor int64 = 2_621_440

	// Below floor + headroom: must fail and leave neither target nor .tmp.
	err := WriteWANDailySnapshotWithFloor(path, snap, floor, func(string) (int64, error) {
		return floor, nil
	})
	if err == nil {
		t.Fatal("expected low-space error when free == floor without headroom")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("target created despite low space: %v", statErr)
	}
	if _, statErr := os.Stat(path + ".tmp"); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("tmp file left behind on low space: %v", statErr)
	}

	// Above floor + payload + headroom: must succeed.
	if err := WriteWANDailySnapshotWithFloor(path, snap, floor, func(string) (int64, error) {
		return floor + 128*1024, nil
	}); err != nil {
		t.Fatalf("expected save to succeed with adequate headroom: %v", err)
	}
}

func TestMonitorDailyWANRollsAcrossMidnightWithoutTick(t *testing.T) {
	loc := time.Local
	now := time.Date(2026, 12, 31, 23, 59, 59, 0, loc)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.Tick()
	if !m.RestoreDailyWAN("2026-12-31", 9000, 4000) {
		t.Fatal("seed restore failed")
	}

	// Clock crosses midnight before the next 2 s Tick() runs (e.g. shutdown right after 00:00).
	now = time.Date(2027, 1, 1, 0, 0, 1, 0, loc)
	date, rx, tx := m.DailyWAN()
	if date != "2027-01-01" || rx != 0 || tx != 0 {
		t.Fatalf("DailyWAN after midnight = (%s, %d, %d), want (2027-01-01, 0, 0)", date, rx, tx)
	}
}

func TestMonitorRestoreDailyWANAbsoluteDoesNotDoubleCount(t *testing.T) {
	loc := time.Local
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, loc)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.Tick()
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", netdevLine(3000, 1200))
	m.Tick() // daily is now 2000/700

	// Absolute reconstructed total is 10000/4000 (which already includes the
	// 2000/700 accumulated since boot). Must set to 10000/4000, not 12000/4700.
	if !m.RestoreDailyWANAbsolute("2026-12-31", 10000, 4000) {
		t.Fatal("RestoreDailyWANAbsolute failed")
	}
	if date, rx, tx := m.DailyWAN(); date != "2026-12-31" || rx != 10000 || tx != 4000 {
		t.Fatalf("DailyWAN = (%s, %d, %d), want (2026-12-31, 10000, 4000)", date, rx, tx)
	}
	// Monotonic floor: smaller value never shrinks live daily counters.
	if !m.RestoreDailyWANAbsolute("2026-12-31", 5000, 2000) {
		t.Fatal("second RestoreDailyWANAbsolute failed")
	}
	if _, rx, tx := m.DailyWAN(); rx != 10000 || tx != 4000 {
		t.Fatalf("smaller absolute restore shrank counters: %d/%d", rx, tx)
	}
}
