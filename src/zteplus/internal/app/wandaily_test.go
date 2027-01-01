package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zteplus/internal/stewards"
)

// newWANDailyTestAppAt builds an App sharing base so a second instance can
// verify what the first one persisted across a simulated hot update/restart.
func newWANDailyTestAppAt(t testing.TB, base string) *App {
	t.Helper()
	a, err := New(Options{
		ConfigPath:         filepath.Join(base, "config", "config.json"),
		RuntimeDir:         filepath.Join(base, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(base, "plugins"),
		PluginConfigDir:    filepath.Join(base, "plugin-config"),
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, a.store.Get().Dataplane.BrIface)
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

func TestWANDailyCountersSurviveCloseAndRestore(t *testing.T) {
	base := t.TempDir()
	a1 := newWANDailyTestAppAt(t, base)
	today, _, _ := a1.mon.DailyWAN()
	if !a1.mon.RestoreDailyWAN(today, 12345, 6789) {
		t.Fatal("could not seed monitor daily counters")
	}
	_ = a1.Close(context.Background())

	path := filepath.Join(base, "config", "wan-daily.json")
	snap, err := stewards.ReadWANDailySnapshot(path)
	if err != nil {
		t.Fatalf("snapshot after Close: %v", err)
	}
	if snap.Date != today || snap.RxBytes != 12345 || snap.TxBytes != 6789 {
		t.Fatalf("saved snapshot = %+v, want %s 12345 6789", snap, today)
	}

	a2 := newWANDailyTestAppAt(t, base)
	if date, rx, tx := a2.mon.DailyWAN(); date != today || rx != 0 || tx != 0 {
		t.Fatalf("fresh monitor daily = %s %d %d, want zero for %s", date, rx, tx, today)
	}
	a2.restoreWANDaily()
	if w := a2.mon.WAN(); w.DailyRxBytes != 12345 || w.DailyTxBytes != 6789 {
		t.Fatalf("restored WAN daily = %+v, want 12345/6789", w)
	}
	// Restore runs at most once per process.
	a2.restoreWANDaily()
	if w := a2.mon.WAN(); w.DailyRxBytes != 12345 || w.DailyTxBytes != 6789 {
		t.Fatalf("second restore double-counted: %+v", w)
	}
}

func TestRestoreWANDailyIgnoresStaleOrCorruptCheckpoint(t *testing.T) {
	base := t.TempDir()
	a := newWANDailyTestAppAt(t, base)
	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2020-01-01", RxBytes: 111, TxBytes: 222,
	}); err != nil {
		t.Fatal(err)
	}
	a.restoreWANDaily()
	if date, rx, tx := a.mon.DailyWAN(); rx != 0 || tx != 0 {
		t.Fatalf("stale checkpoint applied: %s %d %d", date, rx, tx)
	}

	// A corrupt checkpoint must be skipped without touching the counters.
	b := newWANDailyTestAppAt(t, t.TempDir())
	if err := os.WriteFile(b.wanDailyPath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.restoreWANDaily()
	if date, rx, tx := b.mon.DailyWAN(); rx != 0 || tx != 0 {
		t.Fatalf("corrupt checkpoint applied: %s %d %d", date, rx, tx)
	}
}

type wanDailyProc map[string]string

func (p wanDailyProc) ReadFile(path string) ([]byte, error) {
	if b, ok := p[path]; ok {
		return []byte(b), nil
	}
	return nil, os.ErrNotExist
}

func wanDailyNetDev(rx, tx uint64) string {
	return fmt.Sprintf("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n  ppp0: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n", rx, tx)
}

// A snapshot written earlier on the same day is reconstructed against the WAN
// interface counters, recovering the bytes a build without persistence (or an
// ungraceful exit) let slip after the checkpoint.
func TestRestoreWANDailyReconstructsFromWANCounters(t *testing.T) {
	base := t.TempDir()
	a := newWANDailyTestAppAt(t, base)

	// The previous process saved its checkpoint when the WAN counters were at
	// 900000/450000, then exited; traffic kept flowing (a build without
	// persistence, or an ungraceful exit) until the counters reached
	// 1500000/1000000. The new daemon's first Tick baselines the live
	// counters; the restore must recover the gap via the counter difference.
	loc := time.Local
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, loc)
	proc := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(1500000, 1000000),
	}
	a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	a.mon.Tick() // baseline at the live counters, no delta yet

	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2026-12-31", RxBytes: 100000, TxBytes: 40000,
		WanRxAtSave: 900000, WanTxAtSave: 450000,
	}); err != nil {
		t.Fatal(err)
	}
	a.restoreWANDaily()

	date, rx, tx := a.mon.DailyWAN()
	if date != "2026-12-31" || rx != 700000 || tx != 590000 {
		t.Fatalf("reconstructed daily = %s %d %d, want 2026-12-31 700000 590000", date, rx, tx)
	}

	// Live growth continues on top of the reconstructed totals.
	now = now.Add(5 * time.Second)
	proc["/proc/net/dev"] = wanDailyNetDev(1502000, 1001000)
	a.mon.Tick()
	if _, rx, tx = a.mon.DailyWAN(); rx != 702000 || tx != 591000 {
		t.Fatalf("post-restore growth = %d %d, want 702000 591000", rx, tx)
	}
}

func TestDeferredRestoreAfterRebootAndHotUpdateNeverDoubleCounts(t *testing.T) {
	loc := time.Local

	t.Run("same_day_reboot_with_pre_sntp_traffic", func(t *testing.T) {
		base := t.TempDir()
		a := newWANDailyTestAppAt(t, base)
		now := time.Date(1970, 1, 1, 0, 0, 10, 0, time.UTC)
		suspect := true
		proc := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(2000, 1000),
		}
		a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		a.mon.SetClockSuspect(func() bool { return suspect })
		a.mon.Tick() // baseline 2000/1000
		now = now.Add(5 * time.Second)
		proc["/proc/net/dev"] = wanDailyNetDev(50000, 20000)
		a.mon.Tick() // m.dailyRx=48000, m.dailyTx=19000, cur=50000/20000

		// Prior same-day checkpoint before reboot had 100000/40000 at WAN 900000/450000.
		if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
			Version: 1, Date: "2026-12-31", RxBytes: 100000, TxBytes: 40000,
			WanRxAtSave: 900000, WanTxAtSave: 450000,
		}); err != nil {
			t.Fatal(err)
		}

		// SNTP syncs after boot: true total = 100000 + 50000 = 150000 (not 198000),
		// tx = 40000 + 20000 = 60000 (not 79000).
		suspect = false
		now = time.Date(2026, 12, 31, 12, 0, 0, 0, loc)
		a.opts.Now = func() time.Time { return now }
		a.restoreWANDaily()
		if date, rx, tx := a.mon.DailyWAN(); date != "2026-12-31" || rx != 150000 || tx != 60000 {
			t.Fatalf("post-reboot deferred restore = (%s, %d, %d), want (2026-12-31, 150000, 60000)", date, rx, tx)
		}
	})

	t.Run("hot_update_with_delayed_restore", func(t *testing.T) {
		base := t.TempDir()
		a := newWANDailyTestAppAt(t, base)
		now := time.Date(2026, 12, 31, 12, 0, 0, 0, loc)
		a.opts.Now = func() time.Time { return now }
		proc := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(910000, 460000),
		}
		a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		a.mon.Tick() // baseline 910000/460000
		now = now.Add(5 * time.Second)
		proc["/proc/net/dev"] = wanDailyNetDev(930000, 470000)
		a.mon.Tick() // m.dailyRx=20000, m.dailyTx=10000, cur=930000/470000

		if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
			Version: 1, Date: "2026-12-31", RxBytes: 100000, TxBytes: 40000,
			WanRxAtSave: 900000, WanTxAtSave: 450000,
		}); err != nil {
			t.Fatal(err)
		}
		a.restoreWANDaily()
		// True total = 100000 + (930000-900000) = 130000 (not 150000),
		// tx = 40000 + (470000-450000) = 60000 (not 70000).
		if date, rx, tx := a.mon.DailyWAN(); date != "2026-12-31" || rx != 130000 || tx != 60000 {
			t.Fatalf("hot-update delayed restore = (%s, %d, %d), want (2026-12-31, 130000, 60000)", date, rx, tx)
		}
	})
}

func TestSaveWANDailyMergesUnrestoredCheckpointAndRespectsFlashFloor(t *testing.T) {
	loc := time.Local
	base := t.TempDir()
	a := newWANDailyTestAppAt(t, base)
	now := time.Date(2026, 12, 31, 15, 0, 0, 0, loc)
	a.opts.Now = func() time.Time { return now }
	proc := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(910000, 460000),
	}
	a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	a.mon.Tick()
	now = now.Add(5 * time.Second)
	proc["/proc/net/dev"] = wanDailyNetDev(915000, 462000)
	a.mon.Tick() // post-boot delta = 5000/2000; restoreWANDaily has NOT been called yet

	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2026-12-31", RxBytes: 500000, TxBytes: 200000,
		WanRxAtSave: 900000, WanTxAtSave: 450000,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Low flash floor blocks overwrite and preserves the existing checkpoint.
	a.freeFunc = func(string) (int64, error) { return 1024 * 1024, nil }
	a.saveWANDaily()
	got, err := stewards.ReadWANDailySnapshot(a.wanDailyPath)
	if err != nil {
		t.Fatalf("read after low-space save: %v", err)
	}
	if got.RxBytes != 500000 || got.TxBytes != 200000 {
		t.Fatalf("low-space save modified checkpoint: %+v", got)
	}

	// 2. Adequate flash space saves the merged total (515000/212000), not 5000/2000.
	a.freeFunc = func(string) (int64, error) { return 16 * 1024 * 1024, nil }
	a.saveWANDaily()
	got, err = stewards.ReadWANDailySnapshot(a.wanDailyPath)
	if err != nil {
		t.Fatalf("read after merged save: %v", err)
	}
	if got.RxBytes != 515000 || got.TxBytes != 212000 || got.WanRxAtSave != 915000 || got.WanTxAtSave != 462000 {
		t.Fatalf("merged save = %+v, want rx=515000 tx=212000 wan=915000/462000", got)
	}
}

func TestRestoreWANDailyHandlesDifferentBootIDAndBridgeFallback(t *testing.T) {
	origBoot := readSystemBootID
	t.Cleanup(func() { readSystemBootID = origBoot })
	readSystemBootID = func() string { return "boot-2" }

	loc := time.Local
	base := t.TempDir()
	a := newWANDailyTestAppAt(t, base)
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, loc)
	a.opts.Now = func() time.Time { return now }
	proc := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(150_000_000, 30_000_000),
	}
	a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	a.mon.Tick()

	// Pre-reboot saved 100M (boot-1); post-reboot live counter already exceeded 100M (150M).
	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2026-12-31", RxBytes: 100_000_000, TxBytes: 20_000_000,
		WanRxAtSave: 100_000_000, WanTxAtSave: 20_000_000, BootID: "boot-1", WanIface: "ppp0",
	}); err != nil {
		t.Fatal(err)
	}
	a.restoreWANDaily()
	_, rx, tx := a.mon.DailyWAN()
	if rx != 250_000_000 || tx != 50_000_000 {
		t.Fatalf("different boot restore = rx=%d tx=%d, want 250000000/50000000", rx, tx)
	}

	// Bridge fallback (br0) must not treat LAN counters as WAN delta.
	a2 := newWANDailyTestAppAt(t, t.TempDir())
	a2.opts.Now = func() time.Time { return now }
	procBr := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\n",
		"/proc/net/dev":   "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  br0: 500000000 100 0 0 0 0 0 0 400000000 100 0 0 0 0 0 0\n",
	}
	a2.mon = stewards.NewMonitor(procBr, "br0", func() time.Time { return now }, nil)
	a2.mon.Tick()
	if err := stewards.WriteWANDailySnapshot(a2.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2026-12-31", RxBytes: 10_000, TxBytes: 5_000,
		WanRxAtSave: 10_000, WanTxAtSave: 5_000, BootID: "boot-1", WanIface: "ppp0",
	}); err != nil {
		t.Fatal(err)
	}
	a2.restoreWANDaily()
	_, rx2, tx2 := a2.mon.DailyWAN()
	if rx2 != 10_000 || tx2 != 5_000 {
		t.Fatalf("br0 fallback restore = rx=%d tx=%d, want 10000/5000", rx2, tx2)
	}
}

func TestRestoreWANDailySkipsCrossSourceDiffOnHotUpgrade(t *testing.T) {
	origBoot := readSystemBootID
	origSource := readWANCounterSource
	t.Cleanup(func() {
		readSystemBootID = origBoot
		readWANCounterSource = origSource
	})
	readSystemBootID = func() string { return "boot-1" }

	loc := time.Local
	now := time.Date(2026, 12, 31, 16, 30, 0, 0, loc)
	const gib = uint64(1024 * 1024 * 1024)

	t.Run("legacy_v245_netdev_to_v246_switch_no_spike", func(t *testing.T) {
		readWANCounterSource = func(*stewards.Monitor) string { return "switch:eth0" }
		a := newWANDailyTestAppAt(t, t.TempDir())
		a.opts.Now = func() time.Time { return now }
		// Live switch counter is 100 GiB (1x), while legacy v2.4.5 snapshot
		// saved 200 GiB from 2x ppp0 with empty WanSource in the same boot.
		proc := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(100*gib, 10*gib),
		}
		a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		a.mon.Tick()
		if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
			Version: 1, Date: "2026-12-31", RxBytes: 2 * gib, TxBytes: 512 * 1024 * 1024,
			WanRxAtSave: 200 * gib, WanTxAtSave: 10 * gib, BootID: "boot-1", WanIface: "ppp0",
		}); err != nil {
			t.Fatal(err)
		}
		a.restoreWANDaily()
		_, rx, tx := a.mon.DailyWAN()
		if rx != 2*gib || tx != 512*1024*1024 {
			t.Fatalf("cross-source hot-upgrade inflated daily: rx=%d tx=%d, want %d/%d", rx, tx, 2*gib, 512*1024*1024)
		}
	})

	t.Run("different_switch_port_same_boot_no_spike", func(t *testing.T) {
		readWANCounterSource = func(*stewards.Monitor) string { return "switch:eth4" }
		a := newWANDailyTestAppAt(t, t.TempDir())
		a.opts.Now = func() time.Time { return now }
		proc := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(50*gib, 5*gib),
		}
		a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		a.mon.Tick()
		if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
			Version: 1, Date: "2026-12-31", RxBytes: 2 * gib, TxBytes: gib,
			WanRxAtSave: 100 * gib, WanTxAtSave: 10 * gib, BootID: "boot-1", WanIface: "ppp0", WanSource: "switch:eth0",
		}); err != nil {
			t.Fatal(err)
		}
		a.restoreWANDaily()
		_, rx, tx := a.mon.DailyWAN()
		if rx != 2*gib || tx != gib {
			t.Fatalf("port-switch restore inflated daily: rx=%d tx=%d, want %d/%d", rx, tx, 2*gib, gib)
		}
	})

	t.Run("same_switch_source_same_boot_recovers_gap", func(t *testing.T) {
		readWANCounterSource = func(*stewards.Monitor) string { return "switch:eth0" }
		a := newWANDailyTestAppAt(t, t.TempDir())
		a.opts.Now = func() time.Time { return now }
		proc := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(100*gib+50_000, 10*gib+20_000),
		}
		a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		a.mon.Tick()
		if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
			Version: 1, Date: "2026-12-31", RxBytes: 2 * gib, TxBytes: gib,
			WanRxAtSave: 100 * gib, WanTxAtSave: 10 * gib, BootID: "boot-1", WanIface: "ppp0", WanSource: "switch:eth0",
		}); err != nil {
			t.Fatal(err)
		}
		a.restoreWANDaily()
		_, rx, tx := a.mon.DailyWAN()
		if rx != 2*gib+50_000 || tx != gib+20_000 {
			t.Fatalf("same switch source gap = rx=%d tx=%d, want %d/%d", rx, tx, 2*gib+50_000, gib+20_000)
		}
	})

	t.Run("legacy_v245_sr7410_switch_to_netdev_no_spike", func(t *testing.T) {
		readWANCounterSource = func(m *stewards.Monitor) string { return m.WANCounterSource() }
		a := newWANDailyTestAppAt(t, t.TempDir())
		a.hw.BoardType = "SR7410"
		a.opts.Now = func() time.Time { return now }
		// v2.4.5 SR7410 saved hardware switch counter (60M) without WanSource.
		// After upgrading and falling back to logical ppp0 (220M 2x counter)
		// in the same boot, restore must NOT add 220M - 60M = 160M.
		proc := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(220_000_000, 3_000_000),
		}
		a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		a.mon.Tick()
		if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
			Version: 1, Date: "2026-12-31", RxBytes: 50_000_001, TxBytes: 1_000_001,
			WanRxAtSave: 60_000_001, WanTxAtSave: 2_000_001, BootID: "boot-1", WanIface: "ppp0",
		}); err != nil {
			t.Fatal(err)
		}
		a.restoreWANDaily()
		_, rx, tx := a.mon.DailyWAN()
		if rx != 50_000_001 || tx != 1_000_001 {
			t.Fatalf("legacy SR7410 switch->netdev restore = rx=%d tx=%d, want 50000001/1000001", rx, tx)
		}
	})

	t.Run("flush_save_switch_then_fallback_to_netdev_no_spike", func(t *testing.T) {
		base := t.TempDir()
		readWANCounterSource = func(*stewards.Monitor) string { return "switch:eth0" }
		a1 := newWANDailyTestAppAt(t, base)
		a1.opts.Now = func() time.Time { return now }
		proc1 := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(60_000_001, 2_000_001),
		}
		a1.mon = stewards.NewMonitor(proc1, "ppp0", func() time.Time { return now }, nil)
		a1.mon.Tick()
		if !a1.mon.RestoreDailyWAN("2026-12-31", 50_000_001, 1_000_001) {
			t.Fatal("could not seed a1 daily counters")
		}
		a1.mon.Flush()
		a1.saveWANDaily()

		snap, err := stewards.ReadWANDailySnapshot(a1.wanDailyPath)
		if err != nil {
			t.Fatalf("read saved snapshot: %v", err)
		}
		if snap.WanSource != "switch:eth0" {
			t.Fatalf("saved WanSource after Flush = %q, want switch:eth0", snap.WanSource)
		}

		// Restart in same boot pinned to logical ppp0 whose cumulative counter
		// is 220M (2x double-counted); restore must keep 50_000_001, not jump to 210M.
		readWANCounterSource = func(m *stewards.Monitor) string { return m.WANCounterSource() }
		a2 := newWANDailyTestAppAt(t, base)
		a2.opts.Now = func() time.Time { return now }
		proc2 := wanDailyProc{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   wanDailyNetDev(220_000_000, 3_000_000),
		}
		a2.mon = stewards.NewMonitor(proc2, "ppp0", func() time.Time { return now }, nil)
		a2.mon.Tick()
		a2.restoreWANDaily()
		_, rx, tx := a2.mon.DailyWAN()
		if rx != 50_000_001 || tx != 1_000_001 {
			t.Fatalf("switch->netdev fallback restore = rx=%d tx=%d, want 50000001/1000001", rx, tx)
		}
	})
}

func TestWANDailyDualWANPerLinkSurvivesRestart(t *testing.T) {
	origBoot := readSystemBootID
	t.Cleanup(func() { readSystemBootID = origBoot })
	readSystemBootID = func() string { return "boot-dual" }

	dualNetDev := func(rx1, tx1, rx2, tx2 uint64) string {
		return fmt.Sprintf(
			"Inter-|   Receive                                                |  Transmit\n"+
				" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
				"  lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"+
				"  ppp0: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n"+
				"  nbif1: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n",
			rx1, tx1, rx2, tx2,
		)
	}

	loc := time.Local
	now := time.Date(2027, 1, 1, 20, 0, 0, 0, loc)
	base := t.TempDir()

	a1 := newWANDailyTestAppAt(t, base)
	a1.opts.Now = func() time.Time { return now }
	proc1 := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\nnbif1 00000000 0200000A 0003\n",
		"/proc/net/dev":   dualNetDev(1000, 500, 2000, 800),
	}
	a1.mon = stewards.NewMonitor(proc1, "", func() time.Time { return now }, nil)
	a1.mon.SetDualWANProvider(func(context.Context) stewards.DualWANMeta {
		return stewards.DualWANMeta{Enabled: true, Mode: "load_balance", Ratio: "10:1", WAN1Proto: "PPPoE", WAN2Proto: "DHCP"}
	})
	a1.mon.SetIfaceIPChecker(func(string) bool { return true })
	a1.mon.Tick()
	now = now.Add(5 * time.Second)
	proc1["/proc/net/dev"] = dualNetDev(501_000, 50_500, 102_000, 20_800)
	a1.mon.Tick() // wan1 delta=500k/50k, wan2 delta=100k/20k
	a1.saveWANDaily()

	snap, err := stewards.ReadWANDailySnapshot(a1.wanDailyPath)
	if err != nil {
		t.Fatalf("read dual-WAN snapshot: %v", err)
	}
	if snap.WanSource != "multi" || snap.RxBytes != 600_000 || snap.TxBytes != 70_000 {
		t.Fatalf("saved dual-WAN snapshot = %+v, want multi 600000/70000", snap)
	}
	if snap.WANs["wan1"].RxBytes != 500_000 || snap.WANs["wan1"].TxBytes != 50_000 ||
		snap.WANs["wan2"].RxBytes != 100_000 || snap.WANs["wan2"].TxBytes != 20_000 {
		t.Fatalf("saved per-link WANs = %+v", snap.WANs)
	}

	// Simulate service restart in the same boot with live counters unchanged at startup,
	// then advance one tick and verify both aggregate and per-link daily totals continue cleanly.
	a2 := newWANDailyTestAppAt(t, base)
	a2.opts.Now = func() time.Time { return now }
	proc2 := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\nnbif1 00000000 0200000A 0003\n",
		"/proc/net/dev":   dualNetDev(501_000, 50_500, 102_000, 20_800),
	}
	a2.mon = stewards.NewMonitor(proc2, "", func() time.Time { return now }, nil)
	a2.mon.SetDualWANProvider(func(context.Context) stewards.DualWANMeta {
		return stewards.DualWANMeta{Enabled: true, Mode: "load_balance", Ratio: "10:1", WAN1Proto: "PPPoE", WAN2Proto: "DHCP"}
	})
	a2.mon.SetIfaceIPChecker(func(string) bool { return true })
	a2.mon.Tick()
	a2.restoreWANDaily()

	wan := a2.mon.WAN()
	if wan.DailyRxBytes != 600_000 || wan.DailyTxBytes != 70_000 {
		t.Fatalf("restored aggregate dual-WAN daily = %d/%d, want 600000/70000", wan.DailyRxBytes, wan.DailyTxBytes)
	}
	if len(wan.Interfaces) != 2 ||
		wan.Interfaces[0].DailyRxBytes != 500_000 || wan.Interfaces[0].DailyTxBytes != 50_000 ||
		wan.Interfaces[1].DailyRxBytes != 100_000 || wan.Interfaces[1].DailyTxBytes != 20_000 {
		t.Fatalf("restored per-link interfaces = %+v", wan.Interfaces)
	}

	now = now.Add(5 * time.Second)
	proc2["/proc/net/dev"] = dualNetDev(511_000, 51_500, 107_000, 21_800)
	a2.mon.Tick()
	wan = a2.mon.WAN()
	if wan.DailyRxBytes != 615_000 || wan.DailyTxBytes != 72_000 {
		t.Fatalf("post-tick aggregate dual-WAN daily = %d/%d, want 615000/72000", wan.DailyRxBytes, wan.DailyTxBytes)
	}
	if wan.Interfaces[0].DailyRxBytes != 510_000 || wan.Interfaces[0].DailyTxBytes != 51_000 ||
		wan.Interfaces[1].DailyRxBytes != 105_000 || wan.Interfaces[1].DailyTxBytes != 21_000 {
		t.Fatalf("post-tick per-link interfaces = %+v", wan.Interfaces)
	}
}
