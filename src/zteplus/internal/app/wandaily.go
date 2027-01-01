package app

import (
	"errors"
	"os"
	"strings"
	"time"

	"zteplus/internal/stewards"
)

var readSystemBootID = func() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

var readWANCounterSource = func(m *stewards.Monitor) string {
	return m.WANCounterSource()
}

func (a *App) isWANBridgeFallbackIface(iface string) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false
	}
	br := "br0"
	if a.store != nil {
		if cfgBr := strings.TrimSpace(a.store.Get().Dataplane.BrIface); cfgBr != "" {
			br = cfgBr
		}
	}
	return iface == br
}

// restoreWANDaily seeds the monitor's calendar-day WAN counters from the
// checkpoint written at the previous shutdown (plugin hot update, restart or
// reboot). While the wall clock is unverified (cold boot before SNTP) the
// restore stays pending and publishTelemetry retries it once the clock is
// trusted, matching the clock-guard policy for other dated state.
func (a *App) restoreWANDaily() {
	if a.mon == nil || a.wanDailyPath == "" {
		return
	}
	a.wanDailyMu.Lock()
	defer a.wanDailyMu.Unlock()
	if a.wanDailyDone || a.telemetryClockSuspect() {
		return
	}
	snap, err := stewards.ReadWANDailySnapshot(a.wanDailyPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.log.Printf("wan daily counters load skipped: %v", err)
		}
		a.wanDailyDone = true
		return
	}
	dayRx, dayTx, absolute := a.reconstructWANDay(snap)
	var restored bool
	if absolute {
		restored = a.mon.RestoreDailyWANAbsolute(snap.Date, dayRx, dayTx)
	} else {
		restored = a.mon.RestoreDailyWAN(snap.Date, dayRx, dayTx)
	}
	if len(snap.WANs) > 0 {
		if a.mon.RestoreDailyWANLinks(snap.Date, snap.WANs) {
			restored = true
		}
	}
	if restored {
		a.log.Printf("wan daily counters restored: date=%s rx=%d tx=%d", snap.Date, dayRx, dayTx)
	}
	a.wanDailyDone = true
}

// reconstructWANDay combines the persisted day totals with the WAN interface
// delta since the snapshot was written. When the snapshot carries hardware
// counter baselines (WanRxAtSave/WanTxAtSave), absolute=true signals that the
// returned totals already include all WAN traffic observed since boot so the
// monitor sets a monotonic floor rather than double-counting pre-SNTP deltas.
func (a *App) reconstructWANDay(snap stewards.WANDailySnapshot) (rx, tx uint64, absolute bool) {
	rx, tx = snap.RxBytes, snap.TxBytes
	if snap.WanRxAtSave == 0 && snap.WanTxAtSave == 0 {
		// Snapshot from a build without the counter annotation: fall back to
		// additive persisted day totals only.
		return rx, tx, false
	}
	cur := a.mon.WAN()
	if a.isWANBridgeFallbackIface(cur.Iface) {
		// WAN is not ready yet and monitor fell back to br0; do not treat LAN
		// bridge counters as WAN traffic since boot.
		return rx, tx, false
	}
	curBoot := readSystemBootID()
	differentBoot := snap.BootID != "" && curBoot != "" && snap.BootID != curBoot
	if differentBoot {
		// Rebooted after snapshot: current live counters started fresh in this
		// boot on the same day.
		return rx + cur.RxBytesTotal, tx + cur.TxBytesTotal, true
	}
	curSource := readWANCounterSource(a.mon)
	// Never diff cumulative counters across incompatible sources in the same
	// boot (e.g. hot-upgrading from netdev ppp0 to physical switch counters,
	// switching physical WAN port, or loading a legacy v2.4.5 snapshot without
	// WanSource on models that already supported hardware counters).
	legacySwitchCapable := a.hw.BoardType == "SR7410" || a.hw.BoardType == "SR7420"
	if (snap.WanSource != "" && curSource != "" && snap.WanSource != curSource) ||
		(snap.WanSource == "" && (strings.HasPrefix(curSource, "switch:") || (legacySwitchCapable && strings.HasPrefix(curSource, "netdev:")))) {
		return rx, tx, false
	}
	differentIface := snap.WanIface != "" && cur.Iface != "" && snap.WanIface != cur.Iface
	if differentIface {
		// Logical WAN interface changed in the same boot: keep saved day total
		// plus post-start deltas rather than adding another interface's entire
		// since-boot counter.
		return rx, tx, false
	}
	if cur.RxBytesTotal >= snap.WanRxAtSave {
		rx += cur.RxBytesTotal - snap.WanRxAtSave
	} else {
		// WAN counters reset (reboot) after the snapshot: everything counted
		// since boot happened on the snapshot's day (the dates match).
		rx += cur.RxBytesTotal
	}
	if cur.TxBytesTotal >= snap.WanTxAtSave {
		tx += cur.TxBytesTotal - snap.WanTxAtSave
	} else {
		tx += cur.TxBytesTotal
	}
	return rx, tx, true
}

// saveWANDaily persists the current day's WAN totals during a graceful
// shutdown so the "今日" card values survive a plugin hot update or restart.
// Routine operation writes nothing, matching the zero-flash-wear policy of the
// device traffic ledger.
func (a *App) saveWANDaily() {
	if a.mon == nil || a.wanDailyPath == "" || a.telemetryClockSuspect() {
		return
	}
	// If Close() runs after clock sync before publishTelemetry() triggered the
	// one-shot restore, merge any existing same-day checkpoint first so we
	// never overwrite it with smaller post-boot counters.
	a.restoreWANDaily()
	date, rx, tx := a.mon.DailyWAN()
	linksDate, links := a.mon.DailyWANByLink()
	if linksDate != date {
		links = nil
	}
	if rx == 0 && tx == 0 && len(links) == 0 {
		return
	}
	a.wanDailyMu.Lock()
	defer a.wanDailyMu.Unlock()
	snap := stewards.WANDailySnapshot{
		Version: 1,
		Date:    date,
		RxBytes: rx,
		TxBytes: tx,
		SavedAt: a.now().UTC().Format(time.RFC3339),
		BootID:  readSystemBootID(),
		WANs:    links,
	}
	if wan := a.mon.WAN(); !a.isWANBridgeFallbackIface(wan.Iface) && (wan.RxBytesTotal > 0 || wan.TxBytesTotal > 0) {
		snap.WanRxAtSave, snap.WanTxAtSave = wan.RxBytesTotal, wan.TxBytesTotal
		snap.WanIface = wan.Iface
		snap.WanSource = readWANCounterSource(a.mon)
	}
	var floor int64
	if a.store != nil {
		floor = a.store.Get().Plugins.FlashFloorBytes
	}
	if err := stewards.WriteWANDailySnapshotWithFloor(a.wanDailyPath, snap, floor, a.freeFunc); err != nil {
		a.log.Printf("wan daily counters save: %v", err)
	}
}
