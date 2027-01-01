package stewards

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

const (
	wanDailySnapshotVersion   = 1
	wanDailySnapshotMaxBytes  = 4096
	wanDailySaveHeadroomBytes = 64 * 1024
)

// WANDailySnapshot is the persisted checkpoint of the current local day's WAN
// byte counters. Monitor clears the in-memory counters at local midnight; the
// checkpoint lets the dashboard's "今日" values survive a plugin hot update or
// service restart on the same day instead of starting again from zero.
type WANDailySnapshot struct {
	Version int    `json:"version"`
	Date    string `json:"date"` // local calendar day, "2006-01-02"
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	SavedAt string `json:"saved_at,omitempty"`
	// WAN interface cumulative counters at save time, paired with the Linux
	// kernel boot_id and WAN interface name so restore can distinguish a
	// continuous same-boot counter from a rebooted or switched interface.
	WanRxAtSave uint64 `json:"wan_rx_at_save,omitempty"`
	WanTxAtSave uint64 `json:"wan_tx_at_save,omitempty"`
	BootID      string `json:"boot_id,omitempty"`
	WanIface    string `json:"wan_iface,omitempty"`
	WanSource   string `json:"wan_source,omitempty"`
	// Optional per-link daily byte totals in multi-WAN mode (keyed by slot ID
	// such as "wan1", "wan2") so per-line "今日" cards stay consistent with
	// aggregate daily totals across hot updates and service restarts.
	WANs map[string]model.WANBucketBytes `json:"wans,omitempty"`
}

// WANCounterSource returns a stable identifier for the current WAN counter
// domain ("switch:<ethN>", "netdev:<iface>", or "multi") captured alongside
// lastStatus so Flush() never clears the recorded counter source before save.
func (m *Monitor) WANCounterSource() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastWANSource
}

// DailyWAN returns the local calendar day key ("2006-01-02") and the day's WAN
// byte totals, including the pending sub-sample estimate reported by WAN().
// It rolls the calendar day first if midnight passed since the last Tick().
func (m *Monitor) DailyWAN() (date string, rx, tx uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prevDay := m.day
	m.rollDayLocked(m.now())
	if !m.day.Equal(prevDay) {
		return m.day.Format("2006-01-02"), 0, 0
	}
	return m.day.Format("2006-01-02"), m.dailyRx + m.cache.pending.Rx, m.dailyTx + m.cache.pending.Tx
}

// DailyWANByLink returns a cloned copy of the per-link calendar-day WAN byte
// totals accumulated in multi-WAN mode (nil in single-WAN mode or after midnight
// roll).
func (m *Monitor) DailyWANByLink() (string, map[string]model.WANBucketBytes) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prevDay := m.day
	m.rollDayLocked(m.now())
	date := m.day.Format("2006-01-02")
	if !m.day.Equal(prevDay) || len(m.dailyWANBytes) == 0 {
		return date, nil
	}
	out := make(map[string]model.WANBucketBytes, len(m.dailyWANBytes))
	for id, b := range m.dailyWANBytes {
		if b.RxBytes > 0 || b.TxBytes > 0 {
			out[id] = b
		}
	}
	if len(out) == 0 {
		return date, nil
	}
	return date, out
}

// RestoreDailyWANLinks merges persisted same-day per-WAN link totals into the
// in-memory multi-WAN daily counters. Must be called at most once per process
// alongside RestoreDailyWAN / RestoreDailyWANAbsolute.
func (m *Monitor) RestoreDailyWANLinks(date string, links map[string]model.WANBucketBytes) bool {
	if len(links) == 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clockSuspect != nil && m.clockSuspect() {
		return false
	}
	today := util.DayFloor(m.now())
	if today.Format("2006-01-02") != date {
		return false
	}
	m.day = today
	if m.dailyWANBytes == nil {
		m.dailyWANBytes = make(map[string]model.WANBucketBytes, len(links))
	}
	restoredAny := false
	for id, saved := range links {
		if id == "" || (saved.RxBytes == 0 && saved.TxBytes == 0) {
			continue
		}
		cur := m.dailyWANBytes[id]
		cur.RxBytes += saved.RxBytes
		cur.TxBytes += saved.TxBytes
		m.dailyWANBytes[id] = cur
		restoredAny = true
	}
	if restoredAny && len(m.lastStatus.Interfaces) > 0 {
		updated := append([]model.WANInterfaceStatus(nil), m.lastStatus.Interfaces...)
		for i := range updated {
			if cur, ok := m.dailyWANBytes[updated[i].ID]; ok {
				updated[i].DailyRxBytes = cur.RxBytes
				updated[i].DailyTxBytes = cur.TxBytes
			}
		}
		m.lastStatus.Interfaces = updated
	}
	return restoredAny
}

// RestoreDailyWAN adds a persisted same-day checkpoint into the in-memory
// daily counters. It is additive and must be called at most once per process:
// before the first Tick it seeds the day, and after a deferred cold-boot clock
// sync it preserves the bytes already accumulated since boot. It refuses
// unverified clocks and checkpoints from any other day.
func (m *Monitor) RestoreDailyWAN(date string, rx, tx uint64) bool {
	return m.restoreDailyWAN(date, rx, tx, false)
}

// RestoreDailyWANAbsolute ensures the in-memory daily WAN counters are at least
// rx/tx for date. Unlike RestoreDailyWAN (which adds to m.dailyRx/m.dailyTx),
// this is used when rx/tx were reconstructed from cumulative WAN hardware
// counters and therefore already include bytes observed since process boot,
// preventing double-counting on deferred cold-boot or delayed-SNTP restores.
func (m *Monitor) RestoreDailyWANAbsolute(date string, rx, tx uint64) bool {
	return m.restoreDailyWAN(date, rx, tx, true)
}

func (m *Monitor) restoreDailyWAN(date string, rx, tx uint64, absolute bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clockSuspect != nil && m.clockSuspect() {
		return false
	}
	today := util.DayFloor(m.now())
	if today.Format("2006-01-02") != date {
		return false
	}
	m.day = today
	if absolute {
		if curRx := m.dailyRx + m.cache.pending.Rx; rx > curRx {
			m.dailyRx = rx - m.cache.pending.Rx
		}
		if curTx := m.dailyTx + m.cache.pending.Tx; tx > curTx {
			m.dailyTx = tx - m.cache.pending.Tx
		}
	} else {
		m.dailyRx += rx
		m.dailyTx += tx
	}
	// Keep the last published status in sync until the next Tick recomputes it.
	m.lastStatus.DailyRxBytes = m.dailyRx + m.cache.pending.Rx
	m.lastStatus.DailyTxBytes = m.dailyTx + m.cache.pending.Tx
	return true
}

// ReadWANDailySnapshot loads and validates a persisted daily WAN checkpoint.
// A missing file returns an error wrapping fs.ErrNotExist.
func ReadWANDailySnapshot(path string) (WANDailySnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return WANDailySnapshot{}, err
	}
	if len(raw) > wanDailySnapshotMaxBytes {
		return WANDailySnapshot{}, errors.New("wan daily snapshot exceeds size limit")
	}
	var snap WANDailySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return WANDailySnapshot{}, fmt.Errorf("decode: %w", err)
	}
	if snap.Version != wanDailySnapshotVersion {
		return WANDailySnapshot{}, fmt.Errorf("unsupported version %d", snap.Version)
	}
	if _, err := time.Parse("2006-01-02", snap.Date); err != nil {
		return WANDailySnapshot{}, fmt.Errorf("invalid date %q", snap.Date)
	}
	return snap, nil
}

// WriteWANDailySnapshot atomically replaces path with snap (temp file, fsync,
// rename), matching the durability pattern of the device traffic ledger.
func WriteWANDailySnapshot(path string, snap WANDailySnapshot) error {
	return WriteWANDailySnapshotWithFloor(path, snap, 0, nil)
}

// WriteWANDailySnapshotWithFloor atomically replaces path with snap after
// verifying that directory free space stays above minFreeBytes + payload +
// 64 KiB headroom (preserving the >= 2.5 MiB /Plugin flash floor).
func WriteWANDailySnapshotWithFloor(path string, snap WANDailySnapshot, minFreeBytes int64, freeSpace func(string) (int64, error)) error {
	if snap.Version == 0 {
		snap.Version = wanDailySnapshotVersion
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > wanDailySnapshotMaxBytes {
		return errors.New("wan daily snapshot exceeds size limit")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if freeSpace != nil && minFreeBytes > 0 {
		free, err := freeSpace(dir)
		if err != nil {
			return fmt.Errorf("wan daily snapshot skipped: free space check failed: %w", err)
		}
		needed := minFreeBytes + int64(len(raw)) + wanDailySaveHeadroomBytes
		if free < needed {
			return fmt.Errorf("wan daily snapshot skipped: free space %d below required %d (floor %d + payload %d)", free, needed, minFreeBytes, len(raw))
		}
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
