package stewards

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// ProcReader abstracts /proc reads for tests.
type ProcReader interface {
	ReadFile(path string) ([]byte, error)
}

// OSProcReader reads the real procfs.
type OSProcReader struct{}

// ReadFile implements ProcReader.
func (OSProcReader) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Open permits streaming the potentially multi-MiB conntrack table.
func (OSProcReader) Open(path string) (io.ReadCloser, error) { return os.Open(path) }

// PCDNConfig tunes the upload-ratio anomaly detector.
type PCDNConfig struct {
	Enabled        bool
	RatioThreshold float64
	MinUploadMiB   uint64
	WindowMinutes  int
}

// DefaultPCDNConfig mirrors config.Default(): opt-in, so normal uploads never
// raise a false alarm.
func DefaultPCDNConfig() PCDNConfig {
	return PCDNConfig{Enabled: false, RatioThreshold: 0.80, MinUploadMiB: 512, WindowMinutes: 60}
}

const (
	// minRateIntervalSec prevents a compressed sub-250ms tick (e.g. a
	// back-to-back ticker fire right after a scheduler stall) from dividing a
	// short burst by a tiny dt and drawing a fake spike on the live chart.
	minRateIntervalSec = 0.25
)

type netCounters struct{ Rx, Tx uint64 }

type cpuTimes struct{ total, idle uint64 }

// Monitor maintains the 24 h 1-minute history plus 120 live 2 s samples.
type Monitor struct {
	Switch      *SwitchStats // optional, configured before the first Tick
	mu          sync.Mutex
	r           ProcReader
	pinnedIface string
	wanIface    string
	now         func() time.Time
	alert       func(model.Event)

	clockSuspect    func() bool
	wasClockSuspect bool

	lastNet  map[string]netCounters
	lastAt   time.Time
	haveLast bool
	cache    wanCache

	samples *util.Ring[model.TrafficSample]
	buckets *util.Ring[model.TrafficBucket]

	curMinute  time.Time
	curSeconds float64
	curRx      uint64
	curTx      uint64
	day        time.Time
	dailyRx    uint64
	dailyTx    uint64

	memTotal, memAvail uint64
	lastCPU            cpuTimes
	cpuPct             float64
	conntrack          int
	fallbackPerIP      map[string]int
	fallbackWANPerIP   map[string]int

	pcdn          PCDNConfig
	pcdnActive    bool
	lastStatus    model.WANStatus
	lastWANSource string

	dualWANProvider  DualWANMetaProvider
	ifaceIPCheck     IfaceIPChecker
	dualWANMeta      DualWANMeta
	dualWANCheckedAt time.Time
	dualWANAsync     bool
	curWANBytes      map[string]model.WANBucketBytes
	dailyWANBytes    map[string]model.WANBucketBytes

	ctScanMu sync.Mutex
	ctSeen4  map[ctTuple4Key]bool
	ctSeen6  map[ctTuple6Key]bool
}

// NewMonitor creates a monitor.  wanIface may be empty for auto-detection.
func NewMonitor(r ProcReader, wanIface string, now func() time.Time, alert func(model.Event)) *Monitor {
	if r == nil {
		r = OSProcReader{}
	}
	if now == nil {
		now = time.Now
	}
	return &Monitor{
		r: r, pinnedIface: wanIface, wanIface: wanIface, now: now, alert: alert,
		lastNet: map[string]netCounters{},
		samples: util.NewRing[model.TrafficSample](120),
		buckets: util.NewRing[model.TrafficBucket](1440),
		pcdn:    DefaultPCDNConfig(),
		day:     util.DayFloor(now()),
	}
}

// SetPCDN updates the anomaly policy.
func (m *Monitor) SetPCDN(c PCDNConfig) {
	m.mu.Lock()
	m.pcdn = c
	m.pcdnActive = false
	m.mu.Unlock()
}

// SetClockSuspect registers an optional predicate reporting whether the system
// wall clock is currently unsynchronized (e.g. cold boot before NTP sync).
// While suspect or across a clock-sync jump, Monitor preserves daily totals and
// avoids emitting bogus historical minute buckets.
func (m *Monitor) SetClockSuspect(fn func() bool) {
	m.mu.Lock()
	m.clockSuspect = fn
	if fn != nil {
		m.wasClockSuspect = fn()
	} else {
		m.wasClockSuspect = false
	}
	m.mu.Unlock()
}

// SetDualWANProvider configures the optional low-frequency dual-WAN metadata
// provider (e.g. ZTE stock CSP dualWan/loadbalance/WANC tables).
func (m *Monitor) SetDualWANProvider(p DualWANMetaProvider) {
	m.mu.Lock()
	m.dualWANProvider = p
	m.dualWANCheckedAt = time.Time{}
	m.mu.Unlock()
}

// SetIfaceIPChecker overrides the live interface IP presence probe (used by
// tests and wired to DefaultIfaceHasIP on Linux hosts).
func (m *Monitor) SetIfaceIPChecker(fn IfaceIPChecker) {
	m.mu.Lock()
	m.ifaceIPCheck = fn
	m.mu.Unlock()
}

// Tick reads all counters and appends one live sample.
func (m *Monitor) Tick() model.TrafficSample {
	m.mu.Lock()
	meta := m.refreshDualWANMetaLocked(m.now())
	nets := m.readNetDevLocked()
	roles := m.Switch.roles()
	slots := m.resolveWANSlotsLocked(nets, meta, roles)
	multi := len(slots) > 1
	var (
		sample       model.TrafficSample
		links        []model.WANInterfaceStatus
		deltas       map[string]model.WANBucketBytes
		total, delta netCounters
		cache        wanCache
	)
	// Only active interfaces share a baseline. The single-WAN path reuses
	// its one-entry map and emits no per-link fields.
	next := m.lastNet
	var now time.Time
	if multi {
		next = make(map[string]netCounters, len(slots))
		sample.WANs = make([]model.WANLinkSample, 0, len(slots))
		links = make([]model.WANInterfaceStatus, 0, len(slots))
		deltas = make(map[string]model.WANBucketBytes, len(slots))
		now = m.now()
	} else {
		iface := m.pinnedIface
		if _, present := nets[iface]; iface == "" || !present {
			iface = m.detectWANLocked(nets, roles)
		}
		slots = []wanSlot{{Iface: iface}}
		// Keep the logical interface for status. A physical port can only
		// stand in for an automatically selected single WAN.
		now = m.now()
		wan := roles.wan
		if _, present := nets[iface]; present && m.Switch.hasCounters() && wan != "" && m.pinnedIface == "" && !meta.Enabled &&
			(iface == "ppp0" || iface == "nbif0" || iface == wan) {
			if port, w, sampleNow, ok := m.sampleSwitchLocked(iface, roles.identity(wan), now); ok {
				nets[iface], cache, now = port, w, sampleNow
			}
		}
	}
	suspect := m.clockSuspect != nil && m.clockSuspect()
	clockSyncedTransition := m.wasClockSuspect && !suspect
	wallJump := false
	if m.haveLast {
		monoDt := now.Sub(m.lastAt).Seconds()
		wallDt := now.Round(0).Sub(m.lastAt.Round(0)).Seconds()
		if math.Abs(wallDt-monoDt) > 60 {
			wallJump = true
		}
	}
	clockJump := clockSyncedTransition || wallJump
	m.wasClockSuspect = suspect

	var prevDeltaRx, prevDeltaTx uint64
	var prevDeltaTS time.Time
	// ppp0/nbif0 can survive a change of physical WAN. A new counter
	// source needs its own baseline even when the logical name is unchanged.
	sameSource := cache.port == m.cache.port && (multi || m.wanIface == slots[0].Iface)
	samePort := cache.port.name != "" && sameSource
	if !samePort && m.cache.pending != (netCounters{}) {
		// The old port is no longer measurable. Preserve its last estimate.
		prevDeltaRx += m.cache.pending.Rx
		prevDeltaTx += m.cache.pending.Tx
		prevDeltaTS = m.lastAt
		m.addBytesLocked(m.cache.pending.Rx, m.cache.pending.Tx, nil, m.lastAt, suspect, clockJump)
	}
	if multi {
		m.handleDayLocked(now, suspect, clockJump)
	}
	if multi && m.dailyWANBytes == nil {
		m.dailyWANBytes = map[string]model.WANBucketBytes{}
	}
	dt := 0.0
	if m.haveLast && sameSource {
		rawDt := now.Sub(m.lastAt).Seconds()
		if clockJump && (rawDt < 0 || rawDt > 300) {
			dt = 0
		} else {
			dt = max(0, rawDt)
		}
	}
	primary := slots[0].Iface
	foundUp := false
	for _, sl := range slots {
		nc := nets[sl.Iface]
		var rxD, txD uint64
		var rxB, txB int64
		if prev, ok := m.lastNet[sl.Iface]; ok && sameSource && (dt > 0 || clockJump) {
			if nc.Rx >= prev.Rx {
				rxD = nc.Rx - prev.Rx
			}
			if nc.Tx >= prev.Tx {
				txD = nc.Tx - prev.Tx
			}
			rx, tx, seconds := rxD, txD, dt
			if samePort && cache.continuous(&m.cache) {
				rx = cache.live.sum.Rx - m.cache.live.sum.Rx
				tx = cache.live.sum.Tx - m.cache.live.sum.Tx
				seconds = cache.live.rateSeconds(m.cache.live, dt)
			} else if samePort && !m.cache.checked.IsZero() {
				// A missed cache report can force an early hardware read.
				rawSec := now.Sub(m.cache.checked).Seconds()
				if clockJump && (rawSec < 0 || rawSec > 300) {
					seconds = 0
				} else {
					seconds = rawSec
				}
			}
			if seconds >= minRateIntervalSec {
				rxB = int64(float64(rx) * 8 / seconds)
				txB = int64(float64(tx) * 8 / seconds)
			} else if seconds > 0 {
				if !multi {
					rxB, txB = m.lastStatus.RxBps, m.lastStatus.TxBps
				} else {
					for _, prevLink := range m.lastStatus.Interfaces {
						if prevLink.ID == sl.ID && prevLink.Iface == sl.Iface {
							rxB, txB = prevLink.RxBps, prevLink.TxBps
							break
						}
					}
				}
			}
			// A hardware reset prevents reconciliation for that direction.
			// Keep observed bytes without turning the reset into a live spike.
			if samePort && nc.Rx < prev.Rx {
				rxD = max(m.cache.pending.Rx, cache.live.sum.Rx-cache.live.base.Rx)
			}
			if samePort && nc.Tx < prev.Tx {
				txD = max(m.cache.pending.Tx, cache.live.sum.Tx-cache.live.base.Tx)
			}
		}
		delta.Rx += rxD
		delta.Tx += txD
		sample.RxBps += rxB
		sample.TxBps += txB
		total.Rx += nc.Rx
		total.Tx += nc.Tx
		if !multi {
			clear(next)
			next[sl.Iface] = nc
			break
		}
		next[sl.Iface] = nc
		if sl.Up && !foundUp {
			primary, foundUp = sl.Iface, true
		}
		deltas[sl.ID] = model.WANBucketBytes{RxBytes: rxD, TxBytes: txD}
		daily := m.dailyWANBytes[sl.ID]
		daily.RxBytes += rxD
		daily.TxBytes += txD
		m.dailyWANBytes[sl.ID] = daily
		sample.WANs = append(sample.WANs, model.WANLinkSample{
			ID: sl.ID, Iface: sl.Iface, Up: sl.Up, RxBps: rxB, TxBps: txB,
		})
		links = append(links, model.WANInterfaceStatus{
			ID: sl.ID, Label: sl.Label, Iface: sl.Iface, Proto: sl.Proto,
			Role: sl.Role, Up: sl.Up, RxBps: rxB, TxBps: txB,
			RxBytesTotal: nc.Rx, TxBytesTotal: nc.Tx,
			DailyRxBytes: daily.RxBytes, DailyTxBytes: daily.TxBytes,
		})
	}
	sampleRxDelta, sampleTxDelta := delta.Rx, delta.Tx
	if !suspect && !clockJump && samePort && m.cache.live.epoch != 0 && !util.MinuteFloor(now).Equal(m.curMinute) {
		// Settle the interval in the minute it belongs to, before the day
		// or bucket rolls over. Do not put 30 s of traffic in the new minute.
		m.addBytesLocked(delta.Rx, delta.Tx, nil, m.lastAt, false, false)
		m.curSeconds += dt
		prevDeltaRx += delta.Rx
		prevDeltaTx += delta.Tx
		prevDeltaTS = m.lastAt
		sampleRxDelta, sampleTxDelta = 0, 0
		delta, dt = netCounters{}, 0
	}
	if !multi {
		m.handleDayLocked(now, suspect, clockJump)
	}
	m.cache = cache
	total.Rx += cache.pending.Rx
	total.Tx += cache.pending.Tx
	m.lastNet, m.wanIface = next, primary
	m.lastAt, m.haveLast = now, true
	m.addBytesLocked(delta.Rx, delta.Tx, deltas, now, suspect, clockJump)
	m.curSeconds += dt
	m.readMemoryLocked()
	m.readCPULocked()
	m.readConntrackLocked()

	sample.Time, sample.RxTotal, sample.TxTotal = now, total.Rx, total.Tx
	sample.RxDelta, sample.TxDelta = sampleRxDelta, sampleTxDelta
	sample.PrevDeltaTS, sample.PrevRxDelta, sample.PrevTxDelta = prevDeltaTS, prevDeltaRx, prevDeltaTx
	sample.MemTotal, sample.MemAvailable = m.memTotal, m.memAvail
	sample.CPUPercent, sample.Conntrack = m.cpuPct, m.conntrack
	m.samples.Add(sample)
	status, alertEvt := m.wanStatusLocked(now, sample.RxBps, sample.TxBps, total)
	if multi {
		status.Interfaces = links
		status.DualWAN = buildDualWANInfo(meta, slots)
	}
	m.lastStatus = status
	switch {
	case multi:
		m.lastWANSource = "multi"
	case cache.port.name != "":
		m.lastWANSource = "switch:" + cache.port.name
	case primary != "":
		m.lastWANSource = "netdev:" + primary
	default:
		m.lastWANSource = ""
	}
	alertFn := m.alert
	m.mu.Unlock()
	if alertEvt != nil && alertFn != nil {
		alertFn(*alertEvt)
	}
	return sample
}

func (m *Monitor) handleDayLocked(now time.Time, suspect, clockJump bool) {
	if suspect {
		return
	}
	if clockJump {
		// Clock jumped across NTP sync or wall/mono divergence: re-anchor day
		// without wiping accumulated daily bytes.
		m.day = util.DayFloor(now)
		return
	}
	m.rollDayLocked(now)
}

func (m *Monitor) rollDayLocked(now time.Time) {
	if m.clockSuspect != nil && m.clockSuspect() {
		return
	}
	day := util.DayFloor(now)
	if !day.Equal(m.day) {
		m.day = day
		m.dailyRx, m.dailyTx = 0, 0
		m.dailyWANBytes = nil
	}
}

func (m *Monitor) addBytesLocked(rx, tx uint64, wanDelta map[string]model.WANBucketBytes, now time.Time, suspect, clockJump bool) {
	minute := util.MinuteFloor(now)
	if suspect {
		// Accumulate traffic bytes without stamping or rotating suspect-clock
		// historical minute buckets.
		if m.curMinute.IsZero() {
			m.curMinute = minute
		}
	} else if clockJump {
		// Re-anchor to the synced minute while preserving daily totals without
		// folding a long unsynced accumulation into a single 1-minute bucket.
		m.curMinute = minute
		m.curSeconds = 0
		m.curRx, m.curTx = 0, 0
		m.curWANBytes = nil
		m.dailyRx += rx
		m.dailyTx += tx
		return
	} else {
		if m.curMinute.IsZero() {
			m.curMinute = minute
		}
		if !minute.Equal(m.curMinute) {
			if m.curSeconds > 0 {
				m.buckets.Add(m.currentBucket())
			}
			m.curSeconds = 0
			m.curMinute = minute
			m.curRx, m.curTx = 0, 0
			m.curWANBytes = nil
		}
	}
	m.curRx += rx
	m.curTx += tx
	m.dailyRx += rx
	m.dailyTx += tx
	if len(wanDelta) > 0 {
		if m.curWANBytes == nil {
			m.curWANBytes = make(map[string]model.WANBucketBytes, len(wanDelta))
		}
		for id, wb := range wanDelta {
			cur := m.curWANBytes[id]
			cur.RxBytes += wb.RxBytes
			cur.TxBytes += wb.TxBytes
			m.curWANBytes[id] = cur
		}
	}
}

func (m *Monitor) currentBucket() model.TrafficBucket {
	b := model.TrafficBucket{Time: m.curMinute, RxBytes: m.curRx + m.cache.pending.Rx, TxBytes: m.curTx + m.cache.pending.Tx, SampledSeconds: m.curSeconds}
	if len(m.curWANBytes) > 0 {
		b.WANs = make(map[string]model.WANBucketBytes, len(m.curWANBytes))
		for id, wb := range m.curWANBytes {
			b.WANs[id] = wb
		}
	}
	return b
}

// Flush persists the current partial minute into the ring.
func (m *Monitor) Flush() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clockSuspect != nil && m.clockSuspect() {
		return
	}
	if !m.curMinute.IsZero() && (m.curRx > 0 || m.curTx > 0 || m.cache.pending != (netCounters{})) {
		m.buckets.Add(m.currentBucket())
		if m.cache.pending != (netCounters{}) {
			m.dailyRx += m.cache.pending.Rx
			m.dailyTx += m.cache.pending.Tx
			m.cache = wanCache{}
			m.haveLast = false
		}
		m.curSeconds = 0
		m.curRx, m.curTx = 0, 0
		m.curWANBytes = nil
	}
}

func (m *Monitor) readNetDevLocked() map[string]netCounters {
	b, err := m.r.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]netCounters{}
	}
	return ParseNetDev(b)
}

func isExcludedWAN(iface string) bool {
	return iface == "" || iface == "lo" || iface == "br0" || strings.HasPrefix(iface, "tun") || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "vcli")
}

func (m *Monitor) hasCarrierLocked(iface string) bool {
	b, err := m.r.ReadFile("/sys/class/net/" + iface + "/carrier")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

func (m *Monitor) detectWANLocked(nets map[string]netCounters, roles portRoles) string {
	if name := m.defaultRouteLocked(nets, nil); name != "" {
		// Discard a stale route only when the port is confirmed bridged.
		// An explicit default still works with multiple unbridged ports.
		if !roles.inBridge(name) {
			return name
		}
	}

	// Active PPPoE or linked physical WAN ports (ZTE table-90 policy routing).
	names := make([]string, 0, len(nets))
	for k := range nets {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if strings.HasPrefix(k, "ppp") {
			return k
		}
	}
	// Check active logical WAN interfaces (e.g. nbif0 under ZTE table-90 IPoE
	// policy routing) before the physical WAN port.
	for _, k := range names {
		if strings.HasPrefix(k, "nbif") {
			nc := nets[k]
			if m.hasCarrierLocked(k) || nc.Rx+nc.Tx > 0 {
				return k
			}
		}
	}
	if nc, ok := nets[roles.wan]; roles.wan != "" && ok && (m.hasCarrierLocked(roles.wan) || nc.Rx+nc.Tx > 0) {
		return roles.wan
	}
	for _, k := range names {
		if strings.HasPrefix(k, "nas") || strings.HasPrefix(k, "wwan") || strings.HasPrefix(k, "rmnet") {
			nc := nets[k]
			if m.hasCarrierLocked(k) || nc.Rx+nc.Tx > 0 {
				return k
			}
		}
	}

	// Bridge fallback when WAN is unplugged or router acts as an AP / secondary gateway.
	if _, ok := nets["br0"]; ok {
		return "br0"
	}
	return "ppp0"
}

func (m *Monitor) readMemoryLocked() {
	b, err := m.r.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	total, avail := ParseMeminfo(b)
	m.memTotal, m.memAvail = total, avail
}

func (m *Monitor) readCPULocked() {
	b, err := m.r.ReadFile("/proc/stat")
	if err != nil {
		return
	}
	cur, ok := ParseCPUStat(b)
	if !ok {
		return
	}
	if m.lastCPU.total > 0 && cur.total > m.lastCPU.total {
		dt := cur.total - m.lastCPU.total
		var di uint64
		if cur.idle > m.lastCPU.idle {
			di = cur.idle - m.lastCPU.idle
		}
		if di >= dt {
			m.cpuPct = 0
		} else {
			pct := float64(dt-di) * 100 / float64(dt)
			if pct < 0 {
				pct = 0
			} else if pct > 100 {
				pct = 100
			}
			m.cpuPct = pct
		}
	}
	m.lastCPU = cur
}

func (m *Monitor) readConntrackLocked() {
	// The live chart needs only the kernel's total. Device estimates consume
	// the source distribution on demand, outside the sampling lock.
	b, err := m.r.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	if err == nil {
		if count, err := strconv.Atoi(string(bytes.TrimSpace(b))); err == nil && count >= 0 {
			m.conntrack = count
			m.fallbackPerIP = nil
			m.fallbackWANPerIP = nil
			return
		}
	}
	// Older firmware may expose only the table. Retain this scan for the
	// device update on the same tick.
	ct := m.readConntrackTable()
	m.conntrack = ct.total
	m.fallbackPerIP = ct.perIP
	m.fallbackWANPerIP = ct.wanPerIP
}

func (m *Monitor) readConntrackTable() conntrackStats {
	const path = "/proc/net/nf_conntrack"
	m.ctScanMu.Lock()
	defer m.ctScanMu.Unlock()
	if m.ctSeen4 == nil {
		m.ctSeen4 = make(map[ctTuple4Key]bool, 256)
	} else {
		clear(m.ctSeen4)
	}
	if m.ctSeen6 != nil {
		clear(m.ctSeen6)
	}
	var ct conntrackStats
	if r, ok := m.r.(interface {
		Open(string) (io.ReadCloser, error)
	}); ok {
		f, err := r.Open(path)
		if err != nil {
			return conntrackStats{}
		}
		defer f.Close()
		ct, m.ctSeen6 = scanConntrackStatsWithScratch(f, m.ctSeen4, m.ctSeen6)
	} else {
		b, err := m.r.ReadFile(path)
		if err != nil {
			return conntrackStats{}
		}
		ct, m.ctSeen6 = scanConntrackStatsWithScratch(bytes.NewReader(b), m.ctSeen4, m.ctSeen6)
	}
	// Release oversized scratch tables after transient traffic spikes.
	if len(m.ctSeen4) > 32768 {
		m.ctSeen4 = nil
	}
	if len(m.ctSeen6) > 8192 {
		m.ctSeen6 = nil
	}
	return ct
}

func (m *Monitor) wanStatusLocked(now time.Time, rxBps, txBps int64, nc netCounters) (model.WANStatus, *model.Event) {
	up, down := m.windowTotalsLocked(now)
	ratio := util.ClampRatio(up, down)
	minBytes := m.pcdn.MinUploadMiB * 1024 * 1024
	// A window with uploads but zero downloads is pure PCDN seeding; the ratio
	// is mathematically infinite and must still alert.
	active := m.pcdn.Enabled && up >= minBytes && (ratio >= m.pcdn.RatioThreshold || down == 0)
	var alertEvt *model.Event
	if active && !m.pcdnActive {
		m.pcdnActive = true
		if m.alert != nil {
			alertEvt = &model.Event{
				Type: model.EventPCDN, Title: "异常上传预警",
				Message: fmt.Sprintf("最近 %d 分钟上传 %.1f MiB，上下行比 %.2f", m.pcdn.WindowMinutes, float64(up)/(1024*1024), ratio),
				Data:    map[string]string{"ratio": fmt.Sprintf("%.2f", ratio), "upload_mib": fmt.Sprintf("%.0f", float64(up)/(1024*1024))},
				Time:    now,
			}
		}
	} else if !active && m.pcdnActive && ratio < m.pcdn.RatioThreshold*0.6 {
		m.pcdnActive = false
	}
	return model.WANStatus{
		Iface: m.wanIface, RxBps: rxBps, TxBps: txBps,
		RxBytesTotal: nc.Rx, TxBytesTotal: nc.Tx,
		DailyRxBytes: m.dailyRx + m.cache.pending.Rx, DailyTxBytes: m.dailyTx + m.cache.pending.Tx,
		Ratio: ratio, PCDNAlert: m.pcdnActive,
		PCDNWindowMin: m.pcdn.WindowMinutes, PCDNThreshold: m.pcdn.RatioThreshold,
		PCDNMinUploadM: m.pcdn.MinUploadMiB, Conntrack: m.conntrack, UpdatedAt: now,
	}, alertEvt
}

func (m *Monitor) windowTotalsLocked(now time.Time) (up, down uint64) {
	cutoff := now.Add(-time.Duration(m.pcdn.WindowMinutes) * time.Minute)
	m.buckets.ForEach(func(b model.TrafficBucket) {
		if !b.Time.Before(cutoff) {
			up += b.TxBytes
			down += b.RxBytes
		}
	})
	up += m.curTx
	down += m.curRx
	return
}

// WAN returns the latest derived WAN status.
func (m *Monitor) WAN() model.WANStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastStatus
}

// Snapshot returns WAN + the latest live sample.
func (m *Monitor) Snapshot() (model.WANStatus, model.TrafficSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.samples.Tail(1)
	var s model.TrafficSample
	if len(ss) == 1 {
		s = ss[0]
	}
	return m.lastStatus, s
}

// Live returns up to n live 2 s samples.
func (m *Monitor) Live(n int) []model.TrafficSample {
	return m.samples.Tail(n)
}

// History returns the 24 h 1-minute buckets.
func (m *Monitor) History() []model.TrafficBucket {
	m.mu.Lock()
	out := m.buckets.Snapshot()
	suspect := m.clockSuspect != nil && m.clockSuspect()
	if !suspect && m.curSeconds > 0 {
		out = append(out, m.currentBucket())
	}
	m.mu.Unlock()
	if len(out) > 1440 {
		out = out[len(out)-1440:]
	}
	return out
}

// Memory returns the latest MemTotal/MemAvailable.
func (m *Monitor) Memory() (total, avail uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.memTotal, m.memAvail
}

// FFE reads diagnostic counters on demand, outside the WAN sampling path.
func (m *Monitor) FFE() map[string]string {
	out := make(map[string]string)
	b, err := m.r.ReadFile("/proc/zte/sys/ffe/ffeinfo")
	if err != nil {
		return out
	}
	for line := range strings.Lines(string(b)) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && k != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// EstimateDevices apportions WAN throughput by replied, WAN-bound conntrack
// connection share. This is explicitly an estimate (the kernel exposes no
// per-MAC byte counter without a forbidden -m comment / per-device accounting
// chain).
func (m *Monitor) EstimateDevices(devices []model.Device) []model.Device {
	m.mu.Lock()
	perIP := m.fallbackPerIP
	wanPerIP := m.fallbackWANPerIP
	up := m.lastStatus.TxBps
	down := m.lastStatus.RxBps
	dailyRx := m.lastStatus.DailyRxBytes
	dailyTx := m.lastStatus.DailyTxBytes
	m.mu.Unlock()
	if perIP == nil && len(devices) > 0 {
		ct := m.readConntrackTable()
		perIP = ct.perIP
		wanPerIP = ct.wanPerIP
	}
	totalWAN := 0
	for _, n := range wanPerIP {
		totalWAN += n
	}
	out := make([]model.Device, 0, len(devices))
	for _, d := range devices {
		ip4 := canonicalConntrackIP(d.IP)
		ip6 := canonicalConntrackIP(d.IPv6)
		conns := perIP[ip4]
		wanConns := wanPerIP[ip4]
		if len(d.IPv6Addrs) == 0 {
			if ip6 != "" && ip6 != ip4 {
				conns += perIP[ip6]
				wanConns += wanPerIP[ip6]
			}
		} else {
			seen := make(map[string]struct{}, len(d.IPv6Addrs)+2)
			if ip4 != "" {
				seen[ip4] = struct{}{}
			}
			if ip6 != "" {
				if _, dup := seen[ip6]; !dup {
					seen[ip6] = struct{}{}
					conns += perIP[ip6]
					wanConns += wanPerIP[ip6]
				}
			}
			for _, raw := range d.IPv6Addrs {
				addr := canonicalConntrackIP(raw)
				if addr == "" {
					continue
				}
				if _, dup := seen[addr]; dup {
					continue
				}
				seen[addr] = struct{}{}
				conns += perIP[addr]
				wanConns += wanPerIP[addr]
			}
		}
		d.ConnCount = conns
		d.RxBpsEst, d.TxBpsEst = 0, 0
		d.RxBytesEst, d.TxBytesEst = 0, 0
		if totalWAN > 0 && wanConns > 0 {
			share := float64(wanConns) / float64(totalWAN)
			d.RxBpsEst = int64(float64(down) * share)
			d.TxBpsEst = int64(float64(up) * share)
			d.RxBytesEst = uint64(float64(dailyRx) * share)
			d.TxBytesEst = uint64(float64(dailyTx) * share)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// ParseNetDev parses /proc/net/dev.
func ParseNetDev(b []byte) map[string]netCounters {
	out := map[string]netCounters{}
	for line := range bytes.Lines(b) {
		iface, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		var nc netCounters
		index := 0
		for field := range bytes.FieldsSeq(rest) {
			if index == 0 {
				nc.Rx, _ = strconv.ParseUint(string(field), 10, 64)
			} else if index == 8 {
				nc.Tx, _ = strconv.ParseUint(string(field), 10, 64)
				out[string(bytes.TrimSpace(iface))] = nc
				break
			}
			index++
		}
	}
	return out
}

// ParseMeminfo returns MemTotal and MemAvailable in bytes.
func ParseMeminfo(b []byte) (total, avail uint64) {
	for line := range bytes.Lines(b) {
		name, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok || (string(name) != "MemTotal" && string(name) != "MemAvailable") {
			continue
		}
		for field := range bytes.FieldsSeq(rest) {
			n, _ := strconv.ParseUint(string(field), 10, 64)
			if string(name) == "MemTotal" {
				total = n * 1024
			} else {
				avail = n * 1024
			}
			break
		}
		if total != 0 && avail != 0 {
			break
		}
	}
	return
}

// ParseCPUStat returns aggregate non-idle deltas from the first cpu line.
func ParseCPUStat(b []byte) (cpuTimes, bool) {
	for line := range bytes.Lines(b) {
		rest, ok := bytes.CutPrefix(line, []byte("cpu "))
		if !ok {
			continue
		}
		var times cpuTimes
		fields := 0
		for x := range bytes.FieldsSeq(rest) {
			n, _ := strconv.ParseUint(string(x), 10, 64)
			times.total += n
			if fields == 3 || fields == 4 {
				times.idle += n
			}
			fields++
		}
		if fields < 4 {
			return cpuTimes{}, false
		}
		return times, true
	}
	return cpuTimes{}, false
}

// ParseConntrack counts deduplicated live entries and connections by original
// source address.
func ParseConntrack(b []byte) (int, map[string]int) {
	ct := scanConntrackStats(bytes.NewReader(b))
	return ct.total, ct.perIP
}

type conntrackStats struct {
	total    int
	perIP    map[string]int
	wanPerIP map[string]int
}

// ctTuple4Key and ctTuple6Key are pointer-free value keys so Go's GC never
// scans the deduplication map buckets and IPv4 tables stay compact on 256M
// routers.
type ctTuple4Key struct {
	src   [4]byte
	dst   [4]byte
	sport uint16
	dport uint16
	proto uint8
	hasD  bool
}

type ctTuple6Key struct {
	src   [16]byte
	dst   [16]byte
	sport uint16
	dport uint16
	proto uint8
	hasD  bool
}

func isAllDigits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func parseUint16Bytes(b []byte) (uint16, bool) {
	if len(b) == 0 || len(b) > 5 {
		return 0, false
	}
	var n uint32
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint32(c-'0')
		if n > 65535 {
			return 0, false
		}
	}
	return uint16(n), true
}

func parseConntrackProto(b []byte) uint8 {
	if n, ok := parseUint16Bytes(b); ok && n <= 255 {
		return uint8(n)
	}
	switch string(b) {
	case "tcp":
		return 6
	case "udp":
		return 17
	case "icmp":
		return 1
	case "icmpv6":
		return 58
	case "gre":
		return 47
	case "esp":
		return 50
	case "sctp":
		return 132
	case "udplite":
		return 136
	default:
		return 0
	}
}

func parseAddrBytes(b []byte) (netip.Addr, bool) {
	if len(b) == 0 {
		return netip.Addr{}, false
	}
	if bytes.IndexByte(b, ':') < 0 {
		var oct [4]byte
		part := 0
		val := 0
		digits := 0
		for _, c := range b {
			if c == '.' {
				if digits == 0 || part >= 3 {
					return netip.Addr{}, false
				}
				oct[part] = byte(val)
				part++
				val = 0
				digits = 0
				continue
			}
			if c < '0' || c > '9' {
				return netip.Addr{}, false
			}
			if digits > 0 && val == 0 {
				return netip.Addr{}, false
			}
			val = val*10 + int(c-'0')
			if val > 255 {
				return netip.Addr{}, false
			}
			digits++
		}
		if part != 3 || digits == 0 {
			return netip.Addr{}, false
		}
		oct[3] = byte(val)
		return netip.AddrFrom4(oct), true
	}
	addr, err := netip.ParseAddr(string(b))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func isWANConntrackDst(dst netip.Addr) bool {
	if !dst.IsValid() {
		return false
	}
	dst = dst.Unmap()
	if !dst.IsGlobalUnicast() || dst.IsPrivate() {
		return false
	}
	if dst.Is4() && dst.As4()[0] == 0 {
		return false
	}
	return true
}

func canonicalConntrackIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.IndexByte(s, ':') < 0 {
		return s
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}

func nextASCIIField(b []byte) (field, rest []byte) {
	for len(b) > 0 && (b[0] == ' ' || b[0]-'\t' <= '\r'-'\t') {
		b = b[1:]
	}
	for i, c := range b {
		if c == ' ' || c-'\t' <= '\r'-'\t' {
			return b[:i:i], b[i+1:]
		}
		if c >= 0x80 {
			b = bytes.TrimLeftFunc(b, unicode.IsSpace)
			if j := bytes.IndexFunc(b, unicode.IsSpace); j >= 0 {
				return b[:j:j], b[j:]
			}
			return b[:len(b):len(b)], nil
		}
	}
	return b[:len(b):len(b)], nil
}

func scanConntrackStats(r io.Reader) conntrackStats {
	ct, _ := scanConntrackStatsWithScratch(r, make(map[ctTuple4Key]bool, 256), nil)
	return ct
}

func scanConntrackStatsWithScratch(r io.Reader, seen4 map[ctTuple4Key]bool, seen6 map[ctTuple6Key]bool) (conntrackStats, map[ctTuple6Key]bool) {
	type counts struct{ n, wan int }
	sources := make(map[netip.Addr]counts, 32)
	var bad map[string]int
	add := func(addr netip.Addr, wan bool, n int) {
		addr = addr.Unmap()
		c := sources[addr]
		c.n += n
		if wan {
			c.wan++
		}
		sources[addr] = c
	}
	if seen4 == nil {
		seen4 = make(map[ctTuple4Key]bool, 256)
	}
	count := 0
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}

		var hdr [6][]byte
		hdrLen := 0
		var srcRaw, dstRaw, replySrcRaw []byte
		var sport, dport uint16
		var icmpType, icmpCode uint8
		var icmpID uint16
		hasICMP := false
		inOrigTuple := false
		doneOrigTuple := false
		unreplied := false

		for f, rest := nextASCIIField(line); len(f) > 0; f, rest = nextASCIIField(rest) {
			if !inOrigTuple && !doneOrigTuple {
				if v, ok := bytes.CutPrefix(f, []byte("src=")); ok {
					srcRaw = v
					inOrigTuple = true
					continue
				}
				if hdrLen < len(hdr) {
					hdr[hdrLen] = f
					hdrLen++
				}
				continue
			}
			if bytes.Equal(f, []byte("[UNREPLIED]")) {
				unreplied = true
				continue
			}
			if inOrigTuple {
				if v, ok := bytes.CutPrefix(f, []byte("src=")); ok {
					replySrcRaw = v
					if unreplied || !bytes.Contains(line, []byte("[UNREPLIED]")) {
						break
					}
					inOrigTuple = false
					doneOrigTuple = true
					continue
				}
				if v, ok := bytes.CutPrefix(f, []byte("dst=")); ok && len(dstRaw) == 0 {
					dstRaw = v
				} else if v, ok := bytes.CutPrefix(f, []byte("sport=")); ok {
					sport, _ = parseUint16Bytes(v)
				} else if v, ok := bytes.CutPrefix(f, []byte("dport=")); ok {
					dport, _ = parseUint16Bytes(v)
				} else if v, ok := bytes.CutPrefix(f, []byte("type=")); ok {
					if n, ok := parseUint16Bytes(v); ok && n <= 255 {
						icmpType = uint8(n)
						hasICMP = true
					}
				} else if v, ok := bytes.CutPrefix(f, []byte("code=")); ok {
					if n, ok := parseUint16Bytes(v); ok && n <= 255 {
						icmpCode = uint8(n)
						hasICMP = true
					}
				} else if v, ok := bytes.CutPrefix(f, []byte("id=")); ok {
					icmpID, _ = parseUint16Bytes(v)
					hasICMP = true
				}
			}
		}

		if len(srcRaw) == 0 {
			continue
		}

		var proto uint8
		var timeoutRaw, stateRaw []byte
		if hdrLen >= 5 && (bytes.Equal(hdr[0], []byte("ipv4")) || bytes.Equal(hdr[0], []byte("ipv6"))) && isAllDigits(hdr[1]) && isAllDigits(hdr[4]) {
			proto = parseConntrackProto(hdr[3])
			if proto == 0 {
				proto = parseConntrackProto(hdr[2])
			}
			timeoutRaw = hdr[4]
			if hdrLen >= 6 {
				stateRaw = hdr[5]
			}
		} else if hdrLen >= 3 && isAllDigits(hdr[1]) && isAllDigits(hdr[2]) {
			proto = parseConntrackProto(hdr[1])
			if proto == 0 {
				proto = parseConntrackProto(hdr[0])
			}
			timeoutRaw = hdr[2]
			if hdrLen >= 4 {
				stateRaw = hdr[3]
			}
		} else if hdrLen > 0 {
			proto = parseConntrackProto(hdr[hdrLen-1])
		}

		// Skip expiring (timeout=0) and closed/teardown TCP states: Linux 5.4
		// seq_file traversal can emit the same timeout=0 entry 20-45 times.
		if bytes.Equal(timeoutRaw, []byte("0")) ||
			bytes.Equal(stateRaw, []byte("CLOSE")) ||
			bytes.Equal(stateRaw, []byte("TIME_WAIT")) {
			continue
		}

		srcAddr, srcOK := parseAddrBytes(srcRaw)
		dstAddr, dstOK := parseAddrBytes(dstRaw)
		replySrcAddr, replySrcOK := parseAddrBytes(replySrcRaw)
		// Exclude hairpin NAT and local router redirects (e.g. PREROUTING REDIRECT
		// for port 53) where the reply tuple source is a private/local address.
		isWAN := srcOK && !unreplied && dstOK && isWANConntrackDst(dstAddr) && (!replySrcOK || isWANConntrackDst(replySrcAddr))

		if srcOK {
			sp, dp := sport, dport
			if hasICMP && sport == 0 && dport == 0 {
				sp = icmpID
				dp = uint16(icmpType)<<8 | uint16(icmpCode)
			}
			if srcAddr.Is4() && (!dstOK || dstAddr.Is4()) {
				key := ctTuple4Key{
					src:   srcAddr.As4(),
					sport: sp,
					dport: dp,
					proto: proto,
					hasD:  dstOK,
				}
				if dstOK {
					key.dst = dstAddr.As4()
				}
				if prevWAN, dup := seen4[key]; dup {
					if isWAN && !prevWAN {
						seen4[key] = true
						add(srcAddr, true, 0)
					}
					continue
				}
				seen4[key] = isWAN
			} else {
				if seen6 == nil {
					seen6 = make(map[ctTuple6Key]bool, 64)
				}
				key := ctTuple6Key{
					src:   srcAddr.As16(),
					sport: sp,
					dport: dp,
					proto: proto,
					hasD:  dstOK,
				}
				if dstOK {
					key.dst = dstAddr.As16()
				}
				if prevWAN, dup := seen6[key]; dup {
					if isWAN && !prevWAN {
						seen6[key] = true
						add(srcAddr, true, 0)
					}
					continue
				}
				seen6[key] = isWAN
			}
		}

		count++
		if srcOK {
			add(srcAddr, isWAN, 1)
		} else {
			if bad == nil {
				bad = make(map[string]int)
			}
			bad[string(srcRaw)]++
		}
	}
	if sc.Err() != nil {
		return conntrackStats{}, seen6
	}
	perIP := make(map[string]int, len(sources)+len(bad))
	wanPerIP := make(map[string]int, len(sources))
	for addr, c := range sources {
		k := addr.String()
		perIP[k] = c.n
		if c.wan > 0 {
			wanPerIP[k] = c.wan
		}
	}
	for ip, n := range bad {
		perIP[ip] += n
	}
	return conntrackStats{total: count, perIP: perIP, wanPerIP: wanPerIP}, seen6
}
