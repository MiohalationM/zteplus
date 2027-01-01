package stewards

import (
	"bytes"
	"context"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	portSpeedPath = "/proc/laninfo/portspeed"
	portPoll      = 500 * time.Millisecond
	switchCheck   = 30 * time.Second
)

// Stock firmware publishes bits transferred during its last refresh, even
// though the fields are named *_bps. Each port refreshes independently.
type portSample struct {
	sum, base netCounters
	epoch     uint64        // first poll of this uninterrupted series, zero when invalid
	updates   uint64        // number of firmware refresh intervals accumulated into sum
	gaps      uint64        // incremented on idle/irregular gaps so callers fall back to wall dt
	period    time.Duration // observed firmware refresh cadence (0 until calibrated)
}

func (p portSample) estimate() netCounters {
	return netCounters{Rx: p.sum.Rx - p.base.Rx, Tx: p.sum.Tx - p.base.Tx}
}

// rateSeconds returns the effective averaging span between prev and p.
// Under continuous firmware refreshes (same epoch, no idle/irregular gaps,
// calibrated cadence), dividing accumulated portspeed bytes by K*period
// eliminates the 2:1 beat-frequency sawtooth between ZTE's ~1.02-1.15 s
// kernel refresh timer and fixed 2 s / 6 s sampling loops.
func (p portSample) rateSeconds(prev portSample, dt float64) float64 {
	if p.epoch == 0 || p.epoch != prev.epoch || p.gaps != prev.gaps || p.period <= 0 || dt <= 0 || p.updates <= prev.updates {
		return dt
	}
	est := float64(p.updates-prev.updates) * p.period.Seconds()
	tol := p.period.Seconds() + portPoll.Seconds()
	if est-dt > tol || dt-est > tol {
		return dt
	}
	return est
}

type portWindow struct {
	portSample
	last               netCounters
	changed, skipUntil time.Duration
	hasEdge            bool
	periodStart        time.Duration
	periodCount        uint64
	stuckZero          bool
}

type portCache struct {
	mu      sync.Mutex
	origin  time.Time // one monotonic reference for all ports
	at      time.Duration
	seq     uint64
	ports   [9]portWindow
	retryAt [9]time.Time
}

// In between hardware reads, pending is an estimate for display only.
// The next pair of actual counters replaces it, never adding it twice.
type wanCache struct {
	port    portIdentity // empty for netdev
	live    portSample
	checked time.Time
	pending netCounters
}

func (w *wanCache) continuous(prev *wanCache) bool {
	return w.port == prev.port && w.live.epoch != 0 && w.live.epoch == prev.live.epoch
}

func (m *Monitor) sampleSwitchLocked(iface string, port portIdentity, now time.Time) (netCounters, wanCache, time.Time, bool) {
	s := m.Switch
	p, _ := s.cached(port.name, now)
	w := wanCache{port: port, live: p}
	prev := &m.cache
	continuous := m.wanIface == iface && w.continuous(prev)
	if continuous && now.Truncate(switchCheck).Equal(prev.checked.Truncate(switchCheck)) {
		w.checked = prev.checked
		w.pending = p.estimate()
		return m.lastNet[iface], w, now, true
	}
	m.mu.Unlock()
	actual, ok := s.readSample(port.name, now, p.epoch != 0)
	m.mu.Lock()
	if !ok {
		if !continuous {
			return netCounters{}, wanCache{}, now, false
		}
		// Close this interval with the observed bytes. Differencing the
		// next hardware read against this estimate reconciles the gap.
		actual = m.lastNet[iface]
		observed := p.estimate()
		actual.Rx += observed.Rx
		actual.Tx += observed.Tx
	}
	w.checked = m.now()
	if c := s.cache; c != nil {
		c.mu.Lock()
		n, _ := ethIndex(port.name)
		wan := &c.ports[n]
		if ok {
			// An idle port can legitimately repeat zero forever. Only
			// distrust it when a whole unchanged interval contradicts
			// actual traffic, and only until the next firmware update.
			if continuous && wan.epoch == p.epoch && wan.last == (netCounters{}) &&
				wan.changed <= prev.checked.Sub(c.origin) && actual != m.lastNet[iface] {
				wan.stuckZero = true
				w.live = portSample{}
			}
			wan.base, wan.skipUntil = wan.sum, w.checked.Sub(c.origin)+4*portPoll
		} else if wan.epoch == p.epoch {
			wan.base, wan.skipUntil = p.sum, 0
		}
		c.mu.Unlock()
	}
	return actual, w, w.checked, true
}

func parsePortSpeed(line []byte) (byte, netCounters, bool) {
	// The firmware can reorder the two counters and append max_* fields.
	line = bytes.TrimSpace(line)
	if len(line) < 5 || (line[4] != ' ' && line[4] != '\t') {
		return 0, netCounters{}, false
	}
	port, ok := ethIndex(string(line[:4]))
	if !ok {
		return 0, netCounters{}, false
	}
	var rx, tx []byte
	for field := range bytes.FieldsSeq(line[4:]) {
		const keyLen = len("rx_bps:")
		if len(field) < keyLen {
			continue
		}
		switch string(field[:keyLen]) {
		case "rx_bps:":
			if rx != nil {
				return 0, netCounters{}, false
			}
			rx = field[keyLen:]
		case "tx_bps:":
			if tx != nil {
				return 0, netCounters{}, false
			}
			tx = field[keyLen:]
		}
	}
	rxBits, errRx := strconv.ParseUint(string(rx), 10, 63)
	txBits, errTx := strconv.ParseUint(string(tx), 10, 63)
	return port, netCounters{Rx: rxBits / 8, Tx: txBits / 8}, errRx == nil && errTx == nil && rxBits%8 == 0 && txBits%8 == 0
}

func (c *portCache) poll(r ProcReader, now time.Time) bool {
	raw, err := r.ReadFile(portSpeedPath)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seq == 0 {
		c.origin = now
	}
	stamp := now.Sub(c.origin)
	if err != nil || stamp < c.at || stamp-c.at > 3*portPoll {
		c.origin, stamp = now, 0
		c.ports = [9]portWindow{}
	}
	c.at = stamp
	c.seq++
	var seen uint16
	if err == nil {
		for line := range bytes.Lines(raw) {
			n, delta, ok := parsePortSpeed(line)
			if !ok {
				continue
			}
			if seen&(1<<n) != 0 {
				c.ports[n] = portWindow{}
				continue
			}
			seen |= 1 << n
			p := &c.ports[n]
			if p.epoch != 0 && p.last == delta {
				continue
			}
			if p.epoch == 0 || p.stalled(stamp) {
				// The first snapshot may predate the start of observation, so
				// defer period anchoring until the first observed firmware edge.
				*p = portWindow{}
				p.epoch = c.seq
			} else {
				p.sum.Rx += delta.Rx
				p.sum.Tx += delta.Tx
				p.updates++
				if !p.hasEdge {
					p.hasEdge = true
					p.periodStart = stamp
					p.periodCount = 0
				} else if gap := stamp - p.changed; gap >= portPoll && gap < 4*portPoll {
					p.periodCount++
					if elapsed := stamp - p.periodStart; p.periodCount >= 4 && elapsed > 0 {
						est := elapsed / time.Duration(p.periodCount)
						if est >= portPoll && est < 4*portPoll {
							p.period = est
						}
					}
					if p.periodCount >= 20 && p.period > 0 {
						p.periodStart = stamp - p.period*10
						p.periodCount = 10
					}
				} else {
					p.gaps++
					p.periodStart = stamp
					p.periodCount = 0
				}
				// The first interval can overlap the hardware anchor. Use
				// it for live rates only. After a long idle the interval
				// starts entirely after the anchor.
				if stamp < p.skipUntil {
					p.base = p.sum
					p.skipUntil = 0
				}
			}
			p.last, p.changed = delta, stamp
		}
	}
	for i := range c.ports {
		if seen&(1<<i) == 0 {
			c.ports[i] = portWindow{}
		}
	}
	return seen != 0
}

func (p *portWindow) stalled(stamp time.Duration) bool {
	return p.stuckZero || p.last != (netCounters{}) && stamp-p.changed >= 4*portPoll
}

func (s *SwitchStats) cached(iface string, now time.Time) (portSample, bool) {
	if s == nil || s.cache == nil {
		return portSample{}, false
	}
	n, ok := ethIndex(iface)
	if !ok {
		return portSample{}, false
	}
	c := s.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &c.ports[n]
	stamp := now.Sub(c.origin)
	// Repeated zero is normal on an idle link. A frozen non-zero report
	// must not keep displaying traffic after the firmware stops updating.
	if p.epoch == 0 || stamp-c.at > 3*portPoll || p.stalled(stamp) {
		return portSample{}, false
	}
	return p.portSample, true
}

// The driver uses single_open. Rewinding the same descriptor refreshes all
// ports without allocating a new file and byte slice every half second.
// A full Linux seq_file page (4096 B) matches both startup probing and runtime polling.
type portFile struct {
	f   *os.File
	buf [4096]byte
}

func (r *portFile) close() {
	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
}

func (r *portFile) ReadFile(path string) ([]byte, error) {
	if r.f == nil {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		r.f = f
	} else if _, err := r.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	n, err := r.f.Read(r.buf[:])
	if n == len(r.buf) {
		return nil, io.ErrShortBuffer
	}
	return r.buf[:n], err
}

// WatchPortSpeeds is the sole reader for both monitoring loops. A blocked
// station query or a slow dual-WAN metadata refresh cannot stall it.
func (s *SwitchStats) WatchPortSpeeds(ctx context.Context) {
	if s == nil || s.cache == nil {
		return
	}
	t := time.NewTicker(portPoll)
	defer t.Stop()
	var r portFile
	defer r.close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !s.cache.poll(&r, time.Now()) {
				r.close()
			}
		}
	}
}
