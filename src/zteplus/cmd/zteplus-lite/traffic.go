package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const trafficSampleInterval = 2 * time.Second

type TrafficSnapshot struct {
	Iface        string `json:"iface"`
	RxBps        uint64 `json:"rx_bps"`
	TxBps        uint64 `json:"tx_bps"`
	DailyRxBytes uint64 `json:"daily_rx_bytes"`
	DailyTxBytes uint64 `json:"daily_tx_bytes"`
	Conntrack    int    `json:"conntrack"`
	FFEFlows     int    `json:"ffe_flows"`
	FFEMax       int    `json:"ffe_max"`
}

type netDevCounter struct {
	rx uint64
	tx uint64
}

type TrafficMonitor struct {
	procRoot string
	nowFn    func() time.Time

	mu        sync.Mutex
	lastIface string
	lastRx    uint64
	lastTx    uint64
	lastAt    time.Time
	haveLast  bool
	dayKey    int
	haveDay   bool
	dailyRx   uint64
	dailyTx   uint64
	snap      TrafficSnapshot
}

func NewTrafficMonitor(procRoot string) *TrafficMonitor {
	if procRoot == "" {
		procRoot = "/proc"
	}
	return &TrafficMonitor{
		procRoot: procRoot,
		nowFn:    time.Now,
	}
}

func (m *TrafficMonitor) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *TrafficMonitor) Snapshot() TrafficSnapshot {
	m.mu.Lock()
	st := m.snap
	m.mu.Unlock()
	return st
}

func (m *TrafficMonitor) Start(ctx context.Context, interval time.Duration) <-chan struct{} {
	if interval <= 0 {
		interval = trafficSampleInterval
	}
	m.Sample()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				m.Sample()
			}
		}
	}()
	return done
}

func (m *TrafficMonitor) Sample() TrafficSnapshot {
	var devs map[string]netDevCounter
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "net", "dev")); err == nil {
		devs = parseProcNetDev(string(b))
	}
	var routeIface string
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "net", "route")); err == nil {
		routeIface = findDefaultRouteIface(string(b))
	}
	iface := selectWANIface(routeIface, devs)

	var conntrack int
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "sys", "net", "netfilter", "nf_conntrack_count")); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 0 {
			conntrack = n
		}
	}
	var ffeFlows, ffeMax int
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "zte", "sys", "ffe", "ffeinfo")); err == nil {
		ffeFlows, ffeMax = parseFFEFlows(string(b))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	dayKey := now.Year()*10000 + int(now.Month())*100 + now.Day()
	if !m.haveDay {
		m.dayKey = dayKey
		m.haveDay = true
	} else if dayKey != m.dayKey {
		m.dayKey = dayKey
		m.dailyRx = 0
		m.dailyTx = 0
	}

	var rxBps, txBps uint64
	if iface != "" {
		if cur, ok := devs[iface]; ok {
			if m.haveLast && m.lastIface == iface {
				dt := now.Sub(m.lastAt)
				var rxDelta, txDelta uint64
				if cur.rx >= m.lastRx {
					rxDelta = cur.rx - m.lastRx
				}
				if cur.tx >= m.lastTx {
					txDelta = cur.tx - m.lastTx
				}
				m.dailyRx += rxDelta
				m.dailyTx += txDelta
				if dt > 0 {
					rxBps = bytesToBps(rxDelta, dt)
					txBps = bytesToBps(txDelta, dt)
				}
			}
			m.lastIface = iface
			m.lastRx = cur.rx
			m.lastTx = cur.tx
			m.lastAt = now
			m.haveLast = true
		} else {
			m.haveLast = false
			m.lastIface = ""
		}
	} else {
		m.haveLast = false
		m.lastIface = ""
	}

	m.snap = TrafficSnapshot{
		Iface:        iface,
		RxBps:        rxBps,
		TxBps:        txBps,
		DailyRxBytes: m.dailyRx,
		DailyTxBytes: m.dailyTx,
		Conntrack:    conntrack,
		FFEFlows:     ffeFlows,
		FFEMax:       ffeMax,
	}
	return m.snap
}

func bytesToBps(delta uint64, dt time.Duration) uint64 {
	if delta == 0 || dt <= 0 {
		return 0
	}
	return uint64(float64(delta) * 8.0 / dt.Seconds())
}

func parseProcNetDev(raw string) map[string]netDevCounter {
	out := make(map[string]netDevCounter, 8)
	for i, line := range strings.Split(raw, "\n") {
		if i < 2 {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" || name == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out[name] = netDevCounter{rx: rx, tx: tx}
	}
	return out
}

func findDefaultRouteIface(raw string) string {
	for i, line := range strings.Split(raw, "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		iface, dest, flagsHex := fields[0], fields[1], fields[3]
		if iface == "" || iface == "lo" || dest != "00000000" {
			continue
		}
		if len(fields) >= 8 && fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || flags&0x1 == 0 {
			continue
		}
		return iface
	}
	return ""
}

func selectWANIface(routeIface string, devs map[string]netDevCounter) string {
	if len(devs) == 0 {
		return ""
	}
	if routeIface != "" {
		if _, ok := devs[routeIface]; ok {
			return routeIface
		}
	}
	for _, cand := range [...]string{"ppp0", "nbif0", "eth0", "br0"} {
		if _, ok := devs[cand]; ok {
			return cand
		}
	}
	return ""
}

func parseFFEFlows(raw string) (flows, max int) {
	inNPU := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "npuinfo") {
			inNPU = true
			continue
		}
		if inNPU {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			k, v, ok = strings.Cut(trimmed, "=")
		}
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "curr", "curr flow", "current":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				flows = n
			}
		case "max flow", "max_flow":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				max = n
			}
		}
	}
	return flows, max
}
