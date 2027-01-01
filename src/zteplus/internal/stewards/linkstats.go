package stewards

import (
	"context"
	"os"
	"sort"
	"strings"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/wifi"
)

type station struct {
	netCounters
	rxOK, txOK bool
	signal     int
	link       float64
	mode       string
}

func stations(raw []byte) map[string]*station {
	return fromWiFiStations(wifi.ParseIwStations(raw, ""))
}

func apstatsStations(raw []byte) map[string]*station {
	return fromWiFiStations(wifi.ParseApstats(raw, ""))
}

func fromWiFiStations(in map[string]*wifi.Station) map[string]*station {
	out := make(map[string]*station, len(in))
	for mac, ws := range in {
		out[mac] = &station{
			netCounters: netCounters{Rx: ws.RxBytes, Tx: ws.TxBytes},
			rxOK:        ws.RxOK,
			txOK:        ws.TxOK,
			signal:      ws.SignalDBm,
			link:        ws.LinkMbps,
			mode:        ws.Mode,
		}
	}
	return out
}

func (m *LinkMeter) isLANPort(name string) bool {
	roles := m.Switch.rolesOrDefault(m.wanPort)
	return roles.isLANPort(name)
}

type linkReading struct {
	netCounters
	port     portIdentity
	at       time.Time
	hardware bool
	cache    portSample
}

const (
	laninfoMinInterval   = 5 * time.Second
	laninfoMaxInterval   = 180 * time.Second
	laninfoHoldWindow    = 35 * time.Second
	laninfoSeqHoldWindow = 95 * time.Second
)

type laninfoReading struct {
	rx, tx  uint64
	at      time.Time
	rxBps   int64
	txBps   int64
	rateAt  time.Time
	hasRate bool
	seq     uint64
	hasSeq  bool
}

// LinkMeter is owned by the monitoring goroutine. Invalidate the baseline on
// every missed reading, roaming event, counter reset or shared Ethernet port.
type LinkMeter struct {
	Switch      *SwitchStats
	OnDelta     func(mac string, rxBytes, txBytes uint64, source string, at time.Time)
	previous    map[string]linkReading
	laninfoPrev map[string]laninfoReading
	wifiVendor  string
	wanPort     string
}

// SetWANPort overrides which physical ethN port counts as WAN when Switch is
// nil (non-switchtst models). Call before Sample starts.
func (m *LinkMeter) SetWANPort(name string) {
	m.wanPort = strings.TrimSpace(name)
}

// SetWiFiVendor pins the Wi-Fi driver ("qualcomm" or "mediatek"); empty uses auto-fallback.
func (m *LinkMeter) SetWiFiVendor(vendor string) {
	m.wifiVendor = vendor
}

func (m *LinkMeter) Sample(devices []model.Device, cmd CommandRunner) {
	ports := map[string]int{}
	targetMACs := map[string][]string{}
	for _, d := range devices {
		if d.Online && !d.Internal {
			ports[d.Interface]++
			if wifi.IsWiFiIface(d.Interface) {
				targetMACs[d.Interface] = append(targetMACs[d.Interface], d.MAC)
			}
		}
	}
	var ifaces []string
	for name := range ports {
		if wifi.IsWiFiIface(name) {
			ifaces = append(ifaces, name)
		}
	}
	sort.Strings(ifaces)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	drv := wifi.NewDriver(m.wifiVendor, cmd)
	rawWiFi := drv.Stations(ctx, ifaces, targetMACs)
	parsedWiFi := make(map[string]map[string]*station, len(rawWiFi))
	for iface, stMap := range rawWiFi {
		parsedWiFi[iface] = fromWiFiStations(stMap)
	}
	m.update(devices, ports, parsedWiFi, nil, time.Now())
}

func (m *LinkMeter) update(devices []model.Device, ports map[string]int, wifiStats map[string]map[string]*station, nets map[string]netCounters, now time.Time) {
	next := map[string]linkReading{}
	roles := m.Switch.rolesOrDefault(m.wanPort)
	for i := range devices {
		d := &devices[i]
		d.RateSource, d.RxBps, d.TxBps = "", 0, 0
		d.Signal, d.LinkMbps, d.WiFiMode = 0, 0, ""
		if !d.Online || d.Internal {
			continue
		}
		var nc netCounters
		var cacheSample portSample
		hardware := false
		source := "wifi"
		if st := wifiStats[d.Interface][d.MAC]; st != nil {
			d.Signal, d.LinkMbps, d.WiFiMode = st.signal, st.link, st.mode
			if !st.rxOK || !st.txOK {
				continue
			}
			nc = st.netCounters
		} else if roles.isLANPort(d.Interface) && ports[d.Interface] == 1 {
			if m.Switch != nil && (d.IsMeshNode || d.BehindMesh || d.ConnectionType == "wifi") {
				continue
			}
			source = "port"
			if p, ok := m.Switch.cached(d.Interface, now); ok {
				cacheSample, nc, hardware = p, p.sum, true
			} else if m.Switch.hasCounters() {
				nc, hardware = m.Switch.readSample(d.Interface, now, false)
			}
			if !hardware {
				// Read netdev at most once and only for ports that need it.
				if nets == nil {
					raw, _ := os.ReadFile("/proc/net/dev")
					nets = ParseNetDev(raw)
				}
				var ok bool
				if nc, ok = nets[d.Interface]; !ok {
					continue
				}
			}
		} else {
			continue
		}
		port := roles.identity(d.Interface)
		next[d.MAC] = linkReading{nc, port, now, hardware, cacheSample}
		prev := m.previous[d.MAC]
		dt := now.Sub(prev.at).Seconds()
		if prev.port != port || prev.hardware != hardware || prev.cache.epoch != cacheSample.epoch || dt < 1 || dt > 30 || nc.Tx < prev.Tx || nc.Rx < prev.Rx {
			continue
		}
		// AP TX is a client download. These counters also include local transfers.
		rxDelta := nc.Tx - prev.Tx
		txDelta := nc.Rx - prev.Rx
		rateDt := dt
		if hardware && cacheSample.epoch != 0 {
			rateDt = cacheSample.rateSeconds(prev.cache, dt)
		}
		d.RxBps = int64(float64(rxDelta) * 8 / rateDt)
		d.TxBps = int64(float64(txDelta) * 8 / rateDt)
		d.RateSource = source
		if m.OnDelta != nil {
			m.OnDelta(d.MAC, rxDelta, txDelta, source, now)
		}
	}
	m.previous = next
}

// ApplyLaninfoRates derives fallback RxBps/TxBps (with RateSource = "laninfo")
// from stock LaninfoDev cumulative byte counters for online, non-internal
// devices that did not receive a direct "wifi" or "port" rate on this tick.
// Call it immediately after Sample. It does not invoke OnDelta because callers
// record LaninfoDev totals separately via DeviceTrafficLedger.RecordCounter.
func (m *LinkMeter) ApplyLaninfoRates(devices []model.Device, links map[string]DeviceLinkMeta, now time.Time) {
	if m == nil {
		return
	}
	if len(devices) == 0 || len(links) == 0 {
		m.laninfoPrev = nil
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	next := make(map[string]laninfoReading, len(links))
	for i := range devices {
		d := &devices[i]
		if !d.Online || d.Internal || d.MAC == "" || d.RateSource != "" {
			continue
		}
		meta, ok := links[d.MAC]
		if !ok || (meta.RxBytes == 0 && meta.TxBytes == 0) {
			continue
		}
		prev, hasPrev := m.laninfoPrev[d.MAC]
		if !hasPrev || now.Before(prev.at) || now.Sub(prev.at) > laninfoMaxInterval || meta.RxBytes < prev.rx || meta.TxBytes < prev.tx {
			next[d.MAC] = laninfoReading{rx: meta.RxBytes, tx: meta.TxBytes, at: now}
			continue
		}
		rxDelta := meta.RxBytes - prev.rx
		txDelta := meta.TxBytes - prev.tx
		dt := now.Sub(prev.at)
		if rxDelta == 0 && txDelta == 0 {
			// Keep prev.at unchanged so a cached MeshObserver snapshot does not
			// collapse the next refresh interval and spike the calculated rate.
			next[d.MAC] = prev
			if prev.hasRate {
				if now.Sub(prev.rateAt) <= laninfoHoldWindow {
					d.RxBps = prev.rxBps
					d.TxBps = prev.txBps
				} else {
					d.RxBps = 0
					d.TxBps = 0
				}
				d.RateSource = "laninfo"
			}
			continue
		}
		if dt < laninfoMinInterval {
			next[d.MAC] = prev
			if prev.hasRate && now.Sub(prev.rateAt) <= laninfoHoldWindow {
				d.RxBps = prev.rxBps
				d.TxBps = prev.txBps
				d.RateSource = "laninfo"
			}
			continue
		}
		rxBps := int64(float64(rxDelta) * 8 / dt.Seconds())
		txBps := int64(float64(txDelta) * 8 / dt.Seconds())
		if rxBps < 0 {
			rxBps = 0
		}
		if txBps < 0 {
			txBps = 0
		}
		d.RxBps = rxBps
		d.TxBps = txBps
		d.RateSource = "laninfo"
		next[d.MAC] = laninfoReading{
			rx:      meta.RxBytes,
			tx:      meta.TxBytes,
			at:      now,
			rxBps:   rxBps,
			txBps:   txBps,
			rateAt:  now,
			hasRate: true,
		}
	}
	m.laninfoPrev = next
}

// ApplyLaninfoRatesSnapshot derives fallback RxBps/TxBps using MeshObserver's
// actual fetch timestamp and monotonic refresh sequence number. Identical seq
// values hold the last valid rate across the full 60s standalone cache TTL
// (up to 95s) without dropping to 0 at 35s; a new seq computes exact
// dt = fetchedAt.Sub(prev.at) and advances the baseline even when byte delta is
// 0 so idle clients accurately report 0 bps. When seq == 0 it falls back to
// ApplyLaninfoRates.
func (m *LinkMeter) ApplyLaninfoRatesSnapshot(devices []model.Device, links map[string]DeviceLinkMeta, fetchedAt time.Time, seq uint64, now time.Time) {
	if seq == 0 || fetchedAt.IsZero() {
		m.ApplyLaninfoRates(devices, links, now)
		return
	}
	if m == nil {
		return
	}
	if len(devices) == 0 || len(links) == 0 {
		m.laninfoPrev = nil
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	next := make(map[string]laninfoReading, len(links))
	for i := range devices {
		d := &devices[i]
		if !d.Online || d.Internal || d.MAC == "" || d.RateSource != "" {
			continue
		}
		meta, ok := links[d.MAC]
		if !ok || (meta.RxBytes == 0 && meta.TxBytes == 0) {
			continue
		}
		prev, hasPrev := m.laninfoPrev[d.MAC]
		if hasPrev && prev.hasSeq && prev.seq == seq {
			next[d.MAC] = prev
			if prev.hasRate {
				if !now.Before(prev.rateAt) && now.Sub(prev.rateAt) <= laninfoSeqHoldWindow {
					d.RxBps = prev.rxBps
					d.TxBps = prev.txBps
				} else {
					d.RxBps = 0
					d.TxBps = 0
				}
				d.RateSource = "laninfo"
			}
			continue
		}
		if !hasPrev || fetchedAt.Before(prev.at) || fetchedAt.Sub(prev.at) > laninfoMaxInterval || meta.RxBytes < prev.rx || meta.TxBytes < prev.tx {
			next[d.MAC] = laninfoReading{rx: meta.RxBytes, tx: meta.TxBytes, at: fetchedAt, seq: seq, hasSeq: true}
			continue
		}
		dt := fetchedAt.Sub(prev.at)
		if dt < laninfoMinInterval {
			next[d.MAC] = prev
			if prev.hasRate && !now.Before(prev.rateAt) && now.Sub(prev.rateAt) <= laninfoSeqHoldWindow {
				d.RxBps = prev.rxBps
				d.TxBps = prev.txBps
				d.RateSource = "laninfo"
			}
			continue
		}
		rxDelta := meta.RxBytes - prev.rx
		txDelta := meta.TxBytes - prev.tx
		rxBps := int64(float64(rxDelta) * 8 / dt.Seconds())
		txBps := int64(float64(txDelta) * 8 / dt.Seconds())
		if rxBps < 0 {
			rxBps = 0
		}
		if txBps < 0 {
			txBps = 0
		}
		d.RxBps = rxBps
		d.TxBps = txBps
		d.RateSource = "laninfo"
		next[d.MAC] = laninfoReading{
			rx:      meta.RxBytes,
			tx:      meta.TxBytes,
			at:      fetchedAt,
			rxBps:   rxBps,
			txBps:   txBps,
			rateAt:  fetchedAt,
			hasRate: true,
			seq:     seq,
			hasSeq:  true,
		}
	}
	m.laninfoPrev = next
}
