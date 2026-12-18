package stewards

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

type station struct {
	netCounters
	rxOK, txOK bool
	signal     int
	link       float64
}

func stations(raw []byte) map[string]*station {
	out := map[string]*station{}
	var cur *station
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if f[0] == "Station" {
			cur = nil
			if mac, err := util.NormalizeMAC(f[1]); err == nil {
				cur = &station{}
				out[mac] = cur
			}
			continue
		}
		if cur == nil {
			continue
		}
		if f[0] == "signal:" {
			cur.signal, _ = strconv.Atoi(f[1])
			continue
		}
		if len(f) < 3 {
			continue
		}
		switch f[0] + " " + f[1] {
		case "tx bitrate:":
			cur.link, _ = strconv.ParseFloat(f[2], 64)
		case "rx bytes:", "tx bytes:":
			n, err := strconv.ParseUint(f[2], 10, 64)
			if f[0] == "rx" {
				cur.Rx, cur.rxOK = n, err == nil
			} else {
				cur.Tx, cur.txOK = n, err == nil
			}
		}
	}
	return out
}

func apstatsStations(raw []byte) map[string]*station {
	out := map[string]*station{}
	var cur *station
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(trimmed, "Node Level Stats:"); ok {
			cur = nil
			f := strings.Fields(rest)
			if len(f) > 0 {
				if mac, err := util.NormalizeMAC(f[0]); err == nil {
					cur = &station{}
					out[mac] = cur
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok {
			key := strings.TrimSpace(k)
			val := strings.TrimSpace(v)
			switch key {
			case "Tx Data Bytes":
				if n, err := strconv.ParseUint(val, 10, 64); err == nil {
					cur.Tx, cur.txOK = n, true
				}
			case "Rx Data Bytes":
				if n, err := strconv.ParseUint(val, 10, 64); err == nil {
					cur.Rx, cur.rxOK = n, true
				}
			case "Last tx rate":
				if kbps, err := strconv.ParseFloat(val, 64); err == nil && kbps > 0 {
					cur.link = kbps / 1000.0
				}
			}
			continue
		}
		// Ack RSSI chain 1: RSSI -59 	 SNR 37
		if strings.HasPrefix(trimmed, "Ack RSSI chain ") {
			f := strings.Fields(trimmed)
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "RSSI" {
					if rssi, err := strconv.Atoi(f[i+1]); err == nil && rssi < 0 && rssi > -120 {
						if cur.signal == 0 || rssi > cur.signal {
							cur.signal = rssi
						}
						break
					}
				}
			}
		}
	}
	return out
}

func isWiFiIface(name string) bool {
	if !strings.HasPrefix(name, "wlan") || len(name) <= 4 {
		return false
	}
	for _, r := range name[4:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isLANPort(name string) bool {
	if !strings.HasPrefix(name, "eth") || len(name) <= 3 {
		return false
	}
	n, err := strconv.Atoi(name[3:])
	return err == nil && n >= 1 && n <= 8
}

type linkReading struct {
	netCounters
	iface string
	at    time.Time
}

// LinkMeter is owned by the monitoring goroutine. Invalidate the baseline on
// every missed reading, roaming event, counter reset or shared Ethernet port.
type LinkMeter struct{ previous map[string]linkReading }

func (m *LinkMeter) Sample(devices []model.Device, cmd CommandRunner) {
	ports := map[string]int{}
	for _, d := range devices {
		if d.Online && !d.Internal {
			ports[d.Interface]++
		}
	}
	wifi := map[string]map[string]*station{}
	apstatsUsed := map[string]bool{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for name := range ports {
		if !isWiFiIface(name) {
			continue
		}
		if raw, _, err := cmd.Run(ctx, "/sbin/iw", "dev", name, "station", "dump"); err == nil {
			parsed := stations(raw)
			if len(parsed) > 0 {
				wifi[name] = parsed
				continue
			}
		}
		// Qualcomm Wi-Fi 7 (QCN6224 on SR7410) exposes per-station counters via apstats.
		if raw, _, err := cmd.Run(ctx, "/sbin/apstats", "-v", "-i", name, "-R"); err == nil {
			parsed := apstatsStations(raw)
			if len(parsed) > 0 {
				wifi[name] = parsed
				apstatsUsed[name] = true
				continue
			}
		}
		wifi[name] = map[string]*station{}
	}
	// SR7100 4B8 can return only the first station in an iw dump. Bound the
	// additional calls across radios within the same one-second deadline.
	remaining := 8
	for _, d := range devices {
		if remaining == 0 || ctx.Err() != nil {
			break
		}
		list := wifi[d.Interface]
		if !d.Online || d.Internal || list == nil || apstatsUsed[d.Interface] {
			continue
		}
		if st := list[d.MAC]; st != nil && st.rxOK && st.txOK {
			continue
		}
		remaining--
		raw, _, err := cmd.Run(ctx, "/sbin/iw", "dev", d.Interface, "station", "get", d.MAC)
		if err == nil {
			if st := stations(raw)[d.MAC]; st != nil {
				list[d.MAC] = st
			}
		}
	}
	raw, _ := os.ReadFile("/proc/net/dev")
	m.update(devices, ports, wifi, ParseNetDev(raw), time.Now())
}

func (m *LinkMeter) update(devices []model.Device, ports map[string]int, wifi map[string]map[string]*station, nets map[string]netCounters, now time.Time) {
	next := map[string]linkReading{}
	for i := range devices {
		d := &devices[i]
		d.RateSource, d.RxBps, d.TxBps = "", 0, 0
		d.Signal, d.LinkMbps = 0, 0
		if !d.Online || d.Internal {
			continue
		}
		var nc netCounters
		source := "wifi"
		if st := wifi[d.Interface][d.MAC]; st != nil {
			d.Signal, d.LinkMbps = st.signal, st.link
			if !st.rxOK || !st.txOK {
				continue
			}
			nc = st.netCounters
		} else if isLANPort(d.Interface) && ports[d.Interface] == 1 {
			n, ok := nets[d.Interface]
			if !ok {
				continue
			}
			nc, source = n, "port"
		} else {
			continue
		}
		next[d.MAC] = linkReading{nc, d.Interface, now}
		prev := m.previous[d.MAC]
		dt := now.Sub(prev.at).Seconds()
		if prev.iface != d.Interface || dt < 1 || dt > 30 || nc.Tx < prev.Tx || nc.Rx < prev.Rx {
			continue
		}
		// AP TX is a client download. These counters also include local transfers.
		d.RxBps = int64(float64(nc.Tx-prev.Tx) * 8 / dt)
		d.TxBps = int64(float64(nc.Rx-prev.Rx) * 8 / dt)
		d.RateSource = source
	}
	m.previous = next
}
