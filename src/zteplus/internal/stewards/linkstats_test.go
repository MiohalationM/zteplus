package stewards

import (
	"testing"
	"time"
	"zteplus/internal/model"
)

func TestFieldLinkMeter(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	wifi := map[string]map[string]*station{"wlan0": stations([]byte("Station " + mac + " (on wlan0)\n rx bytes: 400\n tx bytes: 600\n signal: -55 dBm\n tx bitrate: 1200.9 MBit/s\n"))}
	devs := []model.Device{{MAC: mac, Online: true, Interface: "wlan0"}, {MAC: "02:00:00:00:00:02", Online: true, Interface: "eth1"}}
	var m LinkMeter
	at := time.Now()
	sample := func(n int) {
		m.update(devs, map[string]int{"eth1": n}, wifi, map[string]netCounters{"eth1": wifi["wlan0"][mac].netCounters}, at)
		at = at.Add(2 * time.Second)
	}
	sample(1)
	wifi["wlan0"][mac].Rx += 200
	wifi["wlan0"][mac].Tx += 100
	sample(1)
	for _, d := range devs {
		if d.RxBps != 400 || d.TxBps != 800 || d.RateSource == "" {
			t.Fatal(d)
		}
	}
	if devs[0].Signal != -55 || devs[0].LinkMbps != 1200.9 {
		t.Fatal(devs[0])
	}
	sample(2)
	if devs[1].RateSource != "" {
		t.Fatal("shared port attributed to device")
	}
	wifi["wlan0"][mac].Rx = 1
	sample(1)
	for _, d := range devs {
		if d.RateSource != "" {
			t.Fatal("stale counter")
		}
	}
}
