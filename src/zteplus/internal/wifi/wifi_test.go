package wifi

import (
	"context"
	"testing"
)

type fakeCmd struct {
	out map[string]string
}

func (f fakeCmd) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	return []byte(f.out[key]), nil, nil
}

func TestQualcommDriverMergesApstatsAndWlanconfig(t *testing.T) {
	const mac = "02:00:00:00:00:42"
	cmd := fakeCmd{out: map[string]string{
		"/sbin/apstats -v -i wlan4 -R": "Tx Data Bytes = 999999\n" +
			"Node Level Stats: " + mac + " (under VAP wlan4)\n" +
			"Tx Data Bytes                   = 100000\n" +
			"Rx Data Bytes                   = 200000\n" +
			"Last tx rate                    = 2161800\n" +
			"Ack RSSI chain 1: RSSI -59 \t SNR 37\n" +
			"Ack RSSI chain 2: RSSI -65 \t SNR 31\n",
		"/sbin/wlanconfig wlan4 list sta": "ADDR AID CHAN TXRATE RXRATE RSSI MINRSSI MAXRSSI IDLE TXSEQ RXSEQ CAPS XCAPS ACAPS ERP STATE MAXRATE HTCAPS VHTCAPS ASSOCTIME IEs MODE RXNSS TXNSS PSMODE\n" +
			mac + " 1 44 2161M 1441M -49 -54 -37 0 0 65535 EPsR EBOI NULL 0 b 2882400 AWPSM gGs 00:00:00 RSN WME IEEE80211_MODE_11BEA_EHT160 2 2 0\n",
	}}

	drv := NewDriver("qualcomm", cmd)
	if drv.Vendor() != "qualcomm" {
		t.Fatalf("vendor = %q", drv.Vendor())
	}
	got := drv.Stations(context.Background(), []string{"wlan4"}, nil)
	st := got["wlan4"][mac]
	if st == nil {
		t.Fatalf("missing station for %s", mac)
	}
	if !st.RxOK || !st.TxOK || st.TxBytes != 100000 || st.RxBytes != 200000 {
		t.Fatalf("byte counters mismatch: %+v", st)
	}
	// Combined RSSI (-49 from wlanconfig) beats single-chain Ack RSSI (-59).
	if st.SignalDBm != -49 {
		t.Fatalf("SignalDBm = %d, want -49", st.SignalDBm)
	}
	if st.LinkMbps != 2161.8 {
		t.Fatalf("LinkMbps = %v, want 2161.8", st.LinkMbps)
	}
	if st.Mode != "Wi-Fi 7 · 160MHz" {
		t.Fatalf("Mode = %q, want Wi-Fi 7 · 160MHz", st.Mode)
	}
}

func TestMediaTekDriverDumpAndFallbackGet(t *testing.T) {
	const mac1 = "02:00:00:00:00:01"
	const mac2 = "02:00:00:00:00:02"
	cmd := fakeCmd{out: map[string]string{
		"/usr/sbin/iw dev wlan0 station dump":        "Station " + mac1 + " (on wlan0)\n rx bytes: 400\n tx bytes: 600\n signal: -55 dBm\n tx bitrate: 1200.9 MBit/s\n",
		"/usr/sbin/iw dev wlan0 station get " + mac2: "Station " + mac2 + " (on wlan0)\n rx bytes: 100\n tx bytes: 200\n signal: -61 dBm\n tx bitrate: 866.7 MBit/s\n",
	}}
	drv := NewDriverWithIW("mediatek", cmd, "/usr/sbin/iw")
	got := drv.Stations(context.Background(), []string{"wlan0"}, map[string][]string{"wlan0": {mac1, mac2}})
	if got["wlan0"][mac1] == nil || got["wlan0"][mac1].SignalDBm != -55 {
		t.Fatalf("mac1 mismatch: %+v", got["wlan0"][mac1])
	}
	if got["wlan0"][mac2] == nil || got["wlan0"][mac2].SignalDBm != -61 || got["wlan0"][mac2].LinkMbps != 866.7 {
		t.Fatalf("mac2 fallback get mismatch: %+v", got["wlan0"][mac2])
	}
}

func TestParseIwDevRadiosCollapsesVAPsAndDetectsMLO(t *testing.T) {
	raw := `phy#2
	Interface wlan7
		ssid MESH-TEST
		channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
		txpower 29.00 dBm
	Interface wlan4
		ssid HOME-5G
		channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
		txpower 29.00 dBm
	Interface wifi1
		channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
phy#1
	Interface wlan3
		ssid MESH-TEST
		channel 7 (2442 MHz), width: 20 MHz, center1: 2442 MHz
		txpower 30.00 dBm
	Interface wlan0
		ssid HOME-2G
		channel 7 (2442 MHz), width: 20 MHz, center1: 2442 MHz
		txpower 30.00 dBm
phy#0
	Interface mld0
		type AP
`
	radios := ParseIwDevRadios([]byte(raw))
	if len(radios) != 3 {
		t.Fatalf("got %d radios (%+v), want 3 (2.4G, 5G, MLO)", len(radios), radios)
	}
	if radios[0].Band != "2.4G" || radios[0].Iface != "wlan0" || radios[0].Channel != 7 || radios[0].WidthMHz != 20 || radios[0].TxPowerDBm != 30 {
		t.Fatalf("2.4G radio mismatch: %+v", radios[0])
	}
	if radios[1].Band != "5G" || radios[1].Iface != "wlan4" || radios[1].Channel != 44 || radios[1].WidthMHz != 160 || radios[1].TxPowerDBm != 29 {
		t.Fatalf("5G radio mismatch: %+v", radios[1])
	}
	if radios[2].Band != "MLO" || !radios[2].MLO {
		t.Fatalf("MLO radio mismatch: %+v", radios[2])
	}

	// Verify numeric VAP ordering (wlan4 beats wlan10) and 40PLUS/80_80 mode labels.
	rawNumeric := `phy#2
	Interface wlan10
		ssid GUEST-5G
		channel 44 (5220 MHz), width: 160 MHz
	Interface wlan4
		ssid HOME-5G
		channel 44 (5220 MHz), width: 160 MHz
`
	rNum := ParseIwDevRadios([]byte(rawNumeric))
	if len(rNum) != 1 || rNum[0].Iface != "wlan4" {
		t.Fatalf("numeric VAP preference failed: %+v", rNum)
	}
	for tok, want := range map[string]string{
		"IEEE80211_MODE_11AXG_HE40PLUS": "Wi-Fi 6 · 40MHz",
		"IEEE80211_MODE_11NG_HT40MINUS": "Wi-Fi 4 · 40MHz",
		"IEEE80211_MODE_11AC_VHT80_80":  "Wi-Fi 5 · 80+80MHz",
		"IEEE80211_MODE_11BEA_EHT320":   "Wi-Fi 7 · 320MHz",
	} {
		if got := FormatQualcommMode(tok); got != want {
			t.Fatalf("FormatQualcommMode(%q) = %q, want %q", tok, got, want)
		}
	}
}

func TestParseIwStationsExtractsWiFiMode(t *testing.T) {
	raw := `Station aa:bb:cc:dd:ee:01 (on wlan4)
	signal:  	-51 dBm
	tx bitrate:	2402.0 MBit/s 160MHz EHT-MCS 11 EHT-NSS 2
	rx bytes:	123456
	tx bytes:	654321
Station aa:bb:cc:dd:ee:02 (on wlan4)
	signal:  	-60 dBm
	tx bitrate:	1201.0 MBit/s 80MHz HE-MCS 11 HE-NSS 2
Station aa:bb:cc:dd:ee:03 (on wlan0)
	signal:  	-55 dBm
	tx bitrate:	866.7 MBit/s 80MHz VHT-MCS 9 VHT-NSS 2
Station aa:bb:cc:dd:ee:04 (on wlan0)
	signal:  	-65 dBm
	tx bitrate:	144.4 MBit/s 40MHz MCS 15
`
	got := ParseIwStations([]byte(raw), "wlan4")
	wantModes := map[string]string{
		"aa:bb:cc:dd:ee:01": "Wi-Fi 7 · 160MHz",
		"aa:bb:cc:dd:ee:02": "Wi-Fi 6 · 80MHz",
		"aa:bb:cc:dd:ee:03": "Wi-Fi 5 · 80MHz",
		"aa:bb:cc:dd:ee:04": "Wi-Fi 4 · 40MHz",
	}
	for mac, want := range wantModes {
		st := got[mac]
		if st == nil || st.Mode != want {
			t.Fatalf("station %s Mode = %+v, want %q", mac, st, want)
		}
	}
}
