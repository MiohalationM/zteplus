package stocktune

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
)

type telemetryFS struct {
	FS
	data  map[string]string
	flips bool
}

func (s *telemetryFS) ReadFile(p string) ([]byte, error) {
	v, ok := s.data[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if s.flips && strings.HasSuffix(p, "/carrier") {
		s.data[p] = "0"
	}
	return []byte(v), nil
}
func TestEthernetProjection(t *testing.T) {
	const dir = "/sys/class/net/"
	f := &telemetryFS{data: map[string]string{
		dir + "eth0/carrier": "1\n", dir + "eth0/duplex": "full", dir + "eth0/speed": "100",
		dir + "eth0/statistics/rx_errors": "0", dir + "eth0/statistics/tx_dropped": "123",
		dir + "eth0/statistics/tx_errors": "private", dir + "eth0/address": "private",
		dir + "eth1/carrier": "0", dir + "eth1/speed": "1000", dir + "eth1/duplex": "half",
		dir + "eth2/carrier": "1", dir + "eth2/duplex": "private", dir + "eth2/speed": "4294967295",
		dir + "eth3/carrier": "private", dir + "eth4/carrier": "1", dir + "eth4/speed": "-1",
	}}
	got := ethernetLinks(f)
	if len(got) != 4 || got[0].SpeedMbps != 100 || got[0].Duplex != "full" || got[0].RXErrors == nil || *got[0].RXErrors != 0 || got[0].TXDropped == nil || *got[0].TXDropped != 123 || got[0].TXErrors != nil {
		t.Fatal("missing or invented counters")
	}
	if got[1].Carrier || got[1].SpeedMbps != 0 || got[1].Duplex != "" || got[2].SpeedMbps != 0 || got[3].SpeedMbps != 0 {
		t.Fatal("stale or invalid speed")
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "private") {
		t.Fatal("unexpected raw value")
	}
	f.flips = true
	if stable := ethernetLinks(f); len(stable) != 1 || stable[0].Interface != "eth1" {
		t.Fatal("unstable carrier reported")
	}
}
func TestDefaultRouteV4(t *testing.T) {
	const header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"", false}, {"test0 00000000 010200C0 0003 0 0 0 00000000 0 0 0", true},
		{"test0 00000000 00000000 0201 0 0 0 00000000 0 0 0", false},
		{"test0 00000000 00000000 0000 0 0 0 00000000 0 0 0", false},
		{"test0 00000000 00000000 0001 0 0 0 00000080 0 0 0", false},
	} {
		got := defaultRouteV4(&telemetryFS{data: map[string]string{"/proc/net/route": header + tc.line}})
		if got == nil || *got != tc.want {
			t.Fatal("incorrect route presence")
		}
	}
	for _, raw := range []string{"", header + "truncated", header + "test0 00000000 00000000 zz 0 0 0 00000000"} {
		if defaultRouteV4(&telemetryFS{data: map[string]string{"/proc/net/route": raw}}) != nil {
			t.Fatal("unreadable route data must be unknown")
		}
	}
}
