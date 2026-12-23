package stocktune

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIPv6LocalEvidence(t *testing.T) {
	const global = "20010db8000000000000000000000001 03 40 00 80 br0\n"
	const other = "fd000000000000000000000000000001 04 40 00 80 private\nfe800000000000000000000000000001 04 40 20 80 private\n"
	if v := ipv6Addresses([]byte(global + other)); v == nil || !v.Global || !v.BridgeGlobal || !v.ULA || !v.LinkLocal {
		t.Fatal("missing address classes")
	}
	for _, bad := range []string{"08", "20", "40", "48"} {
		if v := ipv6Addresses([]byte(strings.Replace(global, "80 br0", bad+" br0", 1))); v == nil || v.Global {
			t.Fatal("unusable address accepted")
		}
	}
	if ipv6Addresses([]byte(global+"malformed")) != nil {
		t.Fatal("partial data accepted")
	}
	const zero = "00000000000000000000000000000000"
	route := func(src, flags, iface string) string {
		return zero + " 00 " + src + " " + zero + " 00000400 00000000 00000000 " + flags + " " + iface + "\n"
	}
	good := route(zero+" 00", "00000003", "private")
	reject := route(zero+" 00", "00200200", "lo")
	for _, line := range []string{reject, route(zero+" 00", "00000201", "private"), route(zero+" 00", "00000001", "lo"), route(zero+" 00", "00000002", "private"), route(zero+" 40", "00000001", "private")} {
		if x := ipv6Default([]byte(line)); x == nil || *x {
			t.Fatal("false default")
		}
	}
	if x := ipv6Default([]byte(reject + good)); x == nil || !*x {
		t.Fatal("missing default")
	}
	if ipv6Default([]byte(good+"corrupt")) != nil {
		t.Fatal("invalid route reported")
	}
	fs := &telemetryFS{data: map[string]string{"/proc/net/if_inet6": global + other, "/proc/net/ipv6_route": good, "/sys/class/net/apcli0/carrier": "1", "/sys/class/net/apcli1/carrier": "0"}}
	e := &Engine{fs: fs, now: time.Now}
	n := e.InspectNetwork(context.Background())
	if n.StationLinks == nil || *n.StationLinks != (StationLinks{Sampled: 2, Carrier: 1}) || n.IPv4Default != nil || n.DHCP != nil {
		t.Fatal("link evidence")
	}
	data, _ := json.Marshal(n)
	for _, s := range []string{"private", "20010db8", "apcli", "mesh", "backhaul"} {
		if strings.Contains(string(data), s) {
			t.Fatal("raw data or inferred mesh state")
		}
	}
	fs.data = nil
	n = e.InspectNetwork(context.Background())
	if n.StationLinks != nil || n.IPv6 != nil || n.IPv6Default != nil {
		t.Fatal("missing source reported")
	}
}

type networkReader struct {
	t      *testing.T
	tables map[string]string
	calls  int
}

func (r *networkReader) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name != "sendcmd" || len(args) != 4 || strings.Join(args[:3], " ") != "1 DB p" {
		r.t.Fatal("unexpected command")
	}
	raw, ok := r.tables[args[3]]
	if !ok {
		r.t.Fatal("unexpected table")
	}
	r.calls++
	if raw == "error" {
		return nil, []byte("private"), fmt.Errorf("private")
	}
	return []byte(raw), nil, nil
}

func TestDHCPAggregateOnly(t *testing.T) {
	const pool = `<Row><DM name="MinAddress" val="192.0.2.2"/><DM name="MaxAddress" val="192.0.2.9"/><DM name="FutureSecretKey" val="private"/></Row>`
	const first = `<Tbl name="DHCP4sPool">` + pool + `</Tbl>`
	const row = `<Row><DM name="IpAddr" val="192.0.2.3"/><DM name="HostName" val="private"/></Row>`
	const hosts = `<Tbl name="DHCPSHostInfo" RowCount="3">` + row + row + `<Row><DM name="IpAddr" val="192.0.2.10"/></Row></Tbl>`
	cmd := &networkReader{t: t, tables: map[string]string{"DHCP4sPool": first, "DHCPSHostInfo": hosts}}
	e := &Engine{cmd: cmd, caps: Capabilities{HasSendcmd: true}}
	ctx := context.Background()
	d := e.dhcpSummary(ctx)
	if d == nil || d.Pools != 1 || d.Addresses != 8 || d.Observed == nil || *d.Observed != 1 {
		t.Fatal("bad deduplication or range")
	}
	data, _ := json.Marshal(d)
	for _, s := range []string{"private", "HostName", "FutureSecretKey", "192.0.2", "IpAddr", "free", "lease"} {
		if strings.Contains(string(data), s) {
			t.Fatal("unexpected field")
		}
	}
	cmd.tables["DHCP4sPool"] = strings.Replace(first, pool, pool+strings.ReplaceAll(pool, "192.0.2.", "198.51.100."), 1)
	if d = e.dhcpSummary(ctx); d == nil || d.Pools != 2 || d.Addresses != 16 {
		t.Fatal("disjoint pools")
	}
	for _, bad := range []string{strings.Replace(first, pool, pool+pool, 1), strings.Replace(first, ".2.9", ".2.1", 1), strings.Replace(first, "MinAddress", "Unknown", 1), first + first, first[:len(first)-1], hosts, "error", ""} {
		cmd.tables["DHCP4sPool"] = bad
		if e.dhcpSummary(ctx) != nil {
			t.Fatal("bad pool accepted")
		}
	}
	cmd.tables["DHCP4sPool"] = first
	for _, bad := range []string{"error", strings.Replace(hosts, "3\"", "4\"", 1), strings.Replace(hosts, "IpAddr", "unknown", 1), strings.Replace(hosts, "IpAddr", "IpAddr\" name=\"IpAddr", 1), first, ""} {
		cmd.tables["DHCPSHostInfo"] = bad
		if d = e.dhcpSummary(ctx); d == nil || d.Observed != nil {
			t.Fatal("missing source converted to count")
		}
	}
	cmd.tables["DHCPSHostInfo"] = `<Tbl name="DHCPSHostInfo" RowCount="0"/>`
	if d = e.dhcpSummary(ctx); d == nil || d.Observed == nil || *d.Observed != 0 {
		t.Fatal("valid zero omitted")
	}
	before := cmd.calls
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if e.dhcpSummary(cancelCtx) != nil || cmd.calls != before {
		t.Fatal("ran after cancellation")
	}
	e.caps.CSPTables = map[string]bool{"DHCP4sPool": false}
	if e.dhcpSummary(ctx) != nil || cmd.calls != before {
		t.Fatal("ignored device capabilities")
	}
}

func TestQualitySamples(t *testing.T) {
	r := WiFiStatusReport{Stations: []WiFiStationDetail{
		{MAC: "a", DeviceName: "private", Band: "5G", RSSIDBm: -75, SNR: 19, LinkMbps: 100, RxMbps: 32},
		{MAC: "A", Band: "5G", RSSIDBm: -80, SNR: 1, LinkMbps: 1},
		{MAC: "b", Band: "5G", RSSIDBm: -65, SNR: 20, LinkMbps: 10},
		{MAC: "c", Band: "5G", RSSIDBm: -127, SNR: 0},
		{MAC: "d", Band: "private", RSSIDBm: -10},
		{Band: "5G", RSSIDBm: -99},
	}}
	q := r.Quality()
	if len(q) != 2 || q[0] != (BandQuality{Band: "5G", Stations: 3, RSSISamples: 2, Weak: 1, SNRSamples: 2, LowSNR: 1, MinTX: 10, MinRX: 32}) || q[1].Band != "unknown" {
		t.Fatal("incorrect quality denominator")
	}
	b, _ := json.Marshal(q)
	if strings.Contains(string(b), "private") {
		t.Fatal("leaked untrusted metadata")
	}
}
