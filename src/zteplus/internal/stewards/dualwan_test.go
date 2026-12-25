package stewards

import (
	"context"
	"fmt"
	"testing"
	"time"
)

type fakeDualProc struct {
	files map[string]string
}

func (f *fakeDualProc) ReadFile(path string) ([]byte, error) {
	v, ok := f.files[path]
	if !ok {
		return nil, fmt.Errorf("missing %s", path)
	}
	return []byte(v), nil
}

func TestParseDualWANMetaModes(t *testing.T) {
	t.Run("policy_bind", func(t *testing.T) {
		dualXML := `<Tbl name="dualWan" RowCount="1"><Row No="0"><DM name="Enable" val="1"/><DM name="BindEnable" val="1"/><DM name="BindIpAddress" val="192.168.5.249,192.168.5.247"/></Row></Tbl>`
		lbXML := `<Tbl name="loadbalance" RowCount="1"><Row No="0"><DM name="Enable" val="0"/><DM name="FirWanLoadRatio" val="1"/><DM name="SecWanLoadRatio" val="1"/></Row></Tbl>`
		pppXML := `<Tbl name="WANCPPP" RowCount="1"><Row No="0"><DM name="ViewName" val="IGD.WD1.WCD1.WCPPP1"/><DM name="WANCName" val="PPPoE"/></Row></Tbl>`
		ipXML := `<Tbl name="WANCIP" RowCount="1"><Row No="0"><DM name="ViewName" val="IGD.WD2.WCD1.WCIP1"/><DM name="WANCName" val="DHCP_2"/></Row></Tbl>`
		meta := ParseDualWANMeta(dualXML, lbXML, "", pppXML, ipXML)
		if !meta.Enabled || meta.Mode != "policy_bind" || meta.Ratio != "1:1" {
			t.Fatalf("unexpected meta: %+v", meta)
		}
		if len(meta.BoundIPs) != 2 || meta.BoundIPs[0] != "192.168.5.249" || meta.BoundIPs[1] != "192.168.5.247" {
			t.Fatalf("bound ips = %v", meta.BoundIPs)
		}
		if meta.WAN1Proto != "PPPoE" || meta.WAN2Proto != "DHCP" {
			t.Fatalf("protos = %q / %q", meta.WAN1Proto, meta.WAN2Proto)
		}
	})

	t.Run("load_balance", func(t *testing.T) {
		dualXML := `<Tbl name="dualWan" RowCount="1"><Row No="0"><DM name="Enable" val="1"/><DM name="BindEnable" val="1"/><DM name="BindIpAddress" val="192.168.5.249"/></Row></Tbl>`
		lbXML := `<Tbl name="loadbalance" RowCount="1"><Row No="0"><DM name="Enable" val="1"/><DM name="FirWanLoadRatio" val="2"/><DM name="SecWanLoadRatio" val="1"/></Row></Tbl>`
		meta := ParseDualWANMeta(dualXML, lbXML, "", "", "")
		if !meta.Enabled || meta.Mode != "load_balance" || meta.Ratio != "2:1" {
			t.Fatalf("unexpected lb meta: %+v", meta)
		}
		if len(meta.BoundIPs) != 0 {
			t.Fatalf("stale BoundIPs leaked in load_balance mode: %v", meta.BoundIPs)
		}
	})

	t.Run("failover_ignores_stale_bind_ips", func(t *testing.T) {
		dualXML := `<Tbl name="dualWan" RowCount="1"><Row No="0"><DM name="Enable" val="1"/><DM name="BindEnable" val="0"/><DM name="BindIpAddress" val="192.168.5.249,192.168.5.247"/></Row></Tbl>`
		lbXML := `<Tbl name="loadbalance" RowCount="1"><Row No="0"><DM name="Enable" val="0"/></Row></Tbl>`
		meta := ParseDualWANMeta(dualXML, lbXML, "", "", "")
		if !meta.Enabled || meta.Mode != "failover" || len(meta.BoundIPs) != 0 {
			t.Fatalf("unexpected failover meta: %+v", meta)
		}
	})
}

func TestDualWANProviderDisabledBackoffTTL(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	proc := &fakeDualProc{
		files: map[string]string{
			"/proc/net/route": "Iface\tDestination\tGateway\nppp0\t00000000\t01010101\n",
			"/proc/net/dev":   "Inter-| Receive | Transmit\n  ppp0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n",
		},
	}
	calls := 0
	mon := NewMonitor(proc, "", func() time.Time { return now }, nil)
	mon.SetDualWANProvider(func(context.Context) DualWANMeta {
		calls++
		return DualWANMeta{Enabled: false}
	})
	mon.Tick()
	if calls != 1 {
		t.Fatalf("initial calls = %d, want 1", calls)
	}
	now = now.Add(30 * time.Second)
	mon.Tick()
	if calls != 1 {
		t.Fatalf("calls after 30s while disabled = %d, want 1 (60s backoff)", calls)
	}
	now = now.Add(35 * time.Second)
	mon.Tick()
	if calls != 2 {
		t.Fatalf("calls after 65s while disabled = %d, want 2", calls)
	}
}

func TestMonitorDualWANNoDoubleCountingAndPerWANRates(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	proc := &fakeDualProc{
		files: map[string]string{
			"/proc/net/route": "Iface\tDestination\tGateway\nppp0\t00000000\t01010101\n",
			"/proc/net/dev": "Inter-| Receive | Transmit\n" +
				"  ppp0: 1000000 0 0 0 0 0 0 0 200000 0 0 0 0 0 0 0\n" +
				" nbif0: 1005000 0 0 0 0 0 0 0 205000 0 0 0 0 0 0 0\n" +
				" nbif1: 500000 0 0 0 0 0 0 0 100000 0 0 0 0 0 0 0\n" +
				"  eth0: 1005000 0 0 0 0 0 0 0 205000 0 0 0 0 0 0 0\n" +
				"  eth1: 500000 0 0 0 0 0 0 0 100000 0 0 0 0 0 0 0\n",
			"/proc/meminfo": "MemTotal: 456972 kB\nMemAvailable: 298812 kB\n",
		},
	}
	mon := NewMonitor(proc, "", func() time.Time { return now }, nil)
	mon.SetIfaceIPChecker(func(iface string) bool { return iface == "ppp0" || iface == "nbif1" })
	mon.SetDualWANProvider(func(context.Context) DualWANMeta {
		return DualWANMeta{
			Enabled:   true,
			Mode:      "policy_bind",
			Ratio:     "1:1",
			BoundIPs:  []string{"192.168.5.249"},
			WAN1Proto: "PPPoE",
			WAN2Proto: "DHCP",
		}
	})

	// Tick 1 seeds baselines.
	mon.Tick()

	// Advance 2 seconds: ppp0 (+200 KB rx, +50 KB tx), nbif0 mirrors ppp0 (MUST NOT double-count!),
	// nbif1 (+100 KB rx, +25 KB tx).
	now = now.Add(2 * time.Second)
	proc.files["/proc/net/dev"] = "Inter-| Receive | Transmit\n" +
		"  ppp0: 1200000 0 0 0 0 0 0 0 250000 0 0 0 0 0 0 0\n" +
		" nbif0: 1205000 0 0 0 0 0 0 0 255000 0 0 0 0 0 0 0\n" +
		" nbif1: 600000 0 0 0 0 0 0 0 125000 0 0 0 0 0 0 0\n" +
		"  eth0: 1205000 0 0 0 0 0 0 0 255000 0 0 0 0 0 0 0\n" +
		"  eth1: 600000 0 0 0 0 0 0 0 125000 0 0 0 0 0 0 0\n"

	sample := mon.Tick()
	// Expected aggregate: (200000 + 100000) * 8 / 2 = 1,200,000 bps RX; (50000 + 25000) * 8 / 2 = 300,000 bps TX.
	if sample.RxBps != 1_200_000 || sample.TxBps != 300_000 {
		t.Fatalf("aggregate bps = (%d, %d), want (1200000, 300000)", sample.RxBps, sample.TxBps)
	}
	if len(sample.WANs) != 2 {
		t.Fatalf("len(sample.WANs) = %d, want 2: %+v", len(sample.WANs), sample.WANs)
	}
	if sample.WANs[0].Iface != "ppp0" || sample.WANs[0].RxBps != 800_000 || sample.WANs[0].TxBps != 200_000 || !sample.WANs[0].Up {
		t.Fatalf("wan1 sample = %+v", sample.WANs[0])
	}
	if sample.WANs[1].Iface != "nbif1" || sample.WANs[1].RxBps != 400_000 || sample.WANs[1].TxBps != 100_000 || !sample.WANs[1].Up {
		t.Fatalf("wan2 sample = %+v", sample.WANs[1])
	}

	wan := mon.WAN()
	if wan.Iface != "ppp0" {
		t.Fatalf("primary wan.Iface = %q, want ppp0", wan.Iface)
	}
	if wan.DualWAN == nil || !wan.DualWAN.Enabled || wan.DualWAN.Mode != "policy_bind" {
		t.Fatalf("wan.DualWAN = %+v", wan.DualWAN)
	}
	if len(wan.Interfaces) != 2 || wan.Interfaces[0].DailyRxBytes != 200_000 || wan.Interfaces[1].DailyRxBytes != 100_000 {
		t.Fatalf("wan.Interfaces = %+v", wan.Interfaces)
	}

	hist := mon.History()
	if len(hist) != 1 || hist[0].RxBytes != 300_000 || hist[0].WANs["wan1"].RxBytes != 200_000 || hist[0].WANs["wan2"].RxBytes != 100_000 {
		t.Fatalf("history = %+v", hist)
	}
}

func TestMonitorSingleWANStaysLegacyShape(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	proc := &fakeDualProc{
		files: map[string]string{
			"/proc/net/route": "Iface\tDestination\tGateway\nppp0\t00000000\t01010101\n",
			"/proc/net/dev":   "Inter-| Receive | Transmit\n  ppp0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n nbif0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n",
		},
	}
	mon := NewMonitor(proc, "", func() time.Time { return now }, nil)
	mon.Tick()
	now = now.Add(2 * time.Second)
	proc.files["/proc/net/dev"] = "Inter-| Receive | Transmit\n  ppp0: 3000 0 0 0 0 0 0 0 1500 0 0 0 0 0 0 0\n nbif0: 3000 0 0 0 0 0 0 0 1500 0 0 0 0 0 0 0\n"
	s := mon.Tick()
	wan := mon.WAN()
	if len(s.WANs) != 0 || len(wan.Interfaces) != 0 || wan.DualWAN != nil {
		t.Fatalf("single-WAN unexpectedly emitted multi-WAN fields: sample=%+v wan=%+v", s, wan)
	}
}

func TestDualWANInterfaceSwitchResetsBaseline(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	proc := &fakeDualProc{files: map[string]string{}}
	mon := NewMonitor(proc, "", func() time.Time { return now }, nil)
	mon.SetIfaceIPChecker(func(string) bool { return true })
	line := func(name string, n int) string {
		return fmt.Sprintf("%s: %d 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0\n", name, n, n)
	}
	for i, n := range []int{100, 200, 10000, 10005} {
		now = now.Add(time.Second)
		proc.files["/proc/net/dev"] = line("nbif0", n) + line("nbif1", 100+i)
		if i == 1 {
			proc.files["/proc/net/dev"] += line("ppp0", 10)
		}
		s := mon.Tick()
		if len(s.WANs) != 2 {
			t.Fatalf("missing WANs: %+v", s)
		}
		if i == 2 && (s.RxBps != 8 || s.TxBps != 8 || s.WANs[0].RxBps != 0) {
			t.Fatalf("stale delta on return: %+v", s)
		}
	}
	if d := mon.dailyWANBytes["wan1"]; d.RxBytes != 5 || d.TxBytes != 5 {
		t.Fatalf("incorrect daily totals: %+v", d)
	}
}
