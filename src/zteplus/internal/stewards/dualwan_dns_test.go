package stewards

import (
	"context"
	"testing"
	"time"
)

func TestParseDualWANDNSRouteSR1010(t *testing.T) {
	ipRule := `0:	from all lookup local
1:	from all lookup table.csplan
2:	from all fwmark 0xfe/0xff prohibit
10010:	from all oif br0 lookup table.DEV.IP.IF1
10012:	from all fwmark 0x1/0xff lookup table.DEV.IP.IF1
10020:	from all oif ppp0 lookup table.DEV.IP.IF2
10022:	from all fwmark 0x2/0xff lookup table.DEV.IP.IF2
10023:	from all fwmark 0x2/0xff lookup table.DEV.IP.IF2 unreachable
10030:	from all oif nbif1 lookup table.DEV.IP.IF3
10032:	from all fwmark 0x3/0xff lookup table.DEV.IP.IF3
10033:	from all fwmark 0x3/0xff lookup table.DEV.IP.IF3 unreachable
32766:	from all lookup table.main`

	specialResolv := `lancip4	192.0.2.20
wancid	DEV.IP.IF3
ifname	nbif1
nameserver	198.51.100.1
nameserver	198.51.100.2
lancip4	192.0.2.21
wancid	DEV.IP.IF3
ifname	nbif1
nameserver	198.51.100.1`

	resolv := `wancid	DEV.IP.IF2
ifname	ppp0
nameserver	203.0.113.1
wancid	DEV.IP.IF3
ifname	nbif1
nameserver	198.51.100.2
nameserver	198.51.100.3`

	got := ParseDualWANDNSRoute(ipRule, specialResolv, resolv, []string{"192.0.2.22"})
	if !got.Active {
		t.Fatalf("expected Active dual-WAN route, got %+v", got)
	}
	if got.WAN1Iface != "ppp0" || got.WAN1Mark != 2 {
		t.Fatalf("WAN1 = %s/0x%x, want ppp0/0x2", got.WAN1Iface, got.WAN1Mark)
	}
	if got.WAN2Iface != "nbif1" || got.WAN2Mark != 3 {
		t.Fatalf("WAN2 = %s/0x%x, want nbif1/0x3", got.WAN2Iface, got.WAN2Mark)
	}
	if len(got.PolicyMarks) != 2 || got.PolicyMarks[0] != 2 || got.PolicyMarks[1] != 3 {
		t.Fatalf("PolicyMarks = %v, want [2 3]", got.PolicyMarks)
	}
	if len(got.WAN2Clients) != 3 || got.WAN2Clients[0] != "192.0.2.20" || got.WAN2Clients[2] != "192.0.2.22" {
		t.Fatalf("WAN2Clients = %v", got.WAN2Clients)
	}
	if len(got.WAN2StockDNS) != 3 || got.WAN2StockDNS[0] != "198.51.100.1:53" || got.WAN2StockDNS[2] != "198.51.100.3:53" {
		t.Fatalf("WAN2StockDNS = %v", got.WAN2StockDNS)
	}
}

func TestParseDualWANDNSRouteSingleWANInactive(t *testing.T) {
	ipRule := `0:	from all lookup local
2:	from all fwmark 0xfe/0xff prohibit
10010:	from all oif br0 lookup table.DEV.IP.IF1
10012:	from all fwmark 0x1/0xff lookup table.DEV.IP.IF1
10020:	from all oif ppp0 lookup table.DEV.IP.IF2
10022:	from all fwmark 0x2/0xff lookup table.DEV.IP.IF2`

	got := ParseDualWANDNSRoute(ipRule, "", "", nil)
	if got.Active || len(got.PolicyMarks) != 0 {
		t.Fatalf("expected inactive single-WAN route, got %+v", got)
	}
}

func TestDualWANDNSObserverCacheAndBackoff(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	calls := 0
	obs := NewDualWANDNSObserver(func(context.Context, []string) DualWANDNSRoute {
		calls++
		return DualWANDNSRoute{}
	}, func() time.Time { return now })

	if got := obs.Snapshot(nil); got.Active || calls != 1 {
		t.Fatalf("first call = %+v calls=%d", got, calls)
	}
	now = now.Add(30 * time.Second)
	obs.Snapshot(nil)
	if calls != 1 {
		t.Fatalf("expected 60s inactive backoff, calls=%d", calls)
	}
	now = now.Add(35 * time.Second)
	obs.Snapshot(nil)
	if calls != 2 {
		t.Fatalf("expected refresh after 60s, calls=%d", calls)
	}
}

func TestDualWANIgnoresVirtualAndUnselectedMarks(t *testing.T) {
	const first = "10020: from all oif ppp0 lookup table.DEV.IP.IF2\n10022: from all fwmark 0x2/0xff lookup table.DEV.IP.IF2\n"
	second := func(iface string) string {
		return "10030: from all oif " + iface + " lookup table.DEV.IP.IF3\n10032: from all fwmark 0x3/0xff lookup table.DEV.IP.IF3\n"
	}
	for _, iface := range []string{"tun0", "tap1", "wg0", "utun1", "tailscale0", "docker0", "veth123", "lo"} {
		if ParseDualWANDNSRoute(first+second(iface), "", "", nil).Active {
			t.Errorf("accepted %s", iface)
		}
	}
	third := "10040: from all oif nbif2 lookup table.DEV.IP.IF4\n10042: from all fwmark 0x1/0xff lookup table.DEV.IP.IF4\n"
	got := ParseDualWANDNSRoute(first+second("nbif1")+third, "ifname nbif2\n", "", nil)
	if len(got.PolicyMarks) != 2 || got.PolicyMarks[0] != 1 || got.PolicyMarks[1] != 2 {
		t.Fatal(got)
	}
}
