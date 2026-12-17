package localui

import (
	"net"
	"testing"
)

func TestIsPrivateRouterIPv4(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"192.168.5.1", true},
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"172.31.255.1", true},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"198.18.0.1", false}, // Clash/mihomo Fake-IP TUN
		{"198.19.0.1", false},
		{"100.64.0.1", false}, // Tailscale / CGNAT
		{"8.8.8.8", false},
		{"172.32.0.1", false},
		{"0.0.0.0", false},
	}
	for _, tc := range cases {
		got := isPrivateRouterIPv4(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("isPrivateRouterIPv4(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestParseLinuxProcNetRoute(t *testing.T) {
	sample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
utun0	00000000	010012C6	0003	0	0	10	00000000	0	0	0
eth0	00000000	0101A8C0	0003	0	0	200	00000000	0	0	0
wlan0	00000000	0105A8C0	0003	0	0	100	00000000	0	0	0
wlan0	0005A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	if got := parseLinuxProcNetRoute(sample); got != "192.168.5.1" {
		t.Fatalf("parseLinuxProcNetRoute = %q, want 192.168.5.1", got)
	}
}

func TestParseDarwinRouteAndNetstat(t *testing.T) {
	normal := `   route to: default
destination: default
       mask: default
    gateway: 192.168.31.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	if got := parseDarwinRouteOutput(normal); got != "192.168.31.1" {
		t.Fatalf("parseDarwinRouteOutput(normal) = %q, want 192.168.31.1", got)
	}

	vpnTaken := `   route to: default
destination: default
    gateway: 198.18.0.1
  interface: utun4
`
	if got := parseDarwinRouteOutput(vpnTaken); got != "" {
		t.Fatalf("parseDarwinRouteOutput(vpnTaken) = %q, want empty", got)
	}

	netstat := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            198.18.0.1         UGScg               utun4
default            192.168.5.1        UGScIg                en0
127                127.0.0.1          UCS                   lo0
`
	if got := parseDarwinNetstatOutput(netstat); got != "192.168.5.1" {
		t.Fatalf("parseDarwinNetstatOutput = %q, want 192.168.5.1", got)
	}
}
