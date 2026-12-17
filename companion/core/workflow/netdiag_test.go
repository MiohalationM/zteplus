package workflow

import (
	"context"
	"net"
	"strings"
	"testing"
)

func mustTestCIDR(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", cidr, err)
	}
	ipNet.IP = ip
	return ipNet
}

func mapGetenv(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func TestDetectNetworkHintsProxyEnvVars(t *testing.T) {
	ifaces := []netIfaceSnapshot{
		{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.5.100/24")}},
	}
	hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(map[string]string{
		"http_proxy":  "http://alice:super-secret@127.0.0.1:7890",
		"HTTPS_PROXY": "http://127.0.0.1:7890",
		"all_proxy":   "socks5://127.0.0.1:7891",
	}), ifaces)
	if len(hints) != 1 {
		t.Fatalf("hints = %v, want 1 proxy hint", hints)
	}
	h := hints[0]
	for _, want := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "绕过"} {
		if !strings.Contains(h, want) {
			t.Errorf("proxy hint missing %q: %s", want, h)
		}
	}
	if strings.Contains(h, "super-secret") || strings.Contains(h, "alice") {
		t.Fatalf("proxy hint leaked credentials: %s", h)
	}
}

func TestDetectNetworkHintsVPNAndMacOSIdleUtun(t *testing.T) {
	t.Run("ignores_macos_idle_utun_with_only_link_local_or_no_addrs", func(t *testing.T) {
		ifaces := []netIfaceSnapshot{
			{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback, Addrs: []*net.IPNet{mustTestCIDR(t, "127.0.0.1/8")}},
			{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.5.20/24")}},
			{Name: "utun0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "fe80::1/64")}},
			{Name: "utun1", Flags: net.FlagUp, Addrs: nil},
			{Name: "utun2", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "169.254.10.1/16")}},
			{Name: "wg0", Flags: 0, Addrs: []*net.IPNet{mustTestCIDR(t, "10.0.0.2/24")}}, // DOWN -> ignored
		}
		hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), ifaces)
		if len(hints) != 0 {
			t.Fatalf("expected no hints for idle utun / down wg0, got %v", hints)
		}
	})

	t.Run("detects_active_macos_utun_with_fakeip_or_cgnat", func(t *testing.T) {
		for _, cidr := range []string{"198.18.0.1/16", "100.64.0.2/10"} {
			ifaces := []netIfaceSnapshot{
				{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.5.20/24")}},
				{Name: "utun4", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, cidr)}},
			}
			hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), ifaces)
			if len(hints) != 1 || !strings.Contains(hints[0], "utun4") {
				t.Fatalf("cidr=%s: hints = %v, want utun4 VPN/TUN hint", cidr, hints)
			}
		}
	})

	t.Run("detects_common_vpn_and_tun_names_without_false_positives", func(t *testing.T) {
		vpnNames := []string{
			"tun0", "tap0", "wg0", "tailscale0", "Clash", "mihomo",
			"Meta", "Clash Meta", "wintun", "singbox", "zerotier0",
			"WireGuard Tunnel", "ppp0", "Corp VPN",
		}
		for _, name := range vpnNames {
			ifaces := []netIfaceSnapshot{
				{Name: "eth0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.5.50/24")}},
				{Name: name, Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "198.18.0.1/16")}},
			}
			hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), ifaces)
			if len(hints) != 1 || !strings.Contains(hints[0], name) {
				t.Errorf("interface %q not detected: hints=%v", name, hints)
			}
		}

		normalNames := []string{"en0", "eth0", "wlan0", "Wi-Fi", "Ethernet", "br0", "bridge0", "awdl0", "Thunderbolt Bridge"}
		for _, name := range normalNames {
			ifaces := []netIfaceSnapshot{
				{Name: name, Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.5.50/24")}},
			}
			hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), ifaces)
			if len(hints) != 0 {
				t.Errorf("normal interface %q falsely flagged: hints=%v", name, hints)
			}
		}
	})
}

func TestDetectNetworkHintsSubnetMismatch(t *testing.T) {
	t.Run("different_subnet_adds_clear_hint", func(t *testing.T) {
		ifaces := []netIfaceSnapshot{
			{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.1.42/24")}},
		}
		hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), ifaces)
		if len(hints) != 1 {
			t.Fatalf("hints = %v, want 1 subnet mismatch hint", hints)
		}
		if !strings.Contains(hints[0], "192.168.5.1") || !strings.Contains(hints[0], "不在同一局域网网段") {
			t.Fatalf("unexpected subnet hint: %s", hints[0])
		}
	})

	t.Run("matching_subnet_emits_no_hint", func(t *testing.T) {
		ifaces := []netIfaceSnapshot{
			{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.1.42/24")}},
			{Name: "en1", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.5.42/24")}},
		}
		hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), ifaces)
		if len(hints) != 0 {
			t.Fatalf("expected no hints when subnet matches, got %v", hints)
		}
	})

	t.Run("ignores_zero_mask_loopback_and_non_ipv4_hosts", func(t *testing.T) {
		ifaces := []netIfaceSnapshot{
			{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.1.42/24")}},
		}
		if hints := detectNetworkHintsWith("127.0.0.1", mapGetenv(nil), ifaces); len(hints) != 0 {
			t.Fatalf("loopback host should not emit subnet hint: %v", hints)
		}
		if hints := detectNetworkHintsWith("router.local", mapGetenv(nil), ifaces); len(hints) != 0 {
			t.Fatalf("hostname should not emit subnet hint: %v", hints)
		}
		if hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), nil); len(hints) != 0 {
			t.Fatalf("no active local IPv4 should not emit subnet hint: %v", hints)
		}
		// A /0 mask must not count as matching every subnet.
		zeroMaskIfaces := []netIfaceSnapshot{
			{Name: "en0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "192.168.1.42/24")}},
			{Name: "weird0", Flags: net.FlagUp, Addrs: []*net.IPNet{mustTestCIDR(t, "10.0.0.1/0")}},
		}
		hints := detectNetworkHintsWith("192.168.5.1", mapGetenv(nil), zeroMaskIfaces)
		if len(hints) != 1 || !strings.Contains(hints[0], "不在同一局域网网段") {
			t.Fatalf("expected subnet mismatch despite /0 route interface, got %v", hints)
		}
	})
}

func TestInspectPopulatesNetworkHintsOnUnreachableWebOrConsole(t *testing.T) {
	orig := detectNetworkHintsFunc
	t.Cleanup(func() { detectNetworkHintsFunc = orig })

	calledHost := ""
	detectNetworkHintsFunc = func(host string) []string {
		calledHost = host
		return []string{"mock network hint for " + host}
	}

	t.Run("web_ok_and_not_installed_skips_hints", func(t *testing.T) {
		calledHost = ""
		env := newTestEnv(t)
		res, err := Inspect(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if len(res.NetworkHints) != 0 || calledHost != "" {
			t.Fatalf("expected no NetworkHints when WebOK=true and ZTEPlus not installed: hints=%v called=%q", res.NetworkHints, calledHost)
		}
	})

	t.Run("web_not_ok_populates_hints", func(t *testing.T) {
		calledHost = ""
		env := newTestEnv(t)
		env.web.loginErr = context.DeadlineExceeded
		res, err := Inspect(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if res.WebOK {
			t.Fatal("expected WebOK=false")
		}
		if len(res.NetworkHints) != 1 || calledHost != "192.168.5.1" {
			t.Fatalf("expected NetworkHints populated when !WebOK: hints=%v called=%q", res.NetworkHints, calledHost)
		}
	})

	t.Run("zteplus_installed_but_console_closed_populates_hints", func(t *testing.T) {
		calledHost = ""
		env := newTestEnv(t)
		env.shell.files[PkgDir+"/bin/zteplus.xz"] = []byte("pkg")
		env.setOpenPorts(map[int]bool{WebPort: true, SSHPort: true, ConsolePort: false})
		res, err := Inspect(context.Background(), env.req(), env.deps, nil)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if !res.WebOK || !res.ZTEPlus.Installed || res.ZTEPlus.ConsoleOpen {
			t.Fatalf("unexpected inspect state: WebOK=%v ZTEPlus=%+v", res.WebOK, res.ZTEPlus)
		}
		if len(res.NetworkHints) != 1 || calledHost != "192.168.5.1" {
			t.Fatalf("expected NetworkHints populated when installed && !ConsoleOpen: hints=%v called=%q", res.NetworkHints, calledHost)
		}
	})
}
