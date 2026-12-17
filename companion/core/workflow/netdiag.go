package workflow

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
)

// netIfaceSnapshot is a pure-data snapshot of one local network interface,
// enabling deterministic, 100% offline unit tests for DetectNetworkHints.
type netIfaceSnapshot struct {
	Name  string
	Flags net.Flags
	Addrs []*net.IPNet
}

// detectNetworkHintsFunc is an internal test seam used by Inspect.
var detectNetworkHintsFunc = DetectNetworkHints

// DetectNetworkHints performs pure local, offline diagnostics for common LAN
// reachability conflicts (proxy environment variables, active VPN/TUN virtual
// interfaces, and IPv4 subnet mismatches against host).
func DetectNetworkHints(host string) []string {
	return detectNetworkHintsWith(host, os.Getenv, snapshotLocalInterfaces())
}

func snapshotLocalInterfaces() []netIfaceSnapshot {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	snaps := make([]netIfaceSnapshot, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		var ipNets []*net.IPNet
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if v != nil && v.IP != nil {
					ipNets = append(ipNets, v)
				}
			case *net.IPAddr:
				if v != nil && v.IP != nil {
					if ip4 := v.IP.To4(); ip4 != nil {
						ipNets = append(ipNets, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
					} else {
						ipNets = append(ipNets, &net.IPNet{IP: v.IP, Mask: net.CIDRMask(128, 128)})
					}
				}
			}
		}
		snaps = append(snaps, netIfaceSnapshot{
			Name:  iface.Name,
			Flags: iface.Flags,
			Addrs: ipNets,
		})
	}
	return snaps
}

func detectNetworkHintsWith(host string, getenv func(string) string, ifaces []netIfaceSnapshot) []string {
	var hints []string

	// 1) Proxy environment variables (never echo proxy URL values in case they
	// contain embedded credentials).
	if getenv != nil {
		proxyChecks := [][2]string{
			{"HTTP_PROXY", "http_proxy"},
			{"HTTPS_PROXY", "https_proxy"},
			{"ALL_PROXY", "all_proxy"},
		}
		var setVars []string
		for _, pair := range proxyChecks {
			if strings.TrimSpace(getenv(pair[0])) != "" || strings.TrimSpace(getenv(pair[1])) != "" {
				setVars = append(setVars, pair[0])
			}
		}
		if len(setVars) > 0 {
			hints = append(hints, fmt.Sprintf(
				"检测到系统/环境代理变量（%s）：访问路由器局域网接口会自动绕过环境代理，但可能影响在线下载或浏览器打开管理页；如开启了 TUN/VPN 模式仍会劫持局域网流量",
				strings.Join(setVars, "/"),
			))
		}
	}

	// 2) Active VPN / TUN virtual interfaces.
	vpnSeen := map[string]bool{}
	var vpnNames []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isActiveVPNInterface(iface) {
			name := strings.TrimSpace(iface.Name)
			if name != "" && !vpnSeen[name] {
				vpnSeen[name] = true
				vpnNames = append(vpnNames, name)
			}
		}
	}
	if len(vpnNames) > 0 {
		sort.Strings(vpnNames)
		if len(vpnNames) > 4 {
			vpnNames = append(vpnNames[:4], "...")
		}
		hints = append(hints, fmt.Sprintf(
			"检测到活跃的 VPN/TUN 虚拟网卡（%s）：虚拟网卡或代理软件的 TUN 模式可能拦截路由器局域网流量，建议先暂停 VPN/代理或将路由器网段加入直连绕过列表",
			strings.Join(vpnNames, ", "),
		))
	}

	// 3) Local IPv4 subnet match check against target router IPv4 address.
	if targetIP := parseTargetIPv4(host); targetIP != nil && !targetIP.IsLoopback() && !targetIP.IsUnspecified() {
		hasActiveIPv4 := false
		subnetMatched := false
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			for _, ipNet := range iface.Addrs {
				if ipNet == nil || ipNet.IP == nil {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
					continue
				}
				ones, bits := ipNet.Mask.Size()
				if bits != 32 || ones <= 0 {
					continue
				}
				hasActiveIPv4 = true
				if ipNet.Contains(targetIP) {
					subnetMatched = true
				}
			}
		}
		if hasActiveIPv4 && !subnetMatched {
			hints = append(hints, fmt.Sprintf(
				"当前设备 IP 与目标路由器地址 %s 不在同一局域网网段，请确认已连接路由器 Wi-Fi/网线，或关闭手机移动数据/VPN 后重试",
				targetIP.String(),
			))
		}
	}

	return hints
}

func parseTargetIPv4(host string) net.IP {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return nil
	}
	return ip.To4()
}

func isActiveVPNInterface(iface netIfaceSnapshot) bool {
	low := strings.ToLower(strings.TrimSpace(iface.Name))
	if low == "" {
		return false
	}
	if !isLikelyVPNInterfaceName(low) {
		return false
	}
	// macOS creates idle built-in utun* interfaces with no IPv4 or only fe80::
	// link-local IPv6. Only flag utun* when it has an active non-loopback,
	// non-link-local IPv4 address (e.g., 198.18.x.x Fake-IP or 100.64.x.x CGNAT).
	if strings.HasPrefix(low, "utun") {
		return hasActiveNonLinkLocalIPv4(iface.Addrs)
	}
	return hasActiveNonLinkLocalIPv4(iface.Addrs) || hasActiveNonLinkLocalIPv6(iface.Addrs)
}

func isLikelyVPNInterfaceName(low string) bool {
	for _, prefix := range []string{"utun", "tun", "tap", "wg", "ppp"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	for _, sub := range []string{
		"tailscale", "clash", "mihomo", "wintun",
		"singbox", "sing-box", "zerotier", "wireguard", "vpn",
	} {
		if strings.Contains(low, sub) {
			return true
		}
	}
	tokens := strings.FieldsFunc(low, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		switch tok {
		case "tun", "tap", "wg", "ppp", "meta":
			return true
		}
		if strings.HasPrefix(tok, "meta") && isAllDigits(tok[len("meta"):]) {
			return true
		}
	}
	return false
}

func hasActiveNonLinkLocalIPv4(addrs []*net.IPNet) bool {
	for _, a := range addrs {
		if a == nil || a.IP == nil {
			continue
		}
		ip4 := a.IP.To4()
		if ip4 == nil {
			continue
		}
		if ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}

func hasActiveNonLinkLocalIPv6(addrs []*net.IPNet) bool {
	for _, a := range addrs {
		if a == nil || a.IP == nil || a.IP.To4() != nil {
			continue
		}
		if a.IP.IsLoopback() || a.IP.IsLinkLocalUnicast() || a.IP.IsLinkLocalMulticast() || a.IP.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}
