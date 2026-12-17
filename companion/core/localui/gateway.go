package localui

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
)

// GatewayInfo describes the auto-detected local router gateway and fallback
// candidate addresses for the connect screen.
type GatewayInfo struct {
	Detected   string   `json:"detected,omitempty"`
	Source     string   `json:"source,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
}

// isPrivateRouterIPv4 reports whether ip is a private RFC1918 LAN IPv4 address
// suitable as a home router gateway. It explicitly rejects loopback, link-local,
// CGNAT (100.64.0.0/10, e.g. Tailscale), and benchmark/Fake-IP ranges
// (198.18.0.0/15, e.g. Clash/mihomo TUN).
func isPrivateRouterIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil || v4.IsUnspecified() || v4.IsLoopback() || v4.IsMulticast() || v4.IsLinkLocalUnicast() {
		return false
	}
	// Reject Fake-IP (198.18.0.0/15) and CGNAT/Tailscale (100.64.0.0/10).
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	// RFC1918 only: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
	switch {
	case v4[0] == 10:
		return true
	case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
		return true
	case v4[0] == 192 && v4[1] == 168:
		return true
	default:
		return false
	}
}

func isVirtualOrVPNInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, token := range []string{
		"utun", "tun", "tap", "wg", "wireguard", "tailscale",
		"clash", "mihomo", "meta", "singbox", "sing-box", "wintun",
		"zerotier", "ppp", "vpn", "docker", "veth", "br-", "virbr",
		"vmnet", "vbox", "vethernet", "hyper-v", "wsl", "loopback",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// inferRouterCandidatesFromInterfaces extracts likely router ".1" gateway IPs
// from active non-VPN RFC1918 IPv4 interfaces on this host.
func inferRouterCandidatesFromInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualOrVPNInterfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !isPrivateRouterIPv4(v4) {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 16 || ones > 30 {
				continue
			}
			gw := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				gw[i] = v4[i] & ipNet.Mask[i]
			}
			gw[3] |= 1
			if gw.Equal(v4) || !isPrivateRouterIPv4(gw) {
				continue
			}
			s := gw.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// detectGatewayInfo probes the OS default route first and falls back to local
// private interface subnet inference. It performs zero network I/O.
func detectGatewayInfo() GatewayInfo {
	info := GatewayInfo{}
	seen := map[string]bool{}
	addCandidate := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		if parsed := net.ParseIP(ip); parsed == nil || !isPrivateRouterIPv4(parsed) {
			return
		}
		seen[ip] = true
		info.Candidates = append(info.Candidates, ip)
	}

	if gw, source := detectPlatformDefaultGateway(); gw != "" {
		if parsed := net.ParseIP(gw); parsed != nil && isPrivateRouterIPv4(parsed) {
			info.Detected = parsed.To4().String()
			info.Source = source
			addCandidate(info.Detected)
		}
	}
	for _, cand := range inferRouterCandidatesFromInterfaces() {
		addCandidate(cand)
		if info.Detected == "" {
			info.Detected = cand
			info.Source = "interface"
		}
	}
	addCandidate("192.168.5.1")
	return info
}

// parseLinuxProcNetRoute extracts the lowest-metric private RFC1918 default
// IPv4 gateway from /proc/net/route, ignoring VPN/TUN virtual interfaces.
func parseLinuxProcNetRoute(content string) string {
	bestMetric := int(^uint(0) >> 1)
	bestGW := ""
	for i, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(raw)
		if len(fields) < 8 {
			continue
		}
		iface := fields[0]
		if isVirtualOrVPNInterfaceName(iface) {
			continue
		}
		dest := fields[1]
		gwHex := fields[2]
		if dest != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x3 != 0x3 { // RTF_UP | RTF_GATEWAY
			continue
		}
		gwVal, err := strconv.ParseUint(gwHex, 16, 32)
		if err != nil || gwVal == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gwVal))
		ip := net.IPv4(b[0], b[1], b[2], b[3])
		if !isPrivateRouterIPv4(ip) {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		if metric < bestMetric {
			bestMetric = metric
			bestGW = ip.String()
		}
	}
	return bestGW
}

// parseDarwinRouteOutput parses `route -n get default` output.
func parseDarwinRouteOutput(out string) string {
	var gw, iface string
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "gateway:") {
			gw = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		} else if strings.HasPrefix(line, "interface:") {
			iface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	if isVirtualOrVPNInterfaceName(iface) {
		return ""
	}
	ip := net.ParseIP(gw)
	if ip == nil || !isPrivateRouterIPv4(ip) {
		return ""
	}
	return ip.To4().String()
}

// parseDarwinNetstatOutput parses `netstat -rn -f inet` output to find a
// non-VPN private default gateway.
func parseDarwinNetstatOutput(out string) string {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		iface := fields[len(fields)-1]
		if isVirtualOrVPNInterfaceName(iface) {
			continue
		}
		ip := net.ParseIP(fields[1])
		if ip != nil && isPrivateRouterIPv4(ip) {
			return ip.To4().String()
		}
	}
	return ""
}
