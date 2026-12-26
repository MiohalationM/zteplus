package stewards

import (
	"context"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dualWANDNSActiveTTL   = 20 * time.Second
	dualWANDNSInactiveTTL = 60 * time.Second
	stockProhibitMark     = uint32(0xfe)
	maxPolicyWANMark      = uint32(15)
)

// DualWANDNSRoute describes live stock dual-WAN policy routing marks, bound
// secondary-WAN clients, and per-WAN ISP DNS servers discovered from the host.
type DualWANDNSRoute struct {
	Active       bool     // true when a secondary WAN with a usable fwmark is present
	WAN1Iface    string   // e.g. "ppp0"
	WAN1Mark     uint32   // e.g. 2
	WAN2Iface    string   // e.g. "nbif1"
	WAN2Mark     uint32   // e.g. 3
	WAN2Clients  []string // sorted LAN IPv4s routed via WAN2
	WAN2StockDNS []string // host:53 ISP DNS servers for WAN2
	PolicyMarks  []uint32 // sorted non-zero WAN policy marks allowed through ZTEPLUS_DNS_REDIR
}

// Equal reports whether two DualWANDNSRoute snapshots have identical routing state.
func (r DualWANDNSRoute) Equal(other DualWANDNSRoute) bool {
	if r.Active != other.Active ||
		r.WAN1Iface != other.WAN1Iface || r.WAN1Mark != other.WAN1Mark ||
		r.WAN2Iface != other.WAN2Iface || r.WAN2Mark != other.WAN2Mark ||
		len(r.WAN2Clients) != len(other.WAN2Clients) ||
		len(r.WAN2StockDNS) != len(other.WAN2StockDNS) ||
		len(r.PolicyMarks) != len(other.PolicyMarks) {
		return false
	}
	for i := range r.WAN2Clients {
		if r.WAN2Clients[i] != other.WAN2Clients[i] {
			return false
		}
	}
	for i := range r.WAN2StockDNS {
		if r.WAN2StockDNS[i] != other.WAN2StockDNS[i] {
			return false
		}
	}
	for i := range r.PolicyMarks {
		if r.PolicyMarks[i] != other.PolicyMarks[i] {
			return false
		}
	}
	return true
}

// DualWANDNSProvider fetches a live DualWANDNSRoute snapshot on demand.
type DualWANDNSProvider func(ctx context.Context, extraWAN2IPs []string) DualWANDNSRoute

// DualWANDNSObserver caches dual-WAN policy routing metadata so frequent
// /api/v1/dns and reconciliation checks never fork ip(8) per request.
type DualWANDNSObserver struct {
	mu        sync.Mutex
	provider  DualWANDNSProvider
	now       func() time.Time
	cached    DualWANDNSRoute
	checkedAt time.Time
	ttl       time.Duration
}

// NewDualWANDNSObserver builds a read-only cached dual-WAN DNS routing observer.
func NewDualWANDNSObserver(provider DualWANDNSProvider, now func() time.Time) *DualWANDNSObserver {
	if now == nil {
		now = time.Now
	}
	return &DualWANDNSObserver{
		provider: provider,
		now:      now,
		ttl:      dualWANDNSActiveTTL,
	}
}

// Snapshot returns the latest cached DualWANDNSRoute, refreshing at most once
// per TTL window.
func (o *DualWANDNSObserver) Snapshot(extraWAN2IPs []string) DualWANDNSRoute {
	if o == nil {
		return DualWANDNSRoute{}
	}
	o.mu.Lock()
	if o.provider == nil {
		o.mu.Unlock()
		return DualWANDNSRoute{}
	}
	now := o.now()
	ttl := o.ttl
	if ttl <= 0 {
		ttl = dualWANDNSActiveTTL
	}
	if !o.checkedAt.IsZero() && now.Sub(o.checkedAt) < ttl {
		snap := cloneDualWANDNSRoute(o.cached)
		o.mu.Unlock()
		return mergeExtraWAN2Clients(snap, extraWAN2IPs)
	}
	provider := o.provider
	o.mu.Unlock()

	fresh := provider(context.Background(), extraWAN2IPs)

	o.mu.Lock()
	o.cached = cloneDualWANDNSRoute(fresh)
	o.checkedAt = now
	if fresh.Active {
		o.ttl = dualWANDNSActiveTTL
	} else {
		o.ttl = dualWANDNSInactiveTTL
	}
	snap := cloneDualWANDNSRoute(o.cached)
	o.mu.Unlock()
	return snap
}

func cloneDualWANDNSRoute(in DualWANDNSRoute) DualWANDNSRoute {
	cp := in
	if len(in.WAN2Clients) > 0 {
		cp.WAN2Clients = append([]string(nil), in.WAN2Clients...)
	}
	if len(in.WAN2StockDNS) > 0 {
		cp.WAN2StockDNS = append([]string(nil), in.WAN2StockDNS...)
	}
	if len(in.PolicyMarks) > 0 {
		cp.PolicyMarks = append([]uint32(nil), in.PolicyMarks...)
	}
	return cp
}

func mergeExtraWAN2Clients(r DualWANDNSRoute, extra []string) DualWANDNSRoute {
	if !r.Active || len(extra) == 0 {
		return r
	}
	seen := make(map[string]struct{}, len(r.WAN2Clients)+len(extra))
	out := make([]string, 0, len(r.WAN2Clients)+len(extra))
	for _, ip := range r.WAN2Clients {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	for _, raw := range extra {
		ip := normalizePrivateIPv4(raw)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	r.WAN2Clients = out
	return r
}

// NewZTEStockDualWANDNSProvider reads stock ZTE policy routing rules (`ip rule show`)
// and per-WAN dnsmasq resolv files (`/var/tmp/special_resolv.conf`, `/var/tmp/resolv.conf`).
func NewZTEStockDualWANDNSProvider() DualWANDNSProvider {
	ipPath, _ := exec.LookPath("ip")
	return func(ctx context.Context, extraWAN2IPs []string) DualWANDNSRoute {
		if ipPath == "" {
			return DualWANDNSRoute{}
		}
		cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(cctx, ipPath, "rule", "show").Output()
		if err != nil {
			return DualWANDNSRoute{}
		}
		specialBytes, _ := os.ReadFile("/var/tmp/special_resolv.conf")
		resolvBytes, _ := os.ReadFile("/var/tmp/resolv.conf")
		return ParseDualWANDNSRoute(string(out), string(specialBytes), string(resolvBytes), extraWAN2IPs)
	}
}

var (
	ipRuleOifRe    = regexp.MustCompile(`\boif\s+(\S+)\s+lookup\s+(\S+)`)
	ipRuleFwmarkRe = regexp.MustCompile(`\bfwmark\s+(0x[0-9a-fA-F]+|\d+)(?:/(?:0x[0-9a-fA-F]+|\d+))?\s+lookup\s+(\S+)`)
)

func parseRuleMarkValue(raw string) (uint32, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 0, 32)
	if err != nil {
		return 0, false
	}
	m := uint32(v)
	if m == 0 || m == stockProhibitMark || m > maxPolicyWANMark {
		return 0, false
	}
	return m, true
}

func isLANBridgeIface(iface string) bool {
	s := strings.ToLower(strings.TrimSpace(iface))
	for _, prefix := range []string{"tun", "tap", "wg", "utun", "tailscale", "docker", "veth"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return s == "" || s == "lo" || s == "br0" || strings.HasPrefix(s, "br-") || strings.HasPrefix(s, "sidestore")
}

func normalizePrivateIPv4(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
		return ""
	}
	return ip4.String()
}

func normalizeStockDNSAddr(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() {
		return ""
	}
	return net.JoinHostPort(ip4.String(), "53")
}

type resolvSection struct {
	Iface       string
	Clients     []string
	Nameservers []string
}

func parseZTEResolvSections(text string) []resolvSection {
	var sections []resolvSection
	var cur *resolvSection
	flush := func() {
		if cur != nil && (cur.Iface != "" || len(cur.Clients) > 0 || len(cur.Nameservers) > 0) {
			sections = append(sections, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key, val := strings.ToLower(fields[0]), strings.TrimSpace(fields[1])
		switch key {
		case "wancid":
			if cur != nil && (cur.Iface != "" || len(cur.Nameservers) > 0) {
				flush()
			}
			if cur == nil {
				cur = &resolvSection{}
			}
		case "lancip4":
			if cur != nil && (cur.Iface != "" || len(cur.Nameservers) > 0) {
				flush()
			}
			if cur == nil {
				cur = &resolvSection{}
			}
			if ip := normalizePrivateIPv4(val); ip != "" {
				cur.Clients = append(cur.Clients, ip)
			}
		case "ifname":
			if cur == nil {
				cur = &resolvSection{}
			}
			cur.Iface = val
		case "nameserver":
			if cur == nil {
				cur = &resolvSection{}
			}
			if addr := normalizeStockDNSAddr(val); addr != "" {
				cur.Nameservers = append(cur.Nameservers, addr)
			}
		}
	}
	flush()
	return sections
}

// ParseDualWANDNSRoute correlates `ip rule show`, `/var/tmp/special_resolv.conf`,
// `/var/tmp/resolv.conf`, and optional bound LAN IPs from DualWanPrority into a
// sanitized DualWANDNSRoute.
func ParseDualWANDNSRoute(ipRuleText, specialResolvText, resolvText string, extraWAN2IPs []string) DualWANDNSRoute {
	tableToIface := map[string]string{}
	tableOrder := make([]string, 0, 4)
	tableToMark := map[string]uint32{}

	for _, line := range strings.Split(ipRuleText, "\n") {
		if strings.Contains(line, "unreachable") || strings.Contains(line, "prohibit") {
			continue
		}
		if m := ipRuleOifRe.FindStringSubmatch(line); m != nil {
			iface, table := m[1], m[2]
			if !isLANBridgeIface(iface) {
				if _, exists := tableToIface[table]; !exists {
					tableToIface[table] = iface
					tableOrder = append(tableOrder, table)
				}
			}
		}
		if m := ipRuleFwmarkRe.FindStringSubmatch(line); m != nil {
			if mark, ok := parseRuleMarkValue(m[1]); ok {
				table := m[2]
				if _, exists := tableToMark[table]; !exists {
					tableToMark[table] = mark
				}
			}
		}
	}

	type wanEntry struct {
		Iface string
		Mark  uint32
	}
	var wans []wanEntry
	for _, table := range tableOrder {
		iface := tableToIface[table]
		mark := tableToMark[table]
		if iface == "" || mark == 0 {
			continue
		}
		wans = append(wans, wanEntry{Iface: iface, Mark: mark})
	}
	if len(wans) < 2 {
		return DualWANDNSRoute{}
	}

	// Primary WAN is the first WAN policy table (typically ppp0 / DEV.IP.IF2),
	// secondary WAN is the second (typically nbif1 / DEV.IP.IF3).
	wan1 := wans[0]
	wan2 := wans[1]

	// If special_resolv.conf explicitly names a WAN interface among wans, prefer
	// that entry as WAN2 (and the other as WAN1).
	specialSections := parseZTEResolvSections(specialResolvText)
	resolvSections := parseZTEResolvSections(resolvText)

	specialIface := ""
	for _, sec := range specialSections {
		if sec.Iface != "" {
			specialIface = sec.Iface
			break
		}
	}
	if specialIface != "" && specialIface != wan2.Iface {
		for _, w := range wans {
			if w.Iface == specialIface {
				if wan1.Iface == w.Iface {
					wan1 = wan2
				}
				wan2 = w
				break
			}
		}
	}

	clientSet := map[string]struct{}{}
	stockDNSSet := map[string]struct{}{}
	var stockDNS []string
	addDNS := func(addr string) {
		if addr == "" {
			return
		}
		if _, ok := stockDNSSet[addr]; !ok {
			stockDNSSet[addr] = struct{}{}
			stockDNS = append(stockDNS, addr)
		}
	}

	for _, sec := range specialSections {
		if sec.Iface != "" && sec.Iface != wan2.Iface {
			continue
		}
		for _, ip := range sec.Clients {
			clientSet[ip] = struct{}{}
		}
		for _, ns := range sec.Nameservers {
			addDNS(ns)
		}
	}
	for _, sec := range resolvSections {
		if sec.Iface == wan2.Iface {
			for _, ns := range sec.Nameservers {
				addDNS(ns)
			}
		}
	}
	for _, raw := range extraWAN2IPs {
		if ip := normalizePrivateIPv4(raw); ip != "" {
			clientSet[ip] = struct{}{}
		}
	}

	clients := make([]string, 0, len(clientSet))
	for ip := range clientSet {
		clients = append(clients, ip)
	}
	sort.Strings(clients)

	marks := []uint32{wan1.Mark}
	if wan2.Mark != wan1.Mark {
		marks = append(marks, wan2.Mark)
	}
	sort.Slice(marks, func(i, j int) bool { return marks[i] < marks[j] })

	return DualWANDNSRoute{
		Active:       true,
		WAN1Iface:    wan1.Iface,
		WAN1Mark:     wan1.Mark,
		WAN2Iface:    wan2.Iface,
		WAN2Mark:     wan2.Mark,
		WAN2Clients:  clients,
		WAN2StockDNS: stockDNS,
		PolicyMarks:  marks,
	}
}
