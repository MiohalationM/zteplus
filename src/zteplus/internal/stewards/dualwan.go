package stewards

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/model"
)

// DualWANMeta captures cached stock dual-WAN topology and policy metadata.
// It is refreshed at a low cadence (e.g. 20 s) to keep sendcmd off the 2 s tick.
type DualWANMeta struct {
	Enabled   bool
	Mode      string   // "load_balance" | "policy_bind" | "failover" | "multi_wan"
	Ratio     string   // e.g. "1:1"
	BoundIPs  []string // LAN IPv4s bound to secondary WAN
	WAN1Proto string   // e.g. "PPPoE" | "DHCP"
	WAN2Proto string   // e.g. "DHCP" | "PPPoE"
}

// DualWANMetaProvider reads stock dual-WAN metadata (nil on non-ZTE or tests).
type DualWANMetaProvider func(ctx context.Context) DualWANMeta

// IfaceIPChecker reports whether a kernel network interface currently holds
// a routable (non-loopback, non-link-local) IPv4 or IPv6 address.
type IfaceIPChecker func(iface string) bool

type wanSlot struct {
	ID    string
	Label string
	Iface string
	Proto string
	Role  string
	Up    bool
}

var (
	dualWanDMRe       = regexp.MustCompile(`<DM\s+name="([^"]+)"\s+val="([^"]*)"`)
	dualWanRowRe      = regexp.MustCompile(`(?s)<Row\b[^>]*>(.*?)</Row>`)
	dualWanIPv4Re     = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	dualWanCacheTT    = 20 * time.Second
	dualWanDisabledTT = 60 * time.Second
)

// DefaultIfaceHasIP inspects live kernel addresses via Go's net package.
func DefaultIfaceHasIP(iface string) bool {
	if strings.TrimSpace(iface) == "" {
		return false
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil || ifi.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}

// NewZTEStockDualWANProvider builds a read-only provider backed by stock ZTE
// `sendcmd 1 DB p` tables (dualWan, loadbalance, DualWanPrority, WANCIP, WANCPPP).
func NewZTEStockDualWANProvider() DualWANMetaProvider {
	sendcmdPath, err := exec.LookPath("sendcmd")
	if err != nil {
		return func(context.Context) DualWANMeta { return DualWANMeta{} }
	}
	return func(ctx context.Context) DualWANMeta {
		readTbl := func(name string) string {
			cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			out, err := exec.CommandContext(cctx, sendcmdPath, "1", "DB", "p", name).Output()
			if err != nil {
				return ""
			}
			return string(out)
		}
		dualXML := readTbl("dualWan")
		if dualXML == "" || !strings.Contains(dualXML, "<Tbl") {
			return DualWANMeta{}
		}
		dual := parseFirstRowFields(dualXML)
		if dual["Enable"] == "0" {
			return DualWANMeta{}
		}
		lbXML := readTbl("loadbalance")
		prioXML := readTbl("DualWanPrority")
		if dual["Enable"] != "1" && parseFirstRowFields(lbXML)["Enable"] != "1" && parseFirstRowFields(prioXML)["Enable"] != "1" {
			return DualWANMeta{}
		}
		return ParseDualWANMeta(
			dualXML,
			lbXML,
			prioXML,
			readTbl("WANCPPP"),
			readTbl("WANCIP"),
		)
	}
}

func parseFirstRowFields(xmlText string) map[string]string {
	out := map[string]string{}
	m := dualWanRowRe.FindStringSubmatch(xmlText)
	body := xmlText
	if m != nil {
		body = m[1]
	}
	for _, dm := range dualWanDMRe.FindAllStringSubmatch(body, -1) {
		out[dm[1]] = strings.TrimSpace(dm[2])
	}
	return out
}

func parseAllRowsFields(xmlText string) []map[string]string {
	matches := dualWanRowRe.FindAllStringSubmatch(xmlText, -1)
	rows := make([]map[string]string, 0, len(matches))
	for _, m := range matches {
		row := map[string]string{}
		for _, dm := range dualWanDMRe.FindAllStringSubmatch(m[1], -1) {
			row[dm[1]] = strings.TrimSpace(dm[2])
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
	}
	return rows
}

func normalizeProto(name, fallback string) string {
	up := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case strings.Contains(up, "PPPOE") || strings.Contains(up, "PPP"):
		return "PPPoE"
	case strings.Contains(up, "DHCP"):
		return "DHCP"
	case strings.Contains(up, "STATIC"):
		return "Static"
	case strings.Contains(up, "BRIDGE"):
		return "Bridge"
	default:
		return fallback
	}
}

// ParseDualWANMeta parses ZTE CSP dualWan / loadbalance / DualWanPrority /
// WANCPPP / WANCIP XML dumps into a sanitized DualWANMeta snapshot.
func ParseDualWANMeta(dualXML, lbXML, prioXML, pppXML, ipXML string) DualWANMeta {
	dual := parseFirstRowFields(dualXML)
	lb := parseFirstRowFields(lbXML)
	prio := parseFirstRowFields(prioXML)

	var meta DualWANMeta
	meta.Enabled = dual["Enable"] == "1" || lb["Enable"] == "1" || prio["Enable"] == "1"

	var boundIPs []string
	if dual["BindEnable"] == "1" {
		if rawIPs := strings.TrimSpace(dual["BindIpAddress"]); rawIPs != "" {
			seen := map[string]struct{}{}
			for _, part := range strings.Split(rawIPs, ",") {
				ip := strings.TrimSpace(part)
				if dualWanIPv4Re.MatchString(ip) && net.ParseIP(ip) != nil {
					if _, ok := seen[ip]; !ok {
						seen[ip] = struct{}{}
						boundIPs = append(boundIPs, ip)
					}
				}
			}
		}
	}

	if r1, r2 := strings.TrimSpace(lb["FirWanLoadRatio"]), strings.TrimSpace(lb["SecWanLoadRatio"]); r1 != "" && r2 != "" {
		if n1, err1 := strconv.Atoi(r1); err1 == nil && n1 > 0 {
			if n2, err2 := strconv.Atoi(r2); err2 == nil && n2 > 0 {
				meta.Ratio = strconv.Itoa(n1) + ":" + strconv.Itoa(n2)
			}
		}
	}

	switch {
	case lb["Enable"] == "1":
		meta.Mode = "load_balance"
	case dual["BindEnable"] == "1" && len(boundIPs) > 0:
		meta.Mode = "policy_bind"
		meta.BoundIPs = boundIPs
	case prio["Enable"] == "1":
		meta.Mode = "failover"
	case meta.Enabled:
		meta.Mode = "failover"
	}

	for _, row := range parseAllRowsFields(pppXML) {
		vn := strings.ToUpper(row["ViewName"] + " " + row["WANCDViewName"])
		proto := normalizeProto(row["WANCName"], "PPPoE")
		if strings.Contains(vn, "WD2") {
			meta.WAN2Proto = proto
		} else if meta.WAN1Proto == "" {
			meta.WAN1Proto = proto
		}
	}
	for _, row := range parseAllRowsFields(ipXML) {
		vn := strings.ToUpper(row["ViewName"] + " " + row["WANCDViewName"])
		proto := normalizeProto(row["WANCName"]+" "+row["Addressingtype"], "DHCP")
		if strings.Contains(vn, "WD2") || strings.Contains(strings.ToUpper(row["WANCName"]), "_2") {
			if meta.WAN2Proto == "" {
				meta.WAN2Proto = proto
			}
		} else if meta.WAN1Proto == "" {
			meta.WAN1Proto = proto
		}
	}
	return meta
}

func (m *Monitor) refreshDualWANMetaLocked(now time.Time) DualWANMeta {
	if m.dualWANProvider == nil || m.dualWANAsync {
		return m.dualWANMeta
	}
	ttl := dualWanCacheTT
	if !m.dualWANMeta.Enabled {
		ttl = dualWanDisabledTT
	}
	if !m.dualWANCheckedAt.IsZero() && now.Sub(m.dualWANCheckedAt) < ttl {
		return m.dualWANMeta
	}
	provider := m.dualWANProvider
	// Release lock while running bounded sendcmd read so Tick never stalls readers.
	m.mu.Unlock()
	meta := provider(context.Background())
	m.mu.Lock()
	m.dualWANMeta = meta
	m.dualWANCheckedAt = m.now()
	return meta
}

// RefreshDualWAN refreshes cached dual-WAN metadata outside Tick() when the
// cache TTL has expired (or before the first check). Safe to call concurrently
// with Tick(); honors ctx cancellation so shutdown never waits on sendcmd.
func (m *Monitor) RefreshDualWAN(ctx context.Context) DualWANMeta {
	if m == nil {
		return DualWANMeta{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	provider := m.dualWANProvider
	if provider == nil {
		meta := m.dualWANMeta
		m.mu.Unlock()
		return meta
	}
	ttl := dualWanCacheTT
	if !m.dualWANMeta.Enabled {
		ttl = dualWanDisabledTT
	}
	now := m.now()
	if !m.dualWANCheckedAt.IsZero() && now.Sub(m.dualWANCheckedAt) < ttl {
		meta := m.dualWANMeta
		m.mu.Unlock()
		return meta
	}
	m.mu.Unlock()
	if ctx.Err() != nil {
		m.mu.Lock()
		meta := m.dualWANMeta
		m.mu.Unlock()
		return meta
	}
	meta := provider(ctx)
	if ctx.Err() != nil {
		m.mu.Lock()
		cached := m.dualWANMeta
		m.mu.Unlock()
		return cached
	}
	m.mu.Lock()
	if m.dualWANProvider != nil {
		m.dualWANMeta = meta
		m.dualWANCheckedAt = m.now()
	}
	out := m.dualWANMeta
	m.mu.Unlock()
	return out
}

// StartDualWANWatcher moves periodic dual-WAN metadata refreshes off the 2 s
// Tick() critical path onto a ctx-scoped goroutine. Call once after
// SetDualWANProvider; returns a closed channel if no provider is configured.
func (m *Monitor) StartDualWANWatcher(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	if m == nil {
		close(done)
		return done
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.dualWANProvider == nil || m.dualWANAsync {
		m.mu.Unlock()
		close(done)
		return done
	}
	m.dualWANAsync = true
	m.mu.Unlock()
	go func() {
		defer func() {
			m.mu.Lock()
			m.dualWANAsync = false
			m.mu.Unlock()
			close(done)
		}()
		if ctx.Err() != nil {
			return
		}
		t := time.NewTicker(dualWanCacheTT)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.RefreshDualWAN(ctx)
			}
		}
	}()
	return done
}

func (m *Monitor) ifaceUpLocked(iface string, nets map[string]netCounters, defaultRouteIfaces map[string]bool) bool {
	if _, ok := nets[iface]; !ok {
		return false
	}
	if defaultRouteIfaces[iface] {
		return true
	}
	if m.ifaceIPCheck != nil {
		return m.ifaceIPCheck(iface)
	}
	return m.hasCarrierLocked(iface)
}

// defaultRouteLocked returns the first usable default route. Dual WAN passes
// a set to collect every default route for per-link status.
func (m *Monitor) defaultRouteLocked(nets map[string]netCounters, all map[string]bool) string {
	for i, path := range [...]string{"/proc/net/route", "/proc/net/ipv6_route"} {
		b, err := m.r.ReadFile(path)
		if err != nil {
			continue
		}
		ipv6 := i == 1
		if !ipv6 {
			_, b, _ = bytes.Cut(b, []byte{'\n'}) // Skip the IPv4 header.
		}
		for line := range bytes.Lines(b) {
			f := strings.Fields(string(line))
			var iface string
			if ipv6 {
				if len(f) < 10 || f[0] != "00000000000000000000000000000000" || f[1] != "00" {
					continue
				}
				iface = f[9]
			} else {
				if len(f) < 2 || f[1] != "00000000" {
					continue
				}
				iface = f[0]
			}
			if isExcludedWAN(iface) {
				continue
			}
			if all != nil {
				all[iface] = true
				continue
			}
			if _, ok := nets[iface]; ok || (!ipv6 && len(nets) == 0) {
				return iface
			}
		}
	}
	return ""
}

// resolveWANSlotsLocked discovers all independent logical WAN interfaces without
// double-counting layered devices (e.g. ppp0 over nbif0/eth0, ppp1 over nbif1/eth1).
// Returns nil when single-WAN mode applies so callers preserve legacy behavior.
func (m *Monitor) resolveWANSlotsLocked(nets map[string]netCounters, meta DualWANMeta, roles portRoles) []wanSlot {
	if m.pinnedIface != "" {
		return nil
	}
	_, hasPPP0 := nets["ppp0"]
	_, hasPPP1 := nets["ppp1"]
	_, hasNBIF0 := nets["nbif0"]
	_, hasNBIF1 := nets["nbif1"]

	// A single WAN needs no per-link route map. Let detectWANLocked read
	// just the first usable default route on the common path.
	checkNBIF := !meta.Enabled && !hasPPP1
	if checkNBIF && (!hasNBIF1 || (!hasPPP0 && !hasNBIF0)) {
		return nil
	}
	defRoutes := make(map[string]bool)
	m.defaultRouteLocked(nil, defRoutes)
	if checkNBIF && nets["nbif1"].Rx == 0 && !m.ifaceUpLocked("nbif1", nets, defRoutes) {
		return nil
	}

	var slots []wanSlot
	// Slot 1 (primary): prefer ppp0 over nbif0 to avoid double-counting.
	wan1Iface := ""
	wan1Proto := meta.WAN1Proto
	switch {
	case hasPPP0:
		wan1Iface = "ppp0"
		if wan1Proto == "" {
			wan1Proto = "PPPoE"
		}
	case hasNBIF0:
		wan1Iface = "nbif0"
		if wan1Proto == "" {
			wan1Proto = "DHCP"
		}
	default:
		wan1Iface = m.detectWANLocked(nets, roles)
		if wan1Proto == "" && strings.HasPrefix(wan1Iface, "ppp") {
			wan1Proto = "PPPoE"
		}
	}
	if wan1Iface != "" && !isExcludedWAN(wan1Iface) {
		slots = append(slots, wanSlot{
			ID:    "wan1",
			Label: "WAN1",
			Iface: wan1Iface,
			Proto: wan1Proto,
			Role:  "primary",
			Up:    m.ifaceUpLocked(wan1Iface, nets, defRoutes),
		})
	}

	// Slot 2 (secondary): prefer ppp1 over nbif1 to avoid double-counting.
	wan2Iface := ""
	wan2Proto := meta.WAN2Proto
	switch {
	case hasPPP1:
		wan2Iface = "ppp1"
		if wan2Proto == "" {
			wan2Proto = "PPPoE"
		}
	case hasNBIF1:
		wan2Iface = "nbif1"
		if wan2Proto == "" {
			wan2Proto = "DHCP"
		}
	}
	if wan2Iface != "" && wan2Iface != wan1Iface {
		slots = append(slots, wanSlot{
			ID:    "wan2",
			Label: "WAN2",
			Iface: wan2Iface,
			Proto: wan2Proto,
			Role:  "secondary",
			Up:    m.ifaceUpLocked(wan2Iface, nets, defRoutes),
		})
	}

	// Also pick up any additional active ppp2+/nbif2+ interfaces cleanly.
	used := map[string]bool{wan1Iface: true, wan2Iface: true}
	var extras []string
	for name := range nets {
		if used[name] {
			continue
		}
		if strings.HasPrefix(name, "ppp") && name != "ppp0" && name != "ppp1" {
			extras = append(extras, name)
		}
	}
	sort.Strings(extras)
	for _, ex := range extras {
		idx := len(slots) + 1
		slots = append(slots, wanSlot{
			ID:    "wan" + strconv.Itoa(idx),
			Label: "WAN" + strconv.Itoa(idx),
			Iface: ex,
			Proto: "PPPoE",
			Role:  "secondary",
			Up:    m.ifaceUpLocked(ex, nets, defRoutes),
		})
	}

	if len(slots) < 2 {
		return nil
	}
	return slots
}

func buildDualWANInfo(meta DualWANMeta, slots []wanSlot) *model.DualWANInfo {
	if len(slots) < 2 && !meta.Enabled {
		return nil
	}
	mode := meta.Mode
	if mode == "" {
		mode = "multi_wan"
	}
	var bound []string
	if len(meta.BoundIPs) > 0 {
		bound = append([]string(nil), meta.BoundIPs...)
	}
	return &model.DualWANInfo{
		Enabled:  true,
		Mode:     mode,
		Ratio:    meta.Ratio,
		BoundIPs: bound,
	}
}
