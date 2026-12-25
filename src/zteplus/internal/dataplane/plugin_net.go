package dataplane

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// PluginChainPrefix marks every host-managed plugin iptables chain so emergency
// cleanup scripts and rescue flows can sweep them deterministically.
const PluginChainPrefix = "ZTEPLUS_PLUG_"

// PluginRedirectSpec configures native kernel REDIRECT rules pointing LAN
// traffic directly to a plugin's standard TCP/UDP listener port (SO_ORIGINAL_DST).
type PluginRedirectSpec struct {
	PluginID        string   `json:"plugin_id"`
	Scope           string   // "lan" | "devices"
	MACs            []string // used when Scope == "devices"
	RedirectTCPPort int      `json:"redirect_tcp_port,omitempty"`
	RedirectUDPPort int      `json:"redirect_udp_port,omitempty"`
	RedirectCIDRs   []string `json:"redirect_cidrs,omitempty"`
}

// PluginRedirectStatus summarizes an active plugin redirect chain.
type PluginRedirectStatus struct {
	Active  bool   `json:"active"`
	Chain   string `json:"chain,omitempty"`
	IPv6NAT bool   `json:"ipv6_nat"`
}

type pluginRedirectState struct {
	spec     PluginRedirectSpec
	chain    string
	ipv4NAT  bool
	ipv6NAT  bool
	failed   bool
	removing bool
	jumps    int
}

// 198.18.0.0/15 (RFC 2544) is intentionally NOT excluded: local DNS-assisted
// transparent redirect plugins using virtual/synthetic IP mapping in that range
// rely on those packets reaching the plugin's REDIRECT port rather than
// returning directly to WAN.
var pluginExcludedV4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
}

var pluginExcludedV6 = []string{
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
}

// PluginChainName derives a safe, bounded iptables chain name for pluginID.
func PluginChainName(pluginID string) string {
	name := PluginChainPrefix
	hash := len(name)+len(pluginID) > 28
	for _, r := range pluginID {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			name += strings.ToUpper(string(r))
		case r == '-':
			name += "_"
		default:
			hash = true
			name += "_"
		}
	}
	if hash {
		sum := sha256.Sum256([]byte(pluginID))
		name = fmt.Sprintf("%s_%x", name[:min(23, len(name))], sum[:2])
	}
	return name
}

// AttachPluginRedirect installs or updates a dedicated ZTEPLUS_PLUG_<ID> chain
// in iptables nat PREROUTING pointing directly to the plugin's native TCP/UDP
// REDIRECT ports. IPv6 NAT is best-effort and never fails IPv4 when the kernel
// lacks ip6table_nat (such as stock 4B8/2B4 kernels).
func (m *Manager) AttachPluginRedirect(ctx context.Context, spec PluginRedirectSpec) (PluginRedirectStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.engineBlockedErrLocked(); err != nil {
		return PluginRedirectStatus{}, err
	}
	if spec.PluginID == "" || (spec.RedirectTCPPort == 0 && spec.RedirectUDPPort == 0) {
		return PluginRedirectStatus{}, errors.New("dataplane: plugin redirect requires id and port")
	}
	if spec.RedirectTCPPort != 0 && (spec.RedirectTCPPort < 1024 || spec.RedirectTCPPort > 65535) {
		return PluginRedirectStatus{}, errors.New("dataplane: invalid plugin redirect TCP port")
	}
	if spec.RedirectUDPPort != 0 && (spec.RedirectUDPPort < 1024 || spec.RedirectUDPPort > 65535) {
		return PluginRedirectStatus{}, errors.New("dataplane: invalid plugin redirect UDP port")
	}
	scope := strings.ToLower(strings.TrimSpace(spec.Scope))
	if scope == "" {
		scope = "lan"
	}
	if scope != "lan" && scope != "devices" {
		return PluginRedirectStatus{}, fmt.Errorf("dataplane: unsupported plugin redirect scope %q", scope)
	}
	var normMACs []string
	if scope == "devices" {
		seen := map[string]bool{}
		for _, raw := range spec.MACs {
			mac, err := util.NormalizeMAC(raw)
			if err != nil || seen[mac] {
				continue
			}
			seen[mac] = true
			normMACs = append(normMACs, mac)
		}
		sort.Strings(normMACs)
		if len(normMACs) == 0 {
			return PluginRedirectStatus{}, errors.New("dataplane: devices scope requires at least one valid MAC")
		}
	}
	spec.Scope = scope
	spec.MACs = normMACs
	if len(spec.RedirectCIDRs) > 0 {
		if len(spec.RedirectCIDRs) > 16 {
			return PluginRedirectStatus{}, errors.New("dataplane: plugin redirect_cidrs exceeds 16 entries")
		}
		seenCIDR := make(map[string]bool, len(spec.RedirectCIDRs))
		normCIDRs := make([]string, 0, len(spec.RedirectCIDRs))
		for _, raw := range spec.RedirectCIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || !p.IsValid() || p.Bits() == 0 {
				return PluginRedirectStatus{}, fmt.Errorf("dataplane: invalid plugin redirect CIDR %q", raw)
			}
			canon := p.Masked().String()
			if !seenCIDR[canon] {
				seenCIDR[canon] = true
				normCIDRs = append(normCIDRs, canon)
			}
		}
		sort.Strings(normCIDRs)
		spec.RedirectCIDRs = normCIDRs
	}
	st := &pluginRedirectState{spec: spec, chain: PluginChainName(spec.PluginID)}
	for id, other := range m.pluginRedirects {
		if id != spec.PluginID && other.chain == st.chain {
			return PluginRedirectStatus{}, fmt.Errorf("plugin chain conflict with %s", id)
		}
	}
	if err := m.removeRedirectLocked(ctx, spec.PluginID); err != nil {
		return PluginRedirectStatus{}, err
	}
	if m.pluginRedirects == nil {
		m.pluginRedirects = make(map[string]*pluginRedirectState)
	}
	m.pluginRedirects[spec.PluginID] = st
	if err := m.installRedirectLocked(ctx, st); err != nil {
		return PluginRedirectStatus{}, errors.Join(err, m.detachRedirectLocked(ctx, spec.PluginID))
	}
	if err := m.syncFwdGuardLocked(ctx); err != nil {
		return PluginRedirectStatus{}, errors.Join(err, m.detachRedirectLocked(ctx, spec.PluginID))
	}
	return PluginRedirectStatus{Active: true, Chain: st.chain, IPv6NAT: st.ipv6NAT}, nil
}

func redirectCIDRsForFamily(cidrs []string, ipv6 bool) []string {
	var out []string
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if p.Addr().Is6() == ipv6 {
			out = append(out, p.Masked().String())
		}
	}
	return out
}

func (m *Manager) installRedirectLocked(ctx context.Context, st *pluginRedirectState) error {
	v4CIDRs := redirectCIDRsForFamily(st.spec.RedirectCIDRs, false)
	v6CIDRs := redirectCIDRsForFamily(st.spec.RedirectCIDRs, true)
	st.ipv4NAT = false
	if len(st.spec.RedirectCIDRs) == 0 || len(v4CIDRs) > 0 {
		st.ipv4NAT = true
		if err := m.installPluginChainLocked(ctx, "iptables", st.chain, st.spec, v4CIDRs); err != nil {
			return err
		}
	}
	// Missing IPv6 NAT is normal on stock firmware.
	st.ipv6NAT = false
	if len(st.spec.RedirectCIDRs) == 0 || len(v6CIDRs) > 0 {
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", "-t", "nat", "-S", "PREROUTING"); err == nil {
			st.ipv6NAT = true
			if err := m.installPluginChainLocked(ctx, "ip6tables", st.chain, st.spec, v6CIDRs); err != nil {
				if cleanup := m.removePluginChainLocked(ctx, "ip6tables", st.chain); cleanup != nil {
					return errors.Join(err, cleanup)
				}
				st.ipv6NAT = false
			}
		}
	}
	if len(st.spec.RedirectCIDRs) > 0 && !st.ipv4NAT && !st.ipv6NAT {
		return errors.New("当前固件不支持 IPv6 NAT，无法启用仅 IPv6 分流规则")
	}
	return nil
}

func (m *Manager) removeRedirectLocked(ctx context.Context, id string) error {
	chain := PluginChainName(id)
	st := m.pluginRedirects[id]
	var err error
	if st == nil || st.ipv4NAT {
		err = m.removePluginChainLocked(ctx, "iptables", chain)
	}
	if st != nil && st.ipv6NAT {
		err = errors.Join(err, m.removePluginChainLocked(ctx, "ip6tables", chain))
	}
	return err
}

// DetachPluginRedirect removes a single plugin's redirect chain cleanly.
func (m *Manager) DetachPluginRedirect(ctx context.Context, pluginID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.detachRedirectLocked(ctx, pluginID)
}

func (m *Manager) detachRedirectLocked(ctx context.Context, id string) error {
	if err := m.removeRedirectLocked(ctx, id); err != nil {
		if st := m.pluginRedirects[id]; st != nil {
			st.removing = true
		}
		return errors.Join(err, m.syncFwdGuardLocked(ctx))
	}
	delete(m.pluginRedirects, id)
	return m.syncFwdGuardLocked(ctx)
}

// DetachAllPluginRedirects removes host redirects and orphan chains in both NAT tables.
func (m *Manager) DetachAllPluginRedirects(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.pluginRedirects {
		st.removing = true
	}
	err := m.detachAllPluginRedirectsLocked(ctx)
	return errors.Join(err, m.syncFwdGuardLocked(ctx))
}

// PluginRedirectState reports whether a plugin currently has an active redirect chain.
func (m *Manager) PluginRedirectState(pluginID string) PluginRedirectStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.pluginRedirects[pluginID]
	if st == nil {
		return PluginRedirectStatus{}
	}
	return PluginRedirectStatus{Active: !st.failed, Chain: st.chain, IPv6NAT: st.ipv6NAT}
}

func (m *Manager) installPluginChainLocked(ctx context.Context, tool, chain string, spec PluginRedirectSpec, cidrs []string) error {
	exec := func(args ...string) error {
		_, err := m.backend.ExecFamily(ctx, tool, append([]string{"-t", "nat"}, args...)...)
		return err
	}
	if err := exec("-N", chain); err != nil {
		return err
	}
	excluded := pluginExcludedV4
	if tool == "ip6tables" {
		excluded = pluginExcludedV6
	}
	for _, cidr := range excluded {
		if err := exec("-A", chain, "-d", cidr, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if tool == "iptables" && m.o.LanCIDR != "" {
		if p, err := netip.ParsePrefix(m.o.LanCIDR); err == nil {
			if err := exec("-A", chain, "-d", p.Masked().String(), "-j", "RETURN"); err != nil {
				return err
			}
		}
	}
	// Protect DNS, DoT, DHCP, and vendor game-accelerator ports.
	for _, port := range []int{53, 853} {
		for _, proto := range []string{"tcp", "udp"} {
			if err := exec("-A", chain, "-p", proto, "--dport", strconv.Itoa(port), "-j", "RETURN"); err != nil {
				return err
			}
		}
	}
	udpSkip := []int{67, 68, 546, 547}
	udpSkip = append(udpSkip, m.o.UUDPorts...)
	for _, port := range udpSkip {
		if port > 0 {
			if err := exec("-A", chain, "-p", "udp", "--dport", strconv.Itoa(port), "-j", "RETURN"); err != nil {
				return err
			}
		}
	}
	// Respect paused and direct_clean devices.
	skipMACs := map[string]bool{}
	for mac := range m.paused {
		skipMACs[mac] = true
	}
	for _, d := range m.policy.Devices {
		if d.Role == model.RoleDirectClean {
			if norm, err := util.NormalizeMAC(d.MAC); err == nil {
				skipMACs[norm] = true
			}
		}
	}
	var sortedSkip []string
	for mac := range skipMACs {
		sortedSkip = append(sortedSkip, mac)
	}
	sort.Strings(sortedSkip)
	for _, mac := range sortedSkip {
		if err := exec("-A", chain, "-m", "mac", "--mac-source", mac, "-j", "RETURN"); err != nil {
			return err
		}
	}
	// Redirect TCP and/or UDP directly to plugin's standard listener port.
	// When RedirectCIDRs is set, only matching destinations are redirected so
	// other flows stay on the stock hardware offload path.
	emitRedirect := func(proto string, port int) error {
		if port <= 0 {
			return nil
		}
		if len(cidrs) == 0 {
			return exec("-A", chain, "-p", proto, "-j", "REDIRECT", "--to-ports", strconv.Itoa(port))
		}
		for _, cidr := range cidrs {
			if err := exec("-A", chain, "-p", proto, "-d", cidr, "-j", "REDIRECT", "--to-ports", strconv.Itoa(port)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := emitRedirect("tcp", spec.RedirectTCPPort); err != nil {
		return err
	}
	if err := emitRedirect("udp", spec.RedirectUDPPort); err != nil {
		return err
	}
	// Hook into PREROUTING on BrIface.
	st := m.pluginRedirects[spec.PluginID]
	st.jumps = 0
	if spec.Scope == "lan" {
		st.jumps = 1
		return exec("-A", "PREROUTING", "-i", m.o.BrIface, "-j", chain)
	}
	for _, mac := range spec.MACs {
		if skipMACs[mac] {
			continue
		}
		st.jumps++
		if err := exec("-A", "PREROUTING", "-i", m.o.BrIface, "-m", "mac", "--mac-source", mac, "-j", chain); err != nil {
			return err
		}
	}
	return nil
}

// Privileged plugins share the redirect prefix but own NAT on other hooks.
func protectedNATTarget(rule []string) string {
	switch rule[1] {
	case "POSTROUTING", "INPUT", "OUTPUT":
		return jumpTarget(rule)
	}
	return ""
}

// removePluginChainLocked deletes all PREROUTING jumps to chain and flushes/deletes
// chain using exact -S rule replay (never numeric -D, obeying 4B8 EMLINK rules).
func (m *Manager) removePluginChainLocked(ctx context.Context, tool, chain string) error {
	exec := func(args ...string) (string, error) {
		return m.backend.ExecFamily(ctx, tool, append([]string{"-t", "nat"}, args...)...)
	}
	out, err := exec("-S")
	if err != nil {
		return err
	}
	found := false
	var jumps, rules [][]string
	for _, line := range splitRules(out) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if f[0] == "-N" && f[1] == chain {
			found = true
		}
		if f[0] != "-A" {
			continue
		}
		// Check the full snapshot before deleting even the first jump.
		// This also protects targeted detaches and changes since the sweep.
		if protectedNATTarget(f) == chain {
			return nil
		}
		f[0] = "-D"
		if f[1] == "PREROUTING" && jumpTarget(f) == chain {
			jumps = append(jumps, f)
		} else if f[1] == chain {
			rules = append(rules, f)
		}
	}
	for _, jump := range jumps {
		if _, err := exec(jump...); err != nil {
			return err
		}
	}
	if !found {
		return nil
	}
	for _, f := range rules {
		if _, err := exec(f...); err != nil {
			return err
		}
	}
	_, err = exec("-X", chain)
	return err
}

func (m *Manager) detachAllPluginRedirectsLocked(ctx context.Context) error {
	var firstErr error
	for _, tool := range []string{"iptables", "ip6tables"} {
		out, err := m.backend.ExecFamily(ctx, tool, "-t", "nat", "-S")
		if err != nil {
			if tool == "iptables" {
				return err
			}
			for _, st := range m.pluginRedirects {
				if st.ipv6NAT {
					return errors.Join(firstErr, err)
				}
			}
			continue
		}
		// Privileged plugins share the prefix but own NAT chains on other
		// hooks. A reference there wins even if PREROUTING also jumps to it.
		var chains []string
		protected := map[string]bool{}
		for _, line := range splitRules(out) {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "-N":
				if strings.HasPrefix(fields[1], PluginChainPrefix) {
					chains = append(chains, fields[1])
				}
			case "-A":
				if target := protectedNATTarget(fields); strings.HasPrefix(target, PluginChainPrefix) {
					protected[target] = true
				}
			}
		}
		for _, chain := range chains {
			if protected[chain] {
				continue
			}
			if err := m.removePluginChainLocked(ctx, tool, chain); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr == nil {
		m.pluginRedirects = nil
	}
	return firstErr
}

// Reinstall after an owned teardown, or refresh in place after policy changes.
func (m *Manager) refreshRedirectsLocked(ctx context.Context, clean bool) error {
	ids := make([]string, 0, len(m.pluginRedirects))
	for id := range m.pluginRedirects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var result error
	for _, id := range ids {
		st := m.pluginRedirects[id]
		var err error
		if !clean {
			err = m.removeRedirectLocked(ctx, id)
		}
		if err == nil && st.removing {
			delete(m.pluginRedirects, id)
			continue
		}
		if err == nil {
			err = m.installRedirectLocked(ctx, st)
		}
		st.failed = err != nil
		if err != nil {
			if m.o.PluginRedirectFailed != nil {
				m.o.PluginRedirectFailed(id)
			}
			result = errors.Join(result, fmt.Errorf("plugin %s: %w", id, err))
		}
	}
	if len(ids) > 0 {
		if err := m.syncFwdGuardLocked(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", ChainFwdGuard, err))
		}
	}
	return result
}

// Check the whole table in one read per family. An all-paused device scope has no jump.
func (m *Manager) checkRedirectsLocked(ctx context.Context) error {
	if len(m.pluginRedirects) == 0 {
		return nil
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		var out string
		for _, st := range m.pluginRedirects {
			if st.removing || st.failed {
				return m.refreshRedirectsLocked(ctx, false)
			}
			if tool == "iptables" && !st.ipv4NAT {
				continue
			}
			if tool == "ip6tables" && !st.ipv6NAT {
				continue
			}
			if out == "" {
				var err error
				out, err = m.backend.ExecFamily(ctx, tool, "-t", "nat", "-S")
				if err != nil {
					return err
				}
			}
			n := 0
			for _, line := range splitRules(out) {
				if strings.HasPrefix(line, "-A PREROUTING ") && jumpTarget(strings.Fields(line)) == st.chain {
					n++
				}
			}
			if !hasChainRules(out, st.chain) || n != st.jumps {
				return m.refreshRedirectsLocked(ctx, false)
			}
		}
	}
	return nil
}
