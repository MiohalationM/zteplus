package dataplane

import (
	"context"
	"log"
	"maps"
	"sort"
	"strconv"
	"strings"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

const accessChain = "ZTEPLUS_PAUSED"

// SyncAccess enforces per-device internet pause rules on forwarded LAN traffic
// and local router service ports.
func (m *Manager) SyncAccess(ctx context.Context, paused []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.engineBlockedErrLocked(); err != nil {
		return err
	}
	want := make(map[string]bool, len(paused))
	for _, mac := range paused {
		norm, err := util.NormalizeMAC(mac)
		if err != nil {
			return err
		}
		want[norm] = true
	}
	if err := m.syncAccessLocked(ctx, want); err != nil {
		return err
	}
	if maps.Equal(m.paused, want) {
		return nil
	}
	m.paused = want
	return m.refreshRedirectsLocked(ctx, false)
}

type accessStatus struct{ v4, v6 string }

// AccessStatus describes the last attempt to sync the rules. It does not
// claim that an existing hardware-offloaded connection has been interrupted.
func (m *Manager) AccessStatus() (string, string) {
	if status := m.accessSync.Load(); status != nil {
		return status.v4, status.v6
	}
	return "unknown", "unknown"
}

func (m *Manager) syncAccessLocked(ctx context.Context, want map[string]bool) error {
	status := &accessStatus{"failed", "unknown"}
	defer func() { m.accessSync.Store(status) }()
	if err := m.syncAccessFamily(ctx, "iptables", want); err != nil {
		return err
	}
	status.v4 = "applied"
	if err := ctx.Err(); err != nil {
		return err
	}
	// IPv6 access filtering is best effort: hosts without ip6tables or IPv6
	// netfilter tables must not break IPv4 pause enforcement.
	if !m.backend.HasIPv6(ctx) {
		status.v6 = "unavailable"
		log.Printf("dataplane: ip6tables unavailable, skipped %s v6 sync", accessChain)
		return nil
	}
	status.v6 = "applied"
	if err := m.syncAccessFamily(ctx, "ip6tables", want); err != nil {
		status.v6 = "failed"
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("dataplane: ip6tables %s sync failed (IPv4 active)", accessChain)
	}
	return nil
}

// accessTCPPortGroups returns sorted, deduplicated comma-separated port chunks
// (at most 15 ports per iptables multiport match) covering MixedPort,
// RedirPort, and every active per-device RoutePort.
func accessTCPPortGroups(o Options, mode model.Mode, p Policy) []string {
	seen := map[int]bool{}
	ports := make([]int, 0, 6)
	add := func(port int) {
		if port > 0 && port <= 65535 && !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	add(o.MixedPort)
	add(o.RedirPort)
	if mode == "" || mode == model.ModeHybrid || mode == model.ModeTunOnly {
		for _, d := range p.Devices {
			if d.RoutePort > 0 && (d.Role == model.RoleSmart || d.Role == model.RoleGlobal) {
				add(d.RoutePort)
			}
		}
	}
	sort.Ints(ports)
	const maxMultiport = 15
	var groups []string
	for i := 0; i < len(ports); i += maxMultiport {
		end := i + maxMultiport
		if end > len(ports) {
			end = len(ports)
		}
		parts := make([]string, 0, end-i)
		for _, port := range ports[i:end] {
			parts = append(parts, strconv.Itoa(port))
		}
		groups = append(groups, strings.Join(parts, ","))
	}
	return groups
}

func specHasNeg(toks []string, flag, value string) bool {
	for i := 0; i < len(toks)-2; i++ {
		if toks[i] == "!" && toks[i+1] == flag && toks[i+2] == value {
			return true
		}
		if toks[i] == flag && toks[i+1] == "!" && toks[i+2] == value {
			return true
		}
	}
	return false
}

func isAccessForwardJump(toks []string, bridge string) bool {
	return jumpTarget(toks) == accessChain && specHas(toks, "-i", bridge) && specHasNeg(toks, "-o", bridge)
}

func isAccessInputJump(toks []string, bridge, dports string) bool {
	return jumpTarget(toks) == accessChain &&
		specHas(toks, "-i", bridge) &&
		specHas(toks, "-p", "tcp") &&
		specHas(toks, "-m", "multiport") &&
		specHas(toks, "--dports", dports)
}

func (m *Manager) syncAccessFamily(ctx context.Context, tool string, want map[string]bool) error {
	call := func(args ...string) (string, error) { return m.backend.ExecFamily(ctx, tool, args...) }
	bridge := m.o.BrIface
	portGroups := accessTCPPortGroups(m.o, m.mode, m.policy)

	out, err := call("-S", accessChain)
	if err != nil {
		if len(want) == 0 {
			// Distinguish an absent chain from an unavailable table.
			_, err = call("-S", "FORWARD")
			return err
		}
		if _, err = call("-N", accessChain); err != nil {
			return err
		}
		out = ""
	}
	present := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		args := strings.Fields(line)
		if len(args) < 3 || args[0] != "-A" || args[1] != accessChain {
			continue
		}
		if len(args) == 8 && args[4] == "--mac-source" && args[7] == "DROP" {
			mac := strings.ToLower(args[5])
			if want[mac] && !present[mac] {
				present[mac] = true
				continue
			}
		}
		args[0] = "-D"
		if _, err := call(args...); err != nil {
			return err
		}
	}
	macs := make([]string, 0, len(want))
	for mac := range want {
		if !present[mac] {
			macs = append(macs, mac)
		}
	}
	sort.Strings(macs)
	for _, mac := range macs {
		if _, err := call("-A", accessChain, "-m", "mac", "--mac-source", mac, "-j", "DROP"); err != nil {
			return err
		}
	}

	if len(want) > 0 {
		// Sync FORWARD jump: insert first if missing, then prune stale/duplicate jumps.
		fwdOut, err := call("-S", "FORWARD")
		if err != nil {
			return err
		}
		hasFwd := false
		for _, line := range splitRules(fwdOut) {
			toks := strings.Fields(line)
			if len(toks) >= 4 && toks[0] == "-A" && toks[1] == "FORWARD" && isAccessForwardJump(toks, bridge) {
				hasFwd = true
				break
			}
		}
		if !hasFwd {
			if _, err := call("-I", "FORWARD", "-i", bridge, "!", "-o", bridge, "-j", accessChain); err != nil {
				return err
			}
			fwdOut, err = call("-S", "FORWARD")
			if err != nil {
				return err
			}
		}
		keptFwd := false
		for _, line := range splitRules(fwdOut) {
			toks := strings.Fields(line)
			if len(toks) < 4 || toks[0] != "-A" || toks[1] != "FORWARD" || jumpTarget(toks) != accessChain {
				continue
			}
			if isAccessForwardJump(toks, bridge) && !keptFwd {
				keptFwd = true
				continue
			}
			if _, err := call(append([]string{"-D", "FORWARD"}, toks[2:]...)...); err != nil {
				return err
			}
		}

		// Sync INPUT jumps covering MixedPort, RedirPort, and active per-device RoutePorts.
		// Insert new port jumps before pruning stale ones so there is no unguarded window.
		inOut, err := call("-S", "INPUT")
		if err != nil {
			return err
		}
		inserted := false
		for _, dports := range portGroups {
			found := false
			for _, line := range splitRules(inOut) {
				toks := strings.Fields(line)
				if len(toks) >= 4 && toks[0] == "-A" && toks[1] == "INPUT" && isAccessInputJump(toks, bridge, dports) {
					found = true
					break
				}
			}
			if !found {
				if _, err := call("-I", "INPUT", "-i", bridge, "-p", "tcp", "-m", "multiport", "--dports", dports, "-j", accessChain); err != nil {
					return err
				}
				inserted = true
			}
		}
		if inserted {
			inOut, err = call("-S", "INPUT")
			if err != nil {
				return err
			}
		}
		keptIn := make(map[string]bool, len(portGroups))
		for _, line := range splitRules(inOut) {
			toks := strings.Fields(line)
			if len(toks) < 4 || toks[0] != "-A" || toks[1] != "INPUT" || jumpTarget(toks) != accessChain {
				continue
			}
			matched := false
			for _, dports := range portGroups {
				if isAccessInputJump(toks, bridge, dports) && !keptIn[dports] {
					keptIn[dports] = true
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			if _, err := call(append([]string{"-D", "INPUT"}, toks[2:]...)...); err != nil {
				return err
			}
		}
		return nil
	}

	// Unpaused: remove every FORWARD/INPUT jump targeting accessChain by exact spec.
	for _, parent := range []string{"FORWARD", "INPUT"} {
		pOut, err := call("-S", parent)
		if err != nil {
			return err
		}
		for _, line := range splitRules(pOut) {
			toks := strings.Fields(line)
			if len(toks) < 4 || toks[0] != "-A" || toks[1] != parent || jumpTarget(toks) != accessChain {
				continue
			}
			if _, err := call(append([]string{"-D", parent}, toks[2:]...)...); err != nil {
				return err
			}
		}
	}
	_, err = call("-X", accessChain)
	return err
}
