package stewards

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// SideStoreIface is the virtual TUN interface name used to reflect LAN
	// packets addressed to 10.7.0.1 back to the originating iOS device.
	SideStoreIface = "sidestore"
	// SideStoreLocalIP is the router-side point-to-point address on the TUN.
	SideStoreLocalIP = "10.7.0.0"
	// SideStorePeerIP is the peer address expected by SideStore / LocalDevVPN.
	SideStorePeerIP = "10.7.0.1"
)

// SideStoreStatus describes the live state of the 10.7.0.1 LAN loopback
// reflector for iOS SideStore wireless refresh.
type SideStoreStatus struct {
	Enabled          bool   `json:"enabled"`
	Running          bool   `json:"running"`
	Supported        bool   `json:"supported"`
	Iface            string `json:"iface"`
	TargetIP         string `json:"target_ip"`
	PacketsReflected uint64 `json:"packets_reflected"`
	BytesReflected   uint64 `json:"bytes_reflected"`
	LastActive       string `json:"last_active,omitempty"`
	Error            string `json:"error,omitempty"`
}

// ReflectSideStorePacket swaps the IPv4 source and destination addresses of a
// valid packet destined to 10.7.0.1 so the kernel routes it back to the
// originating LAN client as if it came from 10.7.0.1.
//
// Swapping the two 32-bit addresses leaves both the IPv4 header checksum and
// TCP/UDP pseudo-header checksum invariant because 1's-complement addition is
// commutative.
func ReflectSideStorePacket(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	if pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return false
	}
	// Destination must be exactly 10.7.0.1.
	if pkt[16] != 10 || pkt[17] != 7 || pkt[18] != 0 || pkt[19] != 1 {
		return false
	}
	// Reject invalid, loopback, multicast/reserved or self-originated sources
	// to prevent spoofed or looping reflections.
	s0, s1, s2, s3 := pkt[12], pkt[13], pkt[14], pkt[15]
	if s0 == 0 || s0 == 127 || s0 >= 224 {
		return false
	}
	if s0 == 10 && s1 == 7 && s2 == 0 && s3 == 1 {
		return false
	}
	pkt[12], pkt[13], pkt[14], pkt[15] = 10, 7, 0, 1
	pkt[16], pkt[17], pkt[18], pkt[19] = s0, s1, s2, s3
	return true
}

// SideStoreReflector owns the optional "sidestore" TUN device, its scoped
// iptables FORWARD rules, and the packet reflector goroutine.
type SideStoreReflector struct {
	mu      sync.Mutex
	r       CmdRunner
	brIface string
	procSys string // defaults to "/proc/sys"; overridable in tests
	openTUN func(name string) (io.ReadWriteCloser, error)

	enabled    bool
	running    bool
	brFwdOwned bool
	lastErr    string

	tunFile  io.ReadWriteCloser
	stopping *atomic.Bool
	done     chan struct{}

	packets    atomic.Uint64
	bytes      atomic.Uint64
	lastActive atomic.Int64
}

// NewSideStoreReflector creates an idle SideStore reflector (stopped until
// Start is called).
func NewSideStoreReflector(r CmdRunner, brIface string) *SideStoreReflector {
	brIface = strings.TrimSpace(brIface)
	if brIface == "" {
		brIface = "br0"
	}
	return &SideStoreReflector{r: r, brIface: brIface}
}

// Status returns a lock-safe snapshot of the reflector state.
func (s *SideStoreReflector) Status() SideStoreStatus {
	s.mu.Lock()
	st := SideStoreStatus{
		Enabled:          s.enabled,
		Running:          s.running,
		Supported:        sideStoreSupported,
		Iface:            SideStoreIface,
		TargetIP:         SideStorePeerIP,
		PacketsReflected: s.packets.Load(),
		BytesReflected:   s.bytes.Load(),
		Error:            s.lastErr,
	}
	s.mu.Unlock()
	if ts := s.lastActive.Load(); ts > 0 {
		st.LastActive = time.Unix(ts, 0).UTC().Format(time.RFC3339)
	}
	return st
}

// Start creates the sidestore TUN interface, installs the scoped FORWARD rules
// and starts reflecting 10.7.0.1 traffic. It is idempotent when already running.
func (s *SideStoreReflector) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		s.enabled = true
		return nil
	}
	if err := s.startLocked(ctx); err != nil {
		s.enabled = false
		s.lastErr = err.Error()
		s.running = false
		return err
	}
	s.enabled = true
	s.lastErr = ""
	s.running = true
	return nil
}

// Stop terminates the reflector loop, removes the exact FORWARD rules and
// deletes the sidestore TUN interface.
func (s *SideStoreReflector) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = false
	err := s.stopLocked(ctx)
	s.running = false
	if err != nil {
		s.lastErr = err.Error()
	} else {
		s.lastErr = ""
	}
	return err
}

// Reconcile ensures the scoped FORWARD rules remain present if the stock
// router firewall reloads while the reflector is running.
func (s *SideStoreReflector) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return nil
	}
	return s.reconcileLocked(ctx)
}

// forwardRules returns the two canonical iptables v1.4.13 FORWARD rule specs
// (without -w/--wait, which iptables v1.4.13 rejects with exit status 2).
func (s *SideStoreReflector) forwardRules() [][]string {
	return [][]string{
		{"-d", SideStorePeerIP + "/32", "-i", s.brIface, "-o", SideStoreIface, "-j", "ACCEPT"},
		{"-s", SideStorePeerIP + "/32", "-i", SideStoreIface, "-o", s.brIface, "-j", "ACCEPT"},
	}
}

func isSideStorePeerIP(v string) bool {
	return v == SideStorePeerIP+"/32" || v == SideStorePeerIP
}

func sideStoreRuleKind(spec []string, brIface string) int {
	if len(spec) != 8 {
		return -1
	}
	var inIf, outIf, src, dst, target string
	for i := 0; i < len(spec); i += 2 {
		switch spec[i] {
		case "-i":
			if inIf != "" {
				return -1
			}
			inIf = spec[i+1]
		case "-o":
			if outIf != "" {
				return -1
			}
			outIf = spec[i+1]
		case "-s":
			if src != "" {
				return -1
			}
			src = spec[i+1]
		case "-d":
			if dst != "" {
				return -1
			}
			dst = spec[i+1]
		case "-j", "--jump":
			if target != "" {
				return -1
			}
			target = spec[i+1]
		default:
			return -1
		}
	}
	if target != "ACCEPT" {
		return -1
	}
	if inIf == brIface && outIf == SideStoreIface && isSideStorePeerIP(dst) && src == "" {
		return 0
	}
	if inIf == SideStoreIface && outIf == brIface && isSideStorePeerIP(src) && dst == "" {
		return 1
	}
	return -1
}

func isSideStoreForwardBarrier(target string) bool {
	switch target {
	case "IsolateLocalForward", "drop_no_nat", "fwforward", "ZTEPLUS_FWD_GUARD", "zone_lan_forward", "zone_wan_forward", "reject":
		return true
	default:
		return false
	}
}

func formatSideStoreIPTablesErr(action string, stderr []byte, err error) error {
	if msg := strings.TrimSpace(string(stderr)); msg != "" {
		return fmt.Errorf("sidestore: %s: %s (%w)", action, msg, err)
	}
	return fmt.Errorf("sidestore: %s: %w", action, err)
}

// ensureForwardRules reconciles the two SideStore FORWARD ACCEPT rules using
// only iptables v1.4.13-compatible flags (-t filter -S/-I/-D; never -w and
// never numeric -D).
func (s *SideStoreReflector) ensureForwardRules(ctx context.Context) error {
	if s.r == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	out, stderr, err := s.r.Run(ctx, "iptables", "-t", "filter", "-S", "FORWARD")
	if err != nil {
		return formatSideStoreIPTablesErr("读取 FORWARD 规则失败", stderr, err)
	}
	type matchedRule struct {
		idx  int
		spec []string
	}
	var found [2][]matchedRule
	barrierIdx := -1
	ruleIdx := 0
	for _, line := range splitLines(string(out)) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "FORWARD" {
			continue
		}
		if barrierIdx == -1 && isSideStoreForwardBarrier(jumpTo(toks)) {
			barrierIdx = ruleIdx
		}
		if kind := sideStoreRuleKind(toks[2:], s.brIface); kind >= 0 {
			found[kind] = append(found[kind], matchedRule{
				idx:  ruleIdx,
				spec: append([]string(nil), toks[2:]...),
			})
		}
		ruleIdx++
	}

	canonical := s.forwardRules()
	for kind := range canonical {
		matches := found[kind]
		if len(matches) == 1 && (barrierIdx == -1 || matches[0].idx < barrierIdx) {
			continue
		}
		allBeforeBarrier := len(matches) > 0
		if barrierIdx != -1 {
			for _, m := range matches {
				if m.idx >= barrierIdx {
					allBeforeBarrier = false
					break
				}
			}
		}
		if allBeforeBarrier {
			for _, m := range matches[1:] {
				delArgs := append([]string{"-t", "filter", "-D", "FORWARD"}, m.spec...)
				if _, stderr, err := s.r.Run(ctx, "iptables", delArgs...); err != nil {
					return formatSideStoreIPTablesErr("清理重复 FORWARD 规则失败", stderr, err)
				}
			}
			continue
		}
		// Delete any misplaced copies BEFORE inserting at head because
		// `iptables -D` removes the first matching spec in the chain.
		for _, m := range matches {
			delArgs := append([]string{"-t", "filter", "-D", "FORWARD"}, m.spec...)
			if _, stderr, err := s.r.Run(ctx, "iptables", delArgs...); err != nil {
				return formatSideStoreIPTablesErr("清理旧 FORWARD 规则失败", stderr, err)
			}
		}
		insArgs := append([]string{"-t", "filter", "-I", "FORWARD", "1"}, canonical[kind]...)
		if _, stderr, err := s.r.Run(ctx, "iptables", insArgs...); err != nil {
			return formatSideStoreIPTablesErr("添加 FORWARD 规则失败", stderr, err)
		}
	}
	return nil
}

// removeForwardRules removes every SideStore FORWARD rule by replaying its
// exact `iptables -S` spec (no -w, no numeric deletion).
func (s *SideStoreReflector) removeForwardRules(ctx context.Context) {
	if s.r == nil {
		return
	}
	if ctx == nil || ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}
	out, _, err := s.r.Run(ctx, "iptables", "-t", "filter", "-S", "FORWARD")
	if err != nil {
		return
	}
	for _, line := range splitLines(string(out)) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "FORWARD" {
			continue
		}
		if sideStoreRuleKind(toks[2:], s.brIface) < 0 {
			continue
		}
		delArgs := append([]string{"-t", "filter", "-D", "FORWARD"}, toks[2:]...)
		_, _, _ = s.r.Run(ctx, "iptables", delArgs...)
	}
}

func (s *SideStoreReflector) sysctlPath(rel string) string {
	root := s.procSys
	if root == "" {
		root = "/proc/sys"
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

// configureForwardSysctl enables per-interface IPv4 forwarding on sidestore and
// the LAN bridge without mutating global net.ipv4.ip_forward.
func (s *SideStoreReflector) configureForwardSysctl() {
	_ = os.WriteFile(s.sysctlPath("net/ipv4/conf/"+SideStoreIface+"/forwarding"), []byte("1\n"), 0o644)
	_ = os.WriteFile(s.sysctlPath("net/ipv4/conf/"+SideStoreIface+"/rp_filter"), []byte("0\n"), 0o644)
	brPath := s.sysctlPath("net/ipv4/conf/" + s.brIface + "/forwarding")
	if b, err := os.ReadFile(brPath); err == nil && strings.TrimSpace(string(b)) == "0" {
		if err := os.WriteFile(brPath, []byte("1\n"), 0o644); err == nil {
			s.brFwdOwned = true
		}
	}
}

func (s *SideStoreReflector) restoreForwardSysctl() {
	if !s.brFwdOwned {
		return
	}
	s.brFwdOwned = false
	if b, err := os.ReadFile(s.sysctlPath("net/ipv4/ip_forward")); err == nil && strings.TrimSpace(string(b)) != "0" {
		return
	}
	_ = os.WriteFile(s.sysctlPath("net/ipv4/conf/"+s.brIface+"/forwarding"), []byte("0\n"), 0o644)
}
