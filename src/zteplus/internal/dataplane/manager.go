package dataplane

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// Chain names are fixed and exclusively owned by zteplus.
const (
	ChainDNSRedir  = "ZTEPLUS_DNS_REDIR"
	ChainTCPRedir  = "ZTEPLUS_TCP_REDIR"
	ChainUDPMark   = "ZTEPLUS_UDP_MARK"
	ChainFwdGuard  = "ZTEPLUS_FWD_GUARD"
	ChainSecGuard  = "ZTEPLUS_SEC_GUARD"
	ChainDNS6Guard = "ZTEPLUS_DNS6_GUARD"
)

type chainRef struct {
	Table string
	Chain string
}

// captureChains are removed by bypass/explicit and by the emergency cleanup.
var captureChains = []chainRef{
	{"nat", ChainDNSRedir},
	{"nat", ChainTCPRedir},
	{"mangle", ChainUDPMark},
	{"filter", ChainFwdGuard},
}

var secGuardChain = chainRef{"filter", ChainSecGuard}

// captureJumps is the parent-chain set that can hold only our jump rules.
var captureJumps = []struct {
	Table  string
	Parent string
	Chain  string
}{
	{"nat", "PREROUTING", ChainDNSRedir},
	{"nat", "PREROUTING", ChainTCPRedir},
	{"mangle", "PREROUTING", ChainUDPMark},
	{"filter", "FORWARD", ChainFwdGuard},
}

// PrivateCIDRs must never be redirected; LAN services, multicast and
// link-local stay on the stock FFE/NPU path.
var PrivateCIDRs = []string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

// DeviceRule is one MAC -> role assignment.
type DeviceRule struct {
	RoutePort     int
	MAC           string
	Role          model.Role
	AdblockBypass bool
}

// Policy is the dataplane view of device-policy.
type Policy struct {
	Devices          []DeviceRule
	DefaultRole      model.Role
	StandaloneDNS    bool // true in ModeBypass/ModeExplicit when :1054 should capture LAN DNS
	AdblockFiltering bool // true when Adblock filtering is enabled (gates AdblockBypass in StandaloneDNS)
}

// Options are immutable wiring parameters.
type Options struct {
	BrIface              string
	WanIface             string
	LanCIDR              string
	FakeIPCIDR           string
	TunName              string
	FwMark               string
	RouteTable           int
	RulePref             int
	DNSFakePort          int
	DNSFilteredPort      int
	DNSRealPort          int
	ConsolePort          int
	RedirPort            int
	MixedPort            int
	UUDPorts             []int
	AntiDOT              bool
	QuicReject           bool
	DefaultRole          model.Role
	StateFile            string
	Alert                func(string)
	PluginRedirectFailed func(string) // Called under the dataplane lock. Must not re-enter it.
	// DNSGuardEnabled reports whether the real-IP adblock resolver is usable.
	// When false, adblock-only devices fall back to the stock dnsmasq path.
	DNSGuardEnabled bool
	// Backend optionally overrides the packet-filter backend (defaults to
	// legacy iptables/ip6tables backed by Runner).
	Backend Backend
}

// DefaultOptions mirrors config.Default().Dataplane / Proxy.
func DefaultOptions() Options {
	return Options{
		BrIface:     "br0",
		LanCIDR:     "192.168.5.0/24",
		FakeIPCIDR:  "198.18.0.0/16",
		TunName:     "tun0",
		FwMark:      "0x00100000",
		RouteTable:  1000,
		RulePref:    100,
		DNSFakePort: 1053,
		DNSRealPort: 1054,
		ConsolePort: 9099,
		RedirPort:   7892,
		MixedPort:   7890,
		UUDPorts:    []int{14554, 16363},
		QuicReject:  true,
		DefaultRole: model.RoleSmart,
		// The production resolver is started before capture attaches.
		DNSGuardEnabled: true,
		StateFile:       filepath.Join(os.TempDir(), "zteplus-ipforward-owned"),
	}
}

// Snapshot is a read-only view for /api/v1/security/status and diagnostics.
type Snapshot struct {
	Mode             model.Mode `json:"mode"`
	Applied          bool       `json:"applied"`
	DNSCapture       bool       `json:"dns_capture"`
	SecGuard         bool       `json:"sec_guard"`
	IPForwardOwned   bool       `json:"ip_forward_owned"`
	IPForwardValue   string     `json:"ip_forward_value,omitempty"`
	ReservationInUse bool       `json:"reservation_in_use"`
	Aborted          bool       `json:"aborted"`
	LastError        string     `json:"last_error,omitempty"`
	LastApply        time.Time  `json:"last_apply,omitempty"`
}

// ErrEngineCheckFailed is the base error returned when VerifyEngine failed.
const errEngineCheckFailedMsg = "iptables 引擎校验失败，已禁止写入数据面规则，仅保留控制台诊断"

// Manager serialises all dataplane mutations with a mutex.  zteplus runs a
// single goroutine that applies changes; readers only call Snapshot/Check.
type Manager struct {
	pluginRedirects map[string]*pluginRedirectState
	mu              sync.Mutex
	r               Runner
	backend         Backend
	sys             Sysctl
	o               Options
	mode            model.Mode
	policy          Policy
	paused          map[string]bool
	accessSync      atomic.Pointer[accessStatus]
	applied         bool
	aborted         bool
	teardownPending bool
	lastErr         string
	last            time.Time
	ipOwned         bool
	alert           func(string)
	engineFailed    bool
	engineErr       string
}

// New creates a dataplane manager.
func New(r Runner, sys Sysctl, o Options) *Manager {
	if r == nil {
		r = ExecRunner{}
	}
	if sys == nil {
		sys = ProcSysctl{}
	}
	if o.BrIface == "" {
		o.BrIface = "br0"
	}
	if o.LanCIDR == "" {
		o.LanCIDR = "192.168.5.0/24"
	}
	if o.UUDPorts == nil {
		o.UUDPorts = []int{14554, 16363}
	}
	if o.DefaultRole == "" {
		o.DefaultRole = model.RoleSmart
	}
	if o.ConsolePort <= 0 {
		o.ConsolePort = 9099
	}
	if o.DNSFakePort <= 0 {
		o.DNSFakePort = 1053
	}
	if o.DNSRealPort <= 0 {
		o.DNSRealPort = 1054
	}
	if o.StateFile == "" {
		o.StateFile = filepath.Join(os.TempDir(), "zteplus-ipforward-owned")
	}
	backend := o.Backend
	if backend == nil {
		backend = newIPTablesBackend(r)
	}
	m := &Manager{r: r, backend: backend, sys: sys, o: o, alert: o.Alert}
	if markerExists(m.o.StateFile) {
		m.ipOwned = true
	}
	return m
}

func markerExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// BackendName returns the active packet-filter backend identifier.
func (m *Manager) BackendName() string {
	if m.backend == nil {
		return "iptables"
	}
	return m.backend.Name()
}

func (m *Manager) iptCtx(ctx context.Context, table string, args ...string) (string, error) {
	return m.backend.ExecTable(ctx, table, args...)
}

func (m *Manager) ip(args ...string) (string, error) {
	return m.backend.ExecIP(context.Background(), args...)
}

// VerifyEngine checks the ROM iptables generation without mutating anything.
// If verification fails, the manager enters a fail-closed state that refuses
// subsequent iptables mutations until a subsequent VerifyEngine call succeeds.
func (m *Manager) VerifyEngine(ctx context.Context) error {
	if err := m.backend.VerifyVersion(ctx); err != nil {
		m.mu.Lock()
		m.engineFailed = true
		m.engineErr = err.Error()
		m.mode = model.ModeBypass
		m.applied = false
		m.aborted = true
		m.teardownPending = false
		m.lastErr = errEngineCheckFailedMsg + ": " + err.Error()
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	m.engineFailed = false
	m.engineErr = ""
	m.mu.Unlock()
	return nil
}

// EngineFailed reports whether VerifyEngine has explicitly failed.
func (m *Manager) EngineFailed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.engineFailed
}

func (m *Manager) engineBlockedErrLocked() error {
	if !m.engineFailed {
		return nil
	}
	if m.engineErr != "" {
		return fmt.Errorf("%s: %s", errEngineCheckFailedMsg, m.engineErr)
	}
	return errors.New(errEngineCheckFailedMsg)
}

// Apply converges the kernel to mode+policy.  On any failure it tears the
// capture rules down again (stock direct + stock DNS), preserving SEC_GUARD.
func (m *Manager) Apply(ctx context.Context, mode model.Mode, policy Policy) error {
	m.mu.Lock()
	err := m.applyLocked(ctx, mode, policy)
	var accessErr error
	if err == nil && len(m.paused) > 0 {
		// Re-sync paused-device INPUT rules so added/changed/removed dynamic
		// per-device RoutePorts are blocked immediately.
		accessErr = m.syncAccessLocked(ctx, m.paused)
		if accessErr != nil {
			m.lastErr = accessErr.Error()
		}
	}
	alert := m.alert
	m.mu.Unlock()
	if err != nil && alert != nil {
		alert("dataplane apply failed, kept stock direct path: " + err.Error())
	} else if accessErr != nil && alert != nil {
		alert("dataplane paused-device port sync failed: " + accessErr.Error())
	}
	if err != nil {
		return err
	}
	return accessErr
}

func (m *Manager) applyLocked(ctx context.Context, mode model.Mode, policy Policy) error {
	saved := m.pluginRedirects
	err := m.applyBaseLocked(ctx, mode, policy)
	m.pluginRedirects = saved
	if err != nil {
		for id, st := range saved {
			st.failed = true
			if m.o.PluginRedirectFailed != nil {
				m.o.PluginRedirectFailed(id)
			}
		}
		return err
	}
	return m.refreshRedirectsLocked(ctx, true)
}

func (m *Manager) applyBaseLocked(ctx context.Context, mode model.Mode, policy Policy) error {
	if err := m.engineBlockedErrLocked(); err != nil {
		m.applied = false
		m.aborted = true
		m.lastErr = err.Error()
		return err
	}
	if !mode.Valid() {
		return fmt.Errorf("dataplane: invalid mode %q", mode)
	}
	m.lastErr = ""

	// SEC_GUARD is independent of proxy mode.  A failure here must never block
	// the emergency bypass path below.
	secErr := m.ensureSecGuardLocked(ctx)

	isDirectTarget := mode == model.ModeBypass && !policy.StandaloneDNS
	if isDirectTarget {
		// Record the direct/bypass target BEFORE teardown so even if
		// teardownCaptureLocked partially fails, subsequent Reconcile calls
		// only retry cleanup.
		m.mode = mode
		m.policy = policy
		m.applied = false
		m.aborted = false
		m.teardownPending = true
	}

	if mode != model.ModeBypass {
		return fmt.Errorf("dataplane: proxy mode %q is disabled in this build; only bypass/direct is supported", mode)
	}

	// Starting from a clean capture state avoids stale per-MAC rules after a
	// device role edit and safely removes any leftover legacy proxy chains.
	if err := m.teardownCaptureLocked(ctx); err != nil {
		m.lastErr = err.Error()
		m.last = time.Now()
		if !isDirectTarget {
			m.mode, m.policy, m.applied, m.aborted = mode, policy, false, true
		}
		return err
	}
	m.teardownPending = false

	if !policy.StandaloneDNS {
		m.mode, m.policy, m.applied, m.aborted = mode, policy, true, false
		m.last = time.Now()
		if secErr != nil {
			m.lastErr = secErr.Error()
		}
		return nil
	}
	if secErr != nil {
		m.lastErr = secErr.Error()
		m.mode, m.policy, m.applied, m.aborted = mode, policy, false, true
		m.last = time.Now()
		return secErr
	}
	if err := m.applyStandaloneDNSLocked(ctx, policy); err != nil {
		_ = m.teardownCaptureLocked(context.Background())
		m.aborted = true
		m.lastErr = err.Error()
		m.mode, m.policy, m.applied = mode, policy, false
		m.last = time.Now()
		return err
	}
	m.mode, m.policy, m.applied, m.aborted = mode, policy, true, false
	m.last = time.Now()
	return nil
}

func (m *Manager) applyStandaloneDNSLocked(ctx context.Context, policy Policy) error {
	// --- nat: standalone DNS capture only (tcp+udp:53 -> :1054) ---
	if err := m.ensureChainLocked(ctx, "nat", ChainDNSRedir); err != nil {
		return err
	}
	for _, proto := range []string{"udp", "tcp"} {
		if err := m.ensureJumpLocked(ctx, "nat", "PREROUTING", ChainDNSRedir,
			[]string{"-i", m.o.BrIface, "-p", proto, "--dport", "53"}); err != nil {
			return err
		}
	}
	for _, spec := range buildStandaloneDNSRules(m.o, policy) {
		if err := m.addLocked(ctx, "nat", ChainDNSRedir, spec); err != nil {
			return err
		}
	}

	// --- filter: AntiDOT guard ONLY when AntiDOT is enabled ---
	if m.o.AntiDOT {
		if err := m.ensureChainLocked(ctx, "filter", ChainFwdGuard); err != nil {
			return err
		}
		if err := m.ensureJumpLocked(ctx, "filter", "FORWARD", ChainFwdGuard,
			[]string{"-i", m.o.BrIface}); err != nil {
			return err
		}
		for _, spec := range buildStandaloneFwdGuardRules(m.o, policy) {
			if err := m.addLocked(ctx, "filter", ChainFwdGuard, spec); err != nil {
				return err
			}
		}
	}
	m.applyDNS6GuardLocked(ctx, policy, true)
	return nil
}

func standaloneDeviceExempt(d DeviceRule, p Policy) bool {
	if d.Role == model.RoleDirectClean {
		return true
	}
	return d.AdblockBypass && p.AdblockFiltering
}

func buildStandaloneDNSRules(o Options, p Policy) [][]string {
	rules := [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
	}
	for _, d := range p.Devices {
		if standaloneDeviceExempt(d, p) {
			rules = append(rules, macReturn(d.MAC))
			continue
		}
		rules = append(rules, macRedirect(d.MAC, o.DNSRealPort)...)
	}
	if p.DefaultRole != model.RoleDirectClean {
		rules = append(rules, redirectSpecs(nil, o.DNSRealPort)...)
	}
	return rules
}

func buildStandaloneFwdGuardRules(o Options, p Policy) [][]string {
	rules := [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
	}
	for _, cidr := range PrivateCIDRs {
		rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
	}
	if o.AntiDOT {
		for _, d := range p.Devices {
			if standaloneDeviceExempt(d, p) {
				rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-p", "tcp", "--dport", "853", "-j", "RETURN"})
			} else if p.DefaultRole == model.RoleDirectClean {
				rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-p", "tcp", "--dport", "853", "-j", "REJECT"})
			}
		}
		// Never block TCP 853 globally when the default role is direct_clean:
		// direct_clean devices must retain unmodified stock DNS / Private DNS.
		if p.DefaultRole != model.RoleDirectClean {
			rules = append(rules, []string{"-p", "tcp", "--dport", "853", "-j", "REJECT"})
		}
	}
	return rules
}

func macReturn(mac string) []string {
	return []string{"-m", "mac", "--mac-source", mac, "-j", "RETURN"}
}

// buildDNS6GuardRules returns the ip6tables filter rules for ZTEPLUS_DNS6_GUARD.
// Plain "-j REJECT" emits icmp6-port-unreachable on Linux (including v1.4.13),
// making LAN clients immediately fall back from the router's RA/DHCPv6 DNS
// (e.g. fe80::5) to IPv4 :53 where ZTEPlus enforces local DNS and adblock.
func buildDNS6GuardRules(o Options, p Policy) (rules [][]string, needGuard bool) {
	rules = [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
	}
	hasReject := false
	for _, d := range p.Devices {
		if standaloneDeviceExempt(d, p) {
			rules = append(rules, macReturn(d.MAC))
		} else if p.DefaultRole == model.RoleDirectClean {
			rules = append(rules,
				[]string{"-p", "udp", "-m", "mac", "--mac-source", d.MAC, "--dport", "53", "-j", "REJECT"},
				[]string{"-p", "tcp", "-m", "mac", "--mac-source", d.MAC, "--dport", "53", "-j", "REJECT"},
			)
			if o.AntiDOT {
				rules = append(rules, []string{"-p", "tcp", "-m", "mac", "--mac-source", d.MAC, "--dport", "853", "-j", "REJECT"})
			}
			hasReject = true
		}
	}
	if p.DefaultRole != model.RoleDirectClean {
		rules = append(rules,
			[]string{"-p", "udp", "--dport", "53", "-j", "REJECT"},
			[]string{"-p", "tcp", "--dport", "53", "-j", "REJECT"},
		)
		if o.AntiDOT {
			rules = append(rules, []string{"-p", "tcp", "--dport", "853", "-j", "REJECT"})
		}
		hasReject = true
	}
	return rules, hasReject
}

type dns6Jump struct {
	parent string
	spec   []string
}

func dns6GuardJumps(o Options) []dns6Jump {
	jumps := []dns6Jump{
		{parent: "INPUT", spec: []string{"-i", o.BrIface, "-p", "udp", "--dport", "53", "-j", ChainDNS6Guard}},
		{parent: "INPUT", spec: []string{"-i", o.BrIface, "-p", "tcp", "--dport", "53", "-j", ChainDNS6Guard}},
		{parent: "FORWARD", spec: []string{"-i", o.BrIface, "-p", "udp", "--dport", "53", "-j", ChainDNS6Guard}},
		{parent: "FORWARD", spec: []string{"-i", o.BrIface, "-p", "tcp", "--dport", "53", "-j", ChainDNS6Guard}},
	}
	if o.AntiDOT {
		jumps = append(jumps, dns6Jump{
			parent: "FORWARD",
			spec:   []string{"-i", o.BrIface, "-p", "tcp", "--dport", "853", "-j", ChainDNS6Guard},
		})
	}
	return jumps
}

// canonicalDNS6Rule normalizes harmless formatting differences introduced by
// ip6tables v1.4.13 -S (implicit -m udp/tcp, default --reject-with, 0x0 mark,
// MAC casing) so health checks do not trigger spurious 30 s rebuilds.
func canonicalDNS6Rule(toks []string) string {
	out := make([]string, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		if tok == "-m" && i+1 < len(toks) && (toks[i+1] == "udp" || toks[i+1] == "tcp") {
			i++
			continue
		}
		if tok == "--reject-with" && i+1 < len(toks) && toks[i+1] == "icmp6-port-unreachable" {
			i++
			continue
		}
		if tok == "--mark" && i+1 < len(toks) && (toks[i+1] == "0x0" || toks[i+1] == "0x0/0xffffffff") {
			out = append(out, tok, "0/0xffffffff")
			i++
			continue
		}
		if tok == "--mac-source" && i+1 < len(toks) {
			out = append(out, tok, strings.ToLower(toks[i+1]))
			i++
			continue
		}
		out = append(out, tok)
	}
	return strings.Join(out, " ")
}

// applyDNS6GuardLocked installs or updates ZTEPLUS_DNS6_GUARD in ip6tables
// filter.  It is strictly best-effort and never fails the IPv4 dataplane.
func (m *Manager) applyDNS6GuardLocked(ctx context.Context, policy Policy, _ bool) {
	if err := ctx.Err(); err != nil {
		return
	}
	if !m.backend.HasIPv6(ctx) {
		return
	}
	rules, needGuard := buildDNS6GuardRules(m.o, policy)
	if !needGuard {
		m.teardownDNS6GuardLocked(ctx)
		return
	}
	out, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", ChainDNS6Guard)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", "-N", ChainDNS6Guard); err != nil {
			return
		}
		out = ""
	}
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != ChainDNS6Guard {
			continue
		}
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", ChainDNS6Guard}, toks[2:]...)...); err != nil {
			return
		}
	}
	for _, spec := range rules {
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-A", ChainDNS6Guard}, spec...)...); err != nil {
			m.teardownDNS6GuardLocked(ctx)
			return
		}
	}
	jumpsByParent := map[string][]string{}
	for _, j := range dns6GuardJumps(m.o) {
		jumpsByParent[j.parent] = append(jumpsByParent[j.parent], strings.Join(j.spec, " "))
	}
	for _, parent := range []string{"INPUT", "FORWARD"} {
		wantSpecs := jumpsByParent[parent]
		pOut, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			return
		}
		for _, want := range wantSpecs {
			found := false
			for _, line := range splitRules(pOut) {
				toks := strings.Fields(line)
				if len(toks) >= 4 && toks[0] == "-A" && toks[1] == parent && canonicalDNS6Rule(toks[2:]) == want {
					found = true
					break
				}
			}
			if !found {
				args := append([]string{"-A", parent}, strings.Fields(want)...)
				if _, err := m.backend.ExecFamily(ctx, "ip6tables", args...); err != nil {
					return
				}
			}
		}
		pOut2, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			return
		}
		wantSet := make(map[string]bool, len(wantSpecs))
		for _, w := range wantSpecs {
			wantSet[w] = true
		}
		kept := make(map[string]bool, len(wantSpecs))
		for _, line := range splitRules(pOut2) {
			toks := strings.Fields(line)
			if len(toks) < 4 || toks[0] != "-A" || toks[1] != parent || jumpTarget(toks) != ChainDNS6Guard {
				continue
			}
			canon := canonicalDNS6Rule(toks[2:])
			if wantSet[canon] && !kept[canon] {
				kept[canon] = true
				continue
			}
			_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", parent}, toks[2:]...)...)
		}
	}
}

// teardownDNS6GuardLocked removes ZTEPLUS_DNS6_GUARD jumps and chain from
// ip6tables filter.  Strictly best-effort; never fails the IPv4 dataplane.
func (m *Manager) teardownDNS6GuardLocked(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	if !m.backend.HasIPv6(ctx) {
		return
	}
	for _, parent := range []string{"INPUT", "FORWARD"} {
		out, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			continue
		}
		for _, line := range splitRules(out) {
			toks := strings.Fields(line)
			if len(toks) < 4 || toks[0] != "-A" || toks[1] != parent || jumpTarget(toks) != ChainDNS6Guard {
				continue
			}
			_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", parent}, toks[2:]...)...)
		}
	}
	out, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", ChainDNS6Guard)
	if err != nil {
		return
	}
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != ChainDNS6Guard {
			continue
		}
		_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", ChainDNS6Guard}, toks[2:]...)...)
	}
	_, _ = m.backend.ExecFamily(ctx, "ip6tables", "-X", ChainDNS6Guard)
}

func (m *Manager) hasStaleDNS6GuardLocked(ctx context.Context) bool {
	if !m.backend.HasIPv6(ctx) {
		return false
	}
	for _, parent := range []string{"INPUT", "FORWARD"} {
		out, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			return false
		}
		for _, line := range splitRules(out) {
			toks := strings.Fields(line)
			if len(toks) >= 4 && toks[0] == "-A" && toks[1] == parent && jumpTarget(toks) == ChainDNS6Guard {
				return true
			}
		}
	}
	if _, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", ChainDNS6Guard); err == nil {
		return true
	}
	return false
}

// dns6GuardHealthyLocked checks whether ZTEPLUS_DNS6_GUARD matches the desired
// state.  Returns true when ip6tables is unavailable or unusable so Reconcile
// stays silent and never disturbs a healthy IPv4 dataplane.
func (m *Manager) dns6GuardHealthyLocked(ctx context.Context, _ bool) bool {
	if !m.backend.HasIPv6(ctx) {
		return true
	}
	rules, needGuard := buildDNS6GuardRules(m.o, m.policy)
	parentOut := make(map[string]string, 2)
	for _, parent := range []string{"INPUT", "FORWARD"} {
		out, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			return true
		}
		parentOut[parent] = out
	}
	chainOut, chainErr := m.backend.ExecFamily(ctx, "ip6tables", "-S", ChainDNS6Guard)
	if !needGuard {
		for _, parent := range []string{"INPUT", "FORWARD"} {
			for _, line := range splitRules(parentOut[parent]) {
				toks := strings.Fields(line)
				if len(toks) >= 4 && toks[0] == "-A" && toks[1] == parent && jumpTarget(toks) == ChainDNS6Guard {
					return false
				}
			}
		}
		return chainErr != nil
	}
	if chainErr != nil {
		return false
	}
	var have []string
	for _, line := range splitRules(chainOut) {
		toks := strings.Fields(line)
		if len(toks) >= 3 && toks[0] == "-A" && toks[1] == ChainDNS6Guard {
			have = append(have, canonicalDNS6Rule(toks[2:]))
		}
	}
	if len(have) != len(rules) {
		return false
	}
	for i := range rules {
		if have[i] != canonicalDNS6Rule(rules[i]) {
			return false
		}
	}
	jumpsByParent := map[string]map[string]bool{
		"INPUT":   {},
		"FORWARD": {},
	}
	for _, j := range dns6GuardJumps(m.o) {
		jumpsByParent[j.parent][strings.Join(j.spec, " ")] = true
	}
	for _, parent := range []string{"INPUT", "FORWARD"} {
		wantSet := jumpsByParent[parent]
		seen := make(map[string]bool, len(wantSet))
		for _, line := range splitRules(parentOut[parent]) {
			toks := strings.Fields(line)
			if len(toks) < 4 || toks[0] != "-A" || toks[1] != parent || jumpTarget(toks) != ChainDNS6Guard {
				continue
			}
			canon := canonicalDNS6Rule(toks[2:])
			if !wantSet[canon] || seen[canon] {
				return false
			}
			seen[canon] = true
		}
		if len(seen) != len(wantSet) {
			return false
		}
	}
	return true
}

func macRedirect(mac string, port int) [][]string {
	// iptables 1.4.13 (4B8) rejects --to-ports without an explicit protocol,
	// even when the parent jump already matched it.  Emit one rule per L4
	// protocol so UDP and TCP DNS both reach the resolver.
	return redirectSpecs([]string{"-m", "mac", "--mac-source", mac}, port)
}

func redirectSpecs(base []string, port int) [][]string {
	out := make([][]string, 0, 2)
	for _, proto := range []string{"tcp", "udp"} {
		spec := append([]string{"-p", proto}, base...)
		spec = append(spec, "-j", "REDIRECT", "--to-ports", strconv.Itoa(port))
		out = append(out, spec)
	}
	return out
}

// SetDNSGuardEnabled updates the resolver availability bit used by the policy.
func (m *Manager) SetDNSGuardEnabled(enabled bool) {
	m.mu.Lock()
	m.o.DNSGuardEnabled = enabled
	m.mu.Unlock()
}

// SetBypassGuards updates the anti-DoT / QUIC-reject switches.  When capture is
// currently applied the rules are regenerated immediately so the change takes
// effect without a mode switch.  If rule regeneration fails, the previous
// options and kernel rules are restored atomically.
func (m *Manager) SetBypassGuards(ctx context.Context, antiDOT, quicReject bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.o.AntiDOT == antiDOT && m.o.QuicReject == quicReject {
		return nil
	}
	prevAntiDOT, prevQuicReject := m.o.AntiDOT, m.o.QuicReject
	m.o.AntiDOT, m.o.QuicReject = antiDOT, quicReject
	if !m.applied || m.aborted {
		return nil
	}
	needApply := m.isStandaloneDNSLocked() && prevAntiDOT != antiDOT
	if !needApply {
		return nil
	}
	if err := m.applyLocked(ctx, m.mode, m.policy); err != nil {
		m.o.AntiDOT, m.o.QuicReject = prevAntiDOT, prevQuicReject
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 10*time.Second)
		defer cancel()
		if rbErr := m.applyLocked(rbCtx, m.mode, m.policy); rbErr != nil {
			return errors.Join(err, rbErr)
		}
		return err
	}
	return nil
}

// secGuardPorts returns the comma-separated multiport sets protected from
// non-LAN access: stock custom_webd, the console, and both DNS resolvers.
func (m *Manager) secGuardPorts() (tcp, udp string) {
	uniq := func(ports ...int) string {
		seen := map[int]bool{}
		out := make([]int, 0, len(ports))
		for _, p := range ports {
			if p > 0 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		sort.Ints(out)
		s := make([]string, len(out))
		for i, p := range out {
			s[i] = strconv.Itoa(p)
		}
		return strings.Join(s, ",")
	}
	tcp = uniq(8085, 8086, m.o.ConsolePort, m.o.DNSFakePort, m.o.DNSRealPort, m.o.DNSFilteredPort)
	udp = uniq(m.o.DNSFakePort, m.o.DNSRealPort, m.o.DNSFilteredPort)
	return tcp, udp
}

// secGuardBody is the exact owned rule set of ZTEPLUS_SEC_GUARD.
func secGuardBody(lanCIDR string) [][]string {
	return [][]string{
		{"-i", "lo", "-j", "RETURN"},
		{"-s", lanCIDR, "-j", "RETURN"},
		{"-j", "DROP"},
	}
}

func (m *Manager) secGuardBodyHealthyLocked(ctx context.Context) bool {
	out, err := m.iptCtx(ctx, "filter", "-S", ChainSecGuard)
	if err != nil {
		return false
	}
	var body []string
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != ChainSecGuard {
			continue
		}
		body = append(body, strings.Join(toks[2:], " "))
	}
	want := secGuardBody(m.o.LanCIDR)
	if len(body) != len(want) {
		return false
	}
	for i := range want {
		if body[i] != strings.Join(want[i], " ") {
			return false
		}
	}
	return true
}

func isSecGuardTCPJump(toks []string, tcp string) bool {
	return specHas(toks, "-p", "tcp") && specHas(toks, "-m", "multiport") && specHas(toks, "--dports", tcp)
}

func isSecGuardUDPJump(toks []string, udp string) bool {
	return udp != "" && specHas(toks, "-p", "udp") && specHas(toks, "-m", "multiport") && specHas(toks, "--dports", udp)
}

// secGuardHealthyLocked reports whether the existing guard is exactly the
// expected rule set and INPUT jumps (with no stale or duplicate jumps).
// A healthy guard is never rebuilt, so the 30 s reconciler causes no flush window at all.
func (m *Manager) secGuardHealthyLocked(ctx context.Context) bool {
	if !m.secGuardBodyHealthyLocked(ctx) {
		return false
	}
	tcp, udp := m.secGuardPorts()
	in, err := m.iptCtx(ctx, "filter", "-S", "INPUT")
	if err != nil {
		return false
	}
	tcpCount, udpCount, staleCount := 0, 0, 0
	for _, line := range splitRules(in) {
		toks := strings.Fields(line)
		if jumpTarget(toks) != ChainSecGuard {
			continue
		}
		switch {
		case isSecGuardTCPJump(toks, tcp):
			tcpCount++
		case isSecGuardUDPJump(toks, udp):
			udpCount++
		default:
			staleCount++
		}
	}
	wantUDP := 0
	if udp != "" {
		wantUDP = 1
	}
	return tcpCount == 1 && udpCount == wantUDP && staleCount == 0
}

func (m *Manager) ensureSecGuardLocked(ctx context.Context) error {
	if err := m.ensureChainLocked(ctx, "filter", ChainSecGuard); err != nil {
		return err
	}
	if m.secGuardHealthyLocked(ctx) {
		m.ensureSecGuard6(ctx)
		return nil
	}
	if !m.secGuardBodyHealthyLocked(ctx) {
		if err := m.flushChainLocked(ctx, "filter", ChainSecGuard); err != nil {
			return err
		}
		for _, spec := range secGuardBody(m.o.LanCIDR) {
			if err := m.addLocked(ctx, "filter", ChainSecGuard, spec); err != nil {
				return err
			}
		}
	}
	tcp, udp := m.secGuardPorts()
	if err := m.ensureJumpLocked(ctx, "filter", "INPUT", ChainSecGuard,
		[]string{"-p", "tcp", "-m", "multiport", "--dports", tcp}); err != nil {
		return err
	}
	if udp != "" {
		if err := m.ensureJumpLocked(ctx, "filter", "INPUT", ChainSecGuard,
			[]string{"-p", "udp", "-m", "multiport", "--dports", udp}); err != nil {
			return err
		}
	}
	// Prune stale pre-upgrade or duplicate INPUT jumps after the current jumps are live.
	if in, err := m.iptCtx(ctx, "filter", "-S", "INPUT"); err == nil {
		keptTCP, keptUDP := false, false
		for _, line := range splitRules(in) {
			toks := strings.Fields(line)
			if len(toks) < 3 || toks[0] != "-A" || toks[1] != "INPUT" || jumpTarget(toks) != ChainSecGuard {
				continue
			}
			if isSecGuardTCPJump(toks, tcp) && !keptTCP {
				keptTCP = true
				continue
			}
			if isSecGuardUDPJump(toks, udp) && !keptUDP {
				keptUDP = true
				continue
			}
			if err := m.deleteSpecLocked(ctx, "filter", "INPUT", toks[2:]); err != nil {
				return err
			}
		}
	}
	m.ensureSecGuard6(ctx)
	return nil
}

// ensureSecGuard6 mirrors the v4 guard on ip6tables.  It is best effort: a
// kernel without IPv6 or ip6tables must not fail the v4 security steward.
func (m *Manager) ensureSecGuard6(ctx context.Context) {
	if !m.backend.HasIPv6(ctx) {
		return
	}
	out, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", ChainSecGuard)
	if err != nil {
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", "-N", ChainSecGuard); err != nil {
			return
		}
		out = ""
	}
	want := [][]string{
		{"-i", "lo", "-j", "RETURN"},
		{"-i", m.o.BrIface, "-j", "RETURN"},
		{"-j", "DROP"},
	}
	var have []string
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) >= 3 && toks[0] == "-A" && toks[1] == ChainSecGuard {
			have = append(have, strings.Join(toks[2:], " "))
		}
	}
	tcp, udp := m.secGuardPorts()
	in, _ := m.backend.ExecFamily(ctx, "ip6tables", "-S", "INPUT")
	tcpCount, udpCount, staleCount := 0, 0, 0
	for _, line := range splitRules(in) {
		toks := strings.Fields(line)
		if jumpTarget(toks) != ChainSecGuard {
			continue
		}
		switch {
		case isSecGuardTCPJump(toks, tcp):
			tcpCount++
		case isSecGuardUDPJump(toks, udp):
			udpCount++
		default:
			staleCount++
		}
	}
	wantUDP := 0
	if udp != "" {
		wantUDP = 1
	}
	bodyOK := len(have) == len(want)
	for i := 0; bodyOK && i < len(want); i++ {
		if have[i] != strings.Join(want[i], " ") {
			bodyOK = false
		}
	}
	jumpsOK := tcpCount == 1 && udpCount == wantUDP && staleCount == 0
	if bodyOK && jumpsOK {
		return
	}
	if !bodyOK {
		// Rebuild: flush our chain by exact spec, then repopulate the guard body.
		for _, line := range splitRules(out) {
			toks := strings.Fields(line)
			if len(toks) >= 3 && toks[0] == "-A" && toks[1] == ChainSecGuard {
				_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", ChainSecGuard}, toks[2:]...)...)
			}
		}
		for _, spec := range want {
			_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-A", ChainSecGuard}, spec...)...)
		}
	}
	wantedJumps := [][]string{
		{"-p", "tcp", "-m", "multiport", "--dports", tcp, "-j", ChainSecGuard},
	}
	if udp != "" {
		wantedJumps = append(wantedJumps, []string{"-p", "udp", "-m", "multiport", "--dports", udp, "-j", ChainSecGuard})
	}
	for _, j := range wantedJumps {
		if !jumpSpecPresent(in, j) {
			_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-A", "INPUT"}, j...)...)
		}
	}
	if in2, err := m.backend.ExecFamily(ctx, "ip6tables", "-S", "INPUT"); err == nil {
		keptTCP, keptUDP := false, false
		for _, line := range splitRules(in2) {
			toks := strings.Fields(line)
			if len(toks) < 3 || toks[0] != "-A" || toks[1] != "INPUT" || jumpTarget(toks) != ChainSecGuard {
				continue
			}
			if isSecGuardTCPJump(toks, tcp) && !keptTCP {
				keptTCP = true
				continue
			}
			if isSecGuardUDPJump(toks, udp) && !keptUDP {
				keptUDP = true
				continue
			}
			_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", "INPUT"}, toks[2:]...)...)
		}
	}
}

func jumpSpecPresent(out string, want []string) bool {
	w := strings.Join(want, " ")
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) >= 3 && toks[0] == "-A" && toks[1] == "INPUT" && strings.Join(toks[2:], " ") == w {
			return true
		}
	}
	return false
}

func specHas(toks []string, name, value string) bool {
	for i := 0; i < len(toks)-1; i++ {
		if toks[i] == name && toks[i+1] == value {
			return true
		}
	}
	return false
}

// flushChainLocked removes our rules by replaying their exact -S specs, but
// keeps the empty chain itself.
func (m *Manager) flushChainLocked(ctx context.Context, table, chain string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := m.iptCtx(ctx, table, "-S", chain)
	if err != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil // chain absent
	}
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != chain {
			continue
		}
		if err := m.deleteSpecLocked(ctx, table, chain, toks[2:]); err != nil {
			return err
		}
	}
	return nil
}

// EnsureSecGuard installs/repairs ZTEPLUS_SEC_GUARD independently of proxy mode.
func (m *Manager) EnsureSecGuard(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.engineBlockedErrLocked(); err != nil {
		m.lastErr = err.Error()
		return err
	}
	return m.ensureSecGuardLocked(ctx)
}

// TeardownAll is the full uninstall path.  It removes capture and SEC_GUARD.
func (m *Manager) TeardownAll(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.teardownCaptureLocked(ctx); err != nil {
		return err
	}
	m.teardownPending = false
	m.applied = false
	if err := m.deleteJumpRulesLocked(ctx, "filter", "INPUT", ChainSecGuard); err != nil {
		return err
	}
	return m.flushAndDeleteChainLocked(ctx, "filter", ChainSecGuard)
}

// Bypass is the emergency first-crash action.  It keeps SEC_GUARD.
func (m *Manager) Bypass(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.pluginRedirects {
		st.removing = true
	}
	return m.applyBaseLocked(ctx, model.ModeBypass, Policy{})
}

func (m *Manager) teardownCaptureLocked(ctx context.Context) error {
	var firstErr error
	if err := m.detachAllPluginRedirectsLocked(ctx); err != nil {
		firstErr = err
	}
	for _, j := range captureJumps {
		if err := m.deleteJumpRulesLocked(ctx, j.Table, j.Parent, j.Chain); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, c := range captureChains {
		if err := m.flushAndDeleteChainLocked(ctx, c.Table, c.Chain); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := m.removeReservationLocked(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	m.teardownDNS6GuardLocked(ctx)
	return firstErr
}

// deleteJumpRulesLocked removes only jumps whose target is our chain, by
// replaying the exact "-S" spec.  It never uses a rule number.
func (m *Manager) deleteJumpRulesLocked(ctx context.Context, table, parent, chain string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := m.iptCtx(ctx, table, "-S", parent)
	if err != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil // parent chain always exists; treat as empty
	}
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 4 || toks[0] != "-A" || toks[1] != parent {
			continue
		}
		if jumpTarget(toks) != chain {
			continue
		}
		if err := m.deleteSpecLocked(ctx, table, parent, toks[2:]); err != nil {
			return err
		}
	}
	return nil
}

func jumpTarget(toks []string) string {
	for i := 0; i < len(toks)-1; i++ {
		if toks[i] == "-j" || toks[i] == "--jump" || toks[i] == "-g" || toks[i] == "--goto" {
			return toks[i+1]
		}
	}
	return ""
}

// deleteSpecLocked is the only rule-deletion primitive.  The spec comes
// verbatim from "iptables -S" (tokens after "-A <chain>").
func (m *Manager) deleteSpecLocked(ctx context.Context, table, chain string, spec []string) error {
	args := append([]string{"-D", chain}, spec...)
	_, err := m.iptCtx(ctx, table, args...)
	return err
}

func (m *Manager) flushAndDeleteChainLocked(ctx context.Context, table, chain string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := m.iptCtx(ctx, table, "-S", chain)
	if err != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil // already absent
	}
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != chain {
			continue
		}
		if err := m.deleteSpecLocked(ctx, table, chain, toks[2:]); err != nil {
			return err
		}
	}
	if _, err := m.iptCtx(ctx, table, "-X", chain); err != nil {
		// A stale reference can keep the chain alive; deleting the jump first
		// normally makes this succeed.  Report the failure to the caller.
		return err
	}
	return nil
}

func (m *Manager) ensureChainLocked(ctx context.Context, table, chain string) error {
	if _, err := m.iptCtx(ctx, table, "-S", chain); err == nil {
		return nil
	}
	if _, err := m.iptCtx(ctx, table, "-N", chain); err != nil {
		return err
	}
	return nil
}

func (m *Manager) ensureJumpLocked(ctx context.Context, table, parent, chain string, spec []string) error {
	out, err := m.iptCtx(ctx, table, "-S", parent)
	if err != nil {
		return err
	}
	want := strings.Join(append(spec, "-j", chain), " ")
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != parent {
			continue
		}
		if jumpTarget(toks) != chain {
			continue
		}
		if strings.Join(toks[2:], " ") == want {
			return nil
		}
	}
	args := append([]string{"-A", parent}, spec...)
	args = append(args, "-j", chain)
	_, err = m.iptCtx(ctx, table, args...)
	return err
}

func (m *Manager) addLocked(ctx context.Context, table, chain string, spec []string) error {
	args := append([]string{"-A", chain}, spec...)
	_, err := m.iptCtx(ctx, table, args...)
	return err
}

func splitRules(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

var ourRuleRE = regexp.MustCompile(`fwmark\s+0x0*100000(?:/0x(?:ffffffff|0*100000))?\s+lookup\s+1000`)

func (m *Manager) ourRule(ctx context.Context) (string, bool) {
	out, err := m.backend.ExecIP(ctx, "rule", "show")
	if err != nil {
		return "", false
	}
	pref := strconv.Itoa(m.o.RulePref) + ":"
	for _, line := range splitRules(out) {
		if strings.HasPrefix(line, pref) && ourRuleRE.MatchString(line) {
			return line, true
		}
	}
	return "", false
}

// foreignRule reports whether another owner occupies our pref (never delete it).
func (m *Manager) foreignRule(ctx context.Context) bool {
	out, _ := m.backend.ExecIP(ctx, "rule", "show")
	pref := strconv.Itoa(m.o.RulePref) + ":"
	for _, line := range splitRules(out) {
		if strings.HasPrefix(line, pref) && !ourRuleRE.MatchString(line) {
			return true
		}
	}
	return false
}

func (m *Manager) removeReservationLocked(ctx context.Context) error {
	// Check for a foreign occupant BEFORE deleting anything.  We only ever
	// remove the exact pref+fwmark+table tuple we created.
	rule, ours := m.ourRule(ctx)
	if ours {
		if _, err := m.backend.ExecIP(ctx, "rule", "del", "pref", strconv.Itoa(m.o.RulePref),
			"fwmark", m.o.FwMark+"/0xffffffff", "lookup", strconv.Itoa(m.o.RouteTable)); err != nil {
			return fmt.Errorf("dataplane: cannot delete our ip rule %q: %w", rule, err)
		}
	}
	// Remove only our exact default route, and only when the reservation is
	// ours.  A foreign pref-100 line means the whole table is off-limits.
	if (ours || m.ipOwned || markerExists(m.o.StateFile)) && !m.foreignRule(ctx) {
		routes, _ := m.backend.ExecIP(ctx, "route", "show", "table", strconv.Itoa(m.o.RouteTable))
		for _, line := range splitRules(routes) {
			if strings.HasPrefix(line, "default dev "+m.o.TunName) {
				_, _ = m.backend.ExecIP(ctx, "route", "del", "default", "dev", m.o.TunName,
					"table", strconv.Itoa(m.o.RouteTable))
			}
		}
	}
	// Restore stock ip_forward=0 only if we set it, and only remove the owner
	// marker after the value is verified back at 0.
	owned := m.ipOwned || markerExists(m.o.StateFile)
	if owned {
		if cur, err := m.sys.Get("net.ipv4.ip_forward"); err == nil && strings.TrimSpace(cur) == "1" {
			if err := m.sys.Set("net.ipv4.ip_forward", "0"); err != nil {
				return err
			}
		}
		after, err := m.sys.Get("net.ipv4.ip_forward")
		if err != nil || strings.TrimSpace(after) != "0" {
			return fmt.Errorf("dataplane: ip_forward not restored to 0 (got %q)", after)
		}
		m.ipOwned = false
		_ = os.Remove(m.o.StateFile)
	}
	return nil
}

// CheckResult is the 30 s reconciler input.
type CheckResult struct {
	OK        bool     `json:"ok"`
	Foreign   bool     `json:"foreign_reservation"`
	Issues    []string `json:"issues,omitempty"`
	SecGuard  bool     `json:"sec_guard"`
	IPForward string   `json:"ip_forward"`
}

// Check inspects, without mutating, whether our objects are present and the
// reservation is still ours.  It verifies the guard body (not just the chain)
// and both DNS hooks so an empty chain cannot be reported as healthy.
func (m *Manager) Check(ctx context.Context) CheckResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.engineBlockedErrLocked(); err != nil {
		res := CheckResult{OK: false, Issues: []string{err.Error()}}
		if v, gerr := m.sys.Get("net.ipv4.ip_forward"); gerr == nil {
			res.IPForward = strings.TrimSpace(v)
		}
		return res
	}
	res := CheckResult{OK: true}
	if !m.secGuardHealthyLocked(ctx) {
		res.Issues = append(res.Issues, "missing or drifted "+ChainSecGuard)
	} else {
		res.SecGuard = true
	}
	switch {
	case m.isStandaloneDNSLocked():
		wantedSet := map[string]bool{ChainDNSRedir: true}
		if m.o.AntiDOT {
			wantedSet[ChainFwdGuard] = true
		}
		for _, j := range captureJumps {
			out, err := m.iptCtx(ctx, j.Table, "-S", j.Parent)
			if wantedSet[j.Chain] {
				found := false
				if err == nil {
					for _, line := range splitRules(out) {
						if jumpTarget(strings.Fields(line)) == j.Chain {
							found = true
							break
						}
					}
				}
				if !found {
					res.Issues = append(res.Issues, fmt.Sprintf("missing %s jump in %s/%s", j.Chain, j.Table, j.Parent))
				}
			} else if err == nil {
				for _, line := range splitRules(out) {
					if jumpTarget(strings.Fields(line)) == j.Chain {
						res.Issues = append(res.Issues, fmt.Sprintf("stale %s jump in %s/%s", j.Chain, j.Table, j.Parent))
					}
				}
			}
		}
		// DNS capture must be hooked for BOTH TCP and UDP.
		if ok, issue := m.checkDNSJumpsLocked(ctx); !ok {
			res.Issues = append(res.Issues, issue)
		}
		if out, err := m.iptCtx(ctx, "nat", "-S", ChainDNSRedir); err != nil || !hasChainRules(out, ChainDNSRedir) {
			res.Issues = append(res.Issues, "empty or missing "+ChainDNSRedir)
		}
		if m.o.AntiDOT {
			if out, err := m.iptCtx(ctx, "filter", "-S", ChainFwdGuard); err != nil || !hasChainRules(out, ChainFwdGuard) {
				res.Issues = append(res.Issues, "empty or missing "+ChainFwdGuard)
			}
		}
	default:
		if m.teardownPending {
			res.Issues = append(res.Issues, "pending capture teardown")
		}
		for _, j := range captureJumps {
			out, err := m.iptCtx(ctx, j.Table, "-S", j.Parent)
			if err != nil {
				continue
			}
			for _, line := range splitRules(out) {
				if jumpTarget(strings.Fields(line)) == j.Chain {
					res.Issues = append(res.Issues, fmt.Sprintf("stale %s jump in %s/%s", j.Chain, j.Table, j.Parent))
				}
			}
		}
	}
	res.OK = res.SecGuard && len(res.Issues) == 0
	if v, err := m.sys.Get("net.ipv4.ip_forward"); err == nil {
		res.IPForward = strings.TrimSpace(v)
	}
	return res
}

func (m *Manager) checkDNSJumpsLocked(ctx context.Context) (bool, string) {
	out, err := m.iptCtx(ctx, "nat", "-S", "PREROUTING")
	if err != nil {
		return false, "cannot read nat/PREROUTING"
	}
	tcp, udp := false, false
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if jumpTarget(toks) != ChainDNSRedir {
			continue
		}
		if specHas(toks, "-p", "udp") {
			udp = true
		}
		if specHas(toks, "-p", "tcp") {
			tcp = true
		}
	}
	if !tcp || !udp {
		return false, "ZTEPLUS_DNS jump must cover tcp and udp"
	}
	return true, ""
}

// hasChainRules reports whether the -S output contains at least one -A rule.
func hasChainRules(out, chain string) bool {
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) >= 3 && toks[0] == "-A" && toks[1] == chain {
			return true
		}
	}
	return false
}

// Reconcile is called every 30 s.  It only ever repairs objects zteplus
// owns; a foreign pref 100 / table 1000 occupant makes it detach to the stock
// direct path and raise an alert instead of deleting anything.
func (m *Manager) Reconcile(ctx context.Context) error {
	m.mu.Lock()
	if err := m.engineBlockedErrLocked(); err != nil {
		m.aborted = true
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	var alertMsg string
	var retErr error
	if !m.secGuardHealthyLocked(ctx) {
		if err := m.ensureSecGuardLocked(ctx); err != nil {
			retErr = err
		}
	}
	switch {
	case m.isStandaloneDNSLocked():
		if retErr == nil && !m.aborted {
			if !m.standaloneDNSPresentLocked(ctx) {
				if err := m.applyLocked(ctx, m.mode, m.policy); err != nil {
					retErr = err
				}
			} else if !m.dns6GuardHealthyLocked(ctx, true) {
				m.applyDNS6GuardLocked(ctx, m.policy, true)
			}
		}
	case !m.aborted:
		// bypass / explicit without standalone DNS must never leave stale capture
		// jumps, chains, or reservations behind, e.g. after a partially failed
		// bypass or interrupted switch.  Remove only our own objects.
		needTeardown := m.teardownPending
		if !needTeardown {
			for _, j := range captureJumps {
				out, err := m.iptCtx(ctx, j.Table, "-S", j.Parent)
				if err != nil {
					continue
				}
				for _, line := range splitRules(out) {
					if jumpTarget(strings.Fields(line)) == j.Chain {
						needTeardown = true
						break
					}
				}
				if needTeardown {
					break
				}
			}
		}
		if needTeardown {
			if err := m.applyLocked(ctx, model.ModeBypass, m.policy); err != nil {
				m.lastErr = err.Error()
				retErr = err
			}
		} else if m.hasStaleDNS6GuardLocked(ctx) {
			m.teardownDNS6GuardLocked(ctx)
		}
	}
	if retErr == nil && !m.aborted {
		retErr = m.checkRedirectsLocked(ctx)
	}
	alert := m.alert
	m.mu.Unlock()
	if alertMsg != "" && alert != nil {
		alert(alertMsg)
	}
	return retErr
}

func (m *Manager) standaloneDNSPresentLocked(ctx context.Context) bool {
	if ok, _ := m.checkDNSJumpsLocked(ctx); !ok {
		return false
	}
	if out, err := m.iptCtx(ctx, "nat", "-S", ChainDNSRedir); err != nil || !hasChainRules(out, ChainDNSRedir) {
		return false
	}
	if m.o.AntiDOT {
		if out, err := m.iptCtx(ctx, "filter", "-S", ChainFwdGuard); err != nil || !hasChainRules(out, ChainFwdGuard) {
			return false
		}
	}
	wantedSet := map[string]bool{ChainDNSRedir: true}
	if m.o.AntiDOT {
		wantedSet[ChainFwdGuard] = true
	}
	for _, j := range captureJumps {
		out, err := m.iptCtx(ctx, j.Table, "-S", j.Parent)
		if err != nil {
			if wantedSet[j.Chain] {
				return false
			}
			continue
		}
		found := false
		for _, line := range splitRules(out) {
			if jumpTarget(strings.Fields(line)) == j.Chain {
				found = true
				break
			}
		}
		if wantedSet[j.Chain] && !found {
			return false
		}
		if !wantedSet[j.Chain] && found {
			return false
		}
	}
	return true
}

func (m *Manager) isStandaloneDNSLocked() bool {
	return (m.mode == model.ModeBypass || m.mode == model.ModeExplicit) && m.policy.StandaloneDNS
}

func (m *Manager) dnsCaptureActiveLocked() bool {
	if !m.applied || m.aborted {
		return false
	}
	return m.isStandaloneDNSLocked()
}

// Snapshot returns the current state for diagnostics.
func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	val := ""
	if v, err := m.sys.Get("net.ipv4.ip_forward"); err == nil {
		val = strings.TrimSpace(v)
	}
	secGuard := false
	if !m.engineFailed {
		secGuard = m.secGuardInstalled()
	}
	return Snapshot{
		Mode:             m.mode,
		Applied:          m.applied,
		DNSCapture:       m.dnsCaptureActiveLocked(),
		SecGuard:         secGuard,
		IPForwardOwned:   m.ipOwned,
		IPForwardValue:   val,
		ReservationInUse: m.mode == model.ModeTunOnly && m.applied,
		Aborted:          m.aborted,
		LastError:        m.lastErr,
		LastApply:        m.last,
	}
}

func (m *Manager) secGuardInstalled() bool {
	// Called with the mutex held; use a background context; the caller only
	// needs a best-effort status bit.
	_, err := m.iptCtx(context.Background(), "filter", "-S", ChainSecGuard)
	return err == nil
}

// CaptureActive reads the last applied state without invoking any commands.
func (m *Manager) CaptureActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applied && !m.aborted && (m.mode == model.ModeHybrid || m.mode == model.ModeTunOnly)
}

// DNSCaptureActive reports whether ZTEPLUS_DNS_REDIR is actively capturing LAN
// DNS (either under transparent proxy capture or standalone local DNS).
func (m *Manager) DNSCaptureActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dnsCaptureActiveLocked()
}

// Mode returns the last mode passed to Apply/Reconcile.
func (m *Manager) Mode() model.Mode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mode
}

// ValidatePolicy normalises and validates MAC roles before they reach iptables.
func ValidatePolicy(p *Policy) error {
	seen := map[string]bool{}
	out := p.Devices[:0]
	for _, d := range p.Devices {
		mac, err := util.NormalizeMAC(d.MAC)
		if err != nil {
			return err
		}
		if seen[mac] {
			continue
		}
		seen[mac] = true
		if !d.Role.Valid() {
			return fmt.Errorf("dataplane: invalid role %q for %s", d.Role, mac)
		}
		d.MAC = mac
		out = append(out, d)
	}
	p.Devices = out
	if !p.DefaultRole.Valid() {
		return fmt.Errorf("dataplane: invalid default role %q", p.DefaultRole)
	}
	return nil
}
