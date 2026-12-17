package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// Chain names are fixed and exclusively owned by zteplus.
const (
	ChainDNSRedir = "ZTEPLUS_DNS_REDIR"
	ChainTCPRedir = "ZTEPLUS_TCP_REDIR"
	ChainUDPMark  = "ZTEPLUS_UDP_MARK"
	ChainFwdGuard = "ZTEPLUS_FWD_GUARD"
	ChainSecGuard = "ZTEPLUS_SEC_GUARD"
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
	BrIface         string
	WanIface        string
	LanCIDR         string
	FakeIPCIDR      string
	TunName         string
	FwMark          string
	RouteTable      int
	RulePref        int
	DNSFakePort     int
	DNSFilteredPort int
	DNSRealPort     int
	ConsolePort     int
	RedirPort       int
	MixedPort       int
	UUDPorts        []int
	AntiDOT         bool
	QuicReject      bool
	DefaultRole     model.Role
	StateFile       string
	Alert           func(string)
	// DNSGuardEnabled reports whether the real-IP adblock resolver is usable.
	// When false, adblock-only devices fall back to the stock dnsmasq path.
	DNSGuardEnabled bool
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
	mu              sync.Mutex
	r               Runner
	sys             Sysctl
	o               Options
	mode            model.Mode
	policy          Policy
	paused          map[string]bool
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
	m := &Manager{r: r, sys: sys, o: o, alert: o.Alert}
	if markerExists(m.o.StateFile) {
		m.ipOwned = true
	}
	return m
}

func markerExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (m *Manager) ipt(table string, args ...string) (string, error) {
	full := append([]string{"-t", table}, args...)
	return run(m.r, context.Background(), "iptables", full...)
}

func (m *Manager) iptCtx(ctx context.Context, table string, args ...string) (string, error) {
	full := append([]string{"-t", table}, args...)
	return run(m.r, ctx, "iptables", full...)
}

func (m *Manager) ip(args ...string) (string, error) {
	return run(m.r, context.Background(), "ip", args...)
}

// VerifyEngine checks the ROM iptables generation without mutating anything.
// If verification fails, the manager enters a fail-closed state that refuses
// subsequent iptables mutations until a subsequent VerifyEngine call succeeds.
func (m *Manager) VerifyEngine(ctx context.Context) error {
	out, err := run(m.r, ctx, "iptables", "--version")
	if err != nil {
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
	if !strings.Contains(out, "v1.4") {
		verErr := fmt.Errorf("dataplane: unsupported iptables %q (4B8 requires 1.4.x)", out)
		m.mu.Lock()
		m.engineFailed = true
		m.engineErr = verErr.Error()
		m.mode = model.ModeBypass
		m.applied = false
		m.aborted = true
		m.teardownPending = false
		m.lastErr = errEngineCheckFailedMsg + ": " + verErr.Error()
		m.mu.Unlock()
		return verErr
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

	isDirectTarget := (mode == model.ModeBypass || mode == model.ModeExplicit) && !policy.StandaloneDNS
	if isDirectTarget {
		// Record the direct/bypass target BEFORE teardown so even if
		// teardownCaptureLocked partially fails, m.mode is no longer a proxy
		// capture mode and subsequent Reconcile calls only retry cleanup.
		m.mode = mode
		m.policy = policy
		m.applied = false
		m.aborted = false
		m.teardownPending = true
	}

	// Starting from a clean capture state avoids stale per-MAC rules after a
	// device role edit and guarantees that bypass is always a full revert.
	if err := m.teardownCaptureLocked(ctx); err != nil {
		m.lastErr = err.Error()
		m.last = time.Now()
		if !isDirectTarget {
			m.mode, m.policy, m.applied, m.aborted = mode, policy, false, true
		}
		return err
	}
	m.teardownPending = false

	switch mode {
	case model.ModeBypass, model.ModeExplicit:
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
	case model.ModeHybrid, model.ModeTunOnly:
		if secErr != nil {
			m.lastErr = secErr.Error()
			m.mode, m.policy, m.applied, m.aborted = mode, policy, false, true
			m.last = time.Now()
			return secErr
		}
		if mode == model.ModeTunOnly {
			if err := m.checkReservationLocked(ctx); err != nil {
				m.aborted = true
				m.lastErr = err.Error()
				m.mode, m.policy, m.applied = mode, policy, false
				m.last = time.Now()
				return err
			}
		}
		if err := m.applyCaptureLocked(ctx, mode, policy); err != nil {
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
	default:
		return fmt.Errorf("dataplane: unsupported mode %q", mode)
	}
}

func (m *Manager) applyCaptureLocked(ctx context.Context, mode model.Mode, policy Policy) error {
	// --- nat: DNS first, then TCP (both are jumps from PREROUTING) ---
	if err := m.ensureChainLocked(ctx, "nat", ChainDNSRedir); err != nil {
		return err
	}
	for _, proto := range []string{"udp", "tcp"} {
		if err := m.ensureJumpLocked(ctx, "nat", "PREROUTING", ChainDNSRedir,
			[]string{"-i", m.o.BrIface, "-p", proto, "--dport", "53"}); err != nil {
			return err
		}
	}
	for _, spec := range buildDNSRules(m.o, policy) {
		if err := m.addLocked(ctx, "nat", ChainDNSRedir, spec); err != nil {
			return err
		}
	}

	if err := m.ensureChainLocked(ctx, "nat", ChainTCPRedir); err != nil {
		return err
	}
	if err := m.ensureJumpLocked(ctx, "nat", "PREROUTING", ChainTCPRedir,
		[]string{"-i", m.o.BrIface, "-p", "tcp"}); err != nil {
		return err
	}
	for _, spec := range buildTCPRules(m.o, policy) {
		if err := m.addLocked(ctx, "nat", ChainTCPRedir, spec); err != nil {
			return err
		}
	}

	// --- mangle: UDP mark only for tun_only; QUIC fallback never uses it ---
	if mode == model.ModeTunOnly {
		if err := m.ensureChainLocked(ctx, "mangle", ChainUDPMark); err != nil {
			return err
		}
		if err := m.ensureJumpLocked(ctx, "mangle", "PREROUTING", ChainUDPMark,
			[]string{"-i", m.o.BrIface, "-p", "udp"}); err != nil {
			return err
		}
		for _, spec := range buildUDPMarkRules(m.o, policy) {
			if err := m.addLocked(ctx, "mangle", ChainUDPMark, spec); err != nil {
				return err
			}
		}
	}

	// --- filter: fake-IP leak guard, DoT and QUIC fallback ---
	if err := m.ensureChainLocked(ctx, "filter", ChainFwdGuard); err != nil {
		return err
	}
	if err := m.ensureJumpLocked(ctx, "filter", "FORWARD", ChainFwdGuard,
		[]string{"-i", m.o.BrIface}); err != nil {
		return err
	}
	for _, spec := range buildFwdGuardRules(m.o, policy) {
		if err := m.addLocked(ctx, "filter", ChainFwdGuard, spec); err != nil {
			return err
		}
	}

	if mode == model.ModeTunOnly {
		if err := m.ensureReservationLocked(ctx); err != nil {
			return err
		}
	}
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

// policyAction is the per-device action derived from the effective device
// policy.  A single helper feeds the DNS, TCP, UDP and QUIC rule builders so
// the four rule families can never disagree about a role.
type policyAction int

const (
	policyDefault policyAction = iota // inherited from the default role
	policyReturn
	policyRealDNS
	policyFakeDNS
	policyRedirect
	policyMark
	policyReject
)

type devicePolicy struct {
	DNS     policyAction
	TCP     policyAction
	UDP     policyAction
	QUIC    policyAction
	AntiDOT policyAction
}

// effectivePolicy is the single source of truth for one device.
func effectivePolicy(o Options, d DeviceRule, defaultRole model.Role) devicePolicy {
	switch d.Role {
	case model.RoleDirectClean:
		return devicePolicy{policyReturn, policyReturn, policyReturn, policyReturn, policyReturn}
	case model.RoleAdblockOnly:
		dns := policyRealDNS
		if d.AdblockBypass || !o.DNSGuardEnabled {
			dns = policyReturn
		}
		antiDOT := policyDefault
		if defaultRole == model.RoleDirectClean {
			antiDOT = policyReject
		}
		return devicePolicy{DNS: dns, TCP: policyReturn, UDP: policyReturn, QUIC: policyReturn, AntiDOT: antiDOT}
	default: // smart / global
		p := devicePolicy{DNS: policyFakeDNS}
		if defaultRole == model.RoleDirectClean {
			p.AntiDOT = policyReject
		} else {
			p.AntiDOT = policyDefault
		}
		if defaultRole == model.RoleSmart || defaultRole == model.RoleGlobal {
			// The catch-all rules already proxy this device.
			p.TCP, p.UDP, p.QUIC = policyDefault, policyDefault, policyDefault
		} else {
			// The default role keeps traffic direct, so the proxied device
			// needs explicit per-MAC redirect/mark/reject rules.
			p.TCP, p.UDP, p.QUIC = policyRedirect, policyMark, policyReject
		}
		return p
	}
}

func buildDNSRules(o Options, p Policy) [][]string {
	filtered := o.DNSFakePort
	if o.DNSFilteredPort > 0 {
		filtered = o.DNSFilteredPort
	}
	rules := [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
	}
	for _, d := range p.Devices {
		switch effectivePolicy(o, d, p.DefaultRole).DNS {
		case policyReturn:
			rules = append(rules, macReturn(d.MAC))
		case policyRealDNS:
			rules = append(rules, macRedirect(d.MAC, o.DNSRealPort)...)
		case policyFakeDNS:
			port := filtered
			if d.AdblockBypass {
				// Keep the hostname mapping needed by DOMAIN-SUFFIX rules.
				port = o.DNSFakePort
			}
			rules = append(rules, macRedirect(d.MAC, port)...)
		}
	}
	switch p.DefaultRole {
	case model.RoleDirectClean:
		// implicit RETURN: stock dnsmasq answers
	case model.RoleAdblockOnly:
		if o.DNSGuardEnabled {
			rules = append(rules, redirectSpecs(nil, o.DNSRealPort)...)
		}
		// Without the adblock resolver, fall through to stock dnsmasq.  Never
		// redirect these devices to the Fake-IP resolver.
	default:
		rules = append(rules, redirectSpecs(nil, filtered)...)
	}
	return rules
}

func buildTCPRules(o Options, p Policy) [][]string {
	rules := [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
		{"-p", "tcp", "--dport", "53", "-j", "RETURN"},
	}
	for _, cidr := range PrivateCIDRs {
		rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
	}
	for _, d := range p.Devices {
		if d.RoutePort > 0 && (d.Role == model.RoleSmart || d.Role == model.RoleGlobal) {
			rules = append(rules, []string{"-p", "tcp", "-m", "mac", "--mac-source", d.MAC, "-j", "REDIRECT", "--to-ports", strconv.Itoa(d.RoutePort)})
			continue
		}
		switch effectivePolicy(o, d, p.DefaultRole).TCP {
		case policyReturn:
			rules = append(rules, macReturn(d.MAC))
		case policyRedirect:
			rules = append(rules, []string{"-p", "tcp", "-m", "mac", "--mac-source", d.MAC,
				"-j", "REDIRECT", "--to-ports", strconv.Itoa(o.RedirPort)})
		}
	}
	if p.DefaultRole == model.RoleSmart || p.DefaultRole == model.RoleGlobal {
		rules = append(rules, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(o.RedirPort)})
	}
	return rules
}

func buildUDPMarkRules(o Options, p Policy) [][]string {
	rules := [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
		{"-p", "udp", "--dport", "53", "-j", "RETURN"},
	}
	for _, cidr := range PrivateCIDRs {
		rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
	}
	for _, d := range p.Devices {
		if effectivePolicy(o, d, p.DefaultRole).UDP == policyReturn {
			rules = append(rules, macReturn(d.MAC))
		}
	}
	if len(o.UUDPorts) > 0 {
		ports := make([]string, 0, len(o.UUDPorts))
		for _, p := range o.UUDPorts {
			ports = append(ports, strconv.Itoa(p))
		}
		rules = append(rules, []string{"-p", "udp", "-m", "multiport", "--dports", strings.Join(ports, ","), "-j", "RETURN"})
	}
	for _, d := range p.Devices {
		if effectivePolicy(o, d, p.DefaultRole).UDP == policyMark {
			rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-j", "MARK", "--set-xmark", o.FwMark + "/" + o.FwMark})
		}
	}
	if p.DefaultRole == model.RoleSmart || p.DefaultRole == model.RoleGlobal {
		rules = append(rules, []string{"-j", "MARK", "--set-xmark", o.FwMark + "/" + o.FwMark})
	}
	return rules
}

func buildFwdGuardRules(o Options, p Policy) [][]string {
	rules := [][]string{
		{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
	}
	for _, cidr := range PrivateCIDRs {
		rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
	}
	rules = append(rules, []string{"-d", o.FakeIPCIDR, "-j", "REJECT"})
	if o.AntiDOT {
		for _, d := range p.Devices {
			switch effectivePolicy(o, d, p.DefaultRole).AntiDOT {
			case policyReturn:
				rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-p", "tcp", "--dport", "853", "-j", "RETURN"})
			case policyReject:
				rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-p", "tcp", "--dport", "853", "-j", "REJECT"})
			}
		}
		// Never block TCP 853 globally when the default role is direct_clean:
		// direct_clean devices must retain unmodified stock DNS / Private DNS.
		if p.DefaultRole != model.RoleDirectClean {
			rules = append(rules, []string{"-p", "tcp", "--dport", "853", "-j", "REJECT"})
		}
	}
	if o.QuicReject {
		for _, d := range p.Devices {
			switch effectivePolicy(o, d, p.DefaultRole).QUIC {
			case policyReturn:
				rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-p", "udp", "--dport", "443", "-j", "RETURN"})
			case policyReject:
				rules = append(rules, []string{"-m", "mac", "--mac-source", d.MAC, "-p", "udp", "--dport", "443", "-j", "REJECT"})
			}
		}
		// Never install a catch-all QUIC reject when the default role keeps
		// traffic direct: every device would be broken.
		if p.DefaultRole == model.RoleSmart || p.DefaultRole == model.RoleGlobal {
			rules = append(rules, []string{"-p", "udp", "--dport", "443", "-j", "REJECT"})
		}
	}
	return rules
}

func macReturn(mac string) []string {
	return []string{"-m", "mac", "--mac-source", mac, "-j", "RETURN"}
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

func (m *Manager) SetFilteredPort(port int) {
	m.mu.Lock()
	m.o.DNSFilteredPort = port
	m.mu.Unlock()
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
	needApply := m.isProxyCaptureLocked() || (m.isStandaloneDNSLocked() && prevAntiDOT != antiDOT)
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
	if _, _, err := m.r.Run(ctx, "ip6tables", "--version"); err != nil {
		return
	}
	out, err := run(m.r, ctx, "ip6tables", "-S", ChainSecGuard)
	if err != nil {
		if _, _, err := m.r.Run(ctx, "ip6tables", "-N", ChainSecGuard); err != nil {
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
	in, _ := run(m.r, ctx, "ip6tables", "-S", "INPUT")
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
				_, _ = run(m.r, ctx, "ip6tables", append([]string{"-D", ChainSecGuard}, toks[2:]...)...)
			}
		}
		for _, spec := range want {
			_, _ = run(m.r, ctx, "ip6tables", append([]string{"-A", ChainSecGuard}, spec...)...)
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
			_, _ = run(m.r, ctx, "ip6tables", append([]string{"-A", "INPUT"}, j...)...)
		}
	}
	if in2, err := run(m.r, ctx, "ip6tables", "-S", "INPUT"); err == nil {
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
			_, _ = run(m.r, ctx, "ip6tables", append([]string{"-D", "INPUT"}, toks[2:]...)...)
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

// RemoveSecGuard is only for a full uninstall, never for bypass.
func (m *Manager) RemoveSecGuard(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.deleteJumpRulesLocked(ctx, "filter", "INPUT", ChainSecGuard); err != nil {
		return err
	}
	if err := m.flushAndDeleteChainLocked(ctx, "filter", ChainSecGuard); err != nil {
		return err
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
	return m.Apply(ctx, model.ModeBypass, Policy{})
}

func (m *Manager) teardownCaptureLocked(ctx context.Context) error {
	var firstErr error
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

// checkReservationLocked refuses to touch pref 100 / table 1000 if a foreign
// object lives there.  Called before attaching tun_only and before teardown.
func (m *Manager) checkReservationLocked(ctx context.Context) error {
	out, err := run(m.r, ctx, "ip", "rule", "show")
	if err != nil {
		return err
	}
	ours := 0
	pref := strconv.Itoa(m.o.RulePref) + ":"
	for _, line := range splitRules(out) {
		if !strings.HasPrefix(line, pref) {
			continue
		}
		if ourRuleRE.MatchString(line) {
			ours++
			continue
		}
		return fmt.Errorf("dataplane: pref %d is occupied by a foreign rule: %s", m.o.RulePref, line)
	}
	if ours > 1 {
		return fmt.Errorf("dataplane: duplicate pref %d rules detected", m.o.RulePref)
	}
	routes, err := run(m.r, ctx, "ip", "route", "show", "table", strconv.Itoa(m.o.RouteTable))
	if err != nil {
		return err
	}
	for _, line := range splitRules(routes) {
		if strings.HasPrefix(line, "default dev "+m.o.TunName) {
			continue
		}
		return fmt.Errorf("dataplane: table %d is occupied by a foreign route: %s", m.o.RouteTable, line)
	}
	return nil
}

func (m *Manager) ourRule(ctx context.Context) (string, bool) {
	out, err := run(m.r, ctx, "ip", "rule", "show")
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
	out, _ := run(m.r, ctx, "ip", "rule", "show")
	pref := strconv.Itoa(m.o.RulePref) + ":"
	for _, line := range splitRules(out) {
		if strings.HasPrefix(line, pref) && !ourRuleRE.MatchString(line) {
			return true
		}
	}
	return false
}

func (m *Manager) ensureReservationLocked(ctx context.Context) error {
	// Refuse to install over a foreign rule/route before mutating anything.
	if err := m.checkReservationLocked(ctx); err != nil {
		return err
	}
	if _, have := m.ourRule(ctx); !have {
		if _, err := run(m.r, ctx, "ip", "rule", "add", "pref", strconv.Itoa(m.o.RulePref),
			"fwmark", m.o.FwMark+"/0xffffffff", "lookup", strconv.Itoa(m.o.RouteTable)); err != nil {
			return err
		}
	}
	if _, err := run(m.r, ctx, "ip", "route", "replace", "default", "dev", m.o.TunName,
		"table", strconv.Itoa(m.o.RouteTable)); err != nil {
		return err
	}
	cur, err := m.sys.Get("net.ipv4.ip_forward")
	if err != nil {
		return err
	}
	if strings.TrimSpace(cur) == "0" {
		// The marker must exist before the value flips so a crash between the
		// two writes still lets the watchdog restore 0.
		if err := util.AtomicWriteFile(m.o.StateFile, []byte("1\n"), 0o600); err != nil {
			return err
		}
		if err := m.sys.Set("net.ipv4.ip_forward", "1"); err != nil {
			_ = os.Remove(m.o.StateFile)
			return err
		}
		m.ipOwned = true
	}
	return nil
}

func (m *Manager) removeReservationLocked(ctx context.Context) error {
	// Check for a foreign occupant BEFORE deleting anything.  We only ever
	// remove the exact pref+fwmark+table tuple we created.
	rule, ours := m.ourRule(ctx)
	if ours {
		if _, err := run(m.r, ctx, "ip", "rule", "del", "pref", strconv.Itoa(m.o.RulePref),
			"fwmark", m.o.FwMark+"/0xffffffff", "lookup", strconv.Itoa(m.o.RouteTable)); err != nil {
			return fmt.Errorf("dataplane: cannot delete our ip rule %q: %w", rule, err)
		}
	}
	// Remove only our exact default route, and only when the reservation is
	// ours.  A foreign pref-100 line means the whole table is off-limits.
	if (ours || m.ipOwned || markerExists(m.o.StateFile)) && !m.foreignRule(ctx) {
		routes, _ := run(m.r, ctx, "ip", "route", "show", "table", strconv.Itoa(m.o.RouteTable))
		for _, line := range splitRules(routes) {
			if strings.HasPrefix(line, "default dev "+m.o.TunName) {
				_, _ = run(m.r, ctx, "ip", "route", "del", "default", "dev", m.o.TunName,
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

// HealthCheck is the deep dataplane health probe (alias of Check).
func (m *Manager) HealthCheck(ctx context.Context) CheckResult { return m.Check(ctx) }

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
	case m.isProxyCaptureLocked():
		wanted := captureJumps
		if m.mode != model.ModeTunOnly {
			wanted = nil
			for _, j := range captureJumps {
				if j.Chain != ChainUDPMark {
					wanted = append(wanted, j)
				}
			}
		}
		for _, j := range wanted {
			out, err := m.iptCtx(ctx, j.Table, "-S", j.Parent)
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
		}
		// DNS capture must be hooked for BOTH TCP and UDP.
		if ok, issue := m.checkDNSJumpsLocked(ctx); !ok {
			res.Issues = append(res.Issues, issue)
		}
		for _, c := range []string{ChainDNSRedir, ChainTCPRedir} {
			out, err := m.iptCtx(ctx, "nat", "-S", c)
			if err != nil || !hasChainRules(out, c) {
				res.Issues = append(res.Issues, "empty or missing "+c)
			}
		}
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
	if m.mode == model.ModeTunOnly {
		if err := m.checkReservationLocked(ctx); err != nil {
			res.Foreign = true
			res.Issues = append(res.Issues, err.Error())
			res.OK = false
		}
	}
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
	if m.mode == model.ModeTunOnly {
		if err := m.checkReservationLocked(ctx); err != nil {
			_ = m.teardownCaptureLocked(ctx)
			m.aborted = true
			m.lastErr = err.Error()
			alertMsg = "dataplane: reserved route/rule occupied, detached to stock direct: " + err.Error()
			retErr = err
		}
	}
	switch {
	case m.isProxyCaptureLocked():
		if retErr == nil && !m.aborted && !m.capturePresentLocked(ctx) {
			if err := m.applyLocked(ctx, m.mode, m.policy); err != nil {
				retErr = err
			}
		}
	case m.isStandaloneDNSLocked():
		if retErr == nil && !m.aborted && !m.standaloneDNSPresentLocked(ctx) {
			if err := m.applyLocked(ctx, m.mode, m.policy); err != nil {
				retErr = err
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
			if err := m.teardownCaptureLocked(ctx); err != nil {
				m.lastErr = err.Error()
				retErr = err
			} else {
				m.teardownPending = false
				m.applied = true
				m.last = time.Now()
				if retErr == nil {
					m.lastErr = ""
				}
			}
		}
	}
	alert := m.alert
	m.mu.Unlock()
	if alertMsg != "" && alert != nil {
		alert(alertMsg)
	}
	return retErr
}

func (m *Manager) capturePresentLocked(ctx context.Context) bool {
	for _, j := range captureJumps {
		if m.mode != model.ModeTunOnly && j.Chain == ChainUDPMark {
			continue
		}
		out, err := m.iptCtx(ctx, j.Table, "-S", j.Parent)
		if err != nil {
			return false
		}
		found := false
		for _, line := range splitRules(out) {
			if jumpTarget(strings.Fields(line)) == j.Chain {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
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

func (m *Manager) isProxyCaptureLocked() bool {
	return m.mode == model.ModeHybrid || m.mode == model.ModeTunOnly
}

func (m *Manager) isStandaloneDNSLocked() bool {
	return (m.mode == model.ModeBypass || m.mode == model.ModeExplicit) && m.policy.StandaloneDNS
}

func (m *Manager) dnsCaptureActiveLocked() bool {
	if !m.applied || m.aborted {
		return false
	}
	return m.isProxyCaptureLocked() || m.isStandaloneDNSLocked()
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

// ParseCIDRs is a helper for tests and config validation.
func ParseCIDRs(cidrs []string) error {
	for _, c := range cidrs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			return err
		}
	}
	return nil
}
