package dataplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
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
	StandaloneDNS    bool     // true in ModeBypass/ModeExplicit when :1054 should capture LAN DNS
	AdblockFiltering bool     // true when Adblock filtering is enabled (gates AdblockBypass in StandaloneDNS)
	DualWANMarks     []uint32 // optional stock dual-WAN policy fwmarks (e.g. 2, 3) allowed into local DNS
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
	// DisableDefaultStockPorts omits ZTE custom_webd ports (8085/8086) from
	// ZTEPLUS_SEC_GUARD on non-ZTE platforms.
	DisableDefaultStockPorts bool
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
		DefaultRole: model.RoleAdblockOnly,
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

// A single token serializes mutations and lets diagnostics abandon a queued read.
type managerLock chan struct{}

func (l managerLock) Lock()   { l <- struct{}{} }
func (l managerLock) Unlock() { <-l }
func (l managerLock) lockContext(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, firewallProbeTimeout)
	defer cancel()
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Manager serialises all dataplane mutations with a mutex.  zteplus runs a
// single goroutine that applies changes; readers only call Snapshot/Check.
type Manager struct {
	pluginRedirects map[string]*pluginRedirectState
	mu              managerLock
	sec6Pending     bool
	dnsDetached     bool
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
		o.DefaultRole = model.RoleAdblockOnly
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
	m := &Manager{mu: make(managerLock, 1), r: r, backend: backend, sys: sys, o: o, alert: o.Alert}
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

// Limit read-only probes independently of any subsequent rule updates.
const firewallProbeTimeout = 3 * time.Second

// A timed-out listing (including abandoned output pipes) must never be
// interpreted as a missing chain. Only the read gets a short deadline.
func probeInterrupted(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, exec.ErrWaitDelay) {
		return true
	}
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "xtables lock") ||
		strings.Contains(low, "another app is currently holding") ||
		strings.Contains(low, "resource temporarily unavailable")
}

func (m *Manager) listChain(ctx context.Context, table, chain string) (string, error) {
	return firewallListing(ctx, m.backend.ExecTable, table, "-S", chain)
}

func (m *Manager) listFamily(ctx context.Context, tool string, args ...string) (string, error) {
	return firewallListing(ctx, m.backend.ExecFamily, tool, args...)
}

func firewallListing(ctx context.Context, list func(context.Context, string, ...string) (string, error), target string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, firewallProbeTimeout)
	defer cancel()
	out, err := list(ctx, target, args...)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return out, err
}

// VerifyEngine checks the ROM iptables generation without mutating anything.
// If verification fails, the manager enters a fail-closed state that refuses
// subsequent iptables mutations until a subsequent VerifyEngine call succeeds.
func (m *Manager) VerifyEngine(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, firewallProbeTimeout)
	defer cancel()
	err := m.backend.VerifyVersion(ctx)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		m.engineFailed = true
		m.engineErr = err.Error()
		m.mode = model.ModeBypass
		m.applied = false
		m.aborted = true
		m.teardownPending = false
		m.lastErr = errEngineCheckFailedMsg + ": " + err.Error()
		return err
	}
	if m.engineFailed {
		m.lastErr = ""
		m.aborted = false
	}
	m.engineFailed = false
	m.engineErr = ""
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
	var secErr error
	if policy.StandaloneDNS {
		secErr = m.ensureSecGuardLocked(ctx)
	}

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
			m.mode, m.policy, m.applied, m.aborted = mode, policy, false, !probeInterrupted(err)
		}
		return err
	}
	m.teardownPending = false

	if !policy.StandaloneDNS {
		secErr = m.ensureSecGuardLocked(ctx)
		m.mode, m.policy, m.applied, m.aborted = mode, policy, true, false
		m.last = time.Now()
		if secErr != nil {
			m.lastErr = secErr.Error()
		}
		return nil
	}
	if secErr != nil {
		m.lastErr = secErr.Error()
		m.mode, m.policy, m.applied, m.aborted = mode, policy, false, !probeInterrupted(secErr)
		m.last = time.Now()
		return secErr
	}
	if err := m.applyStandaloneDNSLocked(ctx, policy); err != nil {
		_ = m.teardownCaptureLocked(context.Background())
		m.aborted = !probeInterrupted(err)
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
	m.dnsDetached = false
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

	// --- filter: AntiDOT and/or plugin-scoped QUIC guard ---
	if m.o.AntiDOT || len(pluginQuicRejectRules(m.o, policy, m.pluginRedirects)) > 0 {
		if err := m.syncFwdGuardForLocked(ctx, policy, true); err != nil {
			return err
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

// buildMarkGuardRules returns the leading mark-bypass rules for standalone DNS
// and guard chains.  When no dual-WAN policy marks are supplied, it emits the
// exact legacy `mark != 0/0xffffffff -> RETURN` rule so single-WAN routers keep
// byte-identical iptables rules.  When dual-WAN marks (e.g. 2, 3) are allowed,
// it uses a power-of-two mask plus explicit RETURN rules for excluded small
// marks so only mark 0 and the listed WAN marks pass while stock 0xfe prohibit
// and plugin/accelerator marks continue to bypass untouched.
func buildMarkGuardRules(allowed []uint32) [][]string {
	var clean []uint32
	seen := make(map[uint32]bool, len(allowed))
	var maxMark uint32
	for _, m := range allowed {
		if m == 0 || m == 0xfe || m > 15 || seen[m] {
			continue
		}
		seen[m] = true
		clean = append(clean, m)
		if m > maxMark {
			maxMark = m
		}
	}
	if len(clean) == 0 {
		return [][]string{
			{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"},
		}
	}
	cover := uint32(1)
	for cover < maxMark {
		cover = (cover << 1) | 1
	}
	mask := ^cover
	rules := [][]string{
		{"-m", "mark", "!", "--mark", fmt.Sprintf("0x0/0x%08x", mask), "-j", "RETURN"},
	}
	for m := uint32(1); m <= cover; m++ {
		if !seen[m] {
			rules = append(rules, []string{"-m", "mark", "--mark", fmt.Sprintf("0x%x/0xffffffff", m), "-j", "RETURN"})
		}
	}
	return rules
}

func buildStandaloneDNSRules(o Options, p Policy) [][]string {
	rules := buildMarkGuardRules(p.DualWANMarks)
	for _, d := range p.Devices {
		if standaloneDeviceExempt(d, p) {
			rules = append(rules, macReturn(d.MAC))
			continue
		}
		if p.DefaultRole == model.RoleDirectClean {
			rules = append(rules, macRedirect(d.MAC, o.DNSRealPort)...)
		}
	}
	if p.DefaultRole != model.RoleDirectClean {
		rules = append(rules, redirectSpecs(nil, o.DNSRealPort)...)
	}
	return rules
}

// pluginQuicExtraExcludedV4 lists IPv4 CIDRs bypassed by plugin_net.go's
// pluginExcludedV4 that are not already covered by PrivateCIDRs (notably CGNAT
// 100.64.0.0/10 used by ISPs and Tailscale).
var pluginQuicExtraExcludedV4 = func() []string {
	priv := make(map[string]bool, len(PrivateCIDRs))
	for _, c := range PrivateCIDRs {
		priv[c] = true
	}
	var out []string
	for _, c := range pluginExcludedV4 {
		if !priv[c] {
			out = append(out, c)
		}
	}
	return out
}()

// pluginQuicRejectRules returns deterministic IPv4 filter rules rejecting UDP/443
// only for active TCP-only plugin redirects (RedirectTCPPort > 0 && RedirectUDPPort == 0)
// when QuicReject is enabled. Rules are emitted in iptables 1.4.13 canonical
// order (-d, -p, -m mac --mac-source, --dport, -j) to prevent spurious
// Reconcile rebuilds, skip IPv6-only plugins, mirror pluginExcludedV4
// exemptions (such as 100.64.0.0/10) for unscoped redirects, and honor
// direct_clean exemptions matching installPluginChainLocked.
func pluginQuicRejectRules(o Options, p Policy, plugins map[string]*pluginRedirectState) [][]string {
	if !o.QuicReject || len(plugins) == 0 {
		return nil
	}
	directClean := make(map[string]bool)
	for _, d := range p.Devices {
		if d.Role == model.RoleDirectClean {
			if norm, err := util.NormalizeMAC(d.MAC); err == nil {
				directClean[norm] = true
			}
		}
	}
	ids := slices.Sorted(maps.Keys(plugins))
	var rejectRules [][]string
	hasLanRule := false
	hasUnscopedRule := false
	for _, id := range ids {
		st := plugins[id]
		if st == nil || st.failed || st.removing || st.spec.RedirectTCPPort <= 0 || st.spec.RedirectUDPPort != 0 {
			continue
		}
		v4CIDRs := redirectCIDRsForFamily(st.spec.RedirectCIDRs, false)
		if len(st.spec.RedirectCIDRs) > 0 && len(v4CIDRs) == 0 {
			continue
		}
		emitForMAC := func(mac string) {
			if len(v4CIDRs) == 0 {
				hasUnscopedRule = true
				if mac != "" {
					rejectRules = append(rejectRules, []string{"-p", "udp", "-m", "mac", "--mac-source", mac, "--dport", "443", "-j", "REJECT"})
				} else {
					rejectRules = append(rejectRules, []string{"-p", "udp", "--dport", "443", "-j", "REJECT"})
				}
				return
			}
			for _, cidr := range v4CIDRs {
				if mac != "" {
					rejectRules = append(rejectRules, []string{"-d", cidr, "-p", "udp", "-m", "mac", "--mac-source", mac, "--dport", "443", "-j", "REJECT"})
				} else {
					rejectRules = append(rejectRules, []string{"-d", cidr, "-p", "udp", "--dport", "443", "-j", "REJECT"})
				}
			}
		}
		switch st.spec.Scope {
		case "devices":
			macs := slices.Clone(st.spec.MACs)
			slices.Sort(macs)
			seen := make(map[string]bool, len(macs))
			for _, rawMAC := range macs {
				mac, err := util.NormalizeMAC(rawMAC)
				if err != nil || seen[mac] || directClean[mac] {
					continue
				}
				seen[mac] = true
				emitForMAC(mac)
			}
		case "lan":
			hasLanRule = true
			emitForMAC("")
		}
	}
	if len(rejectRules) == 0 {
		return nil
	}
	var out [][]string
	if hasUnscopedRule {
		for _, cidr := range pluginQuicExtraExcludedV4 {
			out = append(out, []string{"-d", cidr, "-p", "udp", "--dport", "443", "-j", "RETURN"})
		}
	}
	if hasLanRule && len(directClean) > 0 {
		for _, mac := range slices.Sorted(maps.Keys(directClean)) {
			out = append(out, []string{"-p", "udp", "-m", "mac", "--mac-source", mac, "--dport", "443", "-j", "RETURN"})
		}
	}
	return append(out, rejectRules...)
}

func buildStandaloneFwdGuardRules(o Options, p Policy, plugins map[string]*pluginRedirectState) [][]string {
	rules := buildMarkGuardRules(p.DualWANMarks)
	for _, cidr := range PrivateCIDRs {
		rules = append(rules, []string{"-d", cidr, "-j", "RETURN"})
	}
	if o.AntiDOT {
		for _, d := range p.Devices {
			if standaloneDeviceExempt(d, p) {
				rules = append(rules, []string{"-p", "tcp", "-m", "mac", "--mac-source", d.MAC, "--dport", "853", "-j", "RETURN"})
			} else if p.DefaultRole == model.RoleDirectClean {
				rules = append(rules, []string{"-p", "tcp", "-m", "mac", "--mac-source", d.MAC, "--dport", "853", "-j", "REJECT"})
			}
		}
		// Never block TCP 853 globally when the default role is direct_clean:
		// direct_clean devices must retain unmodified stock DNS / Private DNS.
		if p.DefaultRole != model.RoleDirectClean {
			rules = append(rules, []string{"-p", "tcp", "--dport", "853", "-j", "REJECT"})
		}
	}
	rules = append(rules, pluginQuicRejectRules(o, p, plugins)...)
	return rules
}

func (m *Manager) hasActiveTCPOnlyQuicGuardLocked() bool {
	return len(pluginQuicRejectRules(m.o, m.policy, m.pluginRedirects)) > 0
}

func (m *Manager) needFwdGuardLocked() bool {
	return (m.isStandaloneDNSLocked() && m.o.AntiDOT) || m.hasActiveTCPOnlyQuicGuardLocked()
}

func (m *Manager) desiredFwdGuardRulesForLocked(p Policy, standaloneDNS bool) [][]string {
	o := m.o
	if !standaloneDNS {
		o.AntiDOT = false
	}
	quicRules := pluginQuicRejectRules(o, p, m.pluginRedirects)
	if !o.AntiDOT && len(quicRules) == 0 {
		return nil
	}
	return buildStandaloneFwdGuardRules(o, p, m.pluginRedirects)
}

func (m *Manager) desiredFwdGuardRulesLocked() [][]string {
	return m.desiredFwdGuardRulesForLocked(m.policy, m.isStandaloneDNSLocked())
}

func (m *Manager) inspectFwdGuardBodyLocked(ctx context.Context, want [][]string) (bool, error) {
	out, err := m.listChain(ctx, "filter", ChainFwdGuard)
	if err != nil {
		if probeInterrupted(err) {
			return false, err
		}
		return false, nil
	}
	var have []string
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) >= 3 && toks[0] == "-A" && toks[1] == ChainFwdGuard {
			have = append(have, canonicalFwdGuardRule(toks[2:]))
		}
	}
	if len(have) != len(want) {
		return false, nil
	}
	for i := range want {
		if have[i] != canonicalFwdGuardRule(want[i]) {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) fwdGuardJumpHealthyLocked(fwdOut string) bool {
	want := strings.Join([]string{"-i", m.o.BrIface, "-j", ChainFwdGuard}, " ")
	barrier := firstFilterBarrierIndex(fwdOut, "FORWARD")
	count := 0
	ruleIdx := 0
	for _, line := range splitRules(fwdOut) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "FORWARD" {
			continue
		}
		idx := ruleIdx
		ruleIdx++
		if jumpTarget(toks) != ChainFwdGuard {
			continue
		}
		if (barrier != -1 && idx >= barrier) || strings.Join(toks[2:], " ") != want {
			return false
		}
		count++
	}
	return count == 1
}

func (m *Manager) inspectFwdGuardLocked(ctx context.Context) (bool, error) {
	want := m.desiredFwdGuardRulesLocked()
	fwdOut, err := m.listChain(ctx, "filter", "FORWARD")
	if err != nil {
		if probeInterrupted(err) {
			return false, err
		}
		return false, nil
	}
	if len(want) == 0 {
		for _, line := range splitRules(fwdOut) {
			toks := strings.Fields(line)
			if len(toks) >= 4 && toks[0] == "-A" && toks[1] == "FORWARD" && jumpTarget(toks) == ChainFwdGuard {
				return false, nil
			}
		}
		_, chainErr := m.listChain(ctx, "filter", ChainFwdGuard)
		if probeInterrupted(chainErr) {
			return false, chainErr
		}
		return chainErr != nil, nil
	}
	bodyOK, err := m.inspectFwdGuardBodyLocked(ctx, want)
	if err != nil {
		return false, err
	}
	if !bodyOK {
		return false, nil
	}
	return m.fwdGuardJumpHealthyLocked(fwdOut), nil
}

func (m *Manager) fwdGuardHealthyLocked(ctx context.Context) bool {
	ok, _ := m.inspectFwdGuardLocked(ctx)
	return ok
}

func (m *Manager) syncFwdGuardLocked(ctx context.Context) error {
	return m.syncFwdGuardForLocked(ctx, m.policy, m.isStandaloneDNSLocked())
}

func (m *Manager) syncFwdGuardForLocked(ctx context.Context, p Policy, standaloneDNS bool) error {
	if m.engineFailed {
		return nil
	}
	want := m.desiredFwdGuardRulesForLocked(p, standaloneDNS)
	if len(want) == 0 {
		if err := m.deleteJumpRulesLocked(ctx, "filter", "FORWARD", ChainFwdGuard); err != nil {
			return err
		}
		return m.flushAndDeleteChainLocked(ctx, "filter", ChainFwdGuard)
	}
	if healthy, err := m.inspectFwdGuardBodyLocked(ctx, want); err != nil {
		return err
	} else if !healthy {
		if err := m.ensureChainLocked(ctx, "filter", ChainFwdGuard); err != nil {
			return err
		}
		if err := m.flushChainLocked(ctx, "filter", ChainFwdGuard); err != nil {
			return err
		}
		for _, spec := range want {
			if err := m.addLocked(ctx, "filter", ChainFwdGuard, spec); err != nil {
				return err
			}
		}
	}
	return m.ensureHeadJumpLocked(ctx, "filter", "FORWARD", ChainFwdGuard,
		[]string{"-i", m.o.BrIface})
}

func macReturn(mac string) []string {
	return []string{"-m", "mac", "--mac-source", mac, "-j", "RETURN"}
}

// buildDNS6GuardRules returns the ip6tables filter rules for ZTEPLUS_DNS6_GUARD.
// Plain "-j REJECT" emits icmp6-port-unreachable on Linux (including v1.4.13),
// making LAN clients immediately fall back from the router's RA/DHCPv6 DNS
// (e.g. fe80::5) to IPv4 :53 where ZTEPlus enforces local DNS and adblock.
func buildDNS6GuardRules(o Options, p Policy) (rules [][]string, needGuard bool) {
	rules = buildMarkGuardRules(p.DualWANMarks)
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

// canonicalFilterRule normalizes harmless formatting differences introduced by
// iptables/ip6tables v1.4.13 -S (implicit -m udp/tcp, default --reject-with,
// 0x0 mark, MAC casing) so health checks do not trigger spurious 30 s rebuilds.
func canonicalFilterRule(toks []string, defaultReject string) string {
	out := make([]string, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		if tok == "-m" && i+1 < len(toks) && (toks[i+1] == "udp" || toks[i+1] == "tcp") {
			i++
			continue
		}
		if tok == "--reject-with" && i+1 < len(toks) && toks[i+1] == defaultReject {
			i++
			continue
		}
		if tok == "--mark" && i+1 < len(toks) {
			out = append(out, tok, canonicalMarkSpec(toks[i+1]))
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

func canonicalMarkSpec(raw string) string {
	valStr, maskStr, hasMask := strings.Cut(strings.TrimSpace(raw), "/")
	val, err := strconv.ParseUint(valStr, 0, 32)
	if err != nil {
		return raw
	}
	mask := uint64(0xffffffff)
	if hasMask {
		m, merr := strconv.ParseUint(maskStr, 0, 32)
		if merr != nil {
			return raw
		}
		mask = m
	}
	if val == 0 && mask == 0xffffffff {
		return "0/0xffffffff"
	}
	return fmt.Sprintf("0x%x/0x%08x", val, mask)
}

func canonicalDNS6Rule(toks []string) string {
	return canonicalFilterRule(toks, "icmp6-port-unreachable")
}

func canonicalFwdGuardRule(toks []string) string {
	return canonicalFilterRule(toks, "icmp-port-unreachable")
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
	out, err := m.listFamily(ctx, "ip6tables", "-S", ChainDNS6Guard)
	if err != nil {
		if probeInterrupted(err) {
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
		pOut, err := m.listFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			return
		}
		barrier := firstFilterBarrierIndex(pOut, parent)
		wantSet := make(map[string]bool, len(wantSpecs))
		for _, w := range wantSpecs {
			wantSet[w] = true
		}
		// Delete any misplaced (post-barrier), duplicate, or stale jumps BEFORE
		// inserting at head, because `ip6tables -D` removes the first matching spec.
		keptHead := make(map[string]bool, len(wantSpecs))
		ruleIdx := 0
		for _, line := range splitRules(pOut) {
			toks := strings.Fields(line)
			if len(toks) < 3 || toks[0] != "-A" || toks[1] != parent {
				continue
			}
			idx := ruleIdx
			ruleIdx++
			if len(toks) < 4 || jumpTarget(toks) != ChainDNS6Guard {
				continue
			}
			canon := canonicalDNS6Rule(toks[2:])
			beforeBarrier := barrier == -1 || idx < barrier
			if wantSet[canon] && beforeBarrier && !keptHead[canon] {
				keptHead[canon] = true
				continue
			}
			_, _ = m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", parent}, toks[2:]...)...)
		}
		for _, want := range wantSpecs {
			if keptHead[want] {
				continue
			}
			args := append([]string{"-I", parent}, strings.Fields(want)...)
			if _, err := m.backend.ExecFamily(ctx, "ip6tables", args...); err != nil {
				return
			}
		}
	}
}

// teardownDNS6GuardLocked removes ZTEPLUS_DNS6_GUARD jumps and chain from
// ip6tables filter. Missing optional chains are normal on a clean boot.
func (m *Manager) teardownDNS6GuardLocked(ctx context.Context) error {
	if ok, err := m.probeIPv6(ctx); !ok || err != nil {
		return err
	}
	for _, parent := range []string{"INPUT", "FORWARD", ChainDNS6Guard} {
		out, err := m.listFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			if missingIPv6Table(err) || (parent == ChainDNS6Guard && !probeInterrupted(err) && strings.Contains(err.Error(), "No chain/target/match")) {
				return nil
			}
			return err
		}
		for _, line := range splitRules(out) {
			toks := strings.Fields(line)
			if len(toks) < 3 || toks[0] != "-A" || toks[1] != parent || (parent != ChainDNS6Guard && jumpTarget(toks) != ChainDNS6Guard) {
				continue
			}
			if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", parent}, toks[2:]...)...); err != nil {
				return err
			}
		}
	}
	_, err := m.backend.ExecFamily(ctx, "ip6tables", "-X", ChainDNS6Guard)
	return err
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
		out, err := m.listFamily(ctx, "ip6tables", "-S", parent)
		if err != nil {
			return true
		}
		parentOut[parent] = out
	}
	chainOut, chainErr := m.listFamily(ctx, "ip6tables", "-S", ChainDNS6Guard)
	if probeInterrupted(chainErr) {
		return true
	}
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
		barrier := firstFilterBarrierIndex(parentOut[parent], parent)
		seen := make(map[string]bool, len(wantSet))
		ruleIdx := 0
		for _, line := range splitRules(parentOut[parent]) {
			toks := strings.Fields(line)
			if len(toks) < 3 || toks[0] != "-A" || toks[1] != parent {
				continue
			}
			idx := ruleIdx
			ruleIdx++
			if len(toks) < 4 || jumpTarget(toks) != ChainDNS6Guard {
				continue
			}
			canon := canonicalDNS6Rule(toks[2:])
			if !wantSet[canon] || seen[canon] || (barrier != -1 && idx >= barrier) {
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
// Disabling the listener also revokes any stale StandaloneDNS target so a later
// Reconcile retry never reinstalls :53 -> :1054 redirects onto a stopped port.
func (m *Manager) SetDNSGuardEnabled(enabled bool) {
	m.mu.Lock()
	m.o.DNSGuardEnabled = enabled
	if !enabled && m.policy.StandaloneDNS {
		m.policy.StandaloneDNS = false
		m.applied = false
		m.teardownPending = true
	}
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
	if m.engineFailed || m.aborted {
		return nil
	}
	needApply := m.applied && m.isStandaloneDNSLocked() && prevAntiDOT != antiDOT
	needFwdSync := !needApply && prevQuicReject != quicReject &&
		len(pluginQuicRejectRules(Options{QuicReject: true}, m.policy, m.pluginRedirects)) > 0
	if !needApply && !needFwdSync {
		return nil
	}
	var err error
	if needApply {
		err = m.applyLocked(ctx, m.mode, m.policy)
	} else {
		err = m.syncFwdGuardLocked(ctx)
	}
	if err != nil {
		m.o.AntiDOT, m.o.QuicReject = prevAntiDOT, prevQuicReject
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 10*time.Second)
		defer cancel()
		var rbErr error
		if needApply {
			rbErr = m.applyLocked(rbCtx, m.mode, m.policy)
		} else {
			rbErr = m.syncFwdGuardLocked(rbCtx)
		}
		if rbErr != nil {
			return errors.Join(err, rbErr)
		}
		return err
	}
	return nil
}

func uniquePorts(ports ...int) []int {
	sort.Ints(ports)
	out := ports[:0]
	for _, port := range ports {
		if port > 0 && (len(out) == 0 || port != out[len(out)-1]) {
			out = append(out, port)
		}
	}
	return out
}

func (m *Manager) stockPorts() []int {
	if !m.o.DisableDefaultStockPorts {
		return []int{8085, 8086}
	}
	return nil
}

func (m *Manager) secGuardTCPPorts() []int {
	ports := append(m.stockPorts(), m.o.ConsolePort, m.o.DNSFakePort, m.o.DNSRealPort, m.o.DNSFilteredPort)
	return uniquePorts(ports...)
}

func (m *Manager) secGuardPorts() (tcp, udp string) {
	format := func(ports []int) string {
		parts := make([]string, len(ports))
		for index, port := range ports {
			parts[index] = strconv.Itoa(port)
		}
		return strings.Join(parts, ",")
	}
	dnsPorts := uniquePorts(m.o.DNSFakePort, m.o.DNSRealPort, m.o.DNSFilteredPort)
	return format(m.secGuardTCPPorts()), format(dnsPorts)
}

// secGuardBody is the exact owned rule set of ZTEPLUS_SEC_GUARD.
func secGuardBody(lanCIDR string) [][]string {
	return [][]string{
		{"-i", "lo", "-j", "RETURN"},
		{"-s", lanCIDR, "-j", "RETURN"},
		{"-j", "DROP"},
	}
}

func (m *Manager) secGuardBodyHealthyLocked(out string) bool {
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

// A stalled listing is not evidence of drift. Report timeouts separately
// so neither startup nor the 30 s reconciler rebuilds an unobserved guard.
func (m *Manager) inspectSecGuardLocked(ctx context.Context) (healthy, bodyHealthy bool, err error) {
	out, err := m.listChain(ctx, "filter", ChainSecGuard)
	if err != nil || !m.secGuardBodyHealthyLocked(out) {
		return false, false, err
	}
	in, err := m.listChain(ctx, "filter", "INPUT")
	if err != nil {
		return false, true, err
	}
	return m.secGuardJumpsHealthyLocked(in), true, nil
}

func (m *Manager) secGuardJumpsHealthyLocked(in string) bool {
	tcp, udp := m.secGuardPorts()
	barrier := firstFilterBarrierIndex(in, "INPUT")
	tcpCount, udpCount, staleCount := 0, 0, 0
	ruleIdx := 0
	for _, line := range splitRules(in) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "INPUT" {
			continue
		}
		idx := ruleIdx
		ruleIdx++
		if jumpTarget(toks) != ChainSecGuard {
			continue
		}
		if barrier != -1 && idx >= barrier {
			staleCount++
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
	healthy, bodyHealthy, err := m.inspectSecGuardLocked(ctx)
	if err != nil {
		return err
	}
	if healthy {
		m.ensureSecGuard6(ctx)
		return nil
	}
	if !bodyHealthy {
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
	in, err := m.listChain(ctx, "filter", "INPUT")
	if err != nil {
		return err
	}
	barrier := firstFilterBarrierIndex(in, "INPUT")
	keptTCP, keptUDP := false, false
	var toDelete [][]string
	ruleIdx := 0
	for _, line := range splitRules(in) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "INPUT" {
			continue
		}
		idx := ruleIdx
		ruleIdx++
		if jumpTarget(toks) != ChainSecGuard {
			continue
		}
		beforeBarrier := barrier == -1 || idx < barrier
		if beforeBarrier && isSecGuardTCPJump(toks, tcp) && !keptTCP {
			keptTCP = true
			continue
		}
		if beforeBarrier && isSecGuardUDPJump(toks, udp) && !keptUDP {
			keptUDP = true
			continue
		}
		toDelete = append(toDelete, append([]string(nil), toks[2:]...))
	}
	// Delete misplaced identical jumps before inserting at head so -D never
	// removes the freshly inserted head copy; prune non-matching stale specs
	// after the new head jumps are live.
	var postDelete [][]string
	for _, spec := range toDelete {
		if isSecGuardTCPJump(spec, tcp) || isSecGuardUDPJump(spec, udp) {
			if err := m.deleteSpecLocked(ctx, "filter", "INPUT", spec); err != nil {
				return err
			}
		} else {
			postDelete = append(postDelete, spec)
		}
	}
	if !keptTCP {
		if _, err := m.iptCtx(ctx, "filter", "-I", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", tcp, "-j", ChainSecGuard); err != nil {
			return err
		}
	}
	if udp != "" && !keptUDP {
		if _, err := m.iptCtx(ctx, "filter", "-I", "INPUT", "-p", "udp", "-m", "multiport", "--dports", udp, "-j", ChainSecGuard); err != nil {
			return err
		}
	}
	for _, spec := range postDelete {
		if err := m.deleteSpecLocked(ctx, "filter", "INPUT", spec); err != nil {
			return err
		}
	}
	m.ensureSecGuard6(ctx)
	return nil
}

// ensureSecGuard6 mirrors the v4 guard on ip6tables.  It is best effort: a
// kernel without IPv6 or ip6tables must not fail the v4 security steward.
func (m *Manager) ensureSecGuard6(ctx context.Context) {
	m.sec6Pending = true
	available, err := m.probeIPv6(ctx)
	if err != nil {
		return
	}
	if !available {
		m.sec6Pending = false
		return
	}
	out, err := m.listFamily(ctx, "ip6tables", "-S", ChainSecGuard)
	if err != nil {
		if probeInterrupted(err) {
			return
		}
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
	in, err := m.listFamily(ctx, "ip6tables", "-S", "INPUT")
	if err != nil {
		return
	}
	barrier := firstFilterBarrierIndex(in, "INPUT")
	tcpCount, udpCount, staleCount := 0, 0, 0
	ruleIdx := 0
	for _, line := range splitRules(in) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "INPUT" {
			continue
		}
		idx := ruleIdx
		ruleIdx++
		if jumpTarget(toks) != ChainSecGuard {
			continue
		}
		if barrier != -1 && idx >= barrier {
			staleCount++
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
		m.sec6Pending = false
		return
	}
	if !bodyOK {
		// Rebuild: flush our chain by exact spec, then repopulate the guard body.
		for _, line := range splitRules(out) {
			toks := strings.Fields(line)
			if len(toks) >= 3 && toks[0] == "-A" && toks[1] == ChainSecGuard {
				if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", ChainSecGuard}, toks[2:]...)...); err != nil {
					return
				}
			}
		}
		for _, spec := range want {
			if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-A", ChainSecGuard}, spec...)...); err != nil {
				return
			}
		}
	}
	keptTCP, keptUDP := false, false
	var toDelete [][]string
	ruleIdx = 0
	for _, line := range splitRules(in) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "INPUT" {
			continue
		}
		idx := ruleIdx
		ruleIdx++
		if jumpTarget(toks) != ChainSecGuard {
			continue
		}
		beforeBarrier := barrier == -1 || idx < barrier
		if beforeBarrier && isSecGuardTCPJump(toks, tcp) && !keptTCP {
			keptTCP = true
			continue
		}
		if beforeBarrier && isSecGuardUDPJump(toks, udp) && !keptUDP {
			keptUDP = true
			continue
		}
		toDelete = append(toDelete, append([]string(nil), toks[2:]...))
	}
	var postDelete [][]string
	for _, spec := range toDelete {
		if isSecGuardTCPJump(spec, tcp) || isSecGuardUDPJump(spec, udp) {
			if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", "INPUT"}, spec...)...); err != nil {
				return
			}
		} else {
			postDelete = append(postDelete, spec)
		}
	}
	if !keptTCP {
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", "-I", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", tcp, "-j", ChainSecGuard); err != nil {
			return
		}
	}
	if udp != "" && !keptUDP {
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", "-I", "INPUT", "-p", "udp", "-m", "multiport", "--dports", udp, "-j", ChainSecGuard); err != nil {
			return
		}
	}
	for _, spec := range postDelete {
		if _, err := m.backend.ExecFamily(ctx, "ip6tables", append([]string{"-D", "INPUT"}, spec...)...); err != nil {
			return
		}
	}
	m.sec6Pending = false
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
	out, err := m.listChain(ctx, table, chain)
	if err != nil {
		if probeInterrupted(err) {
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
	if err := m.engineBlockedErrLocked(); err != nil {
		return err
	}
	if err := m.backend.VerifyVersion(ctx); err != nil {
		return err
	}
	if err := m.teardownCaptureLocked(ctx); err != nil {
		return err
	}
	m.teardownPending = false
	m.applied = false
	if err := m.removeSecurityGuardLocked(ctx, "iptables"); err != nil {
		return err
	}
	return m.removeSecurityGuardLocked(ctx, "ip6tables")
}

func (m *Manager) removeSecurityGuardLocked(ctx context.Context, family string) error {
	listing, err := m.listFamily(ctx, family, "-t", "filter", "-S")
	if family == "ip6tables" && errors.Is(err, exec.ErrNotFound) {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	var jumps, rules [][]string
	var found bool
	for _, line := range splitRules(listing) {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "-N" {
			if family == "ip6tables" && fields[1] == ChainDNS6Guard {
				return fmt.Errorf("dataplane: %s still present after capture teardown", ChainDNS6Guard)
			}
			if fields[1] == ChainSecGuard {
				found = true
			}
		}
		if len(fields) < 3 || fields[0] != "-A" {
			continue
		}
		fields[0] = "-D"
		switch fields[1] {
		case "INPUT":
			if jumpTarget(fields) == ChainSecGuard {
				jumps = append(jumps, fields)
			}
		case ChainSecGuard:
			rules = append(rules, fields)
		}
	}
	for _, args := range append(jumps, rules...) {
		if _, err := m.backend.ExecFamily(ctx, family, append([]string{"-t", "filter"}, args...)...); err != nil {
			return err
		}
	}
	if found {
		_, err = m.backend.ExecFamily(ctx, family, "-t", "filter", "-X", ChainSecGuard)
	}
	return err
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

// DNSRedirectsRemoved reports a confirmed read-back after removing both DNS hooks.
func (m *Manager) DNSRedirectsRemoved() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dnsDetached
}

func (m *Manager) teardownCaptureLocked(ctx context.Context) error {
	// Keep the listener alive until a fresh IPv4 listing confirms detachment.
	m.dnsDetached = false
	if err := m.deleteJumpRulesLocked(ctx, "nat", "PREROUTING", ChainDNSRedir); err != nil {
		return err
	}
	out, err := m.listChain(ctx, "nat", "PREROUTING")
	if err != nil {
		return err
	}
	for _, line := range splitRules(out) {
		if jumpTarget(strings.Fields(line)) == ChainDNSRedir {
			return errors.New("dataplane: DNS jump still present")
		}
	}
	m.dnsDetached = true
	var firstErr error
	for _, j := range captureJumps {
		if j.Chain == ChainDNSRedir {
			continue
		}
		if err := m.deleteJumpRulesLocked(ctx, j.Table, j.Parent, j.Chain); probeInterrupted(err) {
			return err
		} else if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, c := range captureChains {
		if err := m.flushAndDeleteChainLocked(ctx, c.Table, c.Chain); probeInterrupted(err) {
			return err
		} else if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := m.removeReservationLocked(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := m.detachAllPluginRedirectsLocked(ctx); err != nil {
		return errors.Join(firstErr, err)
	}
	return errors.Join(firstErr, m.teardownDNS6GuardLocked(ctx))
}

// deleteJumpRulesLocked removes only jumps whose target is our chain, by
// replaying the exact "-S" spec.  It never uses a rule number.
func (m *Manager) deleteJumpRulesLocked(ctx context.Context, table, parent, chain string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := m.listChain(ctx, table, parent)
	if err != nil {
		if probeInterrupted(err) || chain == ChainDNSRedir {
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
	out, err := m.listChain(ctx, table, chain)
	if err != nil {
		if probeInterrupted(err) {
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
	if _, err := m.listChain(ctx, table, chain); err == nil || probeInterrupted(err) {
		return err
	}
	if _, err := m.iptCtx(ctx, table, "-N", chain); err != nil {
		return err
	}
	return nil
}

// isFilterBarrier identifies stock/OpenWrt fw3 terminating or zone-dispatch
// jumps in filter INPUT/FORWARD that ZTEPlus guard chains must precede so they
// are never shadowed by early ACCEPT/REJECT verdicts.
func isFilterBarrier(parent, target string) bool {
	if target == "" {
		return false
	}
	if strings.HasPrefix(target, "zone_") || target == "reject" {
		return true
	}
	switch parent {
	case "INPUT":
		return target == "input_rule" || target == "fwinput"
	case "FORWARD":
		return target == "forwarding_rule" || target == "fwforward" || target == "IsolateLocalForward" || target == "drop_no_nat"
	default:
		return false
	}
}

func firstFilterBarrierIndex(out, parent string) int {
	idx := 0
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != parent {
			continue
		}
		if isFilterBarrier(parent, jumpTarget(toks)) {
			return idx
		}
		idx++
	}
	return -1
}

func (m *Manager) ensureHeadJumpLocked(ctx context.Context, table, parent, chain string, spec []string) error {
	out, err := m.listChain(ctx, table, parent)
	if err != nil {
		return err
	}
	want := strings.Join(append(append([]string(nil), spec...), "-j", chain), " ")
	barrier := firstFilterBarrierIndex(out, parent)
	kept := false
	var toDelete [][]string
	ruleIdx := 0
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != parent {
			continue
		}
		idx := ruleIdx
		ruleIdx++
		if jumpTarget(toks) != chain {
			continue
		}
		if (barrier == -1 || idx < barrier) && strings.Join(toks[2:], " ") == want && !kept {
			kept = true
			continue
		}
		toDelete = append(toDelete, append([]string(nil), toks[2:]...))
	}
	for _, old := range toDelete {
		if err := m.deleteSpecLocked(ctx, table, parent, old); err != nil {
			return err
		}
	}
	if kept {
		return nil
	}
	args := append([]string{"-I", parent}, spec...)
	args = append(args, "-j", chain)
	_, err = m.iptCtx(ctx, table, args...)
	return err
}

func (m *Manager) ensureJumpLocked(ctx context.Context, table, parent, chain string, spec []string) error {
	out, err := m.listChain(ctx, table, parent)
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
	OK             bool     `json:"ok"`
	Foreign        bool     `json:"foreign_reservation"`
	Issues         []string `json:"issues,omitempty"`
	SecGuard       bool     `json:"sec_guard"`
	IPForward      string   `json:"ip_forward"`
	ProtectedPorts []int    `json:"-"`
}

// Check inspects, without mutating, whether our objects are present and the
// reservation is still ours.  It verifies the guard body (not just the chain)
// and both DNS hooks so an empty chain cannot be reported as healthy.
func (m *Manager) Check(ctx context.Context) CheckResult {
	if err := m.mu.lockContext(ctx); err != nil {
		return CheckResult{Issues: []string{err.Error()}}
	}
	defer m.mu.Unlock()
	res := CheckResult{ProtectedPorts: m.stockPorts()}
	if len(res.ProtectedPorts) == 0 {
		res.ProtectedPorts = m.secGuardTCPPorts()
	}
	if err := m.engineBlockedErrLocked(); err != nil {
		res.Issues = []string{err.Error()}
		if v, gerr := m.sys.Get("net.ipv4.ip_forward"); gerr == nil {
			res.IPForward = strings.TrimSpace(v)
		}
		return res
	}
	res.OK = true
	if healthy, _, err := m.inspectSecGuardLocked(ctx); probeInterrupted(err) {
		res.OK = false
		res.Issues = append(res.Issues, err.Error())
		return res
	} else if m.sec6Pending {
		res.Issues = append(res.Issues, "IPv6 "+ChainSecGuard+" pending")
	} else if !healthy {
		res.Issues = append(res.Issues, "missing or drifted "+ChainSecGuard)
	} else {
		res.SecGuard = true
	}
	switch {
	case m.isStandaloneDNSLocked():
		needFwd := m.needFwdGuardLocked()
		wantedSet := map[string]bool{ChainDNSRedir: true}
		if needFwd {
			wantedSet[ChainFwdGuard] = true
		}
		for _, j := range captureJumps {
			out, err := m.listChain(ctx, j.Table, j.Parent)
			if probeInterrupted(err) {
				res.OK = false
				res.Issues = append(res.Issues, err.Error())
				return res
			}
			if wantedSet[j.Chain] {
				found := false
				if err == nil {
					barrier := -1
					if j.Table == "filter" {
						barrier = firstFilterBarrierIndex(out, j.Parent)
					}
					ruleIdx := 0
					for _, line := range splitRules(out) {
						toks := strings.Fields(line)
						if len(toks) < 3 || toks[0] != "-A" || toks[1] != j.Parent {
							continue
						}
						idx := ruleIdx
						ruleIdx++
						if jumpTarget(toks) == j.Chain && (barrier == -1 || idx < barrier) {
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
		if ok, issue, err := m.inspectDNSJumpsLocked(ctx); probeInterrupted(err) {
			res.OK = false
			res.Issues = append(res.Issues, err.Error())
			return res
		} else if !ok {
			res.Issues = append(res.Issues, issue)
		}
		if out, err := m.listChain(ctx, "nat", ChainDNSRedir); probeInterrupted(err) {
			res.OK = false
			res.Issues = append(res.Issues, err.Error())
			return res
		} else if err != nil || !m.dnsRulesHealthy(out) {
			res.Issues = append(res.Issues, "missing or drifted DNS redirect or mark guard "+ChainDNSRedir)
		}
		if fwdOK, err := m.inspectFwdGuardLocked(ctx); probeInterrupted(err) {
			res.OK = false
			res.Issues = append(res.Issues, err.Error())
			return res
		} else if !fwdOK {
			if needFwd {
				res.Issues = append(res.Issues, "missing or drifted "+ChainFwdGuard)
			} else {
				res.Issues = append(res.Issues, "stale "+ChainFwdGuard)
			}
		}
	default:
		needFwd := m.needFwdGuardLocked()
		if m.teardownPending {
			res.Issues = append(res.Issues, "pending capture teardown")
		}
		for _, j := range captureJumps {
			if j.Chain == ChainFwdGuard && needFwd {
				continue
			}
			out, err := m.listChain(ctx, j.Table, j.Parent)
			if probeInterrupted(err) {
				res.OK = false
				res.Issues = append(res.Issues, err.Error())
				return res
			}
			if err != nil {
				continue
			}
			for _, line := range splitRules(out) {
				if jumpTarget(strings.Fields(line)) == j.Chain {
					res.Issues = append(res.Issues, fmt.Sprintf("stale %s jump in %s/%s", j.Chain, j.Table, j.Parent))
				}
			}
		}
		if needFwd {
			if fwdOK, err := m.inspectFwdGuardLocked(ctx); probeInterrupted(err) {
				res.OK = false
				res.Issues = append(res.Issues, err.Error())
				return res
			} else if !fwdOK {
				res.Issues = append(res.Issues, "missing or drifted "+ChainFwdGuard)
			}
		}
	}
	if ok, err := m.inspectRedirectsLocked(ctx); err != nil {
		res.Issues = append(res.Issues, err.Error())
	} else if !ok {
		res.Issues = append(res.Issues, "missing or drifted plugin redirect")
	}
	res.OK = res.SecGuard && len(res.Issues) == 0
	if v, err := m.sys.Get("net.ipv4.ip_forward"); err == nil {
		res.IPForward = strings.TrimSpace(v)
	}
	return res
}

func (m *Manager) inspectDNSJumpsLocked(ctx context.Context) (bool, string, error) {
	out, err := m.listChain(ctx, "nat", "PREROUTING")
	if err != nil {
		if probeInterrupted(err) {
			return false, err.Error(), err
		}
		return false, "cannot read nat/PREROUTING", nil
	}
	want := map[string]bool{}
	for _, proto := range []string{"tcp", "udp"} {
		want["-i "+m.o.BrIface+" -p "+proto+" --dport 53 -j "+ChainDNSRedir] = true
	}
	for _, line := range splitRules(out) {
		toks := strings.Fields(line)
		if jumpTarget(toks) != ChainDNSRedir {
			continue
		}
		if len(toks) < 3 || toks[0] != "-A" || toks[1] != "PREROUTING" {
			return false, "invalid DNS jump", nil
		}
		rule := canonicalFilterRule(toks[2:], "")
		if !want[rule] {
			return false, "invalid DNS jump scope", nil
		}
		delete(want, rule)
	}
	if len(want) != 0 {
		return false, "ZTEPLUS_DNS jump must cover tcp and udp", nil
	}
	return true, "", nil
}

func (m *Manager) checkDNSJumpsLocked(ctx context.Context) (bool, string) {
	ok, issue, _ := m.inspectDNSJumpsLocked(ctx)
	return ok, issue
}

func (m *Manager) dnsRulesHealthy(out string) bool {
	want := buildStandaloneDNSRules(m.o, m.policy)
	for _, line := range splitRules(out) {
		t := strings.Fields(line)
		if len(t) < 3 || t[0] != "-A" || t[1] != ChainDNSRedir {
			continue
		}
		if len(want) == 0 || canonicalFilterRule(t[2:], "") != canonicalFilterRule(want[0], "") {
			return false
		}
		want = want[1:]
	}
	return len(want) == 0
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
	healthy, _, probeErr := m.inspectSecGuardLocked(ctx)
	if probeInterrupted(probeErr) {
		m.mu.Unlock()
		return probeErr
	}
	if !healthy {
		if err := m.ensureSecGuardLocked(ctx); err != nil {
			retErr = err
		}
	} else if m.sec6Pending {
		m.ensureSecGuard6(ctx)
	}
	fwdSynced := false
	switch {
	case m.isStandaloneDNSLocked():
		if retErr == nil && !m.aborted {
			present, probeErr := m.inspectStandaloneDNSPresentLocked(ctx)
			if probeInterrupted(probeErr) {
				retErr = probeErr
			} else if !present || !m.applied {
				if err := m.applyLocked(ctx, m.mode, m.policy); err != nil {
					retErr = err
				} else {
					fwdSynced = true
				}
			} else {
				if fwdOK, fwdErr := m.inspectFwdGuardLocked(ctx); probeInterrupted(fwdErr) {
					retErr = fwdErr
				} else if !fwdOK {
					if err := m.syncFwdGuardLocked(ctx); err != nil {
						retErr = err
					}
				}
				fwdSynced = true
				if retErr == nil && !m.dns6GuardHealthyLocked(ctx, true) {
					m.applyDNS6GuardLocked(ctx, m.policy, true)
				}
			}
		}
	case !m.aborted:
		// bypass / explicit without standalone DNS must never leave stale capture
		// jumps, chains, or reservations behind, e.g. after a partially failed
		// bypass or interrupted switch.  Remove only our own objects.
		needTeardown := m.teardownPending
		if !needTeardown {
			needFwd := m.needFwdGuardLocked()
			for _, j := range captureJumps {
				if j.Chain == ChainFwdGuard && needFwd {
					continue
				}
				out, err := m.listChain(ctx, j.Table, j.Parent)
				if probeInterrupted(err) {
					retErr = err
					break
				}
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
		if retErr == nil {
			if needTeardown {
				if err := m.applyLocked(ctx, model.ModeBypass, m.policy); err != nil {
					m.lastErr = err.Error()
					retErr = err
				} else {
					fwdSynced = true
				}
			} else {
				// This already lists both parents and the optional chain. Do not
				// mask a failed inspection as an empty table or rebuild IPv4.

				retErr = m.teardownDNS6GuardLocked(ctx)
				if retErr != nil {
					m.lastErr = retErr.Error()
				}
			}
		}
	}
	if retErr == nil && !m.aborted {
		if ok, err := m.inspectRedirectsLocked(ctx); err != nil {
			retErr = err
		} else if !ok {
			retErr = m.refreshRedirectsLocked(ctx, false)
		}
	}
	if retErr == nil && !m.aborted && !fwdSynced {
		if fwdOK, fwdErr := m.inspectFwdGuardLocked(ctx); probeInterrupted(fwdErr) {
			retErr = fwdErr
		} else if !fwdOK {
			retErr = m.syncFwdGuardLocked(ctx)
		}
	}
	alert := m.alert
	m.mu.Unlock()
	if alertMsg != "" && alert != nil {
		alert(alertMsg)
	}
	return retErr
}

func (m *Manager) inspectStandaloneDNSPresentLocked(ctx context.Context) (bool, error) {
	if ok, _, err := m.inspectDNSJumpsLocked(ctx); probeInterrupted(err) {
		return false, err
	} else if !ok {
		return false, nil
	}
	if out, err := m.listChain(ctx, "nat", ChainDNSRedir); probeInterrupted(err) {
		return false, err
	} else if err != nil || !m.dnsRulesHealthy(out) {
		return false, nil
	}
	wantedSet := map[string]bool{ChainDNSRedir: true}
	for _, j := range captureJumps {
		if j.Chain == ChainFwdGuard {
			// ZTEPLUS_FWD_GUARD is synced in place by Reconcile so drift does
			// not tear down healthy DNS capture.
			continue
		}
		out, err := m.listChain(ctx, j.Table, j.Parent)
		if probeInterrupted(err) {
			return false, err
		}
		if err != nil {
			if wantedSet[j.Chain] {
				return false, nil
			}
			continue
		}
		found := false
		barrier := -1
		if j.Table == "filter" {
			barrier = firstFilterBarrierIndex(out, j.Parent)
		}
		ruleIdx := 0
		for _, line := range splitRules(out) {
			toks := strings.Fields(line)
			if len(toks) < 3 || toks[0] != "-A" || toks[1] != j.Parent {
				continue
			}
			idx := ruleIdx
			ruleIdx++
			if jumpTarget(toks) == j.Chain && (!wantedSet[j.Chain] || barrier == -1 || idx < barrier) {
				found = true
				break
			}
		}
		if wantedSet[j.Chain] && !found {
			return false, nil
		}
		if !wantedSet[j.Chain] && found {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) standaloneDNSPresentLocked(ctx context.Context) bool {
	ok, _ := m.inspectStandaloneDNSPresentLocked(ctx)
	return ok
}

func (m *Manager) isStandaloneDNSLocked() bool {
	return (m.mode == model.ModeBypass || m.mode == model.ModeExplicit) && m.policy.StandaloneDNS
}

// StandaloneDNSPending reports whether the currently recorded policy still
// targets standalone DNS capture, even if the last apply failed midway.
func (m *Manager) StandaloneDNSPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isStandaloneDNSLocked()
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
		secGuard = !m.sec6Pending && m.secGuardInstalled()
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
	// Snapshot holds m.mu and only needs a best-effort status bit.
	_, err := m.listChain(context.Background(), "filter", ChainSecGuard)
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
