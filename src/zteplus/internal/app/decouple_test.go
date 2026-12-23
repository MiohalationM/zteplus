package app

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

// decouplePlane is a rich in-memory Plane implementing every optional
// dataplane.Manager hook (SetFilteredPort, SetDNSGuardEnabled, SetBypassGuards,
// CaptureActive, DNSCaptureActive) so Plan A decoupling tests verify exact
// policy convergence without touching kernel iptables.
type decouplePlane struct {
	mu              sync.Mutex
	mode            model.Mode
	lastPolicy      dataplane.Policy
	applied         int
	bypass          int
	guard           bool
	filteredPort    int
	dnsGuardEnabled bool
	antiDOT         bool
	quicReject      bool
	activeCapture   bool
	dnsCapture      bool
	applyErr        error
	history         []planeApplyEvent
}

type planeApplyEvent struct {
	mode   model.Mode
	policy dataplane.Policy
}

func (p *decouplePlane) VerifyEngine(context.Context) error { return nil }

func (p *decouplePlane) EnsureSecGuard(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.guard = true
	return nil
}

func (p *decouplePlane) SetFilteredPort(port int) {
	p.mu.Lock()
	p.filteredPort = port
	p.mu.Unlock()
}

func (p *decouplePlane) SetDNSGuardEnabled(enabled bool) {
	p.mu.Lock()
	p.dnsGuardEnabled = enabled
	p.mu.Unlock()
}

func (p *decouplePlane) SetBypassGuards(_ context.Context, antiDOT, quicReject bool) error {
	p.mu.Lock()
	p.antiDOT, p.quicReject = antiDOT, quicReject
	p.mu.Unlock()
	return nil
}

func (p *decouplePlane) Apply(_ context.Context, mode model.Mode, policy dataplane.Policy) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.applyErr != nil {
		return p.applyErr
	}
	p.mode = mode
	p.lastPolicy = policy
	p.applied++
	proxyCap := mode == model.ModeHybrid || mode == model.ModeTunOnly
	standalone := (mode == model.ModeBypass || mode == model.ModeExplicit) && policy.StandaloneDNS
	p.activeCapture = proxyCap
	p.dnsCapture = proxyCap || standalone
	p.history = append(p.history, planeApplyEvent{mode: mode, policy: policy})
	return nil
}

func (p *decouplePlane) Bypass(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = model.ModeBypass
	p.lastPolicy = dataplane.Policy{}
	p.activeCapture = false
	p.dnsCapture = false
	p.bypass++
	return nil
}

func (p *decouplePlane) Reconcile(context.Context) error { return nil }

func (p *decouplePlane) Check(context.Context) dataplane.CheckResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	return dataplane.CheckResult{OK: true, SecGuard: p.guard}
}

func (p *decouplePlane) Snapshot() dataplane.Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return dataplane.Snapshot{
		Mode:       p.mode,
		Applied:    p.applied > 0,
		SecGuard:   p.guard,
		DNSCapture: p.dnsCapture,
	}
}

func (p *decouplePlane) Mode() model.Mode {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

func (p *decouplePlane) CaptureActive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.activeCapture
}

func (p *decouplePlane) DNSCaptureActive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dnsCapture
}

func (p *decouplePlane) state() (mode model.Mode, pol dataplane.Policy, filtered int, guardEnabled bool, applied int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode, p.lastPolicy, p.filteredPort, p.dnsGuardEnabled, p.applied
}

// startFakeUpstreamDNS runs a tiny offline UDP DNS server on 127.0.0.1:0 that
// answers every A query with 203.0.113.53 so tests never touch host :53.
func startFakeUpstreamDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake upstream dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[:n]...)
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x80 // RA=1, RCODE=0
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp,
				0xc0, 0x0c, // pointer to QNAME
				0x00, 0x01, // TYPE A
				0x00, 0x01, // CLASS IN
				0x00, 0x00, 0x00, 0x3c, // TTL 60
				0x00, 0x04, // RDLENGTH 4
				203, 0, 113, 53,
			)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

// newDecoupleApp builds a live-flagged App with ephemeral 127.0.0.1:0 listeners
// for :1054 and :1055 so tests can start/stop real dnsguard listeners freely
// without touching host ports or kernel iptables.
func newDecoupleApp(t *testing.T) (*App, *decouplePlane) {
	t.Helper()
	dir := t.TempDir()
	plane := &decouplePlane{guard: true}
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              plane,
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })

	upstream := startFakeUpstreamDNS(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Upstream = upstream
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Bind both dnsguard listeners on ephemeral loopback ports.
	cfg := a.Store().Get()
	filtering := cfg.Adblock.Enabled
	a.dns = dnsguard.New(dnsguard.Config{
		Listen:    "127.0.0.1:0",
		Upstream:  upstream,
		BlockMode: cfg.Adblock.BlockMode,
		Filtering: &filtering,
		RingSize:  cfg.Adblock.RingSize,
		Resolver:  resolverConfigFor(cfg),
	})
	a.live.Store(true)
	return a, plane
}

func TestDecoupleDynamicStandaloneDNSLifecycleInBypass(t *testing.T) {
	a, plane := newDecoupleApp(t)
	ctx := context.Background()

	// Start in ModeBypass with Adblock OFF, no DNS upstreams, no LAN hosts.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = false
		c.DNS.Upstreams = nil
		c.DNS.Hosts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.modeMu.Lock()
	if err := a.syncLocalDNSLocked(ctx, a.Store().Get()); err != nil {
		a.modeMu.Unlock()
		t.Fatal(err)
	}
	a.modeMu.Unlock()

	if a.dns.Running() {
		t.Fatalf("pure stock bypass started listener: real=%v", a.dns.Running())
	}
	st := a.Status()
	dnsSt := a.DNS()
	if st.IPv4Proxy || st.DNSCapture || st.Adblock.CaptureActive || dnsSt.ActiveScope != "stock" || dnsSt.DNSCaptureActive {
		t.Fatalf("pure stock bypass status wrong: status={ipv4:%v dns:%v adcap:%v} dns={scope:%q cap:%v}",
			st.IPv4Proxy, st.DNSCapture, st.Adblock.CaptureActive, dnsSt.ActiveScope, dnsSt.DNSCaptureActive)
	}

	// 1. Adding first domestic DNS upstream dynamically starts :1054 (unfiltered)
	//    and installs standalone DNS capture.
	ups := []server.DNSUpstreamView{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
	}
	if err := a.UpdateDNS(ctx, server.DNSPatch{Upstreams: &ups}); err != nil {
		t.Fatalf("UpdateDNS add upstream: %v", err)
	}
	if !a.dns.Running() || a.dns.Filtering() {
		t.Fatalf("optimizer-only bypass listener wrong: real=%v filtering=%v", a.dns.Running(), a.dns.Filtering())
	}
	mode, pol, filtered, guardEn, _ := plane.state()
	if mode != model.ModeBypass || !pol.StandaloneDNS || pol.AdblockFiltering || filtered != 0 || !guardEn {
		t.Fatalf("optimizer-only bypass dataplane wrong: mode=%s pol=%+v filtered=%d guard=%v", mode, pol, filtered, guardEn)
	}
	st = a.Status()
	dnsSt = a.DNS()
	if st.IPv4Proxy || !st.DNSCapture || st.Adblock.CaptureActive || dnsSt.ActiveScope != "local_resolver" || !dnsSt.DNSCaptureActive || !dnsSt.Running || dnsSt.SmartRunning {
		t.Fatalf("optimizer-only bypass status wrong: st=%+v dns=%+v", st, dnsSt)
	}

	// 2. Removing all upstreams tears down standalone DNS and stops :1054.
	emptyUps := []server.DNSUpstreamView{}
	if err := a.UpdateDNS(ctx, server.DNSPatch{Upstreams: &emptyUps}); err != nil {
		t.Fatalf("UpdateDNS clear upstreams: %v", err)
	}
	if a.dns.Running() {
		t.Fatal(":1054 remained running after clearing last local DNS feature")
	}
	if st := a.Status(); st.DNSCapture {
		t.Fatal("dns_capture_active remained true after returning to stock")
	}
	if dnsSt := a.DNS(); dnsSt.ActiveScope != "stock" || dnsSt.DNSCaptureActive {
		t.Fatalf("expected stock scope, got %+v", dnsSt)
	}

	// 3. Adding first enabled LAN Host starts :1054 (unfiltered) and answers
	//    LAN hosts without blocking blacklisted ad domains.
	if err := a.AddBlacklist("ads.example"); err != nil {
		t.Fatal(err)
	}
	hosts := []server.DNSHostView{
		{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: "NAS"},
	}
	if err := a.UpdateDNS(ctx, server.DNSPatch{Hosts: &hosts}); err != nil {
		t.Fatalf("UpdateDNS add host: %v", err)
	}
	if !a.dns.Running() || a.dns.Filtering() {
		t.Fatalf("hosts-only bypass state wrong: running=%v filtering=%v", a.dns.Running(), a.dns.Filtering())
	}
	nasResp := a.dns.Process(buildAQueryForTest("nas.lan"), "192.168.5.11", "udp")
	if ips := dnsguard.AnswerIPs(nasResp); len(ips) != 1 || ips[0] != "192.168.5.10" {
		t.Fatalf("LAN host nas.lan not answered when adblock OFF: ips=%v", ips)
	}
	// With filtering=false, ads.example must be forwarded to upstream (203.0.113.53), not blocked!
	adResp := a.dns.Process(buildAQueryForTest("ads.example"), "192.168.5.11", "udp")
	if ips := dnsguard.AnswerIPs(adResp); len(ips) != 1 || ips[0] != "203.0.113.53" {
		t.Fatalf("blacklisted domain was not forwarded while adblock filtering=false: ips=%v resp=%x", ips, adResp)
	}

	// 4. Enabling Adblock turns filtering ON while keeping :1054 + LAN hosts working.
	adSt, err := a.SetAdblockEnabled(ctx, true)
	if err != nil {
		t.Fatalf("SetAdblockEnabled(true): %v", err)
	}
	if !adSt.Enabled || !adSt.RealRunning || adSt.SmartRunning || !adSt.CaptureActive || !a.dns.Filtering() {
		t.Fatalf("adblock ON in bypass status wrong: %+v filtering=%v", adSt, a.dns.Filtering())
	}
	_, pol, _, _, _ = plane.state()
	if !pol.StandaloneDNS || !pol.AdblockFiltering {
		t.Fatalf("adblock ON in bypass policy wrong: %+v", pol)
	}
	adResp = a.dns.Process(buildAQueryForTest("ads.example"), "192.168.5.11", "udp")
	if len(adResp) < 4 || int(binary.BigEndian.Uint16(adResp[2:4])&0xf) != 3 {
		t.Fatalf("blacklisted domain not blocked when adblock enabled: resp=%x", adResp)
	}

	// 5. Disabling Adblock keeps :1054 alive (filtering=false) because nas.lan is still enabled!
	adSt, err = a.SetAdblockEnabled(ctx, false)
	if err != nil {
		t.Fatalf("SetAdblockEnabled(false): %v", err)
	}
	if adSt.Enabled || adSt.CaptureActive || !a.dns.Running() || a.dns.Filtering() {
		t.Fatalf("adblock OFF with hosts ON wrong: adSt=%+v running=%v filtering=%v", adSt, a.dns.Running(), a.dns.Filtering())
	}
	if !a.Status().DNSCapture || a.DNS().ActiveScope != "local_resolver" {
		t.Fatalf("standalone DNS dropped while LAN host still active: status=%+v dns=%+v", a.Status(), a.DNS())
	}

	// 6. Disabling LAN Host returns cleanly to pure stock and stops :1054.
	hosts[0].Enabled = false
	if err := a.UpdateDNS(ctx, server.DNSPatch{Hosts: &hosts}); err != nil {
		t.Fatalf("UpdateDNS disable host: %v", err)
	}
	if a.dns.Running() || a.Status().DNSCapture || a.DNS().ActiveScope != "stock" {
		t.Fatalf("did not stop :1054 after disabling last host: running=%v dnsCap=%v scope=%q",
			a.dns.Running(), a.Status().DNSCapture, a.DNS().ActiveScope)
	}
}

func TestDecoupleUpdateDeviceReappliesStandaloneDNSInBypass(t *testing.T) {
	a, plane := newDecoupleApp(t)
	ctx := context.Background()

	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.modeMu.Lock()
	if err := a.syncLocalDNSLocked(ctx, a.Store().Get()); err != nil {
		a.modeMu.Unlock()
		t.Fatal(err)
	}
	a.modeMu.Unlock()
	_, _, _, _, appliedBefore := plane.state()

	// Changing device role to direct_clean in bypass mode must re-apply standalone DNS policy.
	role := model.RoleDirectClean
	if _, err := a.UpdateDevice("02:11:22:33:44:04", server.DevicePatch{Role: &role}); err != nil {
		t.Fatalf("UpdateDevice role in bypass: %v", err)
	}
	mode, pol, _, _, appliedAfter := plane.state()
	if appliedAfter != appliedBefore+1 || mode != model.ModeBypass || !pol.StandaloneDNS || !pol.AdblockFiltering {
		t.Fatalf("UpdateDevice in bypass did not re-apply standalone policy: applied=%d->%d mode=%s pol=%+v",
			appliedBefore, appliedAfter, mode, pol)
	}
	if len(pol.Devices) != 1 || pol.Devices[0].MAC != "02:11:22:33:44:04" || pol.Devices[0].Role != model.RoleDirectClean {
		t.Fatalf("device rule missing in standalone policy: %+v", pol.Devices)
	}

	// Toggling adblock_bypass must also re-apply, and rollback if dataplane Apply fails.
	bypassOn := true
	plane.mu.Lock()
	plane.applyErr = errors.New("synthetic ipt failure")
	plane.mu.Unlock()
	if _, err := a.UpdateDevice("02:11:22:33:44:04", server.DevicePatch{AdblockBypass: &bypassOn}); err == nil {
		t.Fatal("expected UpdateDevice to fail when dataplane Apply fails")
	}
	plane.mu.Lock()
	plane.applyErr = nil
	plane.mu.Unlock()
	if got := a.Store().Get().Devices["02:11:22:33:44:04"]; got.AdblockBypass {
		t.Fatal("AdblockBypass was not rolled back after standalone Apply failure")
	}
}

func TestDecoupleSafeModeTeardownAndExitInBypass(t *testing.T) {
	a, plane := newDecoupleApp(t)
	ctx := context.Background()

	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.safeMode.Store(true)
	if st := a.Status(); !st.SafeMode || st.IPv4Proxy || st.DNSCapture || st.Adblock.CaptureActive {
		t.Fatalf("safe mode status wrong: %+v", st)
	}
	if dnsSt := a.DNS(); dnsSt.ActiveScope != "stock" || dnsSt.DNSCaptureActive {
		t.Fatalf("safe mode DNS status wrong: %+v", dnsSt)
	}

	// Mutating adblock/DNS/device during safe mode must NEVER attach capture.
	_, _, _, _, appliedBefore := plane.state()
	role := model.RoleDirectClean
	if _, err := a.UpdateDevice("02:11:22:33:44:05", server.DevicePatch{Role: &role}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, appliedAfter := plane.state(); appliedAfter != appliedBefore {
		t.Fatalf("safe mode allowed device edit to attach capture: %d -> %d", appliedBefore, appliedAfter)
	}

	// ExitSafeMode clears safe mode and restores standalone DNS capture.
	if err := a.ExitSafeMode(ctx); err != nil {
		t.Fatalf("ExitSafeMode in bypass: %v", err)
	}
	if a.safeMode.Load() {
		t.Fatal("still in safe mode after ExitSafeMode")
	}
	if !a.dns.Running() {
		t.Fatal("ExitSafeMode in bypass did not start standalone :1054")
	}
	mode, pol, _, _, _ := plane.state()
	if mode != model.ModeBypass || !pol.StandaloneDNS || !pol.AdblockFiltering {
		t.Fatalf("ExitSafeMode in bypass did not attach standalone DNS: mode=%s pol=%+v", mode, pol)
	}
	st := a.Status()
	dnsSt := a.DNS()
	if st.SafeMode || st.IPv4Proxy || !st.DNSCapture || !st.Adblock.CaptureActive || dnsSt.ActiveScope != "local_resolver" || !dnsSt.DNSCaptureActive {
		t.Fatalf("post-ExitSafeMode bypass status wrong: st={safe:%v ipv4:%v dns:%v adcap:%v} dns={scope:%q cap:%v}",
			st.SafeMode, st.IPv4Proxy, st.DNSCapture, st.Adblock.CaptureActive, dnsSt.ActiveScope, dnsSt.DNSCaptureActive)
	}
}

func TestDecoupleHealthAndDoctorChecks(t *testing.T) {
	a, _ := newDecoupleApp(t)
	ctx := context.Background()
	a.opts.DoctorDial = func(context.Context, string, time.Duration) error { return nil }
	a.opts.DoctorDNS = func(context.Context) ([]string, error) { return []string{"1.2.3.4"}, nil }

	// 1. Pure stock config with no local DNS features reports ok on checkAdblockStorage.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = false
		c.Adblock.Lists = nil
		c.DNS.Upstreams = nil
		c.DNS.Hosts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.ReloadLists(nil)
	rulesChk := a.checkAdblockStorage(a.Store().Get())
	if rulesChk.Status != "ok" {
		t.Fatalf("checkAdblockStorage = %+v, want ok", rulesChk)
	}

	// 2. checkDNS with !localDNSNeeded reports "原厂 DNS 直通" + "ok".
	dnsChk := a.checkDNS(ctx)
	if dnsChk.Status != "ok" || !strings.Contains(dnsChk.Summary, "原厂 DNS 直通") {
		t.Fatalf("stock checkDNS = %+v, want ok/原厂 DNS 直通", dnsChk)
	}

	// 3. inspectHealth must NOT raise dns_down when !localDNSNeeded,
	//    and MUST raise dns_down when DNS Optimizer is enabled but :1054 is stopped.
	a.inspectHealth()
	a.health.mu.Lock()
	downWhenStock := a.health.active["dns_down"]
	a.health.mu.Unlock()
	if downWhenStock {
		t.Fatal("dns_down raised when no local DNS feature is enabled")
	}

	if err := a.Store().Update(func(c *config.Config) error {
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "alidns-doh", Name: "阿里", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.inspectHealth()
	a.health.mu.Lock()
	downWhenOptimizerStopped := a.health.active["dns_down"]
	a.health.mu.Unlock()
	if !downWhenOptimizerStopped {
		t.Fatal("dns_down not raised when DNS Optimizer enabled and :1054 stopped")
	}
	// checkDNS also reports fail when localDNSNeeded and :1054 is stopped.
	if chk := a.checkDNS(ctx); chk.Status != "fail" {
		t.Fatalf("checkDNS when optimizer enabled and :1054 stopped = %+v, want fail", chk)
	}
}

// TestSetAdblockEnabledRollsBackOnDataplaneError verifies R2 P1: if dataplane
// apply fails when toggling adblock, SetAdblockEnabled rolls back config,
// listener filtering, records LastError, and returns the error.
func TestSetAdblockEnabledRollsBackOnDataplaneError(t *testing.T) {
	a, plane := newDecoupleApp(t)
	ctx := context.Background()
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = false
		c.DNS.Upstreams = nil
		c.DNS.Hosts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	plane.mu.Lock()
	plane.applyErr = errors.New("injected iptables apply failure")
	plane.mu.Unlock()

	st, err := a.SetAdblockEnabled(ctx, true)
	if err == nil {
		t.Fatal("expected SetAdblockEnabled(true) to return error on dataplane failure")
	}
	if a.Store().Get().Adblock.Enabled {
		t.Fatal("config Adblock.Enabled was not rolled back")
	}
	if a.dns.Filtering() {
		t.Fatal("dnsguard filtering was not rolled back")
	}
	if st.Enabled || st.LastError == "" {
		t.Fatalf("expected rolled-back disabled status with LastError, got %+v", st)
	}

	plane.mu.Lock()
	plane.applyErr = nil
	plane.mu.Unlock()
	stOK, err := a.SetAdblockEnabled(ctx, true)
	if err != nil {
		t.Fatalf("SetAdblockEnabled(true) after recovery failed: %v", err)
	}
	if !stOK.Enabled || stOK.LastError != "" {
		t.Fatalf("expected enabled status with cleared LastError, got %+v", stOK)
	}
}

// TestSecurityStewardReflectsRealState verifies R2 P1: sec-guard steward in
// Status() never hardcodes "active".
func TestSecurityStewardReflectsRealState(t *testing.T) {
	a, plane := newDecoupleApp(t)
	now := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	a.opts.Now = func() time.Time { return now }
	a.sec = stewards.NewSecGuard(plane, &fakeCmdRunner{}, a.Store().Get().Dataplane.LanCIDR, func() time.Time { return now })

	findSec := func() model.StewardStatus {
		for _, s := range a.Status().Stewards {
			if s.ID == "sec-guard" {
				return s
			}
		}
		t.Fatal("sec-guard steward missing")
		return model.StewardStatus{}
	}

	// 1. Before any check -> unknown.
	if s := findSec(); s.State != "unknown" {
		t.Fatalf("initial sec-guard state=%q want unknown", s.State)
	}
	// 2. Checked with guard absent -> inactive.
	plane.mu.Lock()
	plane.guard = false
	plane.mu.Unlock()
	a.sec.Check(context.Background())
	if s := findSec(); s.State != "inactive" {
		t.Fatalf("guard absent state=%q want inactive", s.State)
	}
	// 3. Checked with guard present -> active with timestamp.
	plane.mu.Lock()
	plane.guard = true
	plane.mu.Unlock()
	a.sec.Check(context.Background())
	if s := findSec(); s.State != "active" || !strings.Contains(s.Summary, now.Format(time.RFC3339)) {
		t.Fatalf("guard active unexpected: %+v", s)
	}
	// 4. Stale (>2m old) -> stale.
	now = now.Add(3 * time.Minute)
	if s := findSec(); s.State != "stale" {
		t.Fatalf("guard stale state=%q want stale", s.State)
	}
	// 5. Dataplane engine failed -> inactive.
	a.setDPEngineFailed(errors.New("bad iptables"))
	if s := findSec(); s.State != "inactive" {
		t.Fatalf("engine failed state=%q want inactive", s.State)
	}
}
