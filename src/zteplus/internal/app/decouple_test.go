package app

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/supervisor"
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
	a.smartDNS = a.dns.Smart("127.0.0.1:0", upstream)
	a.live.Store(true)
	return a, plane
}

func TestDecoupleDynamicStandaloneDNSLifecycleInBypass(t *testing.T) {
	a, plane := newDecoupleApp(t)
	ctx := context.Background()

	// Start in ModeBypass with Adblock OFF, no DNS upstreams, no LAN hosts.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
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

	if a.dns.Running() || a.smartDNS.Running() {
		t.Fatalf("pure stock bypass started listeners: real=%v smart=%v", a.dns.Running(), a.smartDNS.Running())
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
	if !a.dns.Running() || a.smartDNS.Running() || a.dns.Filtering() {
		t.Fatalf("optimizer-only bypass listeners wrong: real=%v smart=%v filtering=%v", a.dns.Running(), a.smartDNS.Running(), a.dns.Filtering())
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

func TestDecoupleProxyOnAdblockOffWithLANHostsKeepsSmart1055Unfiltered(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX /bin/sh dummy helper process")
	}
	a, plane := newDecoupleApp(t)
	ctx := context.Background()

	// Bring up a minimal mock core API + sleeping helper process so supervisor
	// reaches State()=="running" in ModeHybrid.
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"version":"v0.31.1","meta":true}`))
		case "/configs":
			_, _ = w.Write([]byte(`{"tun":{"stack":"system"}}`))
		case "/proxies/PROXY":
			_, _ = w.Write([]byte(`{"all":["DIRECT","[S1] HK"],"now":"[S1] HK"}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer ctrl.Close()

	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get()
	binPath := filepath.Join(cfg.RuntimeDir, "bin", "meow-rs")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
		PinCPU: -1, Runner: noopCoreRunner{}, HTTPClient: ctrl.Client(),
	})
	a.sup = supervisor.New(supervisor.Options{
		Runtime: &runtimeAdapter{drv: a.drv}, Dataplane: &dataplaneAdapter{dp: a.dp, a: a},
		RuntimeDir: cfg.RuntimeDir, ConfigDir: filepath.Join(cfg.RuntimeDir, "core"),
		ConfirmWindow: 80 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
		CoreVersion: "meow-rs", SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = a.sup.Stop(context.Background()) })

	// Enable Adblock + 1 LAN Host, start Hybrid core and sync listeners.
	if err := a.AddBlacklist("ad.tracker.example"); err != nil {
		t.Fatal(err)
	}
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Adblock.Enabled = true
		c.DNS.Hosts = []config.DNSHost{{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.applyDNSHosts(a.Store().Get())
	a.modeMu.Lock()
	_ = a.prepareLocalDNSListenersLocked(ctx, a.Store().Get(), false)
	a.modeMu.Unlock()
	if err := a.sup.Start(ctx, []byte("mixed-port: 7890\nredir-port: 7892\n")); err != nil {
		t.Fatalf("sup.Start: %v", err)
	}
	if !a.drv.Alive() || !a.dns.Running() || !a.smartDNS.Running() {
		t.Fatalf("hybrid startup wrong: drv=%v real=%v smart=%v", a.drv.Alive(), a.dns.Running(), a.smartDNS.Running())
	}

	// Turn Adblock OFF while LAN Host is enabled: BOTH :1054 and :1055 MUST stay
	// running (filtering=false) with filteredPort=1055 so Smart devices keep resolving nas.lan!
	if _, err := a.SetAdblockEnabled(ctx, false); err != nil {
		t.Fatalf("SetAdblockEnabled(false): %v", err)
	}
	if !a.dns.Running() || !a.smartDNS.Running() || a.dns.Filtering() || a.smartDNS.Filtering() {
		t.Fatalf("hybrid adblock=off hosts=on listeners wrong: real=%v smart=%v filter=%v/%v",
			a.dns.Running(), a.smartDNS.Running(), a.dns.Filtering(), a.smartDNS.Filtering())
	}
	_, _, filtered, guardEn, _ := plane.state()
	if filtered != smartFilteredPort || !guardEn {
		t.Fatalf("expected filteredPort=1055 & dnsGuardEnabled=true, got filtered=%d guard=%v", filtered, guardEn)
	}
	smartNas := a.smartDNS.Process(buildAQueryForTest("nas.lan"), "192.168.5.11", "udp")
	if ips := dnsguard.AnswerIPs(smartNas); len(ips) != 1 || ips[0] != "192.168.5.10" {
		t.Fatalf("smartDNS (:1055) did not answer nas.lan with filtering=false: ips=%v", ips)
	}
	smartAd := a.smartDNS.Process(buildAQueryForTest("ad.tracker.example"), "192.168.5.11", "udp")
	if ips := dnsguard.AnswerIPs(smartAd); len(ips) != 1 || ips[0] != "203.0.113.53" {
		t.Fatalf("smartDNS (:1055) blocked blacklisted domain when filtering=false: ips=%v resp=%x", ips, smartAd)
	}

	// Disable LAN Host (Adblock=OFF, Upstreams=empty): both :1054 and :1055 stop!
	disabledHosts := []server.DNSHostView{{Domain: "nas.lan", IP: "192.168.5.10", Enabled: false}}
	if err := a.UpdateDNS(ctx, server.DNSPatch{Hosts: &disabledHosts}); err != nil {
		t.Fatalf("UpdateDNS disable hosts: %v", err)
	}
	if a.dns.Running() || a.smartDNS.Running() {
		t.Fatalf("expected :1054 & :1055 stopped when adblock=off hosts=off upstreams=off, got real=%v smart=%v",
			a.dns.Running(), a.smartDNS.Running())
	}
	_, _, filtered, guardEn, _ = plane.state()
	if filtered != 0 || guardEn {
		t.Fatalf("expected filtered=0 guard=false, got filtered=%d guard=%v", filtered, guardEn)
	}

	// Enable DNS Optimizer only (Adblock=OFF, Hosts=OFF): ONLY :1054 starts (for RoleAdblockOnly);
	// :1055 stays stopped so Smart devices hit :1053 directly without an extra hop!
	ups := []server.DNSUpstreamView{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
	}
	if err := a.UpdateDNS(ctx, server.DNSPatch{Upstreams: &ups}); err != nil {
		t.Fatalf("UpdateDNS add upstream in hybrid: %v", err)
	}
	if !a.dns.Running() || a.smartDNS.Running() {
		t.Fatalf("hybrid optimizer-only should run :1054 only: real=%v smart=%v", a.dns.Running(), a.smartDNS.Running())
	}
	_, _, filtered, guardEn, _ = plane.state()
	if filtered != 0 || !guardEn {
		t.Fatalf("hybrid optimizer-only flags wrong: filtered=%d guard=%v", filtered, guardEn)
	}

	// Switch Proxy OFF via SetMode(ModeBypass):
	// 1) meow-rs MUST be completely stopped (!a.drv.Alive(), PID==0)
	// 2) LastActiveMode persisted as ModeHybrid
	// 3) Standalone :1054 + ZTEPLUS_DNS_REDIR stay active for DNS Optimizer!
	if err := a.SetMode(ctx, model.ModeBypass); err != nil {
		t.Fatalf("SetMode(ModeBypass): %v", err)
	}
	if a.drv.Alive() || a.drv.PID() != 0 {
		t.Fatalf("SetMode(ModeBypass) leaked running core: alive=%v pid=%d", a.drv.Alive(), a.drv.PID())
	}
	if got := a.Store().Get().Proxy; got.Mode != model.ModeBypass || got.LastActiveMode != model.ModeHybrid || got.PreferredMode() != model.ModeHybrid {
		t.Fatalf("proxy config after SetMode(ModeBypass) wrong: %+v", got)
	}
	if !a.dns.Running() || a.smartDNS.Running() {
		t.Fatalf("after SetMode(ModeBypass) listeners wrong: real=%v smart=%v", a.dns.Running(), a.smartDNS.Running())
	}
	mode, pol, _, _, _ := plane.state()
	if mode != model.ModeBypass || !pol.StandaloneDNS || pol.AdblockFiltering {
		t.Fatalf("after SetMode(ModeBypass) dataplane wrong: mode=%s pol=%+v", mode, pol)
	}
	st := a.Status()
	if st.IPv4Proxy || !st.DNSCapture || st.Core.Running || st.PreferredMode != model.ModeHybrid {
		t.Fatalf("Status after SetMode(ModeBypass) wrong: ipv4=%v dnsCap=%v core=%v pref=%s",
			st.IPv4Proxy, st.DNSCapture, st.Core.Running, st.PreferredMode)
	}
}

func TestDecoupleUpdateDeviceReappliesStandaloneDNSInBypass(t *testing.T) {
	a, plane := newDecoupleApp(t)
	ctx := context.Background()

	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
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
		c.Proxy.Mode = model.ModeBypass
		c.Adblock.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Enter SafeMode via 3 simulated crashes.
	for range 3 {
		a.SimulateCrash(ctx)
	}
	if !a.sup.SafeMode() {
		t.Fatal("expected safe mode")
	}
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

	// ExitSafeMode in ModeBypass MUST clear safe mode without starting core,
	// and restore standalone :1054 + ZTEPLUS_DNS_REDIR!
	if err := a.ExitSafeMode(ctx); err != nil {
		t.Fatalf("ExitSafeMode in bypass: %v", err)
	}
	if a.sup.SafeMode() {
		t.Fatal("still in safe mode after ExitSafeMode")
	}
	if a.drv.Alive() {
		t.Fatal("ExitSafeMode in bypass unexpectedly started proxy core")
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

	// 1. ModeBypass + missing china-ip.mrs must NOT warn in checkRules.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
		c.Core.ChinaIPRulesPath = filepath.Join(t.TempDir(), "missing-china-ip.mrs")
		c.Adblock.Enabled = false
		c.Adblock.Lists = nil
		c.DNS.Upstreams = nil
		c.DNS.Hosts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.dns.ReloadLists(nil)
	rulesChk := a.checkRules(a.Store().Get())
	if rulesChk.Status != "ok" {
		t.Fatalf("bypass checkRules with missing china-ip.mrs = %+v, want ok", rulesChk)
	}

	// 2. checkDNS with neither localDNSNeeded nor smartDNSNeeded reports "原厂 DNS 直通" + "ok".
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
