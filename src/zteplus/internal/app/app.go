// Package app wires every subsystem into a running zteplus daemon and
// implements server.Backend.
package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/plugins"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
	"zteplus/internal/supervisor"
	"zteplus/internal/util"
	"zteplus/internal/wifi"
)

// Options are the daemon launch parameters.
type Options struct {
	ConfigPath string
	RuntimeDir string
	PanelDir   string
	Listen     string
	CoreXZ     string
	Logger     *log.Logger
	Hardware   *hwprofile.Profile

	// Plane overrides the iptables engine.  Production leaves it nil; tests
	// inject a fake so no real kernel is touched.
	Plane Plane
	// PluginDecompressor overrides payload.xz extraction (tests).
	PluginDecompressor plugins.Decompressor
	// PluginDir/PluginConfigDir override the on-flash plugin locations.  They
	// exist so unit tests never share the real /Plugin tree.
	PluginDir       string
	PluginConfigDir string
	// BinDir overrides /Plugin/zteplus/bin for self-update tests.
	BinDir string
	// UpdateDecompressor overrides self-update .xz extraction (tests).
	UpdateDecompressor plugins.Decompressor
	// UpdateHTTPClient/UpdateURLValidator are test hooks for HTTPS fetching.
	// Production leaves them nil and uses the SSRF-guarded feed transport.
	UpdateHTTPClient        *http.Client
	UpdateURLValidator      func(string) error
	UpdateConfirmDelay      time.Duration
	UpdatePreviewTTL        time.Duration
	UpdateSelfExecutable    func() (string, error)
	UpdateHealthCheck       func(context.Context) error
	UpdateCheckInitialDelay time.Duration
	UpdateCheckInterval     time.Duration
	FreeSpace               func(string) (int64, error)
	RuntimeFreeSpace        func(string) (int64, error)
	RulesReloader           func(context.Context) error
	RulesCheckInitialDelay  time.Duration
	RulesCheckTick          time.Duration

	// NoClockWrite disables the startup clock guard entirely.  Production
	// leaves it false; the live tmpfs smoke test sets it so no experiment can
	// ever move the router clock.
	NoClockWrite bool

	// DNSCoreActive / DNSValidateCore / DNSAutoProbe* are test seams for DNS
	// transactional saves and periodic auto-probing.  Production leaves them
	// nil/zero.
	DNSCoreActive            func() bool
	DNSValidateCore          func(context.Context, []byte) error
	DNSAutoProbeInitialDelay time.Duration
	DNSAutoProbeTick         time.Duration
	DNSProbeFunc             func(context.Context, []dnsguard.ProbeTarget, dnsguard.ProbeOptions) []dnsguard.ProbeResult

	// ClockSync overrides the forward-only manual clock sync (tests).  It must
	// never move the system clock backward.
	ClockSync func(context.Context) clock.StartupResult
	// Now overrides the wall clock used by the doctor and diagnostics.
	Now func() time.Time
	// Doctor seams keep the one-click doctor 100% offline in unit tests.
	DoctorDial  func(context.Context, string, time.Duration) error
	DoctorDNS   func(context.Context) ([]string, error)
	DoctorProbe func(context.Context) error
	// StockTune overrides the stock system telemetry/tuning engine (tests).
	StockTune *stocktune.Engine
}

// GuardPlane is the subset SecGuard needs.  It is a separate interface so the
// test plane can be a pure fake.
type GuardPlane interface {
	EnsureSecGuard(ctx context.Context) error
	Check(ctx context.Context) dataplane.CheckResult
}

// Plane is the dataplane contract used by the daemon.  *dataplane.Manager
// implements it; tests provide an in-memory fake.
type Plane interface {
	GuardPlane
	VerifyEngine(ctx context.Context) error
	Apply(ctx context.Context, mode model.Mode, policy dataplane.Policy) error
	Bypass(ctx context.Context) error
	Reconcile(ctx context.Context) error
	Snapshot() dataplane.Snapshot
	Mode() model.Mode
}

// App is the production daemon.
type App struct {
	opts      Options
	log       *log.Logger
	store     *config.Store
	dp        Plane
	drv       *core.Driver
	sup       *supervisor.Supervisor
	dns       *dnsguard.Server
	smartDNS  *dnsguard.Server
	devs      *stewards.DeviceRegistry
	mon       *stewards.Monitor
	links     stewards.LinkMeter
	vendor    *stewards.VendorOrch
	notify    *stewards.Center
	sec       *stewards.SecGuard
	wol       *stewards.WOLPro
	ip6       *stewards.IPv6Guard
	sidestore *stewards.SideStoreReflector
	plugs     *plugins.Manager
	stock     *stocktune.Engine

	hwMu        sync.Mutex
	hwRefreshMu sync.Mutex // prevents concurrent 2s subprocess probes without blocking hwMu readers
	hw          hwprofile.Profile
	hwLimits    hwprofile.TierLimits // immutable after New(); lock-free reads from dns/snapshots
	hwRefreshed time.Time
	wifiDrv     wifi.Driver

	started     time.Time
	clockMu     sync.Mutex
	clockRes    clock.StartupResult
	alerts      *util.Ring[model.Alert]
	alertReady  chan struct{}
	deviceReads chan struct{}

	// modeMu serialises every operation that changes capture/core state.
	// Lock hierarchy: snapMu -> feedMu -> modeMu -> sup.opMu -> dnsSyncMu -> leaf locks.
	// Code holding dnsSyncMu must never acquire modeMu or call any supervisor
	// method that acquires opMu.
	modeMu      sync.Mutex
	dnsSyncMu   sync.Mutex
	pauseMu     sync.RWMutex // reads must stay responsive during core updates
	temporary   map[string]time.Time
	accessDirty bool // protected by modeMu; true when ZTEPLUS_PAUSED may be out of sync
	ip6Mu       sync.Mutex
	manualMu    sync.Mutex
	// attachMode is the not-yet-persisted target mode used by the supervisor
	// attach callback during a transactional SetMode switch.
	attachMode model.Mode

	feeds                       [2]feed // legacy primary and adblock slots
	ads                         adStore
	adsMetaMu                   sync.RWMutex
	lastAdBlock                 int
	lastAdAllow                 int
	lastAdDataBytes             int
	adProgress                  string
	extraAds                    [server.MaxAdLists - 1]feed
	extraFeeds                  [len(core.Sources) - 1]feed
	restoreToken, restoreDigest string
	restoreExpiry               time.Time
	restorePending              bool
	restorePendingFlag          atomic.Bool
	snapMu                      sync.Mutex // serialize snapshot index/file writes and restores
	lastSnapTime                time.Time
	feedMu                      sync.Mutex // serialize validation, aggregate limits and publication
	storageMu                   sync.Mutex
	storageExpires              time.Time
	installedBytes              int64
	chinaIPRules                string // Published once during startup, before the core and monitor loops.
	chinaDomainRules            string
	gfwRules                    string
	outlet                      outletMonitor
	chains                      chainMonitor
	speed                       speedMonitor
	health                      healthMonitor

	teleMu   sync.Mutex
	teleSubs map[chan model.TrafficSample]struct{}

	binDir   string
	freeFunc func(string) (int64, error)

	updateOpMu        sync.Mutex
	updateMu          sync.Mutex
	updatePending     *updatePending
	updatePendingFlag atomic.Bool
	updateLastCheck   *server.UpdateCheck
	updateHealthCheck func(context.Context) error
	updateRestartHook func()

	dpEngineFailed atomic.Bool
	dpEngineErrMu  sync.RWMutex
	dpEngineErr    string

	// rulesOpMu serializes mutating rule operations (download, swap, reload);
	// rulesMu guards only fast in-memory state so GET /api/v1/rules/china-ip
	// never blocks behind a download or reload.
	rulesOpMu            sync.Mutex
	rulesMu              sync.Mutex
	rulesPending         *rulesPending
	rulesLastCheck       time.Time
	rulesNextCheck       time.Time
	rulesLastError       string
	domainRulesPending   *rulesPending
	domainRulesLastCheck time.Time
	domainRulesNextCheck time.Time
	domainRulesLastError string
	gfwRulesPending      *rulesPending
	gfwRulesLastCheck    time.Time
	gfwRulesNextCheck    time.Time
	gfwRulesLastError    string
	customRulesErr       map[string]string

	// dnsAutoOpMu serializes periodic DNS auto-probe cycles (TryLock prevents
	// overlapping runs); dnsAutoMu guards fast in-memory status reads.
	dnsAutoOpMu    sync.Mutex
	dnsAutoMu      sync.Mutex
	dnsAutoState   dnsAutoProbeState
	dnsAutoNext    time.Time
	dnsAutoRunning bool

	authHookMu  sync.RWMutex
	onAuthReset func()

	aiMu           sync.Mutex
	aiAudit        *util.Ring[server.AIAuditEvent]
	aiTotalCalls   int64
	aiWriteCalls   int64
	aiLastUsedAt   string
	aiLastClientIP string

	live      atomic.Bool
	closeOnce sync.Once
}

// New constructs the daemon.  It performs no network or kernel mutation.
func New(opts Options) (*App, error) {
	if opts.Logger == nil {
		opts.Logger = log.New(log.Writer(), "zteplus ", log.LstdFlags)
	}
	store, err := config.Open(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	cfg := store.Get()
	if opts.RuntimeDir != "" || opts.Listen != "" || opts.PanelDir != "" || opts.CoreXZ != "" ||
		opts.PluginDir != "" || opts.PluginConfigDir != "" {
		// Launch overrides are persisted so the runtime layout, the API view
		// and the restart path all agree on one source of truth.  Skip the
		// write entirely when the flags already match (no needless flash write).
		changed := opts.RuntimeDir != "" && opts.RuntimeDir != cfg.RuntimeDir ||
			opts.Listen != "" && opts.Listen != cfg.Listen ||
			opts.PanelDir != "" && opts.PanelDir != cfg.PanelDir ||
			opts.CoreXZ != "" && opts.CoreXZ != cfg.Core.XZPath ||
			opts.PluginDir != "" && opts.PluginDir != cfg.Plugins.Dir ||
			opts.PluginConfigDir != "" && opts.PluginConfigDir != cfg.Plugins.ConfigDir
		if changed {
			if err := store.Update(func(c *config.Config) error {
				if opts.RuntimeDir != "" {
					c.RuntimeDir = opts.RuntimeDir
				}
				if opts.Listen != "" {
					c.Listen = opts.Listen
				}
				if opts.PanelDir != "" {
					c.PanelDir = opts.PanelDir
				}
				if opts.CoreXZ != "" {
					c.Core.XZPath = opts.CoreXZ
				}
				if opts.PluginDir != "" {
					c.Plugins.Dir = opts.PluginDir
				}
				if opts.PluginConfigDir != "" {
					c.Plugins.ConfigDir = opts.PluginConfigDir
				}
				return nil
			}); err != nil {
				return nil, err
			}
			cfg = store.Get()
		}
	}
	binDir := opts.BinDir
	if binDir == "" {
		if cfg.Plugins.Dir != "" {
			binDir = filepath.Join(filepath.Dir(cfg.Plugins.Dir), "bin")
		} else {
			binDir = "/Plugin/zteplus/bin"
		}
	}
	for _, d := range []string{
		cfg.RuntimeDir, filepath.Join(cfg.RuntimeDir, "bin"), filepath.Join(cfg.RuntimeDir, "core"),
		filepath.Join(cfg.RuntimeDir, "logs"), filepath.Join(cfg.RuntimeDir, "rules"),
		filepath.Join(cfg.RuntimeDir, "tmp"), cfg.Plugins.Dir, cfg.Plugins.ConfigDir, binDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}

	a := &App{
		opts: opts, log: opts.Logger, store: store,
		alerts:      util.NewRing[model.Alert](50),
		aiAudit:     util.NewRing[server.AIAuditEvent](50),
		alertReady:  make(chan struct{}, 1),
		deviceReads: make(chan struct{}, 1),
		teleSubs:    map[chan model.TrafficSample]struct{}{},
		started:     time.Now(),
		binDir:      binDir,
		freeFunc:    util.FreeSpace,
	}
	if opts.FreeSpace != nil {
		a.freeFunc = opts.FreeSpace
	}
	if opts.Hardware != nil {
		a.hw = *opts.Hardware
		a.hw.Ports = slices.Clone(a.hw.Ports)
		a.hw.Radios = slices.Clone(a.hw.Radios)
		a.hw.Capabilities = slices.Clone(a.hw.Capabilities)
		if a.hw.Limits.CoreMemoryLimitMB == 0 {
			a.hw.Limits = hwprofile.LimitsForTier(a.hw.Tier)
		}
	} else if opts.Plane != nil {
		// Offline unit tests inject a fake Plane: never probe the developer/CI
		// host's /proc/meminfo so Linux CI runners match the BE5100 baseline.
		a.hw = hwprofile.Profile{
			Tier:         hwprofile.TierStandard,
			ConntrackMax: 20000,
			FFEMaxFlows:  40000,
			WiFiVendor:   "generic",
			Capabilities: []string{},
			Limits:       hwprofile.LimitsForTier(hwprofile.TierStandard),
		}
	} else {
		a.hw = hwprofile.Probe(context.Background(), nil, nil)
	}
	if a.hw.Capabilities == nil {
		a.hw.Capabilities = []string{}
	}
	a.wifiDrv = wifi.NewDriver(a.hw.WiFiVendor, commandRunner{})
	a.links.SetWiFiVendor(a.hw.WiFiVendor)
	coreMemMB := a.hw.EffectiveCoreMemoryMB(cfg.Core.MemoryLimitMB)
	plugCapMB := a.hw.EffectivePluginMemoryCapMB(cfg.Plugins.MemoryCapMB)
	a.hw.Limits.CoreMemoryLimitMB = coreMemMB
	a.hw.Limits.PluginMemoryCapMB = plugCapMB
	a.hwLimits = a.hw.EffectiveLimits()
	a.sweepStaleUpdateStagingFiles(cfg.RuntimeDir)
	if st, exists, err := a.readUpdateState(); err == nil && exists {
		a.updatePendingFlag.Store(st.Pending)
	}
	if err := a.recoverRestore(); err != nil {
		return nil, err
	}
	if opts.Plane != nil {
		a.dp = opts.Plane
	} else {
		a.dp = dataplane.New(dataplane.ExecRunner{}, dataplane.ProcSysctl{}, dataplane.Options{
			BrIface:     cfg.Dataplane.BrIface,
			WanIface:    cfg.Dataplane.WanIface,
			LanCIDR:     cfg.Dataplane.LanCIDR,
			FakeIPCIDR:  cfg.Proxy.FakeIPCIDR,
			TunName:     cfg.Proxy.TunName,
			FwMark:      cfg.Dataplane.FwMark,
			RouteTable:  cfg.Dataplane.RouteTable,
			RulePref:    cfg.Dataplane.RulePref,
			DNSFakePort: cfg.Proxy.FakeDNSPort,
			DNSRealPort: cfg.Proxy.RealDNSPort,
			ConsolePort: consolePort(cfg.Listen),
			RedirPort:   cfg.Proxy.RedirPort,
			MixedPort:   cfg.Proxy.MixedPort,
			UUDPorts:    cfg.Dataplane.UUDPorts,
			AntiDOT:     cfg.Dataplane.AntiDOT,
			QuicReject:  cfg.Dataplane.QuicReject,
			DefaultRole: cfg.Dataplane.DefaultRole,
			StateFile:   filepath.Join(cfg.RuntimeDir, "ipforward-owned"),
			Alert: func(msg string) {
				a.raiseAlert(model.Alert{ID: "dataplane-" + strconv.FormatInt(time.Now().UnixNano(), 10), Level: "warn", Code: "dataplane", Message: msg})
			},
		})
	}
	a.drv = core.New(core.DriverConfig{
		Name: cfg.Core.Driver, XZPath: cfg.Core.XZPath, XZSHA256: cfg.Core.XZSHA256,
		RawSHA256: cfg.Core.RawSHA256, APISecret: cfg.Core.APISecret,
		BinDir:        filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir:     filepath.Join(cfg.RuntimeDir, "core"),
		LogDir:        filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir:    cfg.RuntimeDir,
		APIPort:       cfg.Proxy.APIPort,
		CgroupRoot:    "/sys/fs/cgroup/memory/zteplus-core",
		MemoryLimitMB: coreMemMB,
		PinCPU:        cfg.Core.PinCPU,
	})
	a.drv.SetReadiness(core.Readiness{
		Mode: string(cfg.Proxy.Mode), BindAddress: cfg.Proxy.BindAddress,
		RedirPort: cfg.Proxy.RedirPort, FakeDNSPort: cfg.Proxy.FakeDNSPort,
		TunName: cfg.Proxy.TunName,
	})
	a.sup = supervisor.New(supervisor.Options{
		Runtime:     &runtimeAdapter{drv: a.drv},
		Dataplane:   &dataplaneAdapter{dp: a.dp, a: a},
		Notifier:    notifierFunc(a.notifyEvent),
		OnReady:     a.onCoreReady,
		RuntimeDir:  cfg.RuntimeDir,
		ConfigDir:   filepath.Join(cfg.RuntimeDir, "core"),
		CoreVersion: cfg.Core.Driver,
	})
	filtering := cfg.Adblock.Enabled
	bootResolver := resolverConfigFor(cfg)
	if bootResolver != nil {
		bootResolver.CacheSize = a.clampDNSCacheSize(bootResolver.CacheSize)
		bootResolver.CacheMaxBytes = a.hwLimits.DNSCacheMaxBytes
	}
	a.dns = dnsguard.New(dnsguard.Config{
		Listen:    "0.0.0.0:" + strconv.Itoa(cfg.Proxy.RealDNSPort),
		Upstream:  core.StockDNS(firstNonEmpty(cfg.Adblock.Upstream, cfg.Proxy.DNSUpserver), cfg.Proxy.BindAddress),
		BlockMode: cfg.Adblock.BlockMode,
		Filtering: &filtering,
		Lists:     cfg.Adblock.Lists,
		Whitelist: cfg.Adblock.Whitelist,
		Blacklist: cfg.Adblock.Blacklist,
		RingSize:  cfg.Adblock.RingSize,
		CAFile:    filepath.Join(filepath.Dir(store.Path()), "ca-certificates.crt"),
		Resolver:  bootResolver,
	})
	a.applyDNSHosts(cfg)
	if _, canFilter := a.dp.(interface{ SetFilteredPort(int) }); canFilter && cfg.Proxy.FakeDNSPort != smartFilteredPort && cfg.Proxy.RealDNSPort != smartFilteredPort {
		a.smartDNS = a.dns.Smart("0.0.0.0:1055", "127.0.0.1:"+strconv.Itoa(cfg.Proxy.FakeDNSPort))
	}
	a.devs = stewards.NewDeviceRegistry("/proc/net/arp", "/tmp/dhcp.leases", cfg.Devices, time.Now)
	a.devs.SetCommandRunner(commandRunner{})
	a.mon = stewards.NewMonitor(stewards.OSProcReader{}, cfg.Dataplane.WanIface, time.Now, func(e model.Event) {
		a.notifyEvent(e)
		a.raiseAlert(model.Alert{ID: "pcdn", Level: "warn", Code: "pcdn_ratio", Message: e.Message})
	})
	a.mon.SetPCDN(stewards.PCDNConfig{
		Enabled: cfg.PCDN.Enabled, RatioThreshold: cfg.PCDN.RatioThreshold,
		MinUploadMiB: cfg.PCDN.MinUploadMiB, WindowMinutes: cfg.PCDN.WindowMinutes,
	})
	a.vendor = stewards.NewVendorOrch("/proc", cfg.Dataplane.UUDPorts)
	a.notify = stewards.NewCenter(
		cfg.Notifications,
		notifyHTTPClientWithGuard(
			filepath.Join(filepath.Dir(store.Path()), "ca-certificates.crt"),
			cfg.Proxy.BindAddress,
			cfg.Proxy.APIPort, consolePort(cfg.Listen), 9090, 9099, 8085, 8086,
		),
		stewards.DefaultEndpoints(),
		time.Now,
	)
	a.notify.SetProxyClient(a.notifyProxyClient)
	a.sec = stewards.NewSecGuard(a.dp, commandRunner{}, cfg.Dataplane.LanCIDR, time.Now)
	a.wol = stewards.NewWOLPro(nil)
	_ = a.wol.SetDefaultBroadcast(cfg.Dataplane.LanCIDR)
	a.ip6 = stewards.NewIPv6Guard(dataplane.ExecRunner{})
	a.sidestore = stewards.NewSideStoreReflector(dataplane.ExecRunner{}, cfg.Dataplane.BrIface)
	plugCfg := cfg.Plugins
	plugCfg.MemoryCapMB = plugCapMB
	pm, err := plugins.NewManager(plugins.Options{
		Config: plugCfg, Now: time.Now, Decompressor: opts.PluginDecompressor,
		RuntimeDir:  cfg.RuntimeDir,
		TrustedKeys: cfg.Auth.TrustedKeys, RequireSignature: cfg.Auth.RequireSignature,
		HostRAMMB: a.hw.RAMMB, HostCapabilities: a.hw.Capabilities,
	})
	if err != nil {
		return nil, err
	}
	a.plugs = pm
	if opts.StockTune != nil {
		a.stock = opts.StockTune
	} else {
		stOpts := stocktune.Options{
			ConfigDir:        filepath.Dir(store.Path()),
			FallbackFirmware: cfg.Plugins.CurrentFirmware,
			RouterIP:         resolveStockRouterIP(cfg.Dataplane.BrIface, cfg.Proxy.BindAddress, cfg.Dataplane.LanCIDR),
			LanCIDR:          cfg.Dataplane.LanCIDR,
			Hardware:         a.hw,
			FlashFloorBytes:  cfg.Plugins.FlashFloorBytes,
			FreeSpace:        a.freeFunc,
			Cmd:              commandRunner{},
			OnAutoRollback: func(tx stocktune.PendingTx, reason string) {
				a.raiseAlert(model.Alert{
					ID:      fmt.Sprintf("stocktune-rb-%d", time.Now().UnixNano()),
					Level:   "warn",
					Code:    "stock_tuning_auto_rollback",
					Message: fmt.Sprintf("[StockTune] %s：%s", reason, tx.Summary),
					Time:    a.now(),
				})
				a.log.Printf("[StockTune] auto_rollback tx=%s domain=%s reason=%s", tx.ID, tx.Domain, reason)
			},
		}
		if opts.Plane != nil {
			// Offline unit tests inject a fake Plane: never touch host /proc or sendcmd.
			stOpts.SkipProbe = true
		}
		a.stock = stocktune.NewEngine(stOpts)
	}
	return a, nil
}

const errDPEngineFailedMsg = "iptables 引擎校验失败，已禁止写入数据面规则，仅保留控制台诊断"

func (a *App) setDPEngineFailed(err error) {
	if err == nil {
		a.dpEngineErrMu.Lock()
		a.dpEngineErr = ""
		a.dpEngineErrMu.Unlock()
		a.dpEngineFailed.Store(false)
		return
	}
	a.dpEngineErrMu.Lock()
	a.dpEngineErr = err.Error()
	a.dpEngineErrMu.Unlock()
	a.dpEngineFailed.Store(true)
}

func (a *App) dpEngineBlockedErr() error {
	if !a.dpEngineFailed.Load() {
		if checker, ok := a.dp.(interface{ EngineFailed() bool }); !ok || !checker.EngineFailed() {
			return nil
		}
	}
	a.dpEngineErrMu.RLock()
	detail := a.dpEngineErr
	a.dpEngineErrMu.RUnlock()
	if detail != "" {
		return fmt.Errorf("%s: %s", errDPEngineFailedMsg, detail)
	}
	return errors.New(errDPEngineFailedMsg)
}

func (a *App) dpBlocked() bool {
	return a.dpEngineBlockedErr() != nil
}

// Start brings the daemon up in the mandated order.
func (a *App) Start(ctx context.Context) error {
	a.live.Store(true)
	cfg := a.store.Get()
	a.sweepStaleUpdateStagingFiles(cfg.RuntimeDir)
	// 1. Clock guard first: never start TLS-dependent work on a 1970 clock.
	a.setClockResult(a.clockStartup(ctx))
	// 2. Verify the iptables generation before touching anything.
	if err := a.dp.VerifyEngine(ctx); err != nil {
		a.setDPEngineFailed(err)
		a.log.Printf("dataplane: %v (keeping router in stock bypass mode)", err)
		a.raiseAlert(model.Alert{ID: "iptables", Level: "error", Code: "iptables_unsupported", Message: a.dpEngineBlockedErr().Error()})
	} else {
		a.setDPEngineFailed(nil)
	}
	dpBlocked := a.dpBlocked()
	// 3. SEC_GUARD is always installed when the iptables engine is verified.
	if !dpBlocked {
		if err := a.dp.EnsureSecGuard(ctx); err != nil {
			a.log.Printf("sec-guard: %v", err)
		}
		// 4. Local DNS listeners (:1054 real-IP resolver and :1055 Smart filter when needed).
		a.modeMu.Lock()
		_ = a.prepareLocalDNSListenersLocked(ctx, cfg, false)
		a.modeMu.Unlock()
	}
	// 5. Discover clients for the first telemetry sample.
	devs := a.devs.Refresh()
	// Prime the first telemetry sample immediately so /status reports WAN and
	// estimated device rates without waiting for the background ticker.
	a.mon.Tick()
	a.applyDeviceTraffic(devs, true)
	if !dpBlocked {
		a.syncAccess(ctx, true)

		// Reapply persisted IPv6 suffix allow rules (ip6tables is empty after boot).
		if len(cfg.IPv6) > 0 {
			if err := a.ip6.Apply(ctx, cfg.IPv6); err != nil {
				a.log.Printf("ipv6 guard: %v", err)
			}
		}
	}
	if cfg.SideStore.Enabled && a.sidestore != nil {
		if dpBlocked {
			a.log.Printf("sidestore: skipped start (%v)", a.dpEngineBlockedErr())
		} else if err := a.sidestore.Start(ctx); err != nil {
			a.log.Printf("sidestore: %v", err)
		}
	}
	a.restoreFeeds(cfg)
	if err := a.stageChinaIPRules(cfg); err != nil {
		a.log.Printf("china-ip: %v", err)
		a.raiseAlert(model.Alert{Code: "china_ip_unavailable", Level: "warn", Message: "大陆 IP 规则加载失败，未命中网站规则的目标将直连。"})
	}
	if err := a.stageChinaDomainRules(cfg); err != nil {
		a.log.Printf("china-domain: %v", err)
	}
	if err := a.stageGFWRules(cfg); err != nil {
		a.log.Printf("gfw: %v", err)
	}
	a.stageCustomRuleSets(cfg)

	// 6. Core: extract, validate, start, probe, then attach.
	if dpBlocked {
		a.sup.SetActiveMode(string(model.ModeBypass))
	} else if cfg.Proxy.Mode == model.ModeBypass {
		a.sup.SetActiveMode(string(model.ModeBypass))
		a.modeMu.Lock()
		if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
			a.log.Printf("standalone dns: %v", err)
		}
		a.modeMu.Unlock()
	} else if cfg.Proxy.Mode == model.ModeExplicit {
		a.sup.SetActiveMode(string(model.ModeExplicit))
		if !a.sup.SafeMode() {
			if err := a.startExplicitCore(ctx, cfg); err != nil {
				a.log.Printf("core: %v", err)
			}
		}
		a.modeMu.Lock()
		if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
			a.log.Printf("standalone dns: %v", err)
		}
		a.modeMu.Unlock()
	} else {
		a.sup.SetActiveMode(string(cfg.Proxy.Mode))
		if err := a.startProxy(ctx); err != nil {
			a.log.Printf("proxy start failed, staying on stock direct: %v", err)
		}
	}

	// 7. Background loops.
	go a.monitorLoop(ctx)
	go a.deviceLoop(ctx)
	go a.feedLoop(ctx)
	go a.outletLoop(ctx)
	go a.chainLoop(ctx)
	go a.reconcileLoop(ctx)
	go a.notifyLoop(ctx)
	go a.sup.Watch(ctx)
	if started := a.plugs.Autostart(ctx); len(started) > 0 {
		a.log.Printf("plugins autostarted: %s", strings.Join(started, ","))
	}
	a.maybeStartUpdateConfirm(ctx)
	a.maybeStartUpdateCheck(ctx)
	a.maybeStartChinaIPAutoUpdate(ctx)
	a.maybeStartDNSAutoProbe(ctx)
	return nil
}

// clockStartup applies the production forward-only guard unless the caller
// explicitly selected the read-only smoke-test mode.
func (a *App) clockStartup(ctx context.Context) clock.StartupResult {
	if a.opts.NoClockWrite {
		now := time.Now()
		return clock.StartupResult{Before: now, After: now, Epoch: clock.BuildEpoch()}
	}
	g := clock.New(nil)
	res := g.CheckStartup(ctx)
	if res.Error != "" {
		a.log.Printf("clock guard: %s", res.Error)
	}
	return res
}

func (a *App) startExplicitCore(ctx context.Context, cfg config.Config) error {
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		return err
	}
	if err := a.drv.Prepare(ctx); err != nil {
		return err
	}
	a.drv.SetReadiness(core.Readiness{
		Mode: string(cfg.Proxy.Mode), BindAddress: cfg.Proxy.BindAddress,
		FakeDNSPort: cfg.Proxy.FakeDNSPort,
	})
	if err := a.drv.Validate(ctx, raw); err != nil {
		return err
	}
	a.sup.SetActiveMode(string(model.ModeExplicit))
	return a.sup.Start(ctx, raw)
}

func (a *App) startProxy(ctx context.Context) error {
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	cfg := a.store.Get()
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		return err
	}
	if err := a.drv.Prepare(ctx); err != nil {
		return err
	}
	if err := a.drv.Validate(ctx, raw); err != nil {
		return err
	}
	a.sup.SetActiveMode(string(cfg.Proxy.Mode))
	return a.sup.Start(ctx, raw)
}

// Close tears everything down in reverse order, always returning to stock.
func (a *App) Close(ctx context.Context) error {
	var first error
	a.closeOnce.Do(func() {
		a.clearPendingUpdate()
		if a.stock != nil {
			a.stock.Close()
		}
		a.speed.mu.Lock()
		if a.speed.cancel != nil {
			a.speed.cancel()
		}
		a.speed.mu.Unlock()
		a.plugs.StopAll(ctx)
		if a.sidestore != nil && !a.dpBlocked() {
			_ = a.sidestore.Stop(ctx)
		}
		a.modeMu.Lock()
		if !a.dpBlocked() {
			if p, ok := a.dp.(accessPlane); ok && (a.accessDirty || len(pausedDevices(a.store.Get())) > 0 || len(a.temporary) > 0) {
				_ = p.SyncAccess(ctx, nil)
			}
		}
		a.modeMu.Unlock()
		if err := a.sup.Stop(ctx); err != nil {
			first = err
		}
		if a.smartDNS != nil {
			_ = a.smartDNS.Close()
		}
		_ = a.dns.Close()
		a.mon.Flush()
		if !a.dpEngineFailed.Load() {
			if err := a.dp.Bypass(ctx); err != nil && first == nil {
				first = err
			}
		}
	})
	return first
}

// SecGuard exposes the security steward for the daemon's 30 s loop.
func (a *App) SecGuard() *stewards.SecGuard { return a.sec }

// SideStore implements server.Backend.
func (a *App) SideStore() stewards.SideStoreStatus {
	if a.sidestore == nil {
		return stewards.SideStoreStatus{Iface: stewards.SideStoreIface, TargetIP: stewards.SideStorePeerIP}
	}
	st := a.sidestore.Status()
	st.Enabled = a.store.Get().SideStore.Enabled
	return st
}

// SetSideStore implements server.Backend.
func (a *App) SetSideStore(ctx context.Context, enabled bool) (stewards.SideStoreStatus, error) {
	if a.sidestore == nil {
		return stewards.SideStoreStatus{}, errors.New("SideStore 局域网续签未初始化")
	}
	if enabled {
		if err := a.dpEngineBlockedErr(); err != nil {
			return a.SideStore(), err
		}
		if err := a.sidestore.Start(ctx); err != nil {
			return a.SideStore(), err
		}
	} else if !a.dpBlocked() {
		if err := a.sidestore.Stop(ctx); err != nil {
			return a.SideStore(), err
		}
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.SideStore.Enabled = enabled
		return nil
	}); err != nil {
		return a.SideStore(), err
	}
	return a.SideStore(), nil
}

// Dataplane exposes the dataplane manager for diagnostics.
func (a *App) Dataplane() Plane { return a.dp }

// NotifyEvent injects an event (used by tests and future stewards).
func (a *App) NotifyEvent(e model.Event) { a.notifyEvent(e) }

// ClockResult exposes the startup clock decision.
func (a *App) ClockResult() clock.StartupResult {
	a.clockMu.Lock()
	defer a.clockMu.Unlock()
	return a.clockRes
}

func (a *App) setClockResult(res clock.StartupResult) {
	a.clockMu.Lock()
	a.clockRes = res
	a.clockMu.Unlock()
}

// Store exposes the config store.
func (a *App) Store() *config.Store { return a.store }

func (a *App) chinaIPRuntime() string {
	a.rulesMu.Lock()
	defer a.rulesMu.Unlock()
	return a.chinaIPRules
}

func (a *App) setChinaIPRuntime(path string) {
	a.rulesMu.Lock()
	a.chinaIPRules = path
	a.rulesMu.Unlock()
}

func (a *App) chinaDomainRuntime() string {
	a.rulesMu.Lock()
	defer a.rulesMu.Unlock()
	return a.chinaDomainRules
}

func (a *App) setChinaDomainRuntime(path string) {
	a.rulesMu.Lock()
	a.chinaDomainRules = path
	a.rulesMu.Unlock()
}

func (a *App) gfwRuntime() string {
	a.rulesMu.Lock()
	defer a.rulesMu.Unlock()
	return a.gfwRules
}

func (a *App) setGFWRuntime(path string) {
	a.rulesMu.Lock()
	a.gfwRules = path
	a.rulesMu.Unlock()
}

// stageGFWRules copies the optional overseas GFW domain MRS ruleset into the
// core's runtime directory. Missing files are skipped cleanly.
func (a *App) stageGFWRules(cfg config.Config) error {
	if cfg.Core.Driver != "meow-rs" {
		a.setGFWRuntime("")
		return nil
	}
	src := gfwPath(cfg)
	info, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		a.setGFWRuntime("")
		return nil
	}
	if err != nil {
		a.setGFWRuntime("")
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxChinaIPRuleBytes {
		a.setGFWRuntime("")
		return errors.New("invalid gfw rule file")
	}
	f, err := os.Open(src)
	if err != nil {
		a.setGFWRuntime("")
		return err
	}
	defer f.Close()
	dst := gfwRuntimePath(cfg)
	if err := util.AtomicCopy(dst, f, maxChinaIPRuleBytes, 0600); err != nil {
		return err
	}
	a.setGFWRuntime(dst)
	return nil
}

// stageChinaDomainRules copies the optional mainland domain MRS ruleset into
// the core's runtime directory. Missing files are silently skipped so offline
// routers and first-boot upgrades keep running cleanly until auto-update runs.
func (a *App) stageChinaDomainRules(cfg config.Config) error {
	if cfg.Core.Driver != "meow-rs" {
		a.setChinaDomainRuntime("")
		return nil
	}
	src := chinaDomainPath(cfg)
	info, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		a.setChinaDomainRuntime("")
		return nil
	}
	if err != nil {
		a.setChinaDomainRuntime("")
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxChinaIPRuleBytes {
		a.setChinaDomainRuntime("")
		return errors.New("invalid mainland domain rule file")
	}
	f, err := os.Open(src)
	if err != nil {
		a.setChinaDomainRuntime("")
		return err
	}
	defer f.Close()
	dst := chinaDomainRuntimePath(cfg)
	if err := util.AtomicCopy(dst, f, maxChinaIPRuleBytes, 0600); err != nil {
		return err
	}
	a.setChinaDomainRuntime(dst)
	return nil
}

// meow-rs requires file providers inside its -d directory. A daemon restart
// can reuse tmpfs, so only publish a path after this boot's copy succeeds.
func (a *App) stageChinaIPRules(cfg config.Config) error {
	if cfg.Core.Driver != "meow-rs" {
		a.setChinaIPRuntime("")
		return nil
	}
	src := cfg.Core.ChinaIPRulesPath
	if src == "" {
		src = config.DefaultChinaIPRulesPath
	}
	info, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		a.setChinaIPRuntime("")
		return nil // Optional for offline installs.
	}
	if err != nil {
		a.setChinaIPRuntime("")
		return err
	}
	// The China IP ruleset may legitimately exceed 1 MiB; the published limit
	// lives in rules.go and must be the single source of truth here.
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxChinaIPRuleBytes {
		a.setChinaIPRuntime("")
		return errors.New("invalid mainland IP rule file")
	}
	f, err := os.Open(src)
	if err != nil {
		a.setChinaIPRuntime("")
		return err
	}
	defer f.Close()
	dst := filepath.Join(cfg.RuntimeDir, "rules", "china-ip.mrs")
	if err := util.AtomicCopy(dst, f, maxChinaIPRuleBytes, 0600); err != nil {
		return err
	}
	a.setChinaIPRuntime(dst)
	return nil
}

// buildCoreConfig renders Clash YAML from the current config.
func (a *App) buildCoreConfig(cfg config.Config) ([]byte, error) {
	sub := ""
	if cfg.Core.Driver == "meow-rs" || cfg.Core.SubscriptionURL != "" {
		sub = filepath.Join(cfg.RuntimeDir, "rules", "sub.yaml")
	}
	ads := ""
	if cfg.Proxy.AdsEnabled {
		ads = filepath.Join(cfg.RuntimeDir, "rules", "ads.mrs")
	}
	var chains [4]bool
	for i, r := range cfg.Proxy.Chains {
		chains[i] = r.Label != ""
	}
	return core.BuildConfig(core.Spec{
		Chains: chains,
		Daily:  dailyEnabled(cfg), Routing: cfg.Proxy.Sites.Routing, ExtraRules: siteRules(cfg),
		Scenes: core.Scenes{
			Apple: cfg.Proxy.Sites.Scenes.Apple, Microsoft: cfg.Proxy.Sites.Scenes.Microsoft,
			Steam: cfg.Proxy.Sites.Scenes.Steam,
		},
		Core: cfg.Core.Driver, Mode: string(cfg.Proxy.Mode),
		MixedPort: cfg.Proxy.MixedPort, RedirPort: cfg.Proxy.RedirPort,
		APIPort: cfg.Proxy.APIPort, FakeDNSPort: cfg.Proxy.FakeDNSPort,
		DNSUpstream: cfg.Proxy.DNSUpserver, FakeIPCIDR: cfg.Proxy.FakeIPCIDR,
		TunName: cfg.Proxy.TunName, TunStack: cfg.Proxy.TunStack,
		BindAddress: cfg.Proxy.BindAddress, AllowLAN: cfg.Proxy.AllowLAN,
		APISecret: cfg.Core.APISecret, LogLevel: cfg.Core.LogLevel,
		Subscription: sub, MultiSource: cfg.Core.Driver == "meow-rs", AdsRules: ads, AdsEnabled: cfg.Proxy.AdsEnabled,
		ChinaIPRules:         a.chinaIPRuntime(),
		ChinaDomainRulesPath: a.chinaDomainRuntime(),
		GFWRulesPath:         a.gfwRuntime(),
		CustomRuleSets:       a.customRuleSetSpecs(cfg),
		GeoIPPath:            cfg.Core.GeoIPPath,
		ResponseRule:         cfg.Proxy.ResponseRules, IPv6: true,

		DNSUpstreams:     dnsDomesticUpstreams(cfg),
		DNSFallback:      dnsFallbackUpstreams(cfg),
		DNSAntiPollution: cfg.DNS.AntiPollution && cfg.Core.Driver == "meow-rs",
		DNSProxyDomains:  a.dnsProxyDomains(cfg),
		DNSDirectDomains: a.dnsDirectDomains(cfg),
		DNSStockFallback: cfg.DNS.StockFallback,
	})
}

// buildResolverConfig turns the persisted DNS block into the :1054 real-IP
// engine contract.  Only domestic upstreams belong on the direct :1054 path;
// overseas resolvers are reserved for meow-rs fallback via #PROXY.  stockAddr
// is the factory resolver used as the last resort when StockFallback is on.
func buildResolverConfig(cfg config.Config, stockAddr string) dnsguard.ResolverConfig {
	d := cfg.DNS
	rc := dnsguard.ResolverConfig{
		Strategy:      d.Strategy,
		StockFallback: d.StockFallback,
		CacheEnabled:  d.CacheEnabled,
		CacheSize:     d.CacheSize,
		MinTTL:        d.MinTTL,
		MaxTTL:        d.MaxTTL,
	}
	for _, u := range d.EnabledUpstreams() {
		if u.Address == "stock" || u.Role != "domestic" {
			continue
		}
		rc.Upstreams = append(rc.Upstreams, dnsguard.ResolverUpstream{
			ID: u.ID, Name: u.Name, Address: u.Address, Role: u.Role,
		})
	}
	if d.StockFallback {
		rc.StockAddress = stockAddr
	}
	return rc
}

// resolverConfigFor builds the boot-time optimiser config.  It returns nil when
// there is no usable upstream at all, keeping the legacy single-upstream path.
func resolverConfigFor(cfg config.Config) *dnsguard.ResolverConfig {
	rc := buildResolverConfig(cfg, core.StockDNS(firstNonEmpty(cfg.Adblock.Upstream, cfg.Proxy.DNSUpserver), cfg.Proxy.BindAddress))
	if len(rc.Upstreams) == 0 && rc.StockAddress == "" {
		return nil
	}
	return &rc
}

// notifyHTTPClient builds the notification transport.  BE5100 installs ship
// <configDir>/ca-certificates.crt; when present it becomes the trust store so
// provider HTTPS works on hosts without a system bundle.  A missing bundle
// leaves RootCAs nil and Go falls back to the system pool.  Keep-alives are
// disabled because notifications are infrequent and idle HTTPS sockets must
// not accumulate on the router.  Redirects are refused and loopback/link-local
// or router-internal management targets are blocked at dial time.
func notifyHTTPClient(caPath string) *http.Client {
	return notifyHTTPClientWithGuard(caPath, "", 9090, 9099, 8085, 8086)
}

func notifyHTTPClientWithGuard(caPath, routerIP string, blockedPorts ...int) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       notifyDialer(routerIP, blockedPorts),
	}
	if pool, err := util.LoadCertPool(caPath); err == nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func notifyDialer(routerIP string, blockedPorts []int) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: -1}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("notify: invalid destination port %q", portStr)
		}
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
		}
		if len(ips) == 0 {
			return nil, errors.New("notify: host resolved to no addresses")
		}
		for _, raw := range ips {
			ip := raw.Unmap()
			if err := checkNotifyDestIP(ip, port, routerIP, blockedPorts); err != nil {
				return nil, err
			}
		}
		var lastErr error
		for _, raw := range ips {
			ip := raw.Unmap()
			c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func checkNotifyDestIP(ip netip.Addr, port int, routerIP string, blockedPorts []int) error {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return errors.New("通知地址不能指向本机回环或链路本地地址")
	}
	if isRouterInternalTarget(ip, port, routerIP, blockedPorts) {
		return errors.New("通知地址不能指向路由器内部管理端口")
	}
	return nil
}

func isRouterInternalTarget(ip netip.Addr, port int, routerIP string, blockedPorts []int) bool {
	portBlocked := false
	for _, bp := range blockedPorts {
		if bp > 0 && port == bp {
			portBlocked = true
			break
		}
	}
	if !portBlocked {
		return false
	}
	if bind, err := netip.ParseAddr(strings.TrimSpace(routerIP)); err == nil && bind.Unmap() == ip {
		return true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if local, ok := netip.AddrFromSlice(ipNet.IP); ok && local.Unmap() == ip {
					return true
				}
			}
		}
	}
	return false
}

func validateNotifyURL(raw string, cfg config.Config) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return errors.New("通知地址包含非法空白或控制字符")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("通知地址格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return errors.New("通知地址仅支持 http 或 https 协议")
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return errors.New("通知地址缺少主机名")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return errors.New("通知地址不能指向本机回环地址")
	}
	port := 443
	if scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("通知地址端口无效")
		}
		port = n
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		blocked := []int{9090, 9099, 8085, 8086, cfg.Proxy.APIPort, consolePort(cfg.Listen)}
		if err := checkNotifyDestIP(ip.Unmap(), port, cfg.Proxy.BindAddress, blocked); err != nil {
			return err
		}
	}
	return nil
}

// localProxyAddr returns the host:port of the running core's mixed proxy.
// When AllowLAN is false, meow-rs binds mixed-port only to 127.0.0.1 even if
// bind-address is set in YAML; when AllowLAN is true and BindAddress is a
// specific IP, meow-rs binds only to that BindAddress.
func localProxyAddr(cfg config.Config) string {
	if cfg.Proxy.MixedPort <= 0 {
		return ""
	}
	host := "127.0.0.1"
	if cfg.Proxy.AllowLAN {
		if h := strings.TrimSpace(cfg.Proxy.BindAddress); h != "" && h != "*" && h != "0.0.0.0" {
			host = h
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(cfg.Proxy.MixedPort))
}

// reachableLocalProxyAddr prefers localProxyAddr(cfg) and falls back to
// 127.0.0.1:<MixedPort> if the primary address is not accepting connections.
func reachableLocalProxyAddr(cfg config.Config) string {
	primary := localProxyAddr(cfg)
	if primary == "" {
		return ""
	}
	fallback := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Proxy.MixedPort))
	if primary == fallback {
		return primary
	}
	if c, err := net.DialTimeout("tcp", primary, 150*time.Millisecond); err == nil {
		_ = c.Close()
		return primary
	}
	if c, err := net.DialTimeout("tcp", fallback, 150*time.Millisecond); err == nil {
		_ = c.Close()
		return fallback
	}
	return primary
}

// notifyProxyClient returns an HTTP client routed via the local proxy core
// when a real proxy node is active, or nil otherwise (for Telegram fallback).
func (a *App) notifyProxyClient(ctx context.Context) *http.Client {
	cfg := a.store.Get()
	if cfg.Proxy.Mode == model.ModeBypass || a.drv == nil || !a.drv.Alive() {
		return nil
	}
	addr := reachableLocalProxyAddr(cfg)
	if addr == "" {
		return nil
	}
	selCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	sel, err := a.drv.Selector(selCtx)
	cancel()
	if err != nil || sel.Now == "" || sel.Now == "DIRECT" || sel.Now == "REJECT" {
		return nil
	}
	proxyURL, err := url.Parse("http://" + addr)
	if err != nil {
		return nil
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	caPath := filepath.Join(filepath.Dir(a.store.Path()), "ca-certificates.crt")
	if pool, err := util.LoadCertPool(caPath); err == nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fileReady(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

// consolePort extracts the TCP port from the console listen address.
func consolePort(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 9099
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 9099
	}
	return n
}

const smartFilteredPort = 1055

func hasActiveLANHosts(cfg config.Config) bool {
	for _, h := range cfg.DNS.Hosts {
		if h.Enabled {
			return true
		}
	}
	return false
}

func hasDNSOptimizer(cfg config.Config) bool {
	return len(cfg.DNS.Upstreams) > 0
}

func (a *App) localDNSNeeded(cfg config.Config) bool {
	return cfg.Adblock.Enabled || hasDNSOptimizer(cfg) || hasActiveLANHosts(cfg)
}

func (a *App) smartDNSNeeded(cfg config.Config) bool {
	return cfg.Adblock.Enabled || hasActiveLANHosts(cfg)
}

func (a *App) dnsCaptureActive() bool {
	if a.sup.SafeMode() || a.dpEngineFailed.Load() {
		return false
	}
	if plane, ok := a.dp.(interface{ DNSCaptureActive() bool }); ok {
		return plane.DNSCaptureActive()
	}
	return false
}

func (a *App) buildDevicePolicy(cfg config.Config, ports [5]int, standaloneDNS bool) dataplane.Policy {
	p := dataplane.Policy{
		DefaultRole:      cfg.Dataplane.DefaultRole,
		StandaloneDNS:    standaloneDNS,
		AdblockFiltering: cfg.Adblock.Enabled,
	}
	for mac, d := range cfg.Devices {
		p.Devices = append(p.Devices, dataplane.DeviceRule{
			RoutePort:     ports[d.RouteSlot],
			MAC:           mac,
			Role:          d.Role,
			AdblockBypass: d.AdblockBypass,
		})
	}
	sort.Slice(p.Devices, func(i, j int) bool { return p.Devices[i].MAC < p.Devices[j].MAC })
	return p
}

// prepareLocalDNSListenersLocked updates filtering mode, starts any newly
// required :1054 / :1055 listeners, and updates dataplane port/guard flags
// BEFORE iptables convergence so LAN clients never hit an unbound port.
// Caller holds a.modeMu.
func (a *App) prepareLocalDNSListenersLocked(ctx context.Context, cfg config.Config, forceStartLocal bool) error {
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	return a.prepareLocalDNSListenersDNSSynced(ctx, cfg, forceStartLocal)
}

// prepareLocalDNSListenersDNSSynced runs under both a.modeMu and a.dnsSyncMu.
func (a *App) prepareLocalDNSListenersDNSSynced(ctx context.Context, cfg config.Config, forceStartLocal bool) error {
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	a.dns.SetFiltering(cfg.Adblock.Enabled)
	needLocal := a.localDNSNeeded(cfg)
	needSmart := (cfg.Proxy.Mode == model.ModeHybrid || cfg.Proxy.Mode == model.ModeTunOnly) && a.smartDNSNeeded(cfg)
	live := a.live.Load()

	var startErr error
	if needLocal && !a.dns.Running() && (live || forceStartLocal) && !a.sup.SafeMode() {
		if err := a.dns.Start(); err != nil {
			a.log.Printf("dnsguard: cannot bind :%d: %v", cfg.Proxy.RealDNSPort, err)
			a.raiseAlert(model.Alert{ID: "dns1054", Level: "warn", Code: "dns_bind_failed", Message: err.Error()})
			startErr = err
		}
	}

	filter, canFilter := a.dp.(interface{ SetFilteredPort(int) })
	toggler, canToggle := a.dp.(interface{ SetDNSGuardEnabled(bool) })

	if needSmart && a.smartDNS != nil && !a.smartDNS.Running() && (live || forceStartLocal) && !a.sup.SafeMode() {
		secOK := true
		if canFilter {
			filter.SetFilteredPort(smartFilteredPort)
			if err := a.dp.EnsureSecGuard(ctx); err != nil {
				a.log.Printf("sec-guard: %v", err)
				filter.SetFilteredPort(0)
				secOK = false
			}
		}
		if secOK {
			if err := a.smartDNS.Start(); err != nil {
				if canFilter {
					filter.SetFilteredPort(0)
				}
				a.raiseAlert(model.Alert{ID: "smart-dns", Level: "warn", Code: "dns_bind_failed", Message: "智能分流 DNS 过滤启动失败"})
			}
		}
	}

	if canFilter {
		if needSmart && a.smartDNS != nil && a.smartDNS.Running() {
			filter.SetFilteredPort(smartFilteredPort)
		} else {
			filter.SetFilteredPort(0)
		}
	}
	if canToggle {
		toggler.SetDNSGuardEnabled(needLocal && a.dns.Running())
	}
	return startErr
}

// stopUnusedLocalDNSLocked stops :1054 / :1055 listeners that are no longer
// needed AFTER iptables redirection has been converged away from them.
// Caller holds a.modeMu.
func (a *App) stopUnusedLocalDNSLocked(ctx context.Context, cfg config.Config) {
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	a.stopUnusedLocalDNSListenersDNSSynced(ctx, cfg)
}

// stopUnusedLocalDNSListenersDNSSynced runs under both a.modeMu and a.dnsSyncMu.
func (a *App) stopUnusedLocalDNSListenersDNSSynced(ctx context.Context, cfg config.Config) {
	needLocal := a.localDNSNeeded(cfg)
	needSmart := (cfg.Proxy.Mode == model.ModeHybrid || cfg.Proxy.Mode == model.ModeTunOnly) && a.smartDNSNeeded(cfg)
	if !needSmart && a.smartDNS != nil && a.smartDNS.Running() {
		_ = a.smartDNS.Stop()
		if filter, ok := a.dp.(interface{ SetFilteredPort(int) }); ok {
			filter.SetFilteredPort(0)
		}
		if a.dpEngineBlockedErr() == nil {
			if err := a.dp.EnsureSecGuard(ctx); err != nil {
				a.log.Printf("sec-guard: %v", err)
			}
		}
	}
	if !needLocal && a.dns.Running() {
		_ = a.dns.Stop()
		if toggler, ok := a.dp.(interface{ SetDNSGuardEnabled(bool) }); ok {
			toggler.SetDNSGuardEnabled(false)
		}
	}
}

// syncLocalDNSLocked converges local DNS filtering, dynamic :1054 / :1055
// listeners, and dataplane capture rules for cfg.  Caller holds a.modeMu.
func (a *App) syncLocalDNSLocked(ctx context.Context, cfg config.Config) error {
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	startErr := a.prepareLocalDNSListenersDNSSynced(ctx, cfg, false)
	var dpErr error
	if !a.sup.SafeMode() {
		switch cfg.Proxy.Mode {
		case model.ModeBypass, model.ModeExplicit:
			p := a.buildDevicePolicy(cfg, [5]int{}, a.localDNSNeeded(cfg) && a.dns.Running())
			dpErr = a.dp.Apply(ctx, cfg.Proxy.Mode, p)
		case model.ModeHybrid, model.ModeTunOnly:
			if a.sup.State() == "running" {
				dpErr = a.applyDevicePolicy(ctx, cfg.Proxy.Mode)
			}
		}
	}
	a.stopUnusedLocalDNSListenersDNSSynced(ctx, cfg)
	if dpErr != nil {
		return dpErr
	}
	return startErr
}

func (a *App) applyDevicePolicy(ctx context.Context, mode model.Mode) error {
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	cfg := a.store.Get()
	var ports [5]int
	if mode == model.ModeHybrid && hasDeviceRoutes(cfg) {
		var err error
		ports, err = a.syncDeviceRoutes(ctx, cfg)
		if err != nil {
			return err
		}
	}
	return a.dp.Apply(ctx, mode, a.buildDevicePolicy(cfg, ports, false))
}

// ---- background loops ----

func (a *App) applyDeviceTraffic(devs []model.Device, discovery bool) {
	a.links.Sample(devs, commandRunner{})
	// Refresh per-IP connection counts at discovery cadence. Only scan the
	// full table between discoveries when an online client needs an estimate.
	for _, d := range devs {
		if d.Online && !d.Internal && (discovery || d.RateSource == "") {
			devs = a.mon.EstimateDevices(devs)
			break
		}
	}
	a.devs.SetTraffic(devs)
}

func (a *App) monitorLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.mon.Flush()
			return
		case <-t.C:
			a.publishTelemetry(a.mon.Tick())
		}
	}
}

// Keep firmware and station queries off the WAN sampler. Discovery maintains
// link baselines even with no viewers. Multiple tabs share one pending read.
func (a *App) deviceLoop(ctx context.Context) {
	const discoveryInterval = 20 * time.Second
	const sampleInterval = 5 * time.Second // leave time for the UI's six-second poll
	lastSample := time.Now()
	nextDiscovery := lastSample.Add(discoveryInterval)
	timer := time.NewTimer(discoveryInterval)
	defer timer.Stop()
	pending := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.deviceReads:
			if pending {
				continue
			}
			pending = true
			due := max(0, time.Until(lastSample.Add(sampleInterval)))
			// Avoid taking adjacent readings too close for a valid rate.
			if due+2*time.Second < time.Until(nextDiscovery) {
				timer.Reset(due)
			}
		case <-timer.C:
			if time.Now().Before(nextDiscovery) {
				a.applyDeviceTraffic(a.devs.List(), false)
			} else {
				nextDiscovery = time.Now().Add(discoveryInterval)
				a.applyDeviceTraffic(a.devs.Refresh(), true)
			}
			lastSample = time.Now()
			timer.Reset(time.Until(nextDiscovery))
			pending = false
		}
	}
}

func isProxyCaptureMode(mode model.Mode) bool {
	return mode == model.ModeHybrid || mode == model.ModeTunOnly
}

// onCoreReady runs from Supervisor.OnReady (under Supervisor.opMu) after the
// proxy core starts, restarts, or rolls back and probes healthy.  It must NOT
// acquire a.modeMu (which precedes Supervisor.opMu in the lock hierarchy);
// instead it serializes config/listener/dataplane convergence under a.dnsSyncMu.
func (a *App) onCoreReady(ctx context.Context) {
	a.restoreOutlet(ctx)
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	if a.dpBlocked() || a.sup.SafeMode() {
		return
	}
	if a.sup.ActiveMode() != string(model.ModeExplicit) {
		return
	}
	cfg := a.store.Get()
	if cfg.Proxy.Mode != model.ModeExplicit {
		return
	}
	if !a.localDNSNeeded(cfg) || a.dns == nil || !a.dns.Running() {
		return
	}
	if err := a.dp.Apply(ctx, model.ModeExplicit, a.buildDevicePolicy(cfg, [5]int{}, true)); err != nil {
		a.log.Printf("standalone dns restore after explicit core ready: %v", err)
	}
}

func (a *App) reconcileDataplane(ctx context.Context) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if a.dpBlocked() {
		return nil
	}
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	dpMode := a.dp.Mode()
	supSt := a.sup.Status()
	cfg := a.store.Get()
	shouldBypass := false
	if supSt.SafeMode {
		// Safe mode must never retain proxy capture or standalone DNS capture.
		shouldBypass = isProxyCaptureMode(dpMode) || a.dp.Snapshot().DNSCapture
	} else if isProxyCaptureMode(dpMode) && !supSt.Updating {
		switch {
		case !isProxyCaptureMode(cfg.Proxy.Mode):
			shouldBypass = true
		case supSt.State == "stopped" || supSt.State == "bypass" || supSt.State == "safe_mode":
			shouldBypass = true
		case supSt.State == "degraded" && (a.drv == nil || !a.drv.Alive()):
			shouldBypass = true
		}
	} else if !isProxyCaptureMode(dpMode) && a.dp.Snapshot().DNSCapture &&
		(!a.localDNSNeeded(cfg) || a.dns == nil || !a.dns.Running()) {
		// Standalone DNS capture pointing at a stopped or unneeded :1054 would
		// blackhole LAN DNS; tear down capture while preserving SEC_GUARD.
		shouldBypass = true
	}
	if shouldBypass {
		if err := a.dp.Bypass(ctx); err != nil {
			return err
		}
		return a.dp.EnsureSecGuard(ctx)
	}
	return a.dp.Reconcile(ctx)
}

func (a *App) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Reconcile verifies and repairs the guard. Security() reads
			// firmware upgrade switches on demand for the system page.
			if !a.dpBlocked() {
				if err := a.reconcileDataplane(ctx); err != nil {
					a.raiseAlert(model.Alert{ID: "reconcile", Level: "warn", Code: "dataplane_reconcile", Message: err.Error()})
				}
				a.syncAccess(ctx, false)
				if a.sidestore != nil {
					if err := a.sidestore.Reconcile(ctx); err != nil {
						a.log.Printf("sidestore reconcile: %v", err)
					}
				}
			}
			a.vendor.Scan()
			a.inspectHealth()
		}
	}
}

func (a *App) notifyLoop(ctx context.Context) {
	// Coalesce bursts while a slow notification channel is delivering.
	seen := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.alertReady:
			next := map[string]bool{}
			for _, al := range a.alerts.Snapshot() {
				next[al.ID] = true
				if seen[al.ID] {
					continue
				}
				_ = a.notify.Notify(ctx, model.Event{
					Type: al.Code, Title: "ZTEPlus 告警", Message: al.Message,
					Data: map[string]string{"code": al.Code}, Time: al.Time,
				})
			}
			seen = next
		}
	}
}

func (a *App) notifyEvent(e model.Event) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := a.notify.Notify(ctx, e); err != nil && !strings.Contains(err.Error(), "no channel enabled") {
			a.log.Printf("notify: %v", err)
		}
	}()
}

func (a *App) raiseAlert(al model.Alert) {
	if al.ID == "" {
		al.ID = fmt.Sprintf("%s-%d", al.Code, time.Now().Unix())
	}
	if al.Time.IsZero() {
		al.Time = time.Now()
	}
	a.alerts.Add(al)
	select {
	case a.alertReady <- struct{}{}:
	default:
	}
	a.log.Printf("alert[%s] %s", al.Code, al.Message)
}

func (a *App) publishTelemetry(s model.TrafficSample) {
	a.teleMu.Lock()
	defer a.teleMu.Unlock()
	for ch := range a.teleSubs {
		select {
		case ch <- s:
		default: // drop rather than block the sampler
		}
	}
}

// ---- server.Backend ----

// PasswordHash implements server.Backend.
func (a *App) PasswordHash() string { return a.store.Get().Auth.PasswordHash }

// SetPasswordHash implements server.Backend (initial set or password change).
func (a *App) SetPasswordHash(hash string) error {
	return a.store.Update(func(c *config.Config) error {
		c.Auth.PasswordHash = hash
		c.Auth.SetupComplete = true
		c.Auth.SessionEpoch++
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		return nil
	})
}

// SetInitialPassword implements server.Backend for first-time setup.  The
// guard lives inside Update so concurrent setup POSTs can never both succeed.
func (a *App) SetInitialPassword(hash string) error {
	return a.store.Update(func(c *config.Config) error {
		if c.Auth.SetupComplete || c.Auth.PasswordHash != "" {
			return config.ErrAlreadySetup
		}
		c.Auth.PasswordHash = hash
		c.Auth.SetupComplete = true
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		return nil
	})
}

// SetAuthResetHook registers a callback invoked whenever the console password
// is reset over the local control socket so live HTTP sessions and lockouts are
// dropped immediately.
func (a *App) SetAuthResetHook(fn func()) {
	a.authHookMu.Lock()
	a.onAuthReset = fn
	a.authHookMu.Unlock()
}

// ResetPassword replaces or clears the console password hash (local control
// socket only), bumps SessionEpoch to revoke all persistent cookies, and fires
// the HTTP session invalidation hook.
func (a *App) ResetPassword(hash string, clear bool) error {
	if clear {
		if strings.TrimSpace(hash) != "" {
			return errors.New("clear and password_hash are mutually exclusive")
		}
	} else if !auth.ValidHashFormat(hash) {
		return errors.New("invalid password hash format")
	}
	if err := a.store.Update(func(c *config.Config) error {
		if clear {
			c.Auth.PasswordHash = ""
			c.Auth.SetupComplete = false
		} else {
			c.Auth.PasswordHash = hash
			c.Auth.SetupComplete = true
		}
		c.Auth.SessionEpoch++
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		return nil
	}); err != nil {
		return err
	}
	a.authHookMu.RLock()
	hook := a.onAuthReset
	a.authHookMu.RUnlock()
	if hook != nil {
		hook()
	}
	return nil
}

// SessionSecret implements server.Backend.
func (a *App) SessionSecret() string { return a.store.Get().Auth.SessionSecret }

// SessionEpoch implements server.Backend.
func (a *App) SessionEpoch() int64 {
	ep := a.store.Get().Auth.SessionEpoch
	if ep < 1 {
		return 1
	}
	return ep
}

// BumpSessionEpoch implements server.Backend (logout-all).
func (a *App) BumpSessionEpoch() (int64, error) {
	var next int64
	err := a.store.Update(func(c *config.Config) error {
		c.Auth.SessionEpoch++
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		next = c.Auth.SessionEpoch
		return nil
	})
	return next, err
}

// HAToken implements server.Backend.
func (a *App) HAToken() string {
	authCfg := a.store.Get().Auth
	if authCfg.HATokenDisabled {
		return ""
	}
	return authCfg.HAToken
}

// HATokenStatus implements server.Backend without exposing the plaintext token.
func (a *App) HATokenStatus() server.HATokenStatus {
	tok := a.HAToken()
	if tok == "" {
		return server.HATokenStatus{Configured: false}
	}
	return server.HATokenStatus{Configured: true, Masked: server.MaskToken(tok)}
}

// RotateHAToken implements server.Backend by generating a fresh 32-byte random
// Home Assistant bearer token, persisting it, and returning it once.
func (a *App) RotateHAToken() (server.HATokenStatus, error) {
	tok, err := util.RandomToken(32)
	if err != nil {
		return server.HATokenStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Auth.HAToken = tok
		c.Auth.HATokenDisabled = false
		return nil
	}); err != nil {
		return server.HATokenStatus{}, err
	}
	return server.HATokenStatus{
		Configured: true,
		Masked:     server.MaskToken(tok),
		Token:      tok,
	}, nil
}

// DeleteHAToken implements server.Backend by clearing the persisted Home
// Assistant bearer token and marking it disabled so EnsureSecrets will not
// regenerate it on subsequent updates or reboots.
func (a *App) DeleteHAToken() error {
	return a.store.Update(func(c *config.Config) error {
		c.Auth.HAToken = ""
		c.Auth.HATokenDisabled = true
		return nil
	})
}

// Status implements server.Backend.
func (a *App) Status() model.Status {
	cfg := a.store.Get()
	sup := a.sup.Status()
	st := model.Status{
		Time: time.Now(), Version: model.Version, Build: buildStamp,
		UptimeS:       int64(time.Since(a.started).Seconds()),
		Mode:          cfg.Proxy.Mode,
		PreferredMode: cfg.Proxy.PreferredMode(),
		Explicit:      cfg.Proxy.MixedPort,
		SafeMode:      sup.SafeMode,
		UpdatePending: a.UpdatePending(),
		Core:          a.coreStatus(cfg, sup),
		Recovery: model.RecoveryStatus{
			State: sup.State, CrashesInWindow: sup.Crashes, LastCrash: sup.LastCrash,
			SafeMode: sup.SafeMode, SafeModeSince: sup.SafeModeAt, BypassSince: sup.BypassSince,
			LastAction: sup.LastAction,
		},
		WAN: a.mon.WAN(), Adblock: a.adblockStatus(cfg),
		Devices: a.devs.Summary(),
		Plugins: a.plugs.Summary(),
		Storage: a.storageStatus(cfg),
		Stewards: []model.StewardStatus{
			{ID: "sec-guard", Name: "安全护盾", Enabled: true, State: "active", Summary: "封堵 8085/8086 非 LAN 访问"},
			{ID: "net-monitor", Name: "流量监控", Enabled: true, State: "active", Summary: "2s 实时 + 24h 曲线"},
			{ID: "device-policy", Name: "设备分流", Enabled: true, State: "active"},
			{ID: "vendor-orch", Name: "UU/玩辰共存", Enabled: true, State: a.vendor.Last().UU.State},
			{ID: "notify-center", Name: "通知中心", Enabled: true, State: "ready"},
			{ID: "home-ha-bridge", Name: "Home Assistant", Enabled: true, State: "ready"},
			{ID: "ipv6-guard", Name: "IPv6 端口放行", Enabled: true, State: "ready"},
			{ID: "wol-pro", Name: "网络唤醒", Enabled: true, State: "ready"},
		},
		Alerts:     a.alerts.Tail(10),
		Onboarding: a.OnboardingStatus(),
		Clock:      a.clockStatus(),
		IPv6Direct: true,
		Model:      a.displayModelName(cfg),
		Kernel:     kernelVersion(),
	}
	if plane, ok := a.dp.(interface{ CaptureActive() bool }); ok {
		st.IPv4Proxy = !a.dpEngineFailed.Load() && st.Core.Running && !sup.SafeMode && plane.CaptureActive()
	}
	if a.dpEngineFailed.Load() {
		st.Mode = model.ModeBypass
		st.IPv4Proxy = false
	}
	st.DNSCapture = a.dnsCaptureActive()
	return st
}

func (a *App) coreStatus(cfg config.Config, sup supervisor.Status) model.CoreStatus {
	alive := a.drv.Alive()
	st := model.CoreStatus{
		Driver: cfg.Core.Driver, Running: alive, State: sup.State,
		Meta: cfg.Core.Driver == "meow-rs", TunStack: cfg.Proxy.TunStack,
		LKG: sup.LKG, LKGAt: sup.LKGAt, ConfigSHA256: sup.ActiveSHA256,
		LastError: sup.LastError, PID: a.drv.PID(), RSSBytes: a.drv.RSSBytes(),
	}
	if alive {
		if info, err := a.drv.StatusInfo(context.Background()); err == nil {
			st.Version = info.Version
			st.Meta = info.Meta
			st.TunStack = info.TunStack
		}
	}
	return st
}

func (a *App) storageStatus(cfg config.Config) model.StorageStatus {
	st := model.StorageStatus{PluginFloorBytes: cfg.Plugins.FlashFloorBytes}
	if free, err := util.FreeSpace(cfg.Plugins.Dir); err == nil {
		st.PluginFreeBytes = free
		st.PluginInstallableBytes = max(0, free-cfg.Plugins.InstallFloor())
	}
	if total, err := util.TotalSpace(cfg.Plugins.Dir); err == nil {
		st.PluginTotalBytes = total
	}
	if free, err := util.FreeSpace(cfg.RuntimeDir); err == nil {
		st.RuntimeFreeBytes = free
	}
	a.storageMu.Lock()
	defer a.storageMu.Unlock()
	if time.Now().Before(a.storageExpires) {
		st.PluginInstalledBytes = a.installedBytes
		return st
	}
	var installed int64
	for _, p := range a.plugs.List() {
		installed += dirSizeBytes(filepath.Join(cfg.Plugins.Dir, p.ID))
		if fi, err := os.Stat(filepath.Join(cfg.Plugins.ConfigDir, p.ID+".json")); err == nil && !fi.IsDir() {
			installed += fi.Size()
		}
	}
	st.PluginInstalledBytes = installed
	a.installedBytes, a.storageExpires = installed, time.Now().Add(time.Minute)
	return st
}

func (a *App) invalidateStorage() {
	a.storageMu.Lock()
	a.storageExpires = time.Time{}
	a.storageMu.Unlock()
}

func dirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// Hardware implements server.Backend and returns the probed hardware profile
// with live Ethernet carrier, USB, and Wi-Fi radio summaries cached for 5 s.
// Subprocess probes run outside hwMu behind hwRefreshMu.TryLock so concurrent
// readers never stall behind slow sendcmd/iw invocations.
func (a *App) Hardware() hwprofile.Profile {
	a.hwMu.Lock()
	needRefresh := a.opts.Plane == nil && (a.hwRefreshed.IsZero() || a.now().Sub(a.hwRefreshed) >= 5*time.Second)
	var probeCopy hwprofile.Profile
	if needRefresh {
		probeCopy = a.hw
		probeCopy.Ports = slices.Clone(a.hw.Ports)
		probeCopy.Radios = slices.Clone(a.hw.Radios)
		probeCopy.Capabilities = slices.Clone(a.hw.Capabilities)
	}
	a.hwMu.Unlock()

	if needRefresh && a.hwRefreshMu.TryLock() {
		defer a.hwRefreshMu.Unlock()
		a.hwMu.Lock()
		stillStale := a.opts.Plane == nil && (a.hwRefreshed.IsZero() || a.now().Sub(a.hwRefreshed) >= 5*time.Second)
		if stillStale {
			probeCopy = a.hw
			probeCopy.Ports = slices.Clone(a.hw.Ports)
			probeCopy.Radios = slices.Clone(a.hw.Radios)
			probeCopy.Capabilities = slices.Clone(a.hw.Capabilities)
		}
		a.hwMu.Unlock()
		if stillStale {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			hwprofile.RefreshDynamic(ctx, &probeCopy, nil, commandRunner{})
			if a.wifiDrv != nil {
				onlineByIface := map[string]int{}
				if a.devs != nil {
					for _, d := range a.devs.List() {
						if d.Online && !d.Internal && d.Interface != "" {
							onlineByIface[d.Interface]++
						}
					}
				}
				if radios := a.wifiDrv.Radios(ctx, onlineByIface); len(radios) > 0 {
					probeCopy.Radios = radios
				}
			}
			a.hwMu.Lock()
			a.hw.Ports = probeCopy.Ports
			a.hw.USB = probeCopy.USB
			if len(probeCopy.Radios) > 0 {
				a.hw.Radios = probeCopy.Radios
			}
			a.hwRefreshed = a.now()
			a.hwMu.Unlock()
		}
	}

	a.hwMu.Lock()
	out := a.hw
	out.Ports = slices.Clone(a.hw.Ports)
	out.Radios = slices.Clone(a.hw.Radios)
	out.Capabilities = slices.Clone(a.hw.Capabilities)
	a.hwMu.Unlock()
	return out
}

func (a *App) clampDNSCacheSize(size int) int {
	if c := a.hwLimits.DNSCacheCeiling; c > 0 && size > c {
		return c
	}
	return size
}

func (a *App) displayModelName(cfg config.Config) string {
	name := strings.TrimSpace(cfg.ModelName)
	a.hwMu.Lock()
	board := strings.TrimSpace(a.hw.BoardType)
	a.hwMu.Unlock()
	if board != "" {
		upBoard := strings.ToUpper(board)
		isDefaultBE5100 := name == "" || name == "BE5100 / ZXSLC SR7100"
		if isDefaultBE5100 && !strings.Contains(upBoard, "SR7100") {
			if strings.Contains(upBoard, "SR7410") {
				return "BE7200 Pro+ / ZXSLC SR7410"
			}
			return board
		}
	}
	return name
}

// resolveStockRouterIP derives the concrete router LAN gateway IPv4 for
// stocktune redline enforcement. It rejects wildcard (0.0.0.0/*) and loopback
// bind addresses, falling back to brIface's IPv4 address inside lanCIDR, and
// returning "" (fail-closed) if no valid LAN gateway IPv4 can be determined.
func resolveStockRouterIP(brIface, bindAddr, lanCIDR string) string {
	pfx, pfxErr := netip.ParsePrefix(strings.TrimSpace(lanCIDR))
	validLANIP := func(addr netip.Addr) bool {
		if !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() {
			return false
		}
		if pfxErr == nil && pfx.Addr().Is4() {
			return pfx.Contains(addr)
		}
		return true
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(bindAddr)); err == nil && validLANIP(addr) {
		return addr.String()
	}
	ifaceName := strings.TrimSpace(brIface)
	if ifaceName == "" {
		ifaceName = "br0"
	}
	if ifc, err := net.InterfaceByName(ifaceName); err == nil {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip4 := ip.To4(); ip4 != nil {
					if addr, ok := netip.AddrFromSlice(ip4); ok && validLANIP(addr) {
						return addr.String()
					}
				}
			}
		}
	}
	return ""
}

// History implements server.Backend.
func (a *App) History() []model.TrafficBucket { return a.mon.History() }

// Live implements server.Backend.
func (a *App) Live(n int) []model.TrafficSample { return a.mon.Live(n) }

// SubscribeTelemetry implements server.Backend.
func (a *App) SubscribeTelemetry() (<-chan model.TrafficSample, func()) {
	ch := make(chan model.TrafficSample, 8)
	a.teleMu.Lock()
	a.teleSubs[ch] = struct{}{}
	a.teleMu.Unlock()
	return ch, func() {
		a.teleMu.Lock()
		if _, ok := a.teleSubs[ch]; ok {
			delete(a.teleSubs, ch)
			close(ch)
		}
		a.teleMu.Unlock()
	}
}

// Devices implements server.Backend.
func (a *App) Devices() []model.Device {
	select {
	case a.deviceReads <- struct{}{}:
	default:
	}
	devices := a.devs.List()
	a.pauseMu.RLock()
	defer a.pauseMu.RUnlock()
	for i := range devices {
		if until, ok := a.temporary[devices[i].MAC]; ok {
			devices[i].Paused = true
			devices[i].PauseUntil = until.Unix()
		}
	}
	return devices
}

type accessPlane interface {
	SyncAccess(context.Context, []string) error
}

func pausedDevices(cfg config.Config) []string {
	var paused []string
	for mac, dev := range cfg.Devices {
		if dev.Paused {
			paused = append(paused, mac)
		}
	}
	return paused
}

// effectivePausedLocked computes the deduplicated, sorted list of MACs that
// should currently be blocked in ZTEPLUS_PAUSED (permanent config pauses plus
// unexpired temporary pauses).  Caller holds a.modeMu.
func (a *App) effectivePausedLocked(cfg config.Config, now time.Time) []string {
	seen := make(map[string]bool)
	for _, mac := range pausedDevices(cfg) {
		seen[mac] = true
	}
	a.pauseMu.RLock()
	for mac, until := range a.temporary {
		if now.Before(until) {
			seen[mac] = true
		}
	}
	a.pauseMu.RUnlock()
	if len(seen) == 0 {
		return nil
	}
	paused := make([]string, 0, len(seen))
	for mac := range seen {
		paused = append(paused, mac)
	}
	sort.Strings(paused)
	return paused
}

// pruneExpiredTemporaryLocked drops expired temporary pauses once the firewall
// has been synced cleanly.  Caller holds a.modeMu.
func (a *App) pruneExpiredTemporaryLocked(now time.Time) {
	a.pauseMu.Lock()
	for mac, until := range a.temporary {
		if !now.Before(until) {
			delete(a.temporary, mac)
		}
	}
	a.pauseMu.Unlock()
}

// All writes to temporary also hold modeMu. A failed expiry or failed restore
// sync is retried by the next reconcile tick, including when the last paused
// device was cleared.
func (a *App) syncAccess(ctx context.Context, startup bool) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if a.dpBlocked() {
		return
	}
	now := time.Now()
	paused := a.effectivePausedLocked(a.store.Get(), now)
	a.pauseMu.RLock()
	hasTemp := len(a.temporary) > 0
	a.pauseMu.RUnlock()
	if p, ok := a.dp.(accessPlane); ok && (startup || a.accessDirty || len(paused) > 0 || hasTemp) && ctx.Err() == nil {
		if err := p.SyncAccess(ctx, paused); err != nil {
			a.accessDirty = true
			a.raiseAlert(model.Alert{ID: "access", Level: "error", Code: "access_failed", Message: "设备上网限制恢复失败，请检查设备策略"})
			return
		}
		a.accessDirty = false
		a.pruneExpiredTemporaryLocked(now)
	}
}

func deviceOverride(cur model.Device) config.DeviceOverride {
	return config.DeviceOverride{
		Route: cur.Route, RouteSlot: cur.RouteSlot, Alias: cur.Alias, Role: cur.Role, AdblockBypass: cur.AdblockBypass,
		Known: cur.Known, UUCoexist: cur.UUCoexist,
		SmartHome: cur.SmartHome, Paused: cur.Paused,
	}
}

func (a *App) LabelDevices(req server.DeviceLabels) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	changes := make(map[string]config.DeviceOverride, len(req.MACs))
	for _, mac := range req.MACs {
		dev, ok := a.devs.Get(mac)
		if !ok || dev.Internal {
			return errors.New("设备列表已变化，请刷新后重试")
		}
		ov := deviceOverride(dev)
		if req.SmartHome != nil {
			ov.SmartHome = *req.SmartHome
		}
		if req.Known != nil {
			ov.Known = *req.Known
		}
		if err := stewards.ValidateDevicePatch(ov); err != nil {
			return err
		}
		if ov != deviceOverride(dev) {
			changes[dev.MAC] = ov
		}
	}
	if len(changes) == 0 {
		return nil
	}
	if err := a.store.Update(func(c *config.Config) error {
		if c.Devices == nil {
			c.Devices = make(map[string]config.DeviceOverride)
		}
		for mac, ov := range changes {
			c.Devices[mac] = ov
		}
		return nil
	}); err != nil {
		return err
	}
	for mac, ov := range changes {
		if _, _, err := a.devs.Update(mac, ov); err != nil {
			return err
		}
	}
	return nil
}

// UpdateDevice implements server.Backend.  Persisting a device override must
// never disturb crash fallback or safe mode, so capture is only re-applied
// while the supervisor is genuinely "running".
func (a *App) UpdateDevice(mac string, patch server.DevicePatch) (model.Device, error) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cur, ok := a.devs.Get(mac)
	if patch.Paused != nil && (!ok || cur.Internal) {
		return model.Device{}, errors.New("只能控制设备列表中的终端")
	}
	if !ok {
		cur = model.Device{MAC: mac, Role: model.RoleSmart}
	}
	ov := deviceOverride(cur)
	var until time.Time
	if patch.PauseMinutes != 0 {
		if patch.Paused == nil || !*patch.Paused || patch.PauseMinutes < 1 || patch.PauseMinutes > 1440 {
			return model.Device{}, errors.New("临时暂停时长需在 1 至 1440 分钟之间")
		}
		until = time.Now().Add(time.Duration(patch.PauseMinutes) * time.Minute)
	}
	if patch.SmartHome != nil {
		ov.SmartHome = *patch.SmartHome
	}
	if patch.Paused != nil {
		ov.Paused = *patch.Paused && until.IsZero()
	}
	if patch.Alias != nil {
		ov.Alias = strings.TrimSpace(*patch.Alias)
	}
	if patch.Role != nil {
		ov.Role = *patch.Role
	}
	if ov.Role != model.RoleSmart && ov.Role != model.RoleGlobal {
		ov.Route = ""
		ov.RouteSlot = 0
	} else if patch.Route != nil && cur.Route != *patch.Route {
		if !ok || cur.Internal {
			return model.Device{}, errors.New("请选择已识别的终端")
		}
		slot, err := a.assignDeviceRoute(cur.MAC, *patch.Route)
		if err != nil {
			return model.Device{}, err
		}
		ov.Route = *patch.Route
		ov.RouteSlot = slot
	}
	if patch.AdblockBypass != nil {
		ov.AdblockBypass = *patch.AdblockBypass
	}
	if patch.Known != nil {
		ov.Known = *patch.Known
	}
	if patch.UUCoexist != nil {
		ov.UUCoexist = *patch.UUCoexist
	}
	if err := stewards.ValidateDevicePatch(ov); err != nil {
		return model.Device{}, err
	}
	norm, err := util.NormalizeMAC(mac)
	if err != nil {
		return model.Device{}, err
	}
	policyChanged := cur.Role != ov.Role || cur.AdblockBypass != ov.AdblockBypass || cur.Route != ov.Route
	if patch.Paused != nil && policyChanged {
		return model.Device{}, errors.New("请单独调整上网权限")
	}
	var rollback func() error
	var accessSyncNow time.Time
	if patch.Paused != nil {
		if err := a.dpEngineBlockedErr(); err != nil {
			return model.Device{}, err
		}
		p, ok := a.dp.(accessPlane)
		if !ok {
			return model.Device{}, errors.New("当前系统不支持暂停上网")
		}
		cfg := a.store.Get()
		accessSyncNow = time.Now()
		before := a.effectivePausedLocked(cfg, accessSyncNow)
		var after []string
		for _, mac := range before {
			if mac != norm {
				after = append(after, mac)
			}
		}
		if *patch.Paused {
			after = append(after, norm)
		}
		rollback = func() error {
			rbErr := p.SyncAccess(context.Background(), before)
			if rbErr != nil {
				a.accessDirty = true
			}
			return rbErr
		}
		if err := p.SyncAccess(context.Background(), after); err != nil {
			a.accessDirty = true
			return model.Device{}, errors.Join(err, rollback())
		}
	}
	curBefore := cur
	beforeDevice, existed := a.store.Get().Devices[norm]
	if ov != deviceOverride(cur) || !ok {
		if err := a.store.Update(func(c *config.Config) error {
			if c.Devices == nil {
				c.Devices = map[string]config.DeviceOverride{}
			}
			c.Devices[norm] = ov
			return nil
		}); err != nil {
			if rollback != nil {
				err = errors.Join(err, rollback())
			}
			return model.Device{}, err
		}
		_, cur, err = a.devs.Update(norm, ov)
		if err != nil {
			return model.Device{}, err
		}
	}
	if patch.Paused != nil {
		a.pauseMu.Lock()
		if a.temporary == nil {
			a.temporary = make(map[string]time.Time)
		}
		for m, exp := range a.temporary {
			if m != norm && !accessSyncNow.Before(exp) {
				delete(a.temporary, m)
			}
		}
		if until.IsZero() {
			delete(a.temporary, norm)
		} else {
			a.temporary[norm] = until
		}
		a.pauseMu.Unlock()
		a.accessDirty = false
	}
	dev := cur
	if expiry, ok := a.temporary[norm]; ok {
		dev.Paused = true
		dev.PauseUntil = expiry.Unix()
	}
	if !policyChanged {
		return dev, nil
	}
	if a.dpEngineFailed.Load() {
		return dev, nil
	}
	cfg := a.store.Get()
	if (cfg.Proxy.Mode == model.ModeHybrid || cfg.Proxy.Mode == model.ModeTunOnly) && a.sup.State() == "running" {
		if strings.HasPrefix(ov.Route, "ZTEPLUS-R") && curBefore.Route != ov.Route {
			a.refreshRoutes(context.Background())
		}
		if err := a.applyDevicePolicy(context.Background(), cfg.Proxy.Mode); err != nil {
			revertErr := a.store.Update(func(c *config.Config) error {
				if existed {
					c.Devices[norm] = beforeDevice
				} else {
					delete(c.Devices, norm)
				}
				return nil
			})
			if revertErr == nil {
				_, _, _ = a.devs.Update(norm, deviceOverride(curBefore))
				revertErr = a.applyDevicePolicy(context.Background(), cfg.Proxy.Mode)
			}
			return dev, errors.Join(errors.New("应用设备路线失败"), err, revertErr)
		}
		if curBefore.RouteSlot > 0 && cfg.Proxy.Mode == model.ModeHybrid && deviceTargets(cfg)[curBefore.RouteSlot] == "" {
			_ = a.drv.SelectGroup(context.Background(), core.DeviceGroup(curBefore.RouteSlot), "REJECT")
		}
	} else if cfg.Proxy.Mode == model.ModeBypass || cfg.Proxy.Mode == model.ModeExplicit {
		a.dnsSyncMu.Lock()
		if !a.sup.SafeMode() && a.localDNSNeeded(cfg) && a.dns != nil && a.dns.Running() {
			p := a.buildDevicePolicy(cfg, [5]int{}, true)
			if err := a.dp.Apply(context.Background(), cfg.Proxy.Mode, p); err != nil {
				revertErr := a.store.Update(func(c *config.Config) error {
					if existed {
						c.Devices[norm] = beforeDevice
					} else {
						delete(c.Devices, norm)
					}
					return nil
				})
				if revertErr == nil {
					_, _, _ = a.devs.Update(norm, deviceOverride(curBefore))
					revertErr = a.dp.Apply(context.Background(), cfg.Proxy.Mode, a.buildDevicePolicy(a.store.Get(), [5]int{}, true))
				}
				a.dnsSyncMu.Unlock()
				return dev, errors.Join(errors.New("应用设备 DNS 策略失败"), err, revertErr)
			}
		}
		a.dnsSyncMu.Unlock()
	}
	return dev, nil
}

// SetMode implements server.Backend.  It is transactional: the persisted mode
// only changes after the dataplane and core are healthy, and any failure
// leaves the previous mode and stock direct path intact.
func (a *App) SetMode(ctx context.Context, mode model.Mode) error {
	old, changed, err := a.setModeLocked(ctx, mode)
	if err != nil {
		return err
	}
	if changed {
		// Run outside a.modeMu to preserve the feedMu -> modeMu lock hierarchy.
		a.onProxyModeChanged(ctx, old, mode)
	}
	return nil
}

func (a *App) setModeLocked(ctx context.Context, mode model.Mode) (model.Mode, bool, error) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if !mode.Valid() {
		return "", false, fmt.Errorf("不支持的代理模式 %q", mode)
	}
	if a.sup.SafeMode() && mode != model.ModeBypass {
		return "", false, errors.New("当前处于安全模式，仅允许切换至原厂直连，请先退出安全模式")
	}
	if err := a.dpEngineBlockedErr(); err != nil && mode != model.ModeBypass {
		return "", false, err
	}
	beforeCfg := a.store.Get()
	old := beforeCfg.Proxy.Mode
	if old == mode {
		return old, false, nil
	}
	switch mode {
	case model.ModeBypass:
		if err := a.sup.Bypass(ctx); err != nil {
			return old, false, err
		}
		if err := a.sup.Stop(ctx); err != nil {
			a.log.Printf("core stop during bypass: %v", err)
		}
		a.speed.mu.Lock()
		if a.speed.cancel != nil {
			a.speed.cancel()
		}
		a.speed.mu.Unlock()
		a.outlet.reset()
		a.chains.reset()
		if err := a.store.Update(func(c *config.Config) error {
			if old == model.ModeHybrid || old == model.ModeExplicit || old == model.ModeTunOnly {
				c.Proxy.LastActiveMode = old
			}
			c.Proxy.Mode = mode
			return nil
		}); err != nil {
			return old, false, err
		}
		a.sup.SetActiveMode(string(mode))
		if !a.dpEngineFailed.Load() {
			if err := a.syncLocalDNSLocked(ctx, a.store.Get()); err != nil {
				a.log.Printf("standalone dns sync during bypass: %v", err)
				_ = a.dp.Bypass(ctx)
			}
		}
		return old, true, nil

	case model.ModeExplicit:
		next := beforeCfg.Clone()
		next.Proxy.Mode = model.ModeExplicit
		raw, err := a.buildCoreConfig(next)
		if err != nil {
			return old, false, err
		}
		if err := a.drv.Prepare(ctx); err != nil {
			return old, false, err
		}
		a.drv.SetReadiness(core.Readiness{
			Mode: string(mode), BindAddress: next.Proxy.BindAddress,
			FakeDNSPort: next.Proxy.FakeDNSPort,
		})
		if err := a.drv.Validate(ctx, raw); err != nil {
			return old, false, err
		}
		// Detach capture first, then stop every core process.
		if err := a.sup.Bypass(ctx); err != nil {
			return old, false, err
		}
		if err := a.sup.Stop(ctx); err != nil {
			return old, false, err
		}
		if err := a.dp.Apply(ctx, model.ModeExplicit, dataplane.Policy{}); err != nil {
			return old, false, err
		}
		a.sup.SetActiveMode(string(mode))
		if err := a.sup.Start(ctx, raw); err != nil {
			a.sup.SetActiveMode(string(old))
			_ = a.dp.Bypass(ctx)
			_ = a.syncLocalDNSLocked(ctx, beforeCfg)
			return old, false, err
		}
		if err := a.store.Update(func(c *config.Config) error {
			c.Proxy.Mode = mode
			c.Proxy.LastActiveMode = mode
			return nil
		}); err != nil {
			_ = a.sup.Stop(ctx)
			a.sup.SetActiveMode(string(old))
			_ = a.dp.Bypass(ctx)
			_ = a.syncLocalDNSLocked(ctx, beforeCfg)
			return old, false, err
		}
		if err := a.syncLocalDNSLocked(ctx, a.store.Get()); err != nil {
			a.log.Printf("standalone dns sync during explicit: %v", err)
		}
		return old, true, nil

	case model.ModeHybrid, model.ModeTunOnly:
		// Render the candidate from a CLONE with the target mode before the
		// store changes, so tun_only actually emits its tun block.
		next := beforeCfg.Clone()
		next.Proxy.Mode = mode
		raw, err := a.buildCoreConfig(next)
		if err != nil {
			return old, false, err
		}
		if err := a.drv.Prepare(ctx); err != nil {
			_ = a.dp.Bypass(ctx)
			return old, false, err
		}
		a.drv.SetReadiness(core.Readiness{
			Mode: string(mode), BindAddress: next.Proxy.BindAddress,
			RedirPort: next.Proxy.RedirPort, FakeDNSPort: next.Proxy.FakeDNSPort,
			TunName: next.Proxy.TunName,
		})
		if err := a.drv.Validate(ctx, raw); err != nil {
			_ = a.dp.Bypass(ctx)
			return old, false, err
		}
		// Ensure :1054 / :1055 listeners and dataplane flags match the target
		// mode before Supervisor.Start calls Attach -> applyDevicePolicy.
		_ = a.prepareLocalDNSListenersLocked(ctx, next, false)
		// Capture detached BEFORE the intentional stop: otherwise Watch could
		// mistake a proxy->proxy switch for a crash.
		if err := a.sup.Bypass(ctx); err != nil {
			return old, false, err
		}
		if err := a.sup.Stop(ctx); err != nil {
			_ = a.dp.Bypass(ctx)
			return old, false, err
		}
		// Supervisor.Start attaches capture exactly once, after probing.  The
		// target mode is not persisted yet, so tell both supervisor and the
		// attach callback which mode it must converge to.
		a.sup.SetActiveMode(string(mode))
		a.attachMode = mode
		err = a.sup.Start(ctx, raw)
		a.attachMode = ""
		if err != nil {
			a.sup.SetActiveMode(string(old))
			_ = a.dp.Bypass(ctx)
			_ = a.syncLocalDNSLocked(ctx, beforeCfg)
			return old, false, err
		}
		// Commit the mode only after success; roll the core back otherwise.
		if err := a.store.Update(func(c *config.Config) error {
			c.Proxy.Mode = mode
			c.Proxy.LastActiveMode = mode
			return nil
		}); err != nil {
			_ = a.sup.Stop(ctx)
			a.sup.SetActiveMode(string(old))
			_ = a.dp.Bypass(ctx)
			_ = a.syncLocalDNSLocked(ctx, beforeCfg)
			return old, false, err
		}
		a.stopUnusedLocalDNSLocked(ctx, a.store.Get())
		return old, true, nil
	}
	return old, false, fmt.Errorf("unsupported mode %q", mode)
}

// CoreStatus implements server.Backend.
func (a *App) CoreStatus() model.CoreStatus {
	return a.coreStatus(a.store.Get(), a.sup.Status())
}

// RestartCore implements server.Backend.  A previously accepted (possibly
// editor-edited) YAML for the SAME mode is reused instead of being replaced by
// a regenerated document.
func (a *App) RestartCore(ctx context.Context) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	cfg := a.store.Get()
	a.drv.SetReadiness(core.Readiness{
		Mode: string(cfg.Proxy.Mode), BindAddress: cfg.Proxy.BindAddress,
		RedirPort: cfg.Proxy.RedirPort, FakeDNSPort: cfg.Proxy.FakeDNSPort,
		TunName: cfg.Proxy.TunName,
	})
	var raw []byte
	if cached := a.sup.ActiveConfig(); len(cached) > 0 && a.activeMatchesMode(cached, cfg.Proxy.Mode) {
		if err := a.drv.Validate(ctx, cached); err == nil {
			raw = cached
		}
	}
	if len(raw) == 0 {
		var err error
		raw, err = a.buildCoreConfig(cfg)
		if err != nil {
			return err
		}
		if err := a.drv.Prepare(ctx); err != nil {
			return err
		}
		if err := a.drv.Validate(ctx, raw); err != nil {
			return err
		}
	}
	if cfg.Proxy.Mode == model.ModeExplicit {
		a.sup.SetActiveMode(string(model.ModeExplicit))
		var err error
		if a.sup.State() == "stopped" {
			err = a.sup.Start(ctx, raw)
		} else {
			err = a.sup.UpdateConfig(ctx, raw)
		}
		if err != nil {
			return err
		}
		if syncErr := a.syncLocalDNSLocked(ctx, cfg); syncErr != nil {
			a.log.Printf("standalone dns sync after explicit restart: %v", syncErr)
		}
		return nil
	}
	// RestartCore intentionally performs a process restart; UpdateConfig returns
	// as soon as the new process probes healthy and attaches, running the 90 s
	// LKG confirmation asynchronously in the background.
	return a.sup.UpdateConfig(ctx, raw)
}

// applyCoreConfigLocked validates and applies a candidate core YAML while the
// caller holds a.modeMu.  When meow-rs is already running in hybrid/tun_only
// mode and the listener/binding/tun topology is unchanged, it hot-reloads in
// place via PUT /configs?force=true (~20–50 ms), probes healthy, restores
// PROXY/chain/device selections, and schedules async 90 s LKG confirmation.
// Otherwise it falls back to Supervisor.UpdateConfig (fast restart + async
// 90 s LKG confirmation).
func (a *App) applyCoreConfigLocked(ctx context.Context, raw []byte) error {
	cfg := a.store.Get()
	prev := a.sup.ActiveConfig()
	canHot := cfg.Core.Driver == "meow-rs" &&
		(cfg.Proxy.Mode == model.ModeHybrid || cfg.Proxy.Mode == model.ModeTunOnly) &&
		a.drv.Alive() &&
		!a.sup.SafeMode() &&
		a.sup.State() == "running" &&
		core.CanHotReloadConfig(prev, raw)
	if canHot {
		if err := a.drv.Validate(ctx, raw); err != nil {
			return fmt.Errorf("supervisor: candidate rejected: %w", err)
		}
		if err := a.hotReloadCoreLocked(ctx, cfg, raw); err == nil {
			return nil
		} else {
			a.log.Printf("core hot-reload failed, falling back to restart: %v", err)
			if len(prev) > 0 {
				_ = a.drv.WriteConfig(prev)
			}
		}
	}
	return a.sup.UpdateConfig(ctx, raw)
}

func (a *App) hotReloadCoreLocked(ctx context.Context, cfg config.Config, raw []byte) error {
	// Capture live PROXY selection before PUT /configs?force=true resets all
	// Selector groups to their first entry (REJECT), preserving any automatic
	// failover choice unless the caller already pinned a.outlet.reattach.
	var liveSelected string
	a.outlet.mu.Lock()
	hasCallerReattach := a.outlet.reattach != ""
	a.outlet.mu.Unlock()
	if !hasCallerReattach {
		if sel, err := a.drv.Selector(ctx); err == nil && sel.Now != "" && sel.Now != "REJECT" && sel.Now != "DIRECT" {
			liveSelected = sel.Now
		}
	}

	var portsBefore [5]int
	checkDeviceRoutes := cfg.Proxy.Mode == model.ModeHybrid && hasDeviceRoutes(cfg)
	if checkDeviceRoutes {
		portsBefore, _ = a.drv.DevicePorts(ctx)
	}

	if err := a.drv.WriteConfig(raw); err != nil {
		return err
	}
	if err := a.drv.ReloadConfig(ctx, a.drv.ConfigPath()); err != nil {
		return err
	}
	if _, err := a.drv.Probe(ctx); err != nil {
		return err
	}

	if liveSelected != "" {
		a.outlet.mu.Lock()
		if a.outlet.reattach == "" {
			a.outlet.reattach = liveSelected
			defer func() {
				a.outlet.mu.Lock()
				if a.outlet.reattach == liveSelected {
					a.outlet.reattach = ""
				}
				a.outlet.mu.Unlock()
			}()
		}
		a.outlet.mu.Unlock()
	}
	a.restoreOutlet(ctx)

	if checkDeviceRoutes {
		portsAfter, err := a.syncDeviceRoutes(ctx, cfg)
		if err != nil {
			return err
		}
		if portsAfter != portsBefore {
			if err := a.applyDevicePolicy(ctx, cfg.Proxy.Mode); err != nil {
				return err
			}
		}
	}
	a.syncCustomRuleGroups(ctx, cfg)

	a.sup.ConfirmActive(raw)
	return nil
}

// syncProxyServerRulesLocked refreshes core.yaml (and hot-reloads meow-rs in
// place when running) after a proxy provider file changes, so active
// subscription server hosts/IPs stay bypassed via auto-DIRECT rules and
// a.sup.ActiveConfig() stays synchronized with buildCoreConfig (preventing
// false custom=true detection). Caller must hold a.modeMu, and wasCustom must
// be captured via a.customRules(cfg) BEFORE overwriting the provider file.
func (a *App) syncProxyServerRulesLocked(ctx context.Context, cfg config.Config, wasCustom bool) {
	if wasCustom || cfg.Core.Driver != "meow-rs" || cfg.Proxy.Mode == model.ModeBypass || a.sup.SafeMode() {
		return
	}
	next, err := a.buildCoreConfig(cfg)
	if err != nil {
		a.log.Printf("core: rebuild after subscription update failed: %v", err)
		return
	}
	prev := a.sup.ActiveConfig()
	if bytes.Equal(prev, next) {
		return
	}
	if !a.drv.Alive() {
		if len(prev) > 0 {
			a.sup.SetActive(next)
		}
		return
	}
	if cfg.Proxy.Mode == model.ModeExplicit {
		if len(prev) > 0 && !core.CanHotReloadConfig(prev, next) {
			return
		}
		if err := a.drv.Validate(ctx, next); err != nil {
			a.log.Printf("core: validate after subscription update failed: %v", err)
			return
		}
		var liveSel string
		if sel, err := a.drv.Selector(ctx); err == nil {
			liveSel = sel.Now
		}
		if err := a.drv.WriteConfig(next); err != nil {
			return
		}
		if err := a.drv.ReloadConfig(ctx, a.drv.ConfigPath()); err != nil {
			if len(prev) > 0 {
				_ = a.drv.WriteConfig(prev)
			}
			a.log.Printf("core: hot-reload after subscription update failed: %v", err)
			return
		}
		if liveSel != "" && liveSel != "REJECT" {
			_ = a.drv.Select(ctx, liveSel)
		}
		a.sup.SetActive(next)
		return
	}
	if a.sup.State() != "running" || !core.CanHotReloadConfig(prev, next) {
		return
	}
	if err := a.drv.Validate(ctx, next); err != nil {
		a.log.Printf("core: validate after subscription update failed: %v", err)
		return
	}
	var liveSel string
	if sel, err := a.drv.Selector(ctx); err == nil {
		liveSel = sel.Now
	}
	var portsBefore [5]int
	checkDeviceRoutes := cfg.Proxy.Mode == model.ModeHybrid && hasDeviceRoutes(cfg)
	if checkDeviceRoutes {
		portsBefore, _ = a.drv.DevicePorts(ctx)
	}
	if err := a.drv.WriteConfig(next); err != nil {
		return
	}
	if err := a.drv.ReloadConfig(ctx, a.drv.ConfigPath()); err != nil {
		if len(prev) > 0 {
			_ = a.drv.WriteConfig(prev)
		}
		a.log.Printf("core: hot-reload after subscription update failed: %v", err)
		return
	}
	if _, err := a.drv.Probe(ctx); err != nil {
		if len(prev) > 0 {
			_ = a.drv.WriteConfig(prev)
		}
		a.log.Printf("core: probe after subscription hot-reload failed: %v", err)
		return
	}
	if liveSel != "" && liveSel != "REJECT" {
		_ = a.drv.Select(ctx, liveSel)
	}
	if checkDeviceRoutes {
		if portsAfter, err := a.syncDeviceRoutes(ctx, cfg); err == nil && portsAfter != portsBefore {
			_ = a.applyDevicePolicy(ctx, cfg.Proxy.Mode)
		}
	}
	a.syncCustomRuleGroups(ctx, cfg)
	a.sup.ConfirmActive(next)
}

// activeMatchesMode rejects a cached YAML whose structural mode no longer
// matches the persisted mode.
func (a *App) activeMatchesMode(raw []byte, mode model.Mode) bool {
	s := string(raw)
	tunOn := strings.Contains(s, "\ntun:\n") && strings.Contains(s, "\n  enable: true\n")
	hasRedir := strings.HasPrefix(s, "redir-port:") || strings.Contains(s, "\nredir-port:")
	switch mode {
	case model.ModeHybrid:
		return !tunOn
	case model.ModeTunOnly:
		return tunOn
	case model.ModeExplicit:
		return !tunOn && !hasRedir
	}
	return false
}

// CoreConfig implements server.Backend.
func (a *App) CoreConfig() (string, error) {
	b, err := os.ReadFile(a.drv.ConfigPath())
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// UpdateCoreConfig implements server.Backend.  The YAML is structurally
// pre-checked (including zteplus's own invariants) and EVERY DNS upstream is
// validated before the core is asked to confirm the candidate.
func (a *App) UpdateCoreConfig(ctx context.Context, yamlText string) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	cfg := a.store.Get()
	if cfg.Proxy.Mode == model.ModeExplicit || cfg.Proxy.Mode == model.ModeBypass {
		return errors.New("当前模式下核心配置由系统自动托管，请先切换至智能代理或全流量代理再编辑")
	}
	if err := core.ValidateYAMLStructure(yamlText); err != nil {
		return fmt.Errorf("核心配置 YAML 格式无效: %w", err)
	}
	if err := core.ValidateRuntimeInvariants(yamlText, string(cfg.Proxy.Mode)); err != nil {
		return err
	}
	for _, up := range extractDNSUpstreams(yamlText) {
		if err := core.ValidateDNSUpstream(up); err != nil {
			return fmt.Errorf("DNS 上游配置无效: %w", err)
		}
	}
	return a.applyCoreConfigLocked(ctx, []byte(yamlText))
}

// ResetCoreConfig implements server.Backend.  It rebuilds the managed core YAML
// from the persisted store and applies it so manual YAML edits (custom=true)
// have a one-click escape hatch back to managed visual routing.
func (a *App) ResetCoreConfig(ctx context.Context) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	cfg := a.store.Get()
	if cfg.Proxy.Mode == model.ModeBypass {
		return errors.New("当前为原厂直连模式，请先切换至智能代理模式")
	}
	if a.sup.SafeMode() {
		return errors.New("当前处于安全模式，请先退出安全模式")
	}
	raw, err := a.buildCoreConfig(cfg)
	if err != nil {
		return err
	}
	if cfg.Proxy.Mode == model.ModeExplicit {
		if err := a.drv.Prepare(ctx); err != nil {
			return err
		}
		a.drv.SetReadiness(core.Readiness{
			Mode: string(cfg.Proxy.Mode), BindAddress: cfg.Proxy.BindAddress,
			FakeDNSPort: cfg.Proxy.FakeDNSPort,
		})
		if err := a.drv.Validate(ctx, raw); err != nil {
			return err
		}
		a.sup.SetActiveMode(string(model.ModeExplicit))
		if a.sup.State() == "stopped" {
			err = a.sup.Start(ctx, raw)
		} else {
			err = a.sup.UpdateConfig(ctx, raw)
		}
		if err != nil {
			return err
		}
		if syncErr := a.syncLocalDNSLocked(ctx, cfg); syncErr != nil {
			a.log.Printf("standalone dns sync after explicit reset: %v", syncErr)
		}
		return nil
	}
	if err := a.applyCoreConfigLocked(ctx, raw); err != nil {
		return err
	}
	if cfg.Proxy.Mode == model.ModeHybrid && hasDeviceRoutes(cfg) {
		_ = a.applyDevicePolicy(ctx, cfg.Proxy.Mode)
	}
	return nil
}

// extractDNSUpstream returns the first resolver entry inside the top-level dns
// block.
func extractDNSUpstream(yamlText string) string {
	if list := extractDNSUpstreams(yamlText); len(list) > 0 {
		return list[0]
	}
	return ""
}

// extractDNSUpstreams returns every entry of default-nameserver, nameserver,
// fallback and proxy-server-nameserver, supporting block lists and inline
// flow lists ([a, b]).
func extractDNSUpstreams(yamlText string) []string {
	var out []string
	keys := map[string]bool{
		"default-nameserver": true, "nameserver": true,
		"direct-nameserver": true, "fallback": true, "proxy-server-nameserver": true,
	}
	clean := func(v string) string {
		v = strings.TrimSpace(v)
		if i := strings.Index(v, " #"); i >= 0 {
			v = v[:i]
		}
		return strings.Trim(strings.TrimSpace(v), `"'`)
	}
	appendList := func(v string) {
		if v = strings.TrimSpace(v); v == "" {
			return
		}
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			inner := strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
			for _, part := range strings.Split(inner, ",") {
				if item := clean(part); item != "" {
					out = append(out, item)
				}
			}
			return
		}
		if item := clean(v); item != "" {
			out = append(out, item)
		}
	}
	inDNS := false
	dnsIndent := 0
	inList := false
	listIndent := 0
	for _, raw := range strings.Split(yamlText, "\n") {
		line := strings.TrimRight(raw, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if trim == "dns:" && indent == 0 {
			inDNS, dnsIndent = true, indent
			inList = false
			continue
		}
		if !inDNS {
			continue
		}
		if indent <= dnsIndent {
			inDNS, inList = false, false
			continue
		}
		if inList && strings.HasPrefix(trim, "- ") {
			if item := clean(strings.TrimSpace(strings.TrimPrefix(trim, "- "))); item != "" {
				out = append(out, item)
			}
			continue
		}
		if inList && indent <= listIndent {
			inList = false
		}
		name, value, ok := strings.Cut(trim, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !keys[name] {
			continue
		}
		inList, listIndent = true, indent
		appendList(value)
	}
	return out
}

// Adblock implements server.Backend.
func (a *App) Adblock() model.AdblockStatus { return a.adblockStatus(a.store.Get()) }

// adblockStatus merges the resolver counters with the dataplane adblock policy
// so every status view reports the same anti-DOT / QUIC settings.
func (a *App) adblockStatus(cfg config.Config) model.AdblockStatus {
	st := a.dns.Status(cfg.Adblock.Enabled)
	st.SmartRunning = cfg.Adblock.Enabled && a.smartDNS != nil && a.smartDNS.Running()
	st.RealRunning = cfg.Adblock.Enabled && a.dns.Running()
	st.CaptureActive = !a.sup.SafeMode() && cfg.Adblock.Enabled && a.dnsCaptureActive() && (st.SmartRunning || st.RealRunning)
	st.AntiDOT = cfg.Dataplane.AntiDOT
	st.QuicReject = cfg.Dataplane.QuicReject
	return st
}

// SetAdblockEnabled implements server.Backend, toggling DNS-based adblocking at
// runtime and updating listeners and dataplane redirection immediately.
func (a *App) SetAdblockEnabled(ctx context.Context, enabled bool) (model.AdblockStatus, error) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if enabled {
		if err := a.dpEngineBlockedErr(); err != nil {
			return model.AdblockStatus{}, err
		}
	}
	old := a.store.Get().Adblock.Enabled
	if err := a.store.Update(func(c *config.Config) error {
		c.Adblock.Enabled = enabled
		return nil
	}); err != nil {
		return model.AdblockStatus{}, err
	}
	cfg := a.store.Get()
	if enabled {
		if err := a.prepareLocalDNSListenersLocked(ctx, cfg, true); err != nil {
			_ = a.store.Update(func(c *config.Config) error {
				c.Adblock.Enabled = old
				return nil
			})
			a.dns.SetFiltering(old)
			return model.AdblockStatus{}, err
		}
		a.dns.Resume()
	}
	if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
		a.log.Printf("dataplane: reapply after adblock toggle: %v", err)
	}
	return a.adblockStatus(cfg), nil
}

// PauseAdblock implements server.Backend.
func (a *App) PauseAdblock(minutes int) (time.Time, error) {
	if minutes <= 0 {
		minutes = 5
	}
	until := a.dns.Pause(time.Duration(minutes) * time.Minute)
	return until, nil
}

// ResumeAdblock implements server.Backend.
func (a *App) ResumeAdblock() error {
	a.dns.Resume()
	return nil
}

// AdblockLogs implements server.Backend.
func (a *App) AdblockLogs(n int) []dnsguard.LogEntry { return a.dns.Entries(n) }

// ClearAdblockLogs implements server.Backend.
func (a *App) ClearAdblockLogs() { a.dns.ClearLogs() }

func (a *App) ManualRules() ([]string, []string) {
	a.manualMu.Lock()
	defer a.manualMu.Unlock()
	return a.dns.WhitelistDomains(), a.dns.BlacklistDomains()
}

// Serialize list moves and publish to DNS only after the flash write succeeds.
func (a *App) updateManual(domain string, apply func(string) error, edit func(*config.Config, string)) error {
	norm, err := dnsguard.NormalizeDomain(domain)
	if err != nil {
		return err
	}
	a.manualMu.Lock()
	defer a.manualMu.Unlock()
	if err := a.store.Update(func(c *config.Config) error {
		edit(c, norm)
		return nil
	}); err != nil {
		return err
	}
	return apply(norm)
}

// AddWhitelist implements server.Backend.
func (a *App) AddWhitelist(domain string) error {
	return a.updateManual(domain, a.dns.AddWhitelist, func(c *config.Config, norm string) {
		c.Adblock.Whitelist = appendUnique(c.Adblock.Whitelist, norm)
		c.Adblock.Blacklist = removeString(c.Adblock.Blacklist, norm)
	})
}

// RemoveWhitelist implements server.Backend.
func (a *App) RemoveWhitelist(domain string) error {
	return a.updateManual(domain, a.dns.RemoveWhitelist, func(c *config.Config, norm string) {
		c.Adblock.Whitelist = removeString(c.Adblock.Whitelist, norm)
	})
}

// AddBlacklist implements server.Backend.
func (a *App) AddBlacklist(domain string) error {
	return a.updateManual(domain, a.dns.AddBlacklist, func(c *config.Config, norm string) {
		c.Adblock.Blacklist = appendUnique(c.Adblock.Blacklist, norm)
		c.Adblock.Whitelist = removeString(c.Adblock.Whitelist, norm)
	})
}

// RemoveBlacklist implements server.Backend.
func (a *App) RemoveBlacklist(domain string) error {
	return a.updateManual(domain, a.dns.RemoveBlacklist, func(c *config.Config, norm string) {
		c.Adblock.Blacklist = removeString(c.Adblock.Blacklist, norm)
	})
}

// Plugins implements server.Backend.
func (a *App) Plugins() []plugins.Installed {
	list := a.plugs.List()
	for i, plugin := range list {
		if plugin.PID > 0 {
			list[i].RSSBytes = core.ProcessRSS(plugin.PID)
		}
	}
	return list
}

// InstallPlugin implements server.Backend.
func (a *App) InstallPlugin(ctx context.Context, cpkPath string) (plugins.Installed, error) {
	defer a.invalidateStorage()
	return a.plugs.Install(ctx, cpkPath)
}

func (a *App) PluginPackage(ctx context.Context, path string, req plugins.PackageRequest) (plugins.Installed, error) {
	if !req.Preview {
		defer a.invalidateStorage()
	}
	return a.plugs.Package(ctx, path, req)
}

// UninstallPlugin implements server.Backend.
func (a *App) UninstallPlugin(ctx context.Context, id string) error {
	defer a.invalidateStorage()
	return a.plugs.Uninstall(ctx, id)
}

// StartPlugin implements server.Backend.
func (a *App) StartPlugin(ctx context.Context, id string) error { return a.plugs.Start(ctx, id) }

// StopPlugin implements server.Backend.
func (a *App) StopPlugin(ctx context.Context, id string) error { return a.plugs.Stop(ctx, id) }

// SetPluginEnabled implements server.Backend.
func (a *App) SetPluginEnabled(id string, enabled bool) error {
	return a.plugs.SetEnabled(id, enabled)
}

// PluginSchema implements server.Backend.
func (a *App) PluginSchema(id string) (json.RawMessage, error) {
	b, err := a.plugs.UISchema(id)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

// PluginConfig implements server.Backend.  Secret fields are blanked so the
// console never receives a stored credential back (an empty value means
// "unchanged" on the next PUT).
func (a *App) PluginConfig(id string) (map[string]any, error) {
	cfg, err := a.plugs.GetConfig(id)
	if err != nil {
		return nil, err
	}
	raw, err := a.plugs.UISchema(id)
	if err == nil {
		if schema, err := plugins.ParseUISchema(raw); err == nil {
			cfg = maskSecrets(schema, cfg)
		}
	}
	return cfg, nil
}

func maskSecrets(schema *plugins.UISchema, cfg map[string]any) map[string]any {
	return schema.MaskSecrets(cfg)
}

// PutPluginConfig implements server.Backend.
func (a *App) PutPluginConfig(id string, values map[string]any) (map[string]any, error) {
	defer a.invalidateStorage()
	return a.plugs.PutConfig(id, values)
}

// Notifications implements server.Backend.
func (a *App) Notifications() server.NotificationView {
	cfg := a.store.Get()
	return server.NotificationView{
		CooldownMinutes: cfg.Notifications.CooldownMinutes,
		Preferences:     cfg.Notifications.Preferences,
		Channels:        a.notify.Channels(),
		History:         a.notify.History(50),
	}
}

// UpdateNotifications implements server.Backend.
func (a *App) UpdateNotifications(p server.NotificationPatch) error {
	cfg := a.store.Get()
	next := cfg.Notifications
	if p.CooldownMinutes != nil {
		if *p.CooldownMinutes < 0 || *p.CooldownMinutes > 1440 {
			return errors.New("通知冷却时间需在 0 至 1440 分钟之间")
		}
		next.CooldownMinutes = *p.CooldownMinutes
	}
	if p.Preferences != nil {
		if next.Preferences == nil {
			next.Preferences = map[string]bool{}
		}
		for k, v := range p.Preferences {
			next.Preferences[k] = v
		}
	}
	for name, ch := range p.Channels {
		meta := p.ChannelMeta[name]
		ch.URL = strings.TrimSpace(ch.URL)
		if ch.URL != "" {
			if err := validateNotifyURL(ch.URL, cfg); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		switch name {
		case "pushplus":
			next.PushPlus = mergeChannelSecret(next.PushPlus, ch, meta)
		case "serverchan":
			next.ServerChan = mergeChannelSecret(next.ServerChan, ch, meta)
		case "wecom":
			next.WeCom = mergeChannelSecret(next.WeCom, ch, meta)
		case "bark":
			next.Bark = mergeChannelSecret(next.Bark, ch, meta)
			// Bark accepts either a device key or a full URL; switching to one
			// clears the other so a stale credential can never win.
			if ch.Token != "" && ch.URL == "" {
				next.Bark.URL = ""
			}
			if ch.URL != "" && ch.Token == "" {
				next.Bark.Token = ""
			}
		case "telegram":
			next.Telegram = mergeChannelSecret(next.Telegram, ch, meta)
		case "webhook":
			next.Webhook = mergeChannelSecret(next.Webhook, ch, meta)
		default:
			return fmt.Errorf("未知的通知渠道 %q", name)
		}
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Notifications = next
		return nil
	}); err != nil {
		return err
	}
	a.notify.Update(next)
	return nil
}

// mergeChannelSecret applies one PATCH channel over the stored value.  The GET
// view only returns a masked target, so an omitted or empty credential (Token,
// URL) keeps what is already stored.  Optional non-secret metadata (ChatID,
// Topic, Group) can be explicitly cleared when present as "" in the PATCH JSON.
func mergeChannelSecret(old, patch config.ChannelConfig, meta server.ChannelMetaPresence) config.ChannelConfig {
	next := old
	next.Enabled = patch.Enabled
	if patch.Token != "" {
		next.Token = patch.Token
	}
	if patch.URL != "" {
		next.URL = patch.URL
	}
	if patch.ChatID != "" {
		next.ChatID = strings.TrimSpace(patch.ChatID)
	}
	if meta.HasTopic || patch.Topic != "" {
		next.Topic = strings.TrimSpace(patch.Topic)
	}
	if meta.HasGroup || patch.Group != "" {
		next.Group = strings.TrimSpace(patch.Group)
	}
	return next
}

// TestNotification implements server.Backend.
func (a *App) TestNotification(ctx context.Context, channel string) error {
	return a.notify.SendTest(ctx, channel)
}

// Security implements server.Backend.  The /system page polls health every
// 15 s, so reuse a 30 s snapshot instead of forking iptables + three sendcmd
// probes on every poll.
func (a *App) Security() stewards.SecurityStatus {
	return a.sec.CheckCached(context.Background(), 30*time.Second)
}

// Vendors implements server.Backend.
func (a *App) Vendors() stewards.VendorStatus {
	// reconcileLoop refreshes this snapshot every 30 seconds.
	if st := a.vendor.Last(); st.UU.State != "" {
		return st
	}
	return a.vendor.Scan()
}

// HAState implements server.Backend.
func (a *App) HAState() stewards.HAState {
	cfg := a.store.Get()
	devs := a.Devices()
	sup := a.sup.Status()
	st := stewards.HAState{ProxyMode: cfg.Proxy.Mode, Adblock: a.adblockStatus(cfg), SafeMode: sup.SafeMode}
	if a.dpEngineFailed.Load() {
		st.ProxyMode = model.ModeBypass
	}
	st.Core = a.coreStatus(cfg, sup)
	st.WAN = a.mon.WAN()
	for _, d := range devs {
		if d.Online {
			st.Presence.MACs = append(st.Presence.MACs, d.MAC)
		}
	}
	st.Presence.Online = len(st.Presence.MACs) > 0
	st.Devices = devs
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return st
}

// HAAction implements server.Backend.
func (a *App) HAAction(ctx context.Context, act stewards.HAAction) error {
	if err := stewards.ValidHAAction(act); err != nil {
		return err
	}
	switch act.Action {
	case "wol":
		_, err := util.NormalizeMAC(act.MAC)
		if err != nil {
			return err
		}
		return a.wol.Wake(act.MAC, "", 9)
	case "proxy_mode":
		return a.SetMode(ctx, model.Mode(act.Mode))
	case "adblock_pause":
		m := act.Minutes
		if m <= 0 {
			m = 5
		}
		_, err := a.PauseAdblock(m)
		return err
	case "adblock_resume":
		return a.ResumeAdblock()
	case "adblock_toggle":
		if paused, _, _ := a.dns.Paused(); paused {
			return a.ResumeAdblock()
		}
		_, err := a.PauseAdblock(5)
		return err
	case "state":
		return nil
	}
	return errors.New("unsupported action")
}

// WOLDevices implements server.Backend.
func (a *App) WOLDevices() []config.WOLDevice { return a.store.Get().WOL }

// AddWOL implements server.Backend.
func (a *App) AddWOL(d config.WOLDevice) (config.WOLDevice, error) {
	norm, err := stewards.ValidateWOLDevice(d)
	if err != nil {
		return d, err
	}
	if norm.ID == "" {
		norm.ID = norm.MAC
	}
	err = a.store.Update(func(c *config.Config) error {
		for _, x := range c.WOL {
			if x.ID == norm.ID {
				return errors.New("该编号的网络唤醒设备已存在")
			}
		}
		c.WOL = append(c.WOL, norm)
		return nil
	})
	return norm, err
}

// DeleteWOL implements server.Backend.
func (a *App) DeleteWOL(id string) error {
	return a.store.Update(func(c *config.Config) error {
		out := c.WOL[:0]
		found := false
		for _, x := range c.WOL {
			if x.ID == id {
				found = true
				continue
			}
			out = append(out, x)
		}
		if !found {
			return errors.New("未找到该网络唤醒设备")
		}
		c.WOL = out
		return nil
	})
}

// WakeWOL implements server.Backend.
func (a *App) WakeWOL(ctx context.Context, id string) error {
	for _, d := range a.store.Get().WOL {
		if d.ID == id {
			return a.wol.WakeDevice(d)
		}
	}
	return errors.New("未找到该网络唤醒设备")
}

// IPv6Rules implements server.Backend.
func (a *App) IPv6Rules() []config.IPv6Rule { return a.store.Get().IPv6 }

// AddIPv6Rule implements server.Backend.  The config store is authoritative:
// the rule is persisted first and rolled back if ip6tables rejects it, and the
// previously applied rule set is restored if persistence fails.
func (a *App) AddIPv6Rule(ctx context.Context, r config.IPv6Rule) (config.IPv6Rule, error) {
	a.ip6Mu.Lock()
	defer a.ip6Mu.Unlock()
	old := a.store.Get().IPv6
	// The contract makes `id` optional.  Generate a unique one before
	// validation, because ValidateIPv6Rule (correctly) requires an id.
	if strings.TrimSpace(r.ID) == "" {
		r.ID = a.nextIPv6RuleID()
	} else {
		for _, x := range old {
			if x.ID == r.ID {
				return r, fmt.Errorf("IPv6 规则编号 %q 已存在", r.ID)
			}
		}
	}
	norm, err := stewards.ValidateIPv6Rule(r)
	if err != nil {
		return r, err
	}
	next := append(append([]config.IPv6Rule(nil), old...), norm)
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = next; return nil }); err != nil {
		_ = a.ip6.Apply(ctx, old)
		return r, err
	}
	if err := a.ip6.Apply(ctx, next); err != nil {
		// Roll the persisted config back and restore the previous rules.
		_ = a.store.Update(func(c *config.Config) error { c.IPv6 = old; return nil })
		_ = a.ip6.Apply(ctx, old)
		return r, err
	}
	return norm, nil
}

// nextIPv6RuleID returns "v6-<unixnano>", disambiguated if two rules are added
// inside the same clock tick.
func (a *App) nextIPv6RuleID() string {
	used := map[string]bool{}
	for _, r := range a.store.Get().IPv6 {
		used[r.ID] = true
	}
	base := fmt.Sprintf("v6-%d", time.Now().UnixNano())
	id := base
	for i := 1; used[id]; i++ {
		id = fmt.Sprintf("%s-%d", base, i)
	}
	return id
}

// UpdateIPv6Rule implements server.Backend.  Fields omitted from patch preserve
// their current values; invalid edits or ip6tables failures roll back cleanly.
func (a *App) UpdateIPv6Rule(ctx context.Context, id string, patch server.IPv6RulePatch) (config.IPv6Rule, error) {
	a.ip6Mu.Lock()
	defer a.ip6Mu.Unlock()
	old := a.store.Get().IPv6
	idx := -1
	for i, r := range old {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return config.IPv6Rule{}, server.ErrIPv6RuleNotFound
	}
	updated := old[idx]
	updated.Ports = slices.Clone(updated.Ports)
	if patch.Name != nil {
		updated.Name = *patch.Name
	} else if patch.Note != nil {
		updated.Name = *patch.Note
	}
	if patch.Suffix != nil {
		updated.Suffix = *patch.Suffix
	}
	if patch.Ports != nil {
		updated.Ports = slices.Clone(*patch.Ports)
	}
	if patch.Proto != nil {
		updated.Proto = *patch.Proto
	}
	if patch.Enabled != nil {
		updated.Enabled = *patch.Enabled
	}
	norm, err := stewards.ValidateIPv6Rule(updated)
	if err != nil {
		return config.IPv6Rule{}, err
	}
	next := append([]config.IPv6Rule(nil), old...)
	next[idx] = norm
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = next; return nil }); err != nil {
		_ = a.ip6.Apply(ctx, old)
		return config.IPv6Rule{}, err
	}
	if err := a.ip6.Apply(ctx, next); err != nil {
		_ = a.store.Update(func(c *config.Config) error { c.IPv6 = old; return nil })
		_ = a.ip6.Apply(ctx, old)
		return config.IPv6Rule{}, err
	}
	return norm, nil
}

// DeleteIPv6Rule implements server.Backend.
func (a *App) DeleteIPv6Rule(ctx context.Context, id string) error {
	a.ip6Mu.Lock()
	defer a.ip6Mu.Unlock()
	cur := a.store.Get().IPv6
	var kept []config.IPv6Rule
	found := false
	for _, r := range cur {
		if r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return server.ErrIPv6RuleNotFound
	}
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = kept; return nil }); err != nil {
		_ = a.ip6.Apply(ctx, cur)
		return err
	}
	if err := a.ip6.Apply(ctx, kept); err != nil {
		_ = a.store.Update(func(c *config.Config) error { c.IPv6 = cur; return nil })
		_ = a.ip6.Apply(ctx, cur)
		return err
	}
	return nil
}

// ExitSafeMode implements server.Backend.
func (a *App) ExitSafeMode(ctx context.Context) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cfg := a.store.Get()
	if err := a.dpEngineBlockedErr(); err != nil && cfg.Proxy.Mode != model.ModeBypass {
		return err
	}
	switch cfg.Proxy.Mode {
	case model.ModeBypass:
		if err := a.sup.ClearSafeMode(); err != nil {
			return err
		}
		a.sup.SetActiveMode(string(cfg.Proxy.Mode))
		if !a.dpEngineFailed.Load() {
			if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
				a.log.Printf("standalone dns sync after exit safe mode: %v", err)
			}
		}
		return nil

	case model.ModeExplicit:
		a.drv.SetReadiness(core.Readiness{
			Mode: string(cfg.Proxy.Mode), BindAddress: cfg.Proxy.BindAddress,
			FakeDNSPort: cfg.Proxy.FakeDNSPort,
		})
		if len(a.sup.ActiveConfig()) == 0 || !a.activeMatchesMode(a.sup.ActiveConfig(), model.ModeExplicit) {
			raw, err := a.buildCoreConfig(cfg)
			if err != nil {
				return err
			}
			if err := a.drv.Prepare(ctx); err != nil {
				return err
			}
			if err := a.drv.Validate(ctx, raw); err != nil {
				return err
			}
			a.sup.SyncActive(raw)
		} else if err := a.drv.Prepare(ctx); err != nil {
			return err
		}
		a.sup.SetActiveMode(string(model.ModeExplicit))
		if err := a.sup.ExitSafeMode(ctx); err != nil {
			return err
		}
		if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
			a.log.Printf("standalone dns sync after exit safe mode: %v", err)
		}
		return nil
	}
	// After a reboot there may be no confirmed YAML and no LKG.  Regenerate a
	// usable config from the store before leaving safe mode.
	if len(a.sup.ActiveConfig()) == 0 {
		if raw, err := a.buildCoreConfig(cfg); err == nil {
			if err := a.drv.Prepare(ctx); err == nil {
				a.sup.SetActive(raw)
			}
		}
	}
	a.sup.SetActiveMode(string(cfg.Proxy.Mode))
	if err := a.sup.ExitSafeMode(ctx); err != nil {
		return err
	}
	if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
		a.log.Printf("local dns sync after exit safe mode: %v", err)
	}
	return nil
}

// SimulateCrash is exposed only by the dev-mock backend; production keeps the
// supervisor's failure path internal.
func (a *App) SimulateCrash(ctx context.Context) {
	a.sup.SimulateFailure(ctx, "manual simulation")
}

// ---- adapters ----

type runtimeAdapter struct{ drv *core.Driver }

func (r *runtimeAdapter) Start(ctx context.Context, cfg []byte) error { return r.drv.Start(ctx, cfg) }
func (r *runtimeAdapter) Stop(ctx context.Context) error              { return r.drv.Stop(ctx) }
func (r *runtimeAdapter) Validate(ctx context.Context, cfg []byte) error {
	return r.drv.Validate(ctx, cfg)
}
func (r *runtimeAdapter) Probe(ctx context.Context) error {
	_, err := r.drv.Probe(ctx)
	return err
}
func (r *runtimeAdapter) Alive() bool { return r.drv.Alive() }

type dataplaneAdapter struct {
	dp Plane
	a  *App
}

func (d *dataplaneAdapter) Bypass(ctx context.Context) error {
	if d.a.dpEngineBlockedErr() != nil {
		return nil
	}
	return d.dp.Bypass(ctx)
}

func (d *dataplaneAdapter) Attach(ctx context.Context) error {
	if err := d.a.dpEngineBlockedErr(); err != nil {
		return err
	}
	cfg := d.a.store.Get()
	mode := d.a.attachMode
	if mode == "" {
		mode = cfg.Proxy.Mode
	}
	if mode == model.ModeExplicit || mode == model.ModeBypass {
		d.a.dnsSyncMu.Lock()
		defer d.a.dnsSyncMu.Unlock()
		cfg = d.a.store.Get()
		standalone := !d.a.sup.SafeMode() && d.a.localDNSNeeded(cfg) && d.a.dns != nil && d.a.dns.Running()
		return d.dp.Apply(ctx, mode, d.a.buildDevicePolicy(cfg, [5]int{}, standalone))
	}
	return d.a.applyDevicePolicy(ctx, mode)
}

type notifierFunc func(model.Event)

func (f notifierFunc) Notify(e model.Event) { f(e) }

type commandRunner struct{}

func (commandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return dataplane.ExecRunner{}.Run(ctx, name, args...)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func appendUnique(in []string, v string) []string {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func removeString(in []string, v string) []string {
	out := in[:0]
	for _, x := range in {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

var buildStamp = "dev"

// SetBuildStamp is called from main with the -ldflags injected value.
func SetBuildStamp(s string) { buildStamp = s }

func kernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
