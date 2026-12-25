package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/util"
)

const (
	defaultPluginWANWaitMax     = 20 * time.Second
	defaultPluginWANWaitPoll    = 500 * time.Millisecond
	defaultPluginWANSettleDelay = 1 * time.Second
)

var errPluginHostUnavailable = errors.New("插件登记或更新记录不可用，请在本机检查原件并重启主程序")

// The core owns this gate. In particular neither opening the plugin database
// nor running an extension is part of the core OTA health check.
type pluginHost struct {
	signed         atomic.Pointer[rpkghost.Manager]
	mu             sync.Mutex // serialize activation, rescue and config changes
	ready          atomic.Bool
	closing        atomic.Bool
	restarting     atomic.Bool
	bootFailed     atomic.Bool
	bootCancel     atomic.Pointer[context.CancelFunc]
	disabled       atomic.Bool
	waitForConfirm bool
	confirmed      chan struct{}
	confirmOnce    sync.Once
	wanWaitForce   atomic.Bool
	wanWaitMax     time.Duration
	wanWaitPoll    time.Duration
	wanSettleDelay time.Duration
}

func (a *App) pluginDisablePath() string { return a.store.Path() + ".plugins-disabled" }

// Failed OTA can leave only the direct latch. Even a manual launch must
// keep automation and every plugin paused until repair has handed off to
// the ordinary global inhibit marker.
func (a *App) directRecoveryPending() bool {
	_, err := os.Lstat(a.store.Path() + ".direct")
	return !os.IsNotExist(err)
}

// A maintenance client may write the marker directly while HTTP is down.
// Once observed it remains latched until explicit recovery, even if deleted.
func (a *App) pluginsDisabled() bool {
	if !a.pluginHost.disabled.Load() {
		if _, err := os.Lstat(a.pluginDisablePath()); !os.IsNotExist(err) || a.directRecoveryPending() {
			a.pluginHost.disabled.Store(true)
		}
	}
	return a.pluginHost.disabled.Load()
}

func (a *App) pluginWarning(msg string) {
	a.raiseAlert(model.Alert{ID: "plugin-host", Code: "plugin_host_degraded", Level: "warn", Message: msg})
}

func (a *App) initPluginHost() {
	h := &a.pluginHost
	h.confirmed = make(chan struct{})
	cfg := a.store.Get()
	for _, dir := range []string{cfg.Plugins.Dir, cfg.Plugins.ConfigDir} {
		if dir != "" {
			_ = os.MkdirAll(dir, 0700)
		}
	}
	// Any marker, even a damaged or unreadable one, inhibits boot. It lives
	// outside the plugin tree so emergency stop works with a broken registry.
	if a.pluginsDisabled() {
		a.pluginWarning("已全局停用插件，可通过本机维护命令恢复管理")
	}
}

func (a *App) pluginSummary() model.PluginSummary {
	cfg := a.store.Get()
	if m := a.pluginHost.signed.Load(); m != nil {
		s := m.Summary()
		s.FlashFreeBytes, _ = a.flashFree(cfg.Plugins.Dir)
		return s
	}
	s := model.PluginSummary{
		MemoryCapMB:     a.hwLimits.PluginMemoryCapMB,
		FlashFloorBytes: cfg.Plugins.FlashFloorBytes,
	}
	s.FlashFreeBytes, _ = a.flashFree(cfg.Plugins.Dir)
	if !a.safeMode.Load() && !a.pluginsDisabled() && (a.UpdatePending() || (a.live.Load() && !a.pluginHost.ready.Load())) {
		inv := rpkghost.PeekInventory(filepath.Join(cfg.Plugins.Dir, "rpkg-v1"), "")
		s.Installed = len(inv.Items)
	}
	return s
}

func (a *App) corePluginError() error {
	h := &a.pluginHost
	switch {
	case h.closing.Load(), h.restarting.Load(), h.bootFailed.Load(), a.dpBlocked():
		return errors.New("核心服务尚未就绪，插件已暂停")
	case a.safeMode.Load(), a.restorePendingFlag.Load(), a.UpdatePending():
		return errors.New("主程序恢复或升级确认期间已暂停插件")
	case a.live.Load() && (a.dns == nil || !a.dns.Running()) && a.localDNSNeeded(a.store.Get()):
		return errors.New("内建 DNS 尚未就绪，插件已暂停")
	}
	return nil
}

func (a *App) pluginMutationError() error {
	if err := a.corePluginError(); err != nil {
		return err
	}
	if a.pluginsDisabled() {
		return errors.New("已全局停用插件，请先通过本机维护命令恢复管理")
	}
	if a.live.Load() && !a.pluginHost.ready.Load() {
		return errors.New("正在等待主程序就绪或升级确认")
	}
	return nil
}

// Clearing the pending flag alone is insufficient: rollback also clears it.
func (a *App) pluginTrialConfirmed() {
	h := &a.pluginHost
	if h.waitForConfirm {
		h.confirmOnce.Do(func() { close(h.confirmed) })
	}
}

func hasAutostartNetworkPlugin(m *rpkghost.Manager) bool {
	if m == nil {
		return false
	}
	for _, item := range m.List().Items {
		if !item.Autostart || item.Manifest.Kind == rpkg.KindRuntime {
			continue
		}
		if item.NetworkStatus.DNSActive || item.NetworkStatus.RedirectActive {
			return true
		}
		dnsScope := strings.ToLower(strings.TrimSpace(item.NetworkConfig.DNSScope))
		redirScope := strings.ToLower(strings.TrimSpace(item.NetworkConfig.RedirectScope))
		if dnsScope == "lan" || dnsScope == "devices" || redirScope == "lan" || redirScope == "devices" {
			return true
		}
		if n := item.Manifest.Network; n != nil {
			hasDNS := n.DNSPort > 0 || n.AutoDNSPort
			hasRedir := n.RedirectTCPPort > 0 || n.AutoRedirectTCP || n.RedirectUDPPort > 0 || n.AutoRedirectUDP
			if (hasDNS && dnsScope != "off") || (hasRedir && redirScope != "off") {
				return true
			}
		}
	}
	return false
}

func (a *App) shouldWaitPluginWAN(m *rpkghost.Manager) bool {
	if a.opts.Plane != nil && !a.pluginHost.wanWaitForce.Load() {
		return false
	}
	if a.mon != nil && a.wanLinkUp(a.mon.WAN()) {
		return false
	}
	return hasAutostartNetworkPlugin(m)
}

func (a *App) pluginWANWaitTiming() (maxWait, pollInterval, settleDelay time.Duration) {
	h := &a.pluginHost
	maxWait = h.wanWaitMax
	if maxWait <= 0 {
		maxWait = defaultPluginWANWaitMax
	}
	pollInterval = h.wanWaitPoll
	if pollInterval <= 0 {
		pollInterval = defaultPluginWANWaitPoll
	}
	settleDelay = h.wanSettleDelay
	if settleDelay <= 0 {
		settleDelay = defaultPluginWANSettleDelay
	}
	return maxWait, pollInterval, settleDelay
}

func (a *App) waitForPluginWAN(ctx, boot context.Context) bool {
	h := &a.pluginHost
	maxWait, pollInterval, settleDelay := a.pluginWANWaitTiming()
	start := time.Now()
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		if boot.Err() != nil || h.closing.Load() || a.pluginsDisabled() {
			return false
		}
		if a.mon != nil && a.wanLinkUp(a.mon.WAN()) {
			if settleDelay > 0 {
				settle := time.NewTimer(settleDelay)
				select {
				case <-boot.Done():
					settle.Stop()
					return false
				case <-deadline.C:
					settle.Stop()
				case <-settle.C:
				}
			}
			if boot.Err() != nil || h.closing.Load() || a.pluginsDisabled() {
				return false
			}
			a.maybeRetrySNTP(ctx, true)
			a.log.Printf("plugins: WAN link ready after %s, starting plugins", time.Since(start).Round(time.Millisecond))
			return true
		}
		select {
		case <-boot.Done():
			return false
		case <-deadline.C:
			if boot.Err() != nil || h.closing.Load() || a.pluginsDisabled() {
				return false
			}
			a.log.Printf("plugins: WAN wait timed out after %s, proceeding with plugin autostart", maxWait)
			return true
		case <-ticker.C:
		}
	}
}

// ActivatePlugins waits independently of daemon startup. The caller must pass
// a nil probe if the private maintenance socket could not be opened.
func (a *App) ActivatePlugins(ctx context.Context, probe func(context.Context) error) {
	h := &a.pluginHost
	if !a.live.Load() {
		return
	}
	if probe == nil {
		a.pluginWarning("本地维护通道不可用，已暂停插件")
		return
	}
	if h.waitForConfirm {
		select {
		case <-ctx.Done():
			return
		case <-h.confirmed:
		}
	}
	// The HTTP listener starts concurrently. Give it a bounded opportunity to
	// come up without delaying shutdown or OTA verification.
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for probe(checkCtx) != nil {
		select {
		case <-checkCtx.Done():
			if ctx.Err() == nil {
				a.pluginWarning("控制台健康检查未通过，已暂停插件")
			}
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	h.mu.Lock()
	muLocked := true
	defer func() {
		if muLocked {
			h.mu.Unlock()
		}
	}()
	if checkCtx.Err() != nil || h.ready.Load() {
		return
	}
	if err := a.corePluginError(); err != nil {
		a.pluginWarning(err.Error())
		return
	}
	m, err := a.openSignedHost()
	if err != nil {
		a.pluginWarning("插件目录不可用，核心服务仍可使用")
		return
	}
	h.signed.Store(m)
	h.ready.Store(true)
	if m.List().Quarantined > 0 {
		a.pluginWarning("部分插件登记异常，已隔离并保留原件")
	}
	go a.runSignedHost(ctx, m)
	if a.shouldWaitPluginWAN(m) {
		if a.pluginsDisabled() || h.closing.Load() || ctx.Err() != nil {
			return
		}
		boot, bootCancel := context.WithCancel(ctx)
		h.bootCancel.Store(&bootCancel)
		defer func() {
			h.bootCancel.Store(nil)
			bootCancel()
		}()
		muLocked = false
		h.mu.Unlock()
		proceed := a.waitForPluginWAN(ctx, boot)
		h.mu.Lock()
		muLocked = true
		if !proceed || boot.Err() != nil || a.pluginsDisabled() || h.closing.Load() {
			return
		}
		if err := a.corePluginError(); err != nil {
			a.pluginWarning(err.Error())
			return
		}
		if h.signed.Load() != m {
			return
		}
		m.Autostart(boot)
		return
	}
	a.autostartUntilRescue(ctx, m.Autostart)
}

// Retain the single-writer gate across cold start, but allow rescue to
// interrupt extraction and readiness checks without first taking that gate.
// The launch context never controls a service after it reports readiness.
func (a *App) autostartUntilRescue(ctx context.Context, start func(context.Context)) {
	h := &a.pluginHost
	boot, cancel := context.WithCancel(ctx)
	h.bootCancel.Store(&cancel)
	defer cancel()
	defer h.bootCancel.Store(nil)
	if !a.pluginsDisabled() && !h.closing.Load() {
		start(boot)
	}
}

func (a *App) writePluginDisableMarker() error {
	path := a.pluginDisablePath()
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	free, err := a.flashFree(filepath.Dir(path))
	if err != nil || free-4096 < max(config.DefaultFlashFloorBytes, a.store.Get().Plugins.FlashFloorBytes) {
		return errors.New("无法保证闪存余量，停用标志未持久化")
	}
	return util.AtomicWriteFile(path, []byte("disabled\n"), 0600)
}

// disablePlugins never consults or rewrites plugins.json. Even a failed
// persistence attempt must prevent further starts and reap known processes.
func (a *App) disablePlugins(ctx context.Context) (outcomeErr error) {
	finish := a.beginOperation("plugin.disable_all", "rescue")
	defer func() { finish(outcomeErr) }()
	h := &a.pluginHost
	// Inhibit any further child launches immediately, even while a package
	// transaction is winding down. Reassert after any concurrent recovery.
	h.disabled.Store(true)
	if cancel := h.bootCancel.Load(); cancel != nil {
		(*cancel)()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.disabled.Store(true)
	err := a.writePluginDisableMarker()
	if m := h.signed.Load(); m != nil {
		err = errors.Join(err, m.StopAll(ctx))
	}
	return err
}

// recoverPlugins only reopens management. Clear prior enablement before
// deleting the latch, so interruption at any point cannot restore autostart.
func (a *App) recoverPlugins(ctx context.Context) (outcomeErr error) {
	finish := a.beginOperation("plugin.recover", "rescue")
	defer func() { finish(outcomeErr) }()
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := a.corePluginError(); err != nil {
		return err
	}
	if a.directRecoveryPending() {
		return errors.New("主程序仍处于直连保护，请先完成修复")
	}
	if !a.pluginsDisabled() {
		return nil
	}
	if !h.ready.Load() {
		return errors.New("请先确认核心就绪并修复隔离记录")
	}
	if m := h.signed.Load(); m != nil {
		if err := m.StopAll(ctx); err != nil {
			return err
		}
		if err := m.DisableAll(); err != nil {
			return err
		}
	} else {
		return errPluginHostUnavailable
	}
	if err := os.Remove(a.pluginDisablePath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	h.disabled.Store(false)
	return nil
}
