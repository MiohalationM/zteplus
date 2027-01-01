package app

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/util"
)

var errPackageBusy = rpkghost.ErrBusy

// TryPackageWork reserves package upload/extraction concurrency without holding pluginHost.mu.
func (a *App) TryPackageWork() (func(), bool) {
	if a.powerStopping.Load() {
		return nil, false
	}
	if !a.packageWork.TryLock() {
		return nil, false
	}
	if a.powerStopping.Load() {
		a.packageWork.Unlock()
		return nil, false
	}
	return a.packageWork.Unlock, true
}

type pluginRedirectPlane interface {
	AttachPluginRedirect(context.Context, dataplane.PluginRedirectSpec) (dataplane.PluginRedirectStatus, error)
	DetachPluginRedirect(context.Context, string) error
	PluginRedirectState(string) dataplane.PluginRedirectStatus
}

// appPluginNetwork bridges rpkghost.NetworkHook directly to dnsguard and dataplane.
type appPluginNetwork struct{ a *App }

func (n appPluginNetwork) AttachPluginDNS(pluginID string, port int, scope string, devices []string) error {
	if n.a.dns == nil {
		return rpkghost.ErrUnavailable
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	a := n.a
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if err := a.dns.AttachPluginDNS(pluginID, addr, dnsguard.PluginDNSScope{Mode: scope, Devices: devices}); err != nil {
		return err
	}
	if a.live.Load() && (!a.dns.Running() || !a.dnsCaptureActive()) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.syncLocalDNSLocked(ctx, a.store.Get()); err != nil {
			a.dns.DetachPluginDNS(pluginID)
			return err
		}
	}
	return nil
}

func (n appPluginNetwork) DetachPluginDNS(pluginID string) {
	a := n.a
	if a.dns == nil {
		return
	}
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	active, _, _ := a.dns.PluginDNSStats(pluginID)
	a.dns.DetachPluginDNS(pluginID)
	if active && a.live.Load() && !a.localDNSNeeded(a.store.Get()) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.syncLocalDNSLocked(ctx, a.store.Get()); err != nil {
			a.log.Printf("plugin DNS cleanup: %v", err)
		}
	}
}

func (n appPluginNetwork) PluginDNSStats(pluginID string) (bool, uint64, uint64) {
	if n.a.dns == nil {
		return false, 0, 0
	}
	return n.a.dns.PluginDNSStats(pluginID)
}

func (n appPluginNetwork) AttachPluginRedirect(ctx context.Context, pluginID string, tcpPort, udpPort int, scope string, macs, cidrs []string) (string, bool, error) {
	p, ok := n.a.dp.(pluginRedirectPlane)
	if !ok {
		return "", false, rpkghost.ErrUnavailable
	}
	st, err := p.AttachPluginRedirect(ctx, dataplane.PluginRedirectSpec{
		PluginID:        pluginID,
		Scope:           scope,
		MACs:            macs,
		RedirectTCPPort: tcpPort,
		RedirectUDPPort: udpPort,
		RedirectCIDRs:   cidrs,
	})
	return st.Chain, st.IPv6NAT, err
}

func (n appPluginNetwork) DetachPluginRedirect(ctx context.Context, pluginID string) error {
	p, ok := n.a.dp.(pluginRedirectPlane)
	if !ok {
		return nil
	}
	return p.DetachPluginRedirect(ctx, pluginID)
}

func (n appPluginNetwork) PluginRedirectState(pluginID string) (bool, string, bool) {
	p, ok := n.a.dp.(pluginRedirectPlane)
	if !ok {
		return false, "", false
	}
	st := p.PluginRedirectState(pluginID)
	return st.Active, st.Chain, st.IPv6NAT
}

func (a *App) pluginUpstreamDNS() string {
	if a.dns == nil {
		return ""
	}
	if addr := a.dns.UpstreamAddr(); addr != "" {
		return addr
	}
	return a.dns.StockUpstream()
}

func (a *App) pluginNotify(ctx context.Context, msg rpkghost.PluginNotifyMessage) error {
	if a.notify == nil {
		return rpkghost.ErrNotifyDisabled
	}
	label := strings.TrimSpace(msg.PluginName)
	if label == "" {
		label = msg.PluginID
	}
	title := "[" + label + "] " + strings.TrimSpace(msg.Title)
	evType := "plugin:" + msg.PluginID
	if msg.EventKey != "" {
		evType += ":" + msg.EventKey
	}
	data := map[string]string{"plugin_id": msg.PluginID, "level": msg.Level}
	err := a.notify.SendDirect(ctx, model.Event{
		Type:    evType,
		Title:   title,
		Message: msg.Message,
		Data:    data,
		Time:    a.now(),
	})
	if err != nil {
		if strings.Contains(err.Error(), "no channel enabled") {
			return rpkghost.ErrNotifyDisabled
		}
		a.log.Printf("plugin notify[%s]: %v", msg.PluginID, err)
		return err
	}
	return nil
}

func (a *App) hostVendor() string {
	if a.plat != nil {
		if name := strings.TrimSpace(a.plat.Name()); name != "" && name != "zte" {
			return name
		}
	}
	if !a.StockTuningSupported() {
		return "generic"
	}
	return "zte"
}

func (a *App) RPKGSDKContext() map[string]any {
	cur := a.store.Get()
	hw := a.Hardware()
	br := strings.TrimSpace(cur.Dataplane.BrIface)
	if br == "" {
		br = "br0"
	}
	lanIP := strings.TrimSpace(cur.Dataplane.BindAddress)
	if lanIP == "" && a.pluginIP.IsValid() {
		lanIP = a.pluginIP.String()
	}
	vendor := a.hostVendor()
	usbMnt, usbID, _ := a.activeUSBVolume()
	return map[string]any{
		"version":       model.Version,
		"lan_bridge":    br,
		"lan_ip":        lanIP,
		"lan_cidr":      cur.Dataplane.LanCIDR,
		"wan_iface":     cur.Dataplane.WanIface,
		"hw_tier":       hw.Tier,
		"vendor":        vendor,
		"usb_present":   hw.USB.Present,
		"usb_connected": hw.USB.ConnectedDevices,
		"usb_bound":     usbID != "",
		"usb_mount":     usbMnt,
	}
}

func (a *App) openSignedHost() (*rpkghost.Manager, error) {
	return rpkghost.New(a.signedHostOptions())
}

func (a *App) signedHostOptions() rpkghost.Options {
	cfg := a.store.Get()
	var execHeadroom, execMemFloor int64
	switch a.hw.Tier {
	case hwprofile.TierCompact:
		execHeadroom = 4 << 20
		execMemFloor = 48 << 20
	case hwprofile.TierStandard:
		execHeadroom = 8 << 20
		execMemFloor = 80 << 20
	case hwprofile.TierUltra:
		execHeadroom = 8 << 20
		execMemFloor = 192 << 20
	default:
		execHeadroom = 8 << 20
		execMemFloor = 128 << 20
	}
	memAvail := a.opts.MemAvailable
	if memAvail == nil {
		memAvail = util.MemAvailable
	}
	return rpkghost.Options{
		Root:                   filepath.Join(cfg.Plugins.Dir, "rpkg-v1"),
		Runtime:                filepath.Join(cfg.RuntimeDir, "rpkg-v1"),
		Floor:                  cfg.Plugins.FlashFloorBytes,
		MemoryCapMB:            a.hwLimits.PluginMemoryCapMB,
		HostVersion:            model.Version,
		HostVendor:             a.hostVendor(),
		HWTier:                 string(a.hw.Tier),
		HostRAMMB:              a.hw.RAMMB,
		HostCapabilities:       slices.Clone(a.hw.Capabilities),
		HostCapabilitiesSet:    a.hw.RAMMB > 0 || len(a.hw.Capabilities) > 0 || a.hw.BoardType != "",
		LANIP:                  a.pluginIP,
		LANBridge:              cfg.Dataplane.BrIface,
		DNSPort:                cfg.DNS.EffectiveRealDNSPort(),
		CAFile:                 a.caFile(),
		UpstreamDNS:            a.pluginUpstreamDNS,
		EnableHostBridge:       true,
		USBActiveVolume:        a.activeUSBVolume,
		USBVolumeProbe:         a.usbVolumeProbe,
		USBIsVolumeEjected:     a.isUSBVolumeEjectedLocal,
		USBSetVolumeEjected:    a.setUSBVolumeEjected,
		USBClearEjected:        a.clearUSBVolumesEjectedExcept,
		BuiltinBoxPath:         a.builtinBoxPath,
		BuiltinApplets:         a.BuiltinApplets(),
		ExecCacheHeadroomBytes: execHeadroom,
		ExecCacheMemFloorBytes: execMemFloor,
		MemAvailable:           memAvail,
		DevicesSnapshot: func() any {
			return a.Devices()
		},
		TrafficSummarySnapshot: func() any {
			return map[string]any{
				"wan":       a.mon.WAN(),
				"telemetry": a.TelemetrySummary(24 * time.Hour),
			}
		},
		DeviceTrafficSnapshot: func(days int, includeDaily bool) any {
			return a.DeviceTraffic(days, includeDaily)
		},
		DNSStatsSnapshot: func() any {
			// Strictly privacy-safe aggregate: NEVER call a.dns.Analytics here.
			if a.dns == nil {
				return map[string]any{}
			}
			return a.dns.PublicStats(10)
		},
		SystemHealthSnapshot: func() any {
			cur := a.store.Get()
			hw := a.Hardware()
			_, live := a.mon.Snapshot()
			tempC, conntrackMax, ffeFlows, _ := a.refreshCachedHWTelemetry(a.now())
			flashFree, _ := a.flashFree(cur.Plugins.Dir)
			_, conditions := a.health.snapshot()
			usbFree, usbBound := a.ActiveUSBFreeSpace()
			return map[string]any{
				"uptime_s":         int64(time.Since(a.started).Seconds()),
				"cpu_percent":      live.CPUPercent,
				"mem_total_bytes":  live.MemTotal,
				"mem_avail_bytes":  live.MemAvailable,
				"temp_c":           tempC,
				"conntrack":        live.Conntrack,
				"conntrack_max":    conntrackMax,
				"ffe_flows":        ffeFlows,
				"flash_free_bytes": flashFree,
				"plugin_issues":    a.pluginIssuesCount(),
				"usb_present":      hw.USB.Present,
				"usb_bound":        usbBound,
				"usb_free_bytes":   usbFree,
				"clock_suspect":    a.clockStatus().Suspect,
				"conditions":       conditions,
			}
		},
		NetworkSnapshot: func() any {
			cur := a.store.Get()
			hw := a.Hardware()
			lanIP := ""
			if a.pluginIP.IsValid() {
				lanIP = a.pluginIP.String()
			}
			usbMnt, usbID, _ := a.activeUSBVolume()
			ports := hw.Ports
			if ports == nil {
				ports = []hwprofile.EthPort{}
			}
			radios := hw.Radios
			if radios == nil {
				radios = []hwprofile.RadioSummary{}
			}
			snap := map[string]any{
				"model":         cur.ModelName,
				"lan_ip":        lanIP,
				"lan_bridge":    cur.Dataplane.BrIface,
				"lan_cidr":      cur.Dataplane.LanCIDR,
				"wan_iface":     cur.Dataplane.WanIface,
				"dns_port":      cur.DNS.EffectiveRealDNSPort(),
				"host_vendor":   a.hostVendor(),
				"hw_tier":       hw.Tier,
				"ports":         ports,
				"radios":        radios,
				"usb_present":   hw.USB.Present,
				"usb_connected": hw.USB.ConnectedDevices,
				"usb_bound":     usbID != "",
				"usb_mount":     usbMnt,
			}
			if topo := a.meshTopology(cur); topo != nil {
				snap["mesh"] = topo
			}
			return snap
		},
		Free:    a.freeFunc,
		Guard:   a.pluginMutationError,
		Now:     a.now,
		Network: appPluginNetwork{a},
		Notify:  a.pluginNotify,
		Event:   a.recordEvent,
	}
}

func (a *App) runSignedHost(ctx context.Context, m *rpkghost.Manager) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	h := &a.pluginHost
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if h.closing.Load() {
				return
			}
			m.Tick(ctx)
			a.scheduleUSBLogs(m)
		}
	}
}

func (a *App) RPKGConfigFiles(id string) (map[string]string, error) {
	if m := a.pluginHost.signed.Load(); m != nil {
		return m.ConfigFiles(id)
	}
	return nil, rpkghost.ErrUnavailable
}

func (a *App) RPKGConfigBundle(id string) (rpkghost.ConfigBundle, error) {
	if m := a.pluginHost.signed.Load(); m != nil {
		return m.ConfigBundle(id)
	}
	return rpkghost.ConfigBundle{}, rpkghost.ErrUnavailable
}

func (a *App) RPKGList() rpkghost.Inventory {
	if m := a.pluginHost.signed.Load(); m != nil {
		return m.List()
	}
	reason := "插件正在等待主程序就绪"
	if err := a.pluginMutationError(); err != nil {
		reason = err.Error()
	}
	if a.UpdatePending() {
		reason = "新版本试运行中，确认保留后自动启动插件"
	}
	if !a.safeMode.Load() && !a.pluginsDisabled() {
		cfg := a.store.Get()
		return rpkghost.PeekInventory(filepath.Join(cfg.Plugins.Dir, "rpkg-v1"), reason)
	}
	return rpkghost.Inventory{Items: []rpkghost.Item{}, Reason: reason}
}

func (a *App) RPKGInspect(ctx context.Context, r io.ReaderAt, size int64, key ed25519.PublicKey) (*rpkg.Report, error) {
	return rpkg.Inspect(ctx, r, size, key)
}

func (a *App) RPKGInstall(ctx context.Context, r io.ReaderAt, size int64, key ed25519.PublicKey, repo string, assetID int64) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	item, err := m.InstallWithOptions(ctx, r, size, key, repo, assetID, rpkghost.InstallOptions{CheckDeps: true})
	a.recordOutcome("plugin.install", err)
	return item, err
}

func (a *App) RPKGInstallScript(ctx context.Context, spec rpkghost.ScriptSpec) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	item, err := m.InstallScript(ctx, spec)
	a.recordOutcome("plugin.install", err)
	return item, err
}

func (a *App) RPKGConfigure(ctx context.Context, id string, patch rpkghost.ConfigPatch) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.Configure(ctx, id, patch)
}

func (a *App) RPKGStart(ctx context.Context, id string) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	return m.Start(ctx, id)
}

func (a *App) RPKGStop(ctx context.Context, id string) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	return m.Stop(ctx, id, true)
}

func (a *App) RPKGRestart(ctx context.Context, id string) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	return m.Restart(ctx, id)
}

func (a *App) RPKGRollback(ctx context.Context, id string) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.Rollback(ctx, id)
}

func (a *App) RPKGClearRollback(id string) (int64, rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return 0, rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.ClearRollback(id)
}

func (a *App) RPKGReclaimStoppedCache() int64 {
	m := a.pluginHost.signed.Load()
	if m == nil {
		return 0
	}
	return m.ReclaimStoppedRuntimeCache()
}

func (a *App) RPKGRemove(ctx context.Context, id string) error {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.Remove(ctx, id)
}

func (a *App) RPKGLogs(id string) (string, error) {
	m := a.pluginHost.signed.Load()
	if m == nil {
		return "", rpkghost.ErrUnavailable
	}
	return m.Logs(id)
}

func (a *App) RPKGRedactedLogTail(id string, maxLines, maxBytes int) (string, error) {
	m := a.pluginHost.signed.Load()
	if m == nil {
		return "", rpkghost.ErrUnavailable
	}
	return m.RedactedLogTail(id, maxLines, maxBytes)
}

func (a *App) RPKGRunAction(ctx context.Context, id, actionID string) (rpkghost.ActionResult, error) {
	m := a.pluginHost.signed.Load()
	if m == nil {
		return rpkghost.ActionResult{}, rpkghost.ErrUnavailable
	}
	return m.RunAction(ctx, id, actionID)
}

func (a *App) RPKGServeUI(w http.ResponseWriter, r *http.Request, id, rest string) {
	m := a.pluginHost.signed.Load()
	if m == nil {
		http.Error(w, "插件宿主尚未就绪", http.StatusServiceUnavailable)
		return
	}
	m.ServeUI(w, r, id, rest)
}

func (a *App) RPKGIcon(id string) ([]byte, string, error) {
	if m := a.pluginHost.signed.Load(); m != nil {
		return m.Icon(id)
	}
	return nil, "", rpkghost.ErrUnavailable
}

func (a *App) RPKGSetIcon(id, filename string, raw []byte) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.SetIcon(id, filename, raw)
}

func (a *App) RPKGClearIcon(id string) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.ClearIcon(id)
}

func (a *App) RPKGPlacements() []rpkghost.Placement {
	if m := a.pluginHost.signed.Load(); m != nil && !a.pluginHost.closing.Load() {
		return m.Placements()
	}
	return []rpkghost.Placement{}
}

func (a *App) RPKGMCP() []rpkghost.MCPStatus {
	if m := a.pluginHost.signed.Load(); m != nil && !a.pluginHost.closing.Load() {
		return m.MCPStatus()
	}
	return nil
}

func (a *App) MarketClient() *http.Client { return a.remoteHTTPClient() }

func (a *App) PluginUpdateTargets() []rpkghost.UpdateTarget {
	if m := a.pluginHost.signed.Load(); m != nil {
		return m.UpdateTargets()
	}
	return nil
}

func (a *App) PluginUpdateStatus(t rpkghost.UpdateTarget, status string) {
	if m := a.pluginHost.signed.Load(); m != nil {
		m.UpdateStatus(t, status)
	}
}

func (a *App) PluginUpdateResult(t rpkghost.UpdateTarget, status, latestVersion string) {
	if m := a.pluginHost.signed.Load(); m != nil {
		m.SetUpdateResult(t, status, latestVersion)
	}
}

func (a *App) PluginAutoInstall(ctx context.Context, t rpkghost.UpdateTarget, asset int64, f io.ReaderAt, n int64) error {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil || h.closing.Load() {
		return rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	return m.AutoInstall(ctx, t, asset, f, n)
}
