package rpkghost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/util"
)

const (
	registrySchemaVersion    = 2
	maxCrashWindow           = 5 * time.Minute
	maxCrashesBeforeBreak    = 5
	healthyResetDuration     = 60 * time.Second
	maxRunScriptBytes        = 32 << 10
	maxStopScriptBytes       = 16 << 10
	maxConfigRawBytes        = 64 << 10
	defaultLogTailLines      = 30
	defaultLogTailBytes      = 4096
	autoReclaimPrevMinBytes  = int64(1 << 20) // 1 MiB
	autoReclaimHeadroomBytes = int64(4 << 20) // 4 MiB
)

type registryDoc struct {
	SchemaVersion     int                 `json:"schema_version"`
	Plugins           []*pluginRecord     `json:"plugins"`
	PendingUSBCleanup map[string][]string `json:"pending_usb_cleanup,omitempty"`
}

type packageSource struct {
	TreeSHA256      string            `json:"tree_sha256,omitempty"`
	SignatureStatus string            `json:"signature_status"`
	Publisher       string            `json:"publisher,omitempty"`
	MarketRepo      string            `json:"market_repo,omitempty"`
	MarketAssetID   int64             `json:"market_asset_id,omitempty"`
	AutoUpdate      bool              `json:"auto_update,omitempty"`
	PublisherPubKey ed25519.PublicKey `json:"publisher_pub_key,omitempty"`
	InlineScript    bool              `json:"inline_script,omitempty"`
}

type pluginRecord struct {
	packageSource
	PreviousSource           packageSource     `json:"previous_source,omitempty"`
	ID                       string            `json:"id"`
	Manifest                 rpkg.Manifest     `json:"manifest"`
	TrustedManifest          *rpkg.Manifest    `json:"trusted_manifest,omitempty"`
	PrevManifest             *rpkg.Manifest    `json:"prev_manifest,omitempty"`
	PackageSHA256            string            `json:"package_sha256"`
	EntrySHA256              string            `json:"entry_sha256,omitempty"`
	PrevEntrySHA256          string            `json:"prev_entry_sha256,omitempty"`
	InstalledFileDigests     map[string]string `json:"installed_file_digests,omitempty"`
	PrevFileDigests          map[string]string `json:"prev_file_digests,omitempty"`
	TrustedSchema            *rpkg.UISchema    `json:"trusted_schema,omitempty"`
	PrevSchema               *rpkg.UISchema    `json:"prev_schema,omitempty"`
	SchemaRecorded           bool              `json:"schema_recorded,omitempty"`
	SecretKeys               []string          `json:"secret_keys,omitempty"`
	PrevSecretKeys           []string          `json:"prev_secret_keys,omitempty"`
	GeneratedConfigFiles     []string          `json:"generated_config_files,omitempty"`
	PrevGeneratedConfigFiles []string          `json:"prev_generated_config_files,omitempty"`
	StorageLocation          string            `json:"storage_location,omitempty"`
	USBVolumeID              string            `json:"usb_volume_id,omitempty"`
	Autostart                bool              `json:"autostart"`
	Network                  NetworkConfig     `json:"network"`
	MCPEnabled               bool              `json:"mcp_enabled,omitempty"`
	CustomIcon               string            `json:"custom_icon,omitempty"`
	CustomIconHash           string            `json:"custom_icon_hash,omitempty"`
	PreviousVersion          string            `json:"previous_version,omitempty"`
	PreviousSHA              string            `json:"previous_sha256,omitempty"`
	InstalledAt              string            `json:"installed_at"`
}

type managedPlugin struct {
	rec             *pluginRecord
	schema          *rpkg.UISchema
	values          map[string]any
	proc            *runningProc
	ports           activePorts
	depDir          string
	depBin          string
	usbDataVolID    string
	usbDataDir      string
	entryXZDigest   string
	startDone       chan bool
	cancelStart     context.CancelFunc
	stopping        bool
	stopDone        chan struct{}
	reloading       bool
	gen             uint64
	netUpRan        bool
	logs            *logRing
	state           string // stopped | starting | stopping | running | backoff | failed | waiting_usb | usb_detached
	lastErr         string
	usbStarting     bool
	usbQuarantined  bool
	crashes         []time.Time
	retryAt         time.Time
	lastRunAt       time.Time
	lastRunOK       *bool
	nextRunAt       time.Time
	healthLastProbe time.Time
	healthFails     int
	healthState     string
	healthProbing   bool
	runtimeSummary  *RuntimeSummary
	updateStatus    string
	latestVersion   string
	etag            string
	notifyToken     string
}

// Manager supervises installed .rpkg plugins on disk and in memory.
type Manager struct {
	mu                  sync.Mutex
	o                   Options
	plugins             map[string]*managedPlugin
	order               []string
	quarantined         int
	ejectedVolumes      map[string]bool
	ejectingVolumes     map[string]bool
	observedUSBVolID    string
	observedUSBWritable bool
	pendingUSBCleanup   map[string][]string
	activeActions       map[string]int
	activeActionVols    map[string]int
	actionWaitCh        chan struct{}
	activeCacheDigests  map[string]int
	logStart            int
	snapshot            atomic.Pointer[model.PluginSummary]
	adminHosts          atomic.Pointer[[]string]
	hostPlugins         atomic.Pointer[[]HostPluginSummary]
	notify              *notifyBridge
}

// New initializes a Manager rooted at opts.Root with ephemeral runtime under opts.Runtime.
func New(o Options) (*Manager, error) {
	if o.Root == "" || o.Runtime == "" {
		return nil, ErrUnavailable
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Free == nil {
		o.Free = util.FreeSpace
	}
	if o.USBFree == nil {
		o.USBFree = o.Free
	}
	if o.Floor < 2621440 {
		o.Floor = 2621440
	}
	if o.MemoryCapMB <= 0 {
		o.MemoryCapMB = 32
	}
	if o.LANBridge = strings.TrimSpace(o.LANBridge); o.LANBridge == "" {
		o.LANBridge = "br0"
	}
	if o.DNSPort <= 0 {
		o.DNSPort = 1054
	}
	if err := os.MkdirAll(o.Root, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.Runtime, 0o755); err != nil {
		return nil, err
	}
	m := &Manager{
		o:                  o,
		plugins:            map[string]*managedPlugin{},
		ejectedVolumes:     map[string]bool{},
		ejectingVolumes:    map[string]bool{},
		pendingUSBCleanup:  map[string][]string{},
		activeActions:      map[string]int{},
		activeActionVols:   map[string]int{},
		actionWaitCh:       make(chan struct{}),
		activeCacheDigests: map[string]int{},
	}
	if o.Notify != nil || o.DevicesSnapshot != nil || o.NetworkSnapshot != nil ||
		o.TrafficSummarySnapshot != nil || o.DeviceTrafficSnapshot != nil ||
		o.DNSStatsSnapshot != nil || o.SystemHealthSnapshot != nil || o.EnableHostBridge {
		nb, err := newNotifyBridge(hostBridgeConfig{
			deliver:                o.Notify,
			devicesSnapshot:        o.DevicesSnapshot,
			networkSnapshot:        o.NetworkSnapshot,
			trafficSummarySnapshot: o.TrafficSummarySnapshot,
			deviceTrafficSnapshot:  o.DeviceTrafficSnapshot,
			dnsStatsSnapshot:       o.DNSStatsSnapshot,
			systemHealthSnapshot:   o.SystemHealthSnapshot,
			pluginsSnapshot: func() any {
				if m.mu.TryLock() {
					defer m.mu.Unlock()
					return m.hostPluginsLocked()
				}
				if snap := m.hostPlugins.Load(); snap != nil {
					return *snap
				}
				return []HostPluginSummary{}
			},
			now: o.Now,
			onSummary: func(pluginID, token string, sum RuntimeSummary) {
				m.mu.Lock()
				if p := m.plugins[pluginID]; p != nil && (p.state == "running" || p.state == "starting") && p.proc != nil && p.proc.alive() && p.notifyToken != "" && p.notifyToken == token {
					cp := sum
					if len(cp.Metrics) > 0 {
						cp.Metrics = maps.Clone(cp.Metrics)
					}
					p.runtimeSummary = &cp
					p.etag = newNonce()
				}
				m.mu.Unlock()
			},
		})
		if err != nil {
			return nil, err
		}
		m.notify = nb
	}
	if err := m.load(); err != nil {
		_ = m.Close()
		return nil, err
	}
	if mnt, vid, _, ro, present, known := m.probeUSBVolumeLocked(false); known && present && vid != "" {
		m.observedUSBVolID = vid
		m.observedUSBWritable = !ro && mnt != ""
	}
	m.publishLocked()
	return m, nil
}

// PublishHostEvent broadcasts a host lifecycle event (e.g. device_online,
// wan_ip_changed, usb_mounted) to plugins subscribed to $RPKG_HOST_API/v1/events.
func (m *Manager) PublishHostEvent(kind string, payload map[string]any) {
	if m == nil || m.notify == nil {
		return
	}
	m.notify.PublishEvent(kind, payload)
}

// Close releases internal host resources such as the loopback plugin
// notification bridge. Callers should stop running plugins via StopAll first.
func (m *Manager) Close() error {
	if m == nil || m.notify == nil {
		return nil
	}
	return m.notify.Close()
}

func newNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (m *Manager) registryPath() string        { return filepath.Join(m.o.Root, "registry.json") }
func (m *Manager) pluginRoot(id string) string { return filepath.Join(m.o.Root, id) }
func (m *Manager) pkgDir(id string) string     { return filepath.Join(m.o.Root, id, "pkg") }
func (m *Manager) prevPkgDir(id string) string { return filepath.Join(m.o.Root, id, "pkg.prev") }
func (m *Manager) configDir(id string) string  { return filepath.Join(m.o.Root, id, "config") }
func (m *Manager) dataDir(id string) string    { return filepath.Join(m.o.Root, id, "data") }
func (m *Manager) runtimeDir(id string) string { return filepath.Join(m.o.Runtime, id) }
func (m *Manager) valuesPath(id string) string { return filepath.Join(m.o.Root, id, "values.json") }

func normalizeStorageLocation(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), StorageUSB) {
		return StorageUSB
	}
	return StorageInternal
}

func isUSBRecord(rec *pluginRecord) bool {
	return rec != nil && normalizeStorageLocation(rec.StorageLocation) == StorageUSB
}

func (m *Manager) usbPluginRoot(mountPoint, id string) string {
	return filepath.Join(filepath.Clean(mountPoint), ".zteplus", "plugins", id)
}

func (m *Manager) prepareUSBDataDirLocked(rec *pluginRecord) string {
	dir, _ := m.prepareUSBDataDirWithVolumeLocked(rec)
	return dir
}

func wantsUSBDataDir(rec *pluginRecord) bool {
	if rec == nil {
		return false
	}
	req := rec.Manifest.Requires
	return isUSBRecord(rec) || rec.Manifest.Kind == rpkg.KindTask ||
		(req != nil && (req.Storage == rpkg.StorageUSBPreferred || req.Storage == rpkg.StorageUSBRequired))
}

func (m *Manager) prepareUSBDataDirWithVolumeLocked(rec *pluginRecord) (string, string) {
	if !wantsUSBDataDir(rec) || !rpkg.ValidID(rec.ID) {
		return "", ""
	}
	var mnt, vid string
	var ok bool
	if isUSBRecord(rec) {
		mnt, vid, _, ok = m.usbActiveForLocked(rec)
	} else {
		mnt, vid, _, ok = m.currentUSBVolumeLocked()
	}
	if !ok || vid == "" || m.isVolumeEjectedLocked(vid) || m.isVolumeEjectingLocked(vid) {
		return "", ""
	}
	if m.o.USBFree == nil {
		return "", ""
	}
	free, err := m.o.USBFree(mnt)
	if err != nil || free <= USBFloorBytes {
		return "", ""
	}
	dir, err := prepareUSBDataDir(mnt, vid, rec.ID)
	if err != nil {
		return "", ""
	}
	return dir, vid
}

func (m *Manager) usbActiveForLocked(rec *pluginRecord) (mountPoint, volID string, execCapable, ok bool) {
	mnt, vid, execCap, ok := m.currentUSBVolumeLocked()
	if !ok {
		return "", "", false, false
	}
	if rec != nil && rec.USBVolumeID != "" && vid != rec.USBVolumeID {
		return "", "", false, false
	}
	return mnt, vid, execCap, true
}

func (m *Manager) heavyRootForLocked(rec *pluginRecord) (string, bool) {
	if !isUSBRecord(rec) {
		return m.pluginRoot(rec.ID), true
	}
	mnt, _, _, ok := m.usbActiveForLocked(rec)
	if !ok {
		return "", false
	}
	return m.usbPluginRoot(mnt, rec.ID), true
}

func (m *Manager) pkgDirForLocked(rec *pluginRecord) (string, bool) {
	root, ok := m.heavyRootForLocked(rec)
	if !ok {
		return "", false
	}
	return filepath.Join(root, "pkg"), true
}

func (m *Manager) prevPkgDirForLocked(rec *pluginRecord) (string, bool) {
	root, ok := m.heavyRootForLocked(rec)
	if !ok {
		return "", false
	}
	return filepath.Join(root, "pkg.prev"), true
}

func (m *Manager) pluginDirsLocked(rec *pluginRecord) pluginRuntimeDirs {
	if !isUSBRecord(rec) {
		dirs := pluginRuntimeDirs{
			pkgDir:      m.pkgDir(rec.ID),
			dataDir:     m.dataDir(rec.ID),
			storageTier: "flash",
			execCapable: true,
			usbOK:       true,
		}
		if mnt, _, _, ok := m.usbActiveForLocked(nil); ok {
			dirs.usbDir = mnt
		}
		return dirs
	}
	mnt, _, execCap, ok := m.usbActiveForLocked(rec)
	if !ok {
		return pluginRuntimeDirs{
			storageTier: "usb",
			execCapable: false,
			usbOK:       false,
		}
	}
	root := m.usbPluginRoot(mnt, rec.ID)
	return pluginRuntimeDirs{
		pkgDir:      filepath.Join(root, "pkg"),
		dataDir:     filepath.Join(root, "data"),
		storageTier: "usb",
		usbDir:      root,
		execCapable: execCap,
		usbOK:       true,
	}
}

// Only a known observation can distinguish a detach from a discovery failure.
func (m *Manager) probeUSBVolumeLocked(force bool) (mountPoint, volID string, execCapable, readOnly, present, known bool) {
	if m.o.USBVolumeProbe != nil {
		mountPoint, volID, execCapable, readOnly, present, known = m.o.USBVolumeProbe(force)
		mountPoint = strings.TrimSpace(mountPoint)
		if mountPoint != "" {
			mountPoint = filepath.Clean(mountPoint)
		}
		volID = strings.TrimSpace(volID)
		return
	}
	if m.o.USBActiveVolume != nil {
		mnt, vid, execCap := m.o.USBActiveVolume()
		mnt, vid = strings.TrimSpace(mnt), strings.TrimSpace(vid)
		if mnt != "" && vid != "" {
			return filepath.Clean(mnt), vid, execCap, false, true, true
		}
	}
	return "", "", false, false, false, true
}

func (m *Manager) currentUSBVolumeLocked() (mountPoint, volID string, execCapable, ok bool) {
	mnt, vid, execCap, ro, present, known := m.probeUSBVolumeLocked(false)
	if !known || !present || ro || mnt == "" || vid == "" {
		return "", "", false, false
	}
	return mnt, vid, execCap, true
}

func (m *Manager) isUSBVolumeMountedLocked(volID string) bool {
	if volID == "" {
		return false
	}
	_, curVolID, _, ok := m.currentUSBVolumeLocked()
	return ok && curVolID == volID
}

func (m *Manager) dependentUSBVolumeLocked(p *managedPlugin) string {
	if p == nil || p.rec == nil {
		return ""
	}
	if isUSBRecord(p.rec) {
		return p.rec.USBVolumeID
	}
	if req := p.rec.Manifest.RequiresPkg; req != nil && !req.Optional && !m.builtinSatisfiesDepLocked(p.rec.ID, req) {
		if dep := m.plugins[req.ID]; dep != nil && dep.rec != nil && dep.rec.Manifest.Kind == rpkg.KindRuntime && isUSBRecord(dep.rec) {
			return dep.rec.USBVolumeID
		}
	}
	return ""
}

// IsVolumeEjected reports whether volID has completed eject and is latched as ejected.
func (m *Manager) IsVolumeEjected(volID string) bool {
	if volID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isVolumeEjectedLocked(volID)
}

// IsVolumeEjecting reports whether an eject operation for volID is currently in progress.
func (m *Manager) IsVolumeEjecting(volID string) bool {
	if volID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ejectingVolumes[volID]
}

func (m *Manager) usbDataDirStillValidLocked(p *managedPlugin, mnt, vid string, ro, present bool) bool {
	if p == nil || p.usbDataVolID == "" || p.usbDataDir == "" {
		return true
	}
	if !present || ro || mnt == "" || vid == "" || vid != p.usbDataVolID {
		return false
	}
	expected := filepath.Join(filepath.Clean(mnt), "plugin-data", p.rec.ID)
	return filepath.Clean(p.usbDataDir) == expected
}

func (m *Manager) pluginActiveDepUsesUSBVolumeLocked(p *managedPlugin, volID, mountPoint string) bool {
	if p == nil || (p.proc == nil && p.startDone == nil) {
		return false
	}
	if p.depBin == "" && p.depDir == "" {
		return false
	}
	var prefixes []string
	if mountPoint != "" {
		prefixes = append(prefixes, filepath.Clean(mountPoint)+string(filepath.Separator))
	}
	if volID != "" {
		if mnt, vid, _, ok := m.currentUSBVolumeLocked(); ok && vid == volID {
			clean := filepath.Clean(mnt) + string(filepath.Separator)
			if !slices.Contains(prefixes, clean) {
				prefixes = append(prefixes, clean)
			}
		}
	}
	for _, prefix := range prefixes {
		root := strings.TrimSuffix(prefix, string(filepath.Separator))
		for _, target := range []string{p.depBin, p.depDir} {
			if target == "" {
				continue
			}
			cleanTarget := filepath.Clean(target)
			if cleanTarget == root || strings.HasPrefix(cleanTarget, prefix) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) isVolumeEjectedLocked(volID string) bool {
	if volID == "" {
		return false
	}
	if m.o.USBIsVolumeEjected != nil {
		return m.o.USBIsVolumeEjected(volID)
	}
	return m.ejectedVolumes[volID]
}

func (m *Manager) setVolumeEjectedLocked(volID string, ejected bool) {
	if volID == "" {
		return
	}
	if ejected {
		m.ejectedVolumes[volID] = true
	} else {
		delete(m.ejectedVolumes, volID)
	}
	if m.o.USBSetVolumeEjected != nil {
		m.o.USBSetVolumeEjected(volID, ejected)
	}
}

func (m *Manager) clearEjectedExceptLocked(keepVolID string) {
	for id := range m.ejectedVolumes {
		if id != keepVolID {
			delete(m.ejectedVolumes, id)
		}
	}
	if m.o.USBClearEjected != nil {
		m.o.USBClearEjected(keepVolID)
	}
}

func (m *Manager) canRecoverFlashLocked() bool {
	_, vid, _, _, present, known := m.probeUSBVolumeLocked(false)
	return known && (!present || (!m.isVolumeEjectedLocked(vid) && !m.isVolumeEjectingLocked(vid)))
}

func (m *Manager) isVolumeEjectingLocked(volID string) bool {
	return volID != "" && m.ejectingVolumes[volID]
}

func (m *Manager) hasActiveActionForVolumeLocked(volID string) bool {
	if volID == "" {
		return false
	}
	return m.activeActionVols[volID] > 0
}

func (m *Manager) actionWaitChLocked() chan struct{} {
	if m.actionWaitCh == nil {
		m.actionWaitCh = make(chan struct{})
	}
	return m.actionWaitCh
}

func (m *Manager) notifyActionDoneLocked() {
	if m.actionWaitCh != nil {
		close(m.actionWaitCh)
		m.actionWaitCh = make(chan struct{})
	}
}

func (m *Manager) addPendingUSBCleanupLocked(volID, pluginID string) {
	if volID == "" || !rpkg.ValidID(pluginID) {
		return
	}
	if m.pendingUSBCleanup == nil {
		m.pendingUSBCleanup = map[string][]string{}
	}
	cur := m.pendingUSBCleanup[volID]
	if slices.Contains(cur, pluginID) {
		return
	}
	cur = append(cur, pluginID)
	sort.Strings(cur)
	m.pendingUSBCleanup[volID] = cur
}

func (m *Manager) clearPendingUSBCleanupLocked(volID, pluginID string) {
	if volID == "" || len(m.pendingUSBCleanup[volID]) == 0 {
		return
	}
	kept := m.pendingUSBCleanup[volID][:0]
	for _, id := range m.pendingUSBCleanup[volID] {
		if id != pluginID {
			kept = append(kept, id)
		}
	}
	if len(kept) == 0 {
		delete(m.pendingUSBCleanup, volID)
	} else {
		m.pendingUSBCleanup[volID] = kept
	}
}

func (m *Manager) flushPendingUSBCleanupLocked(mountPoint, volID string) bool {
	if m.isVolumeEjectingLocked(volID) || m.isVolumeEjectedLocked(volID) {
		return false
	}
	ids := slices.Clone(m.pendingUSBCleanup[volID])
	if len(ids) == 0 {
		return false
	}
	changed := false
	for _, id := range ids {
		if err := removeUSBPluginDir(mountPoint, volID, id); err == nil || errors.Is(err, os.ErrNotExist) {
			m.clearPendingUSBCleanupLocked(volID, id)
			changed = true
		}
	}
	if changed {
		_ = m.saveLocked()
	}
	return changed
}

func (m *Manager) refreshUSBSchemaLocked(p *managedPlugin) {
	if p == nil || !isUSBRecord(p.rec) {
		return
	}
	if p.rec.TrustedSchema != nil {
		p.schema = cloneUISchema(p.rec.TrustedSchema)
		p.rec.SecretKeys = unionStrings(p.rec.SecretKeys, schemaSecretKeys(p.schema))
		if len(p.values) == 0 {
			p.values = rpkg.Defaults(p.schema)
		}
		return
	}
	// Never re-read untrusted USB ui-schema.json.
	p.schema = nil
}

func (m *Manager) storageBytesLocked(rec *pluginRecord) (diskBytes, prevBytes, internalPrevBytes int64) {
	if rec == nil || m.o.Root == "" {
		return 0, 0, 0
	}
	internalRoot := m.pluginRoot(rec.ID)
	intCfgValsPrev := util.DirSizeBytes(filepath.Join(internalRoot, "config.prev"))
	if info, err := os.Stat(filepath.Join(internalRoot, "values.json.prev")); err == nil && info.Mode().IsRegular() {
		intCfgValsPrev += info.Size()
	}
	if isUSBRecord(rec) {
		var usbPkg, usbPrev int64
		if mnt, _, _, ok := m.usbActiveForLocked(rec); ok {
			if metaRoot, pluginsRoot, pluginRoot, err := openUSBPluginRoot(mnt, rec.USBVolumeID, rec.ID, false); err == nil {
				if sr, serr := OpenStorageDir(pluginRoot, "pkg", false); serr == nil {
					usbPkg = dirSizeBytesInRoot(sr)
					_ = sr.Close()
				}
				if pr, perr := OpenStorageDir(pluginRoot, "pkg.prev", false); perr == nil {
					usbPrev = dirSizeBytesInRoot(pr)
					_ = pr.Close()
				}
				_ = pluginRoot.Close()
				_ = pluginsRoot.Close()
				_ = metaRoot.Close()
			}
		}
		return usbPkg + usbPrev, usbPrev, intCfgValsPrev
	}
	pkgBytes := util.DirSizeBytes(m.pkgDir(rec.ID))
	prevPkgBytes := util.DirSizeBytes(m.prevPkgDir(rec.ID))
	totalPrev := prevPkgBytes + intCfgValsPrev
	return pkgBytes + prevPkgBytes, totalPrev, totalPrev
}

func (m *Manager) hostPluginsLocked() []HostPluginSummary {
	out := make([]HostPluginSummary, 0, len(m.order))
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil {
			continue
		}
		rec := p.rec
		running := p.state == "running" && p.proc != nil && p.proc.alive()
		if rec.Manifest.Kind == rpkg.KindPage && p.state == "running" {
			running = true
		}
		var webUIPath, directURL string
		if ui := rec.Manifest.WebUI; ui != nil {
			webUIPath = "/api/v1/rpkg-ui/" + rec.ID + "/"
			if ui.Port > 0 && m.o.LANIP.IsValid() && exposesLANPort(rec.Manifest.Network, ui.Port) {
				directURL = fmt.Sprintf("http://%s:%d%s", m.o.LANIP.String(), ui.Port, ui.Path)
			}
		}
		var lanPorts []string
		if rec.Manifest.Network != nil && len(rec.Manifest.Network.LANPorts) > 0 {
			lanPorts = slices.Clone(rec.Manifest.Network.LANPorts)
		}
		out = append(out, HostPluginSummary{
			ID:              rec.ID,
			Name:            rec.Manifest.Name,
			Kind:            rec.Manifest.Kind,
			Running:         running,
			State:           p.state,
			WebUIPath:       webUIPath,
			DirectUIURL:     directURL,
			ActiveAdminPort: p.ports.adminPort,
			LANPorts:        lanPorts,
		})
	}
	return out
}

func (m *Manager) load() error {
	raw, err := os.ReadFile(m.registryPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc registryDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.SchemaVersion != registrySchemaVersion {
		// Quarantine unreadable registry without destroying it so core stays alive.
		m.quarantined = 1
		return nil
	}
	if len(doc.PendingUSBCleanup) > 0 {
		m.pendingUSBCleanup = clonePendingUSBCleanup(doc.PendingUSBCleanup)
	}
	for _, rec := range doc.Plugins {
		if rec == nil || !rpkg.ValidID(rec.ID) {
			m.quarantined++
			continue
		}
		if err := rec.Manifest.NormalizeAndValidate(); err != nil {
			m.quarantined++
			continue
		}
		rec.StorageLocation = normalizeStorageLocation(rec.StorageLocation)
		var schema *rpkg.UISchema
		state := "stopped"
		lastErr := ""
		usbQuarantined := false
		if isUSBRecord(rec) {
			if rec.TrustedManifest != nil {
				if err := rec.TrustedManifest.NormalizeAndValidate(); err != nil {
					m.quarantined++
					continue
				}
				rec.Manifest = *cloneManifest(rec.TrustedManifest)
			}
			schema = cloneUISchema(rec.TrustedSchema)
			if len(rec.InstalledFileDigests) == 0 {
				usbQuarantined = true
				state = "failed"
				lastErr = ErrUSBIntegrity.Error()
			} else if _, _, _, mounted := m.usbActiveForLocked(rec); mounted {
				if _, verr := m.verifyUSBSlotLocked(rec, "pkg", rec.Manifest.Version, rec.EntrySHA256); verr != nil {
					usbQuarantined = true
					state = "failed"
					lastErr = ErrUSBIntegrity.Error()
				}
			}
		} else if pkgDir, ok := m.pkgDirForLocked(rec); ok {
			if rec.TrustedSchema != nil {
				schema = cloneUISchema(rec.TrustedSchema)
			} else if !rec.SchemaRecorded {
				schemaRaw, _ := os.ReadFile(filepath.Join(pkgDir, "ui-schema.json"))
				schema, _ = rpkg.ParseUISchema(schemaRaw)
			}
		}
		if schema != nil {
			rec.SecretKeys = unionStrings(rec.SecretKeys, schemaSecretKeys(schema))
		}
		vals := map[string]any{}
		if vb, err := os.ReadFile(m.valuesPath(rec.ID)); err == nil {
			_ = json.Unmarshal(vb, &vals)
		}
		if len(vals) == 0 && schema != nil {
			vals = rpkg.Defaults(schema)
		}
		p := &managedPlugin{
			rec:            rec,
			schema:         schema,
			values:         vals,
			logs:           newLogRing(logBufferBytes),
			state:          state,
			lastErr:        lastErr,
			usbQuarantined: usbQuarantined,
			etag:           newNonce(),
		}
		m.plugins[rec.ID] = p
		m.order = append(m.order, rec.ID)
	}
	sort.Strings(m.order)
	return nil
}

func (m *Manager) saveLocked() error {
	doc := registryDoc{
		SchemaVersion:     registrySchemaVersion,
		PendingUSBCleanup: clonePendingUSBCleanup(m.pendingUSBCleanup),
	}
	for _, id := range m.order {
		if p := m.plugins[id]; p != nil {
			doc.Plugins = append(doc.Plugins, p.rec)
		}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := m.checkFlashLocked(int64(len(raw)) + 8192); err != nil {
		return err
	}
	return util.AtomicWriteFile(m.registryPath(), raw, 0o600)
}

func (m *Manager) checkFlashLocked(needBytes int64) error {
	free, err := m.o.Free(m.o.Root)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSpace, err)
	}
	if free-needBytes < m.o.Floor {
		return ErrSpace
	}
	return nil
}

func (m *Manager) guardErr() error {
	if m.o.Guard != nil {
		return m.o.Guard()
	}
	return nil
}

func (m *Manager) emitEvent(kind, result string) {
	if m.o.Event != nil {
		m.o.Event(kind, result)
	}
}

func (m *Manager) publishLocked() {
	sum := model.PluginSummary{
		Installed:       len(m.plugins),
		MemoryCapMB:     m.o.MemoryCapMB,
		FlashFloorBytes: m.o.Floor,
	}
	var hosts []string
	var rssBytes int64
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil {
			continue
		}
		if p.proc != nil && p.proc.alive() {
			sum.Running++
			if pid := p.proc.pid; pid > 0 {
				rssBytes += int64(core.ProcessRSS(pid))
			}
			if p.rec.Manifest.WebUI != nil && p.rec.Manifest.WebUI.Port > 0 {
				hosts = append(hosts, id)
			}
			if m.o.Network != nil {
				dnsActive, _, _ := m.o.Network.PluginDNSStats(id)
				redirActive, _, _ := m.o.Network.PluginRedirectState(id)
				if dnsActive || redirActive {
					var dnsScope, redirScope string
					if dnsActive {
						dnsScope = p.rec.Network.DNSScope
					}
					if redirActive {
						redirScope = p.rec.Network.RedirectScope
					}
					scope := "devices"
					if dnsScope == "lan" || redirScope == "lan" {
						scope = "lan"
					}
					var devs []string
					if (dnsScope == "devices" || redirScope == "devices") && len(p.rec.Network.Devices) > 0 {
						devs = append([]string(nil), p.rec.Network.Devices...)
					}
					sum.ActiveHooks = append(sum.ActiveHooks, model.PluginHookBadge{
						ID:            id,
						Name:          p.rec.Manifest.Name,
						DNS:           dnsActive,
						Redirect:      redirActive,
						Scope:         scope,
						DNSScope:      dnsScope,
						RedirectScope: redirScope,
						Devices:       devs,
					})
				}
			}
		}
	}
	if rssBytes > 0 {
		sum.MemoryUsedMB = int((rssBytes + (1 << 20) - 1) >> 20)
	}
	if free, err := m.o.Free(m.o.Root); err == nil {
		sum.FlashFreeBytes = free
	}
	m.snapshot.Store(&sum)
	m.adminHosts.Store(&hosts)
	hp := m.hostPluginsLocked()
	m.hostPlugins.Store(&hp)
}

// Summary returns a lock-free snapshot of plugin counts & resource caps.
func (m *Manager) Summary() model.PluginSummary {
	if s := m.snapshot.Load(); s != nil {
		return *s
	}
	return model.PluginSummary{MemoryCapMB: m.o.MemoryCapMB, FlashFloorBytes: m.o.Floor}
}

// AdminHost reports whether <id>.rpkg.home.arpa should resolve to the router LAN IP.
func (m *Manager) AdminHost(id string) bool {
	hosts := m.adminHosts.Load()
	if hosts == nil {
		return false
	}
	for _, h := range *hosts {
		if h == id {
			return true
		}
	}
	return false
}

// List returns the full inventory of installed plugins.
func (m *Manager) List() Inventory {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]Item, 0, len(m.order))
	for _, id := range m.order {
		if p := m.plugins[id]; p != nil {
			items = append(items, m.itemLocked(p))
		}
	}
	avail := true
	reason := ""
	if err := m.guardErr(); err != nil {
		avail = false
		reason = err.Error()
	}
	return Inventory{
		Items:       items,
		Available:   avail,
		Reason:      reason,
		Quarantined: m.quarantined,
	}
}

// PeekInventory reads the persisted plugin registry strictly read-only without
// creating directories, starting processes, or mutating disk state. Used to
// report installed plugins accurately while the host waits for OTA confirmation.
func PeekInventory(root string, reason string) Inventory {
	inv := Inventory{Items: []Item{}, Available: false, Reason: reason}
	if root == "" {
		return inv
	}
	m := &Manager{
		o:       Options{Root: root},
		plugins: map[string]*managedPlugin{},
	}
	if err := m.load(); err != nil {
		return inv
	}
	inv.Quarantined = m.quarantined
	items := make([]Item, 0, len(m.order))
	for _, id := range m.order {
		if p := m.plugins[id]; p != nil {
			item := m.itemLocked(p)
			item.Config = nil
			item.SecretSet = nil
			items = append(items, item)
		}
	}
	inv.Items = items
	return inv
}

func (m *Manager) ConfigFiles(id string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return nil, ErrNotFound
	}
	out := make(map[string]string)
	for _, cf := range p.rec.Manifest.ConfigFiles {
		b, err := os.ReadFile(filepath.Join(m.configDir(id), cf.Name))
		if err != nil {
			return nil, err
		}
		out[cf.Name] = string(b)
	}
	return out, nil
}

// ConfigBundle returns editable config files plus run/stop scripts when they are inline shell scripts.
func (m *Manager) ConfigBundle(id string) (ConfigBundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return ConfigBundle{}, ErrNotFound
	}
	bundle := ConfigBundle{ConfigFiles: make(map[string]string)}
	for _, cf := range p.rec.Manifest.ConfigFiles {
		b, err := os.ReadFile(filepath.Join(m.configDir(id), filepath.FromSlash(cf.Name)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return ConfigBundle{}, err
		}
		bundle.ConfigFiles[cf.Name] = string(b)
	}
	if p.rec.InlineScript && !isUSBRecord(p.rec) {
		if pkgDir, ok := m.pkgDirForLocked(p.rec); ok {
			if entry := p.rec.Manifest.Entry; entry != "" {
				if clean, err := rpkg.SafeRelPath(entry); err == nil {
					if s, ok := readEditableScript(filepath.Join(pkgDir, filepath.FromSlash(clean)), maxRunScriptBytes); ok {
						bundle.RunScript = s
					}
				}
			}
			if stop := p.rec.Manifest.Stop; stop != "" {
				if clean, err := rpkg.SafeRelPath(stop); err == nil {
					if s, ok := readEditableScript(filepath.Join(pkgDir, filepath.FromSlash(clean)), maxStopScriptBytes); ok {
						bundle.StopScript = s
					}
				}
			}
		}
	}
	return bundle, nil
}

func readEditableScript(path string, maxBytes int) (string, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(maxBytes) {
		return "", false
	}
	b, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(b, []byte("#!")) || bytes.IndexByte(b, 0) >= 0 {
		return "", false
	}
	return string(b), true
}

func (m *Manager) itemLocked(p *managedPlugin) Item {
	rec := p.rec
	running := p.state == "running" && p.proc != nil && p.proc.alive()
	if rec.Manifest.Kind == rpkg.KindPage && p.state == "running" {
		running = true
	}
	var pid int
	var rss int64
	var cg bool
	var startedAt string
	if p.proc != nil && p.proc.alive() {
		pid = p.proc.pid
		rss = int64(core.ProcessRSS(pid))
		cg = p.proc.cgActive
		startedAt = p.proc.started.UTC().Format(time.RFC3339)
	}
	masked, secretSet := rpkg.MaskSecrets(p.schema, p.values)
	manifest := rec.Manifest
	manifest.ConfigFiles = append([]rpkg.ConfigFile(nil), manifest.ConfigFiles...)
	var names []string
	for i, cf := range manifest.ConfigFiles {
		names = append(names, cf.Name)
		manifest.ConfigFiles[i].Default = ""
	}
	var netStatus NetworkStatus
	if m.o.Network != nil {
		netStatus.DNSActive, netStatus.DNSAnswered, netStatus.DNSFallback = m.o.Network.PluginDNSStats(rec.ID)
		netStatus.RedirectActive, netStatus.RedirectChain, netStatus.IPv6NAT = m.o.Network.PluginRedirectState(rec.ID)
	}
	var webUIPath, directURL string
	if ui := rec.Manifest.WebUI; ui != nil {
		webUIPath = "/api/v1/rpkg-ui/" + rec.ID + "/"
		if ui.Port > 0 && m.o.LANIP.IsValid() && exposesLANPort(rec.Manifest.Network, ui.Port) {
			directURL = fmt.Sprintf("http://%s:%d%s", m.o.LANIP.String(), ui.Port, ui.Path)
		}
	}
	editable := false
	if rec.InlineScript && !isUSBRecord(rec) && rec.Manifest.Entry != "" {
		if pkgDir, ok := m.pkgDirForLocked(rec); ok {
			if clean, err := rpkg.SafeRelPath(rec.Manifest.Entry); err == nil {
				_, editable = readEditableScript(filepath.Join(pkgDir, filepath.FromSlash(clean)), maxRunScriptBytes)
			}
		}
	}
	prevAvailable := false
	if prevDir, ok := m.prevPkgDirForLocked(rec); ok {
		_, prevErr := os.Stat(prevDir)
		prevAvailable = prevErr == nil && rec.PreviousVersion != ""
	}
	_, _, iconURL, hasCustomIcon := m.iconMetaLocked(p)
	_, missingDep := m.checkDependencyLocked(rec.Manifest)
	var dependedBy []string
	if rec.Manifest.Kind == rpkg.KindRuntime {
		dependedBy = m.dependedByLocked(rec.ID)
	}
	var lastRunAt, nextRunAt string
	if !p.lastRunAt.IsZero() {
		lastRunAt = p.lastRunAt.UTC().Format(time.RFC3339)
	}
	if !p.nextRunAt.IsZero() {
		nextRunAt = p.nextRunAt.UTC().Format(time.RFC3339)
	}
	var lastRunOK *bool
	if p.lastRunOK != nil {
		v := *p.lastRunOK
		lastRunOK = &v
	}
	var rtSummary *RuntimeSummary
	if p.runtimeSummary != nil {
		cp := *p.runtimeSummary
		if len(cp.Metrics) > 0 {
			cp.Metrics = maps.Clone(cp.Metrics)
		}
		rtSummary = &cp
	}
	diskBytes, prevBytes, internalPrevBytes := m.storageBytesLocked(rec)
	return Item{
		ID:                rec.ID,
		Manifest:          manifest,
		Schema:            p.schema,
		SignatureStatus:   rec.SignatureStatus,
		Publisher:         rec.Publisher,
		PackageSHA256:     rec.PackageSHA256,
		StorageLocation:   normalizeStorageLocation(rec.StorageLocation),
		USBVolumeID:       rec.USBVolumeID,
		State:             p.state,
		Running:           running,
		Autostart:         rec.Autostart,
		PID:               pid,
		RSSBytes:          rss,
		CgroupActive:      cg,
		StartedAt:         startedAt,
		LastError:         p.lastErr,
		CrashCount:        len(p.crashes),
		Config:            masked,
		SecretSet:         secretSet,
		ConfigFileNames:   names,
		EditableScript:    editable,
		CanAutoUpdate:     rec.trustedMarket(),
		NetworkConfig:     rec.Network,
		NetworkStatus:     netStatus,
		ActiveAdminPort:   p.ports.adminPort,
		ActiveDNSPort:     p.ports.dnsPort,
		ActiveRedirectTCP: p.ports.redirectTCP,
		ActiveRedirectUDP: p.ports.redirectUDP,
		MissingDependency: missingDep,
		DependedBy:        dependedBy,
		LastRunAt:         lastRunAt,
		LastRunOK:         lastRunOK,
		NextRunAt:         nextRunAt,
		HealthState:       p.healthState,
		RuntimeSummary:    rtSummary,
		WebUIPath:         webUIPath,
		DirectUIURL:       directURL,
		IconURL:           iconURL,
		CustomIcon:        hasCustomIcon,
		MCPEnabled:        rec.MCPEnabled,
		MarketRepo:        rec.MarketRepo,
		AutoUpdate:        rec.AutoUpdate,
		UpdateStatus:      p.updateStatus,
		LatestVersion:     p.latestVersion,
		DiskBytes:         diskBytes,
		PrevBytes:         prevBytes,
		InternalPrevBytes: internalPrevBytes,
		RollbackAvailable: prevAvailable,
		PreviousVersion:   rec.PreviousVersion,
		InstalledAt:       rec.InstalledAt,
		ETag:              p.etag,
	}
}

// Install extracts and installs (or upgrades) an .rpkg archive.
// Public key is optional: signed packages verify when pubKey is given; unsigned
// packages install cleanly with SignatureStatus == "unsigned".
func (m *Manager) Install(ctx context.Context, r io.ReaderAt, size int64, pubKey ed25519.PublicKey, marketRepo string, marketAsset int64) (Item, error) {
	return m.install(ctx, r, size, pubKey, marketRepo, marketAsset, nil, InstallOptions{})
}

// InstallWithOptions extracts and installs (or upgrades) an .rpkg archive using
// explicit placement options (internal flash vs bound external USB storage).
func (m *Manager) InstallWithOptions(ctx context.Context, r io.ReaderAt, size int64, pubKey ed25519.PublicKey, marketRepo string, marketAsset int64, opts InstallOptions) (Item, error) {
	return m.install(ctx, r, size, pubKey, marketRepo, marketAsset, nil, opts)
}

func (m *Manager) install(ctx context.Context, r io.ReaderAt, size int64, pubKey ed25519.PublicKey, marketRepo string, marketAsset int64, auto *UpdateTarget, opts InstallOptions) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	explicitStorage := strings.ToLower(strings.TrimSpace(opts.Storage))
	if explicitStorage != "" && explicitStorage != StorageInternal && explicitStorage != StorageUSB {
		return Item{}, fmt.Errorf("不支持的插件存储位置 %q", opts.Storage)
	}
	inspectMaxPkg, inspectMaxExp := int64(rpkg.MaxPackage), int64(rpkg.MaxExpanded)
	inspectBlockSize := int64(4096)
	if explicitStorage == StorageUSB {
		inspectMaxPkg, inspectMaxExp = USBMaxPackage, USBMaxExpanded
		inspectBlockSize = 32768
	} else if explicitStorage == "" {
		if auto != nil {
			m.mu.Lock()
			if ex := m.plugins[auto.ID]; ex != nil && isUSBRecord(ex.rec) {
				inspectMaxPkg, inspectMaxExp = USBMaxPackage, USBMaxExpanded
				inspectBlockSize = 32768
			}
			m.mu.Unlock()
		} else {
			allowUSBInspect := false
			m.mu.Lock()
			if _, volID, _, ok := m.usbActiveForLocked(nil); ok && volID != "" {
				allowUSBInspect = true
			} else {
				for _, ex := range m.plugins {
					if ex != nil && isUSBRecord(ex.rec) {
						allowUSBInspect = true
						break
					}
				}
			}
			m.mu.Unlock()
			if allowUSBInspect {
				// Allow inspecting compressed archives expanding >64 MiB for an inherited USB upgrade;
				// rejected below if target resolves to StorageInternal.
				inspectMaxPkg, inspectMaxExp = USBMaxPackage, USBMaxExpanded
			}
		}
	}
	rep, err := rpkg.ExtractWithOptions(ctx, r, size, "", pubKey, rpkg.ExtractOptions{
		MaxPackage:     inspectMaxPkg,
		MaxExpanded:    inspectMaxExp,
		MaxFiles:       rpkg.DefaultMaxFiles,
		AllocBlockSize: inspectBlockSize,
	})
	if err != nil {
		return Item{}, err
	}
	if rep.Manifest.Arch == rpkg.ArchARMv5 {
		return Item{}, errors.New("该安装包仅适用于 Lite (ARMv5) 机型")
	}
	if m.o.HostVersion != "" && rep.Manifest.MinHostVersion != "" && !rpkg.HostVersionSatisfies(m.o.HostVersion, rep.Manifest.MinHostVersion) {
		return Item{}, fmt.Errorf("%w: 插件要求 ZTEPlus >= %s（当前 %s）", ErrIncompatibleHost, rep.Manifest.MinHostVersion, m.o.HostVersion)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	id := rep.Manifest.ID
	existing := m.plugins[id]
	if existing != nil && (existing.startDone != nil || existing.stopping || existing.reloading) {
		return Item{}, ErrBusy
	}
	if auto != nil && (id != auto.ID || !existing.matchesUpdate(*auto) || !existing.rec.AutoUpdate || !existing.rec.trustedMarket() || existing.rec.Publisher != rep.Publisher || rep.SignatureStatus != rpkg.SigVerified || rep.Manifest.Files == nil) {
		return Item{}, rpkg.ErrInvalidSignature
	}
	if auto != nil {
		if order, ok := ComparePluginVersions(rep.Manifest.Version, existing.rec.Manifest.Version); !ok || order <= 0 {
			return Item{}, errors.New("自动更新要求安装包版本高于当前版本")
		}
	}
	target := explicitStorage
	if target == "" {
		if existing != nil {
			target = normalizeStorageLocation(existing.rec.StorageLocation)
		} else {
			target = StorageInternal
		}
	}
	if existing != nil && normalizeStorageLocation(existing.rec.StorageLocation) != target {
		return Item{}, fmt.Errorf("插件 %s 当前安装在 %s，请先在 USB 存储中迁移到 %s", id, normalizeStorageLocation(existing.rec.StorageLocation), target)
	}
	if target == StorageInternal && (size > rpkg.MaxPackage || rep.ExpandedBytes > rpkg.MaxExpanded || rep.EstimatedDiskBytes > rpkg.MaxExpanded) {
		return Item{}, rpkg.ErrTooLarge
	}
	if err := m.checkRequirementsLocked(rep.Manifest.Requires); err != nil {
		return Item{}, err
	}
	if opts.CheckDeps {
		if _, depErr := m.checkDependencyErrLocked(rep.Manifest); depErr != nil {
			return Item{}, depErr
		}
	}
	if existing != nil && existing.rec.Manifest.Kind == rpkg.KindRuntime {
		if err := m.checkRuntimeDependentsForChangeLocked(id, rep.Manifest); err != nil {
			return Item{}, err
		}
	}
	if rep.Manifest.Requires != nil && rep.Manifest.Requires.Storage == rpkg.StorageUSBRequired && target != StorageUSB {
		return Item{}, fmt.Errorf("%w: 插件 %s 声明 requires.storage=usb_required，请选择 USB 存储安装", ErrUSBRequired, id)
	}

	isUSB := target == StorageUSB
	internalRoot := m.pluginRoot(id)
	heavyRoot := internalRoot
	var usbMount, usbVolID string
	var usbExecCap bool
	var freeFn func(string) (int64, error)
	var freePath string
	var floor int64
	if isUSB {
		var ok bool
		usbMount, usbVolID, usbExecCap, ok = m.usbActiveForLocked(nil)
		if !ok || usbVolID == "" {
			return Item{}, ErrUSBUnavailable
		}
		if m.isVolumeEjectingLocked(usbVolID) {
			return Item{}, ErrBusy
		}
		if m.isVolumeEjectedLocked(usbVolID) {
			return Item{}, fmt.Errorf("%w: USB 存储卷已弹出，请重新插拔后再安装", ErrUSBUnavailable)
		}
		if existing != nil && existing.rec.USBVolumeID != "" && existing.rec.USBVolumeID != usbVolID {
			return Item{}, fmt.Errorf("%w: 插件 %s 绑定到其他 USB 卷", ErrUSBUnavailable, id)
		}
		// A retry with identical content and provenance is not an upgrade.
		// Recheck the actual slot so a re-upload can still repair damage.
		if existing != nil && !existing.usbQuarantined {
			r := existing.rec
			if len(rep.FileDigests) > 0 && maps.Equal(rep.FileDigests, r.InstalledFileDigests) && r.Publisher == rep.Publisher && r.SignatureStatus == rep.SignatureStatus &&
				r.MarketRepo == marketRepo && r.MarketAssetID == marketAsset {
				if _, e := m.verifyUSBSlotLocked(r, "pkg", r.Manifest.Version, r.EntrySHA256); e == nil {
					return m.itemLocked(existing), nil
				}
			}
		}
		heavyRoot = m.usbPluginRoot(usbMount, id)
		freeFn = m.o.USBFree
		freePath = usbMount
		floor = USBFloorBytes
	} else {
		freeFn = m.o.Free
		freePath = m.o.Root
		floor = m.o.Floor
	}

	// The extracted entry may coexist with its compressed file. Limit the
	// actual decompressor output to the free budget as well as preflighting it.
	free, err := freeFn(freePath)
	budget := free - floor - 64*1024
	peak := rep.EstimatedDiskBytes
	if peak <= 0 {
		peak = rep.ExpandedBytes
	}
	if isUSB && inspectBlockSize != 32768 && len(rep.Files) > 0 {
		var aligned int64
		for _, f := range rep.Files {
			sz := f.Size
			if rem := sz % 32768; rem != 0 {
				sz += 32768 - rem
			}
			aligned += sz
		}
		if aligned > peak {
			peak = aligned
		}
	}
	var xzSize int64
	if rep.Manifest.EntryMode != rpkg.EntryModeXZRuntime {
		for _, f := range rep.Files {
			if f.Path == rep.Manifest.Entry {
				xzSize = 0
				break
			}
			if f.Path == rep.Manifest.Entry+".xz" {
				xzSize = f.Size
			}
		}
	}
	needed := peak + xzSize
	inPlace := false
	if err != nil {
		return Item{}, ErrSpace
	}
	var usbMetaRoot, usbPluginsRoot, usbPluginRoot *os.Root
	if isUSB {
		// Ensure internal flash still has headroom for config/, values.json, and registry.json.
		if err := m.checkFlashLocked(64 * 1024); err != nil {
			return Item{}, err
		}
		if existing == nil {
			// M4: clean up pending offline uninstall or leftover orphan directory safely inside .zteplus/plugins.
			if slices.Contains(m.pendingUSBCleanup[usbVolID], id) {
				if cerr := removeUSBPluginDir(usbMount, usbVolID, id); cerr != nil {
					return Item{}, cerr
				}
				m.clearPendingUSBCleanupLocked(usbVolID, id)
			}
			if cerr := ensureUSBNoOrphanDir(usbMount, usbVolID, id); cerr != nil {
				return Item{}, cerr
			}
		}
		var oerr error
		usbMetaRoot, usbPluginsRoot, usbPluginRoot, oerr = openUSBPluginRoot(usbMount, usbVolID, id, true)
		if oerr != nil {
			return Item{}, oerr
		}
		defer usbMetaRoot.Close()
		defer usbPluginsRoot.Close()
		defer usbPluginRoot.Close()
		// Reject symlinked slots before touching anything inside the plugin directory.
		for _, sub := range []string{"pkg", "pkg.prev", "data"} {
			if info, lerr := usbPluginRoot.Lstat(sub); lerr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
				return Item{}, fmt.Errorf("%w: .zteplus/plugins/%s/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id, sub)
			}
		}
	}
	if budget < needed && existing != nil {
		var prevBytes, livePkgBytes int64
		if isUSB {
			if pr, perr := OpenStorageDir(usbPluginRoot, "pkg.prev", false); perr == nil {
				prevBytes = dirSizeBytesInRoot(pr)
				_ = pr.Close()
			}
			if lr, lerr := OpenStorageDir(usbPluginRoot, "pkg", false); lerr == nil {
				livePkgBytes = dirSizeBytesInRoot(lr)
				_ = lr.Close()
			}
		} else {
			prevBytes = util.DirSizeBytes(filepath.Join(heavyRoot, "pkg.prev")) +
				util.DirSizeBytes(filepath.Join(internalRoot, "config.prev")) +
				util.DirSizeBytes(filepath.Join(internalRoot, "values.json.prev"))
			livePkgBytes = util.DirSizeBytes(filepath.Join(heavyRoot, "pkg"))
		}
		if budget+prevBytes >= needed {
			// Reclaiming stale rollback backup frees enough space for a full staged upgrade.
			if isUSB {
				_ = removeAllConfined(usbPluginRoot, "pkg.prev")
			} else {
				_ = os.RemoveAll(filepath.Join(heavyRoot, "pkg.prev"))
			}
			_ = os.RemoveAll(filepath.Join(internalRoot, "config.prev"))
			_ = os.RemoveAll(filepath.Join(internalRoot, "values.json.prev"))
			if f2, e2 := freeFn(freePath); e2 == nil {
				free = f2
				budget = free - floor - 64*1024
			}
		} else if !isUSB && budget+prevBytes+livePkgBytes >= needed {
			// Tight-flash same-ID upgrade: reclaim old pkg/ after stopping while keeping config/ & data/ intact.
			inPlace = true
		}
	}
	// Reserve at least the compressed size for a staged raw executable.
	// ExtractWithOptions enforces the real expansion against the remaining budget.
	if !inPlace && budget < needed {
		if isUSB {
			return Item{}, newSpaceErrorf("USB 可用空间不足，已拒绝写入（当前可用 %.1f MiB，本次需约 %.1f MiB，安全底线 %.1f MiB）",
				float64(max(free, 0))/(1024*1024), float64(needed)/(1024*1024), float64(floor)/(1024*1024))
		}
		return Item{}, formatSpaceError(free, needed, floor)
	}
	if err := os.MkdirAll(internalRoot, 0755); err != nil {
		return Item{}, err
	}
	root := internalRoot
	wasRunning := existing != nil && existing.proc.alive()
	oldVer := ""
	if existing != nil {
		oldVer = existing.rec.Manifest.Version
	}
	livePkg := filepath.Join(heavyRoot, "pkg")
	liveConfig := m.configDir(id)
	liveValues := m.valuesPath(id)
	var ramBak string
	var stage string
	var heavyStage string
	var hasPkgBackup, hasConfigBackup, hasValuesBackup bool
	var pkgBytes, configBytes, valuesBytes int64
	keepRAMBackup := false
	restoreFromRAM := func(rbCtx context.Context) error {
		if ramBak == "" {
			return errors.New("无内存备份可用")
		}
		// Until recovery (including restart) succeeds, this may be the only copy.
		keepRAMBackup = true
		if stage != "" {
			if err := os.RemoveAll(stage); err != nil {
				return fmt.Errorf("清理升级暂存目录失败: %w", err)
			}
		}
		// Recheck after reclaiming each destination. Leave live configuration
		// untouched if even the old package no longer fits.
		if hasPkgBackup {
			if err := os.RemoveAll(livePkg); err != nil {
				return err
			}
			if err := m.checkFlashLocked(pkgBytes); err != nil {
				return err
			}
			if err := copyDirRegular(filepath.Join(ramBak, "pkg"), livePkg); err != nil {
				return err
			}
		}
		if err := os.RemoveAll(liveConfig); err != nil {
			return err
		}
		if hasConfigBackup {
			if err := m.checkFlashLocked(configBytes); err != nil {
				return err
			}
			if err := copyDirRegular(filepath.Join(ramBak, "config"), liveConfig); err != nil {
				return err
			}
		}
		if hasValuesBackup {
			if err := m.checkFlashLocked(valuesBytes); err != nil {
				return err
			}
			if err := copyFileRegular(filepath.Join(ramBak, "values.json"), liveValues, 0o600); err != nil {
				return err
			}
		} else if err := os.Remove(liveValues); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		existing.rec.PreviousVersion = ""
		existing.rec.PreviousSHA = ""
		existing.rec.PrevEntrySHA256 = ""
		existing.rec.PrevManifest = nil
		existing.rec.PrevFileDigests = nil
		existing.rec.PrevSchema = nil
		existing.rec.PrevSecretKeys = nil
		existing.rec.PrevGeneratedConfigFiles = nil
		existing.rec.PreviousSource = packageSource{}
		existing.entryXZDigest = ""
		m.plugins[id] = existing
		saveErr := m.saveLocked()
		var startErr error
		if wasRunning {
			startErr = m.startLocked(rbCtx, existing)
		}
		restoreErr := errors.Join(saveErr, startErr)
		keepRAMBackup = restoreErr != nil
		return restoreErr
	}
	stoppedExisting := false
	failInPlace := func(cause error) (Item, error) {
		if inPlace && existing != nil {
			if ramBak != "" {
				rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer rbCancel()
				if rbErr := restoreFromRAM(rbCtx); rbErr != nil {
					m.publishLocked()
					return m.itemLocked(m.plugins[id]), fmt.Errorf("%w（从内存备份恢复旧版 v%s 失败: %v）", cause, oldVer, rbErr)
				}
				m.publishLocked()
				return m.itemLocked(existing), fmt.Errorf("%w（已自动从内存备份恢复旧版 v%s）", cause, oldVer)
			}
			m.publishLocked()
		} else if stoppedExisting && wasRunning && existing != nil {
			// M5: dual-slot upgrade failure after stopping old process restores old service (or waits for USB).
			if isUSBRecord(existing.rec) && !m.pluginDirsLocked(existing.rec).usbOK {
				existing.state = "waiting_usb"
				existing.lastErr = ""
				existing.etag = newNonce()
				m.publishLocked()
				return m.itemLocked(existing), cause
			}
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rbCancel()
			if rbErr := m.startLocked(rbCtx, existing); rbErr != nil {
				m.publishLocked()
				return m.itemLocked(existing), fmt.Errorf("%w（重启旧版 v%s 失败: %v）", cause, oldVer, rbErr)
			}
			m.publishLocked()
			return m.itemLocked(existing), cause
		}
		return Item{}, cause
	}
	if inPlace && existing != nil {
		if existing.proc != nil {
			if err := m.stopLocked(ctx, existing); err != nil {
				return Item{}, err
			}
		}
		abortBeforeDelete := func(cause error) (Item, error) {
			if wasRunning {
				rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = m.startLocked(rbCtx, existing)
				rbCancel()
			}
			m.publishLocked()
			return Item{}, cause
		}
		if m.o.Runtime == "" {
			return abortBeforeDelete(fmt.Errorf("%w: 无法创建内存备份（临时目录未配置），已中止就地升级", ErrSpace))
		}
		_, pkgStatErr := os.Stat(livePkg)
		if pkgStatErr == nil {
			hasPkgBackup = true
			pkgBytes = util.DirSizeBytes(livePkg)
		} else if !errors.Is(pkgStatErr, os.ErrNotExist) {
			return abortBeforeDelete(fmt.Errorf("%w: 无法读取旧版插件目录，已中止就地升级: %v", ErrSpace, pkgStatErr))
		}
		cfgInfo, cfgStatErr := os.Stat(liveConfig)
		if cfgStatErr == nil && cfgInfo.IsDir() {
			hasConfigBackup = true
			configBytes = util.DirSizeBytes(liveConfig)
		} else if cfgStatErr != nil && !errors.Is(cfgStatErr, os.ErrNotExist) {
			return abortBeforeDelete(fmt.Errorf("%w: 无法读取旧版配置目录，已中止就地升级: %v", ErrSpace, cfgStatErr))
		}
		valInfo, valStatErr := os.Stat(liveValues)
		if valStatErr == nil && valInfo.Mode().IsRegular() {
			hasValuesBackup = true
			valuesBytes = valInfo.Size()
		} else if valStatErr != nil && !errors.Is(valStatErr, os.ErrNotExist) {
			return abortBeforeDelete(fmt.Errorf("%w: 无法读取旧版配置值，已中止就地升级: %v", ErrSpace, valStatErr))
		}
		liveTotalBytes := pkgBytes + configBytes + valuesBytes
		tmpFree, tmpErr := m.o.Free(m.o.Runtime)
		if tmpErr != nil {
			return abortBeforeDelete(fmt.Errorf("%w: 无法读取内存备份目录可用空间，已中止就地升级: %v", ErrSpace, tmpErr))
		}
		if tmpFree < liveTotalBytes+4<<20 {
			if m.reclaimStoppedRuntimeCacheLocked() > 0 {
				if refreshed, rerr := m.o.Free(m.o.Runtime); rerr == nil {
					tmpFree = refreshed
				}
			}
		}
		if tmpFree < liveTotalBytes+4<<20 {
			return abortBeforeDelete(formatSpaceError(tmpFree, liveTotalBytes, 4<<20))
		}
		bakDir, bakErr := os.MkdirTemp(m.o.Runtime, ".rpkg-upgrade-bak-*")
		if bakErr != nil {
			return abortBeforeDelete(fmt.Errorf("%w: 无法创建内存备份目录，已中止就地升级: %v", ErrSpace, bakErr))
		}
		if hasPkgBackup {
			if copyErr := copyDirRegular(livePkg, filepath.Join(bakDir, "pkg")); copyErr != nil {
				_ = os.RemoveAll(bakDir)
				return abortBeforeDelete(fmt.Errorf("%w: 内存备份旧版程序失败，已中止就地升级: %v", ErrSpace, copyErr))
			}
		}
		if hasConfigBackup {
			if copyErr := copyDirRegular(liveConfig, filepath.Join(bakDir, "config")); copyErr != nil {
				_ = os.RemoveAll(bakDir)
				return abortBeforeDelete(fmt.Errorf("%w: 内存备份旧版配置目录失败，已中止就地升级: %v", ErrSpace, copyErr))
			}
		}
		if hasValuesBackup {
			if copyErr := copyFileRegular(liveValues, filepath.Join(bakDir, "values.json"), 0o600); copyErr != nil {
				_ = os.RemoveAll(bakDir)
				return abortBeforeDelete(fmt.Errorf("%w: 内存备份旧版配置值失败，已中止就地升级: %v", ErrSpace, copyErr))
			}
		}
		ramBak = bakDir
		defer func() {
			if !keepRAMBackup {
				_ = os.RemoveAll(ramBak)
			}
		}()
		_ = os.RemoveAll(filepath.Join(root, "pkg.prev"))
		_ = os.RemoveAll(filepath.Join(root, "config.prev"))
		_ = os.RemoveAll(filepath.Join(root, "values.json.prev"))
		_ = os.RemoveAll(livePkg)
		if f2, e2 := m.o.Free(m.o.Root); e2 != nil {
			return failInPlace(ErrSpace)
		} else {
			free = f2
			budget = free - m.o.Floor - 64*1024
		}
		if budget < needed {
			return failInPlace(formatSpaceError(free, needed, m.o.Floor))
		}
	}
	stage, err = os.MkdirTemp(internalRoot, ".stage-*")
	if err != nil {
		return failInPlace(err)
	}
	defer os.RemoveAll(stage)
	heavyStage = stage
	var usbStageName string
	if isUSB {
		usbStageName = ".stage-" + newNonce()[:12]
		if err := usbPluginRoot.Mkdir(usbStageName, 0o700); err != nil {
			return failInPlace(err)
		}
		heavyStage = filepath.Join(heavyRoot, usbStageName)
		defer func() { _ = removeAllConfined(usbPluginRoot, usbStageName) }()
	}
	pkg, config := filepath.Join(heavyStage, "pkg"), filepath.Join(stage, "config")
	var report *rpkg.Report
	if isUSB {
		if err := os.MkdirAll(pkg, 0o755); err != nil {
			return failInPlace(err)
		}
		report, err = rpkg.ExtractWithOptions(ctx, r, size, pkg, pubKey, rpkg.ExtractOptions{
			MaxPackage:       USBMaxPackage,
			MaxExpanded:      min(int64(USBMaxExpanded), budget),
			MaxFiles:         rpkg.DefaultMaxFiles,
			AllocBlockSize:   32768,
			TolerateChmodErr: !usbExecCap,
		})
	} else {
		report, err = rpkg.ExtractWithOptions(ctx, r, size, pkg, pubKey, rpkg.ExtractOptions{
			MaxPackage:     rpkg.MaxPackage,
			MaxExpanded:    min(int64(rpkg.MaxExpanded), budget),
			MaxFiles:       rpkg.DefaultMaxFiles,
			AllocBlockSize: 4096,
		})
	}
	if err != nil {
		return failInPlace(err)
	}
	if report.SHA256 != rep.SHA256 {
		return failInPlace(errors.New("安装包内容已变更"))
	}
	if isUSB {
		// M8: re-verify 64 MiB free space floor AFTER extraction and BEFORE committing slot swap.
		freeAfter, ferr := m.o.USBFree(usbMount)
		if ferr != nil || freeAfter < USBFloorBytes {
			return failInPlace(newSpaceErrorf("USB 可用空间不足，解压后低于 64 MiB 安全底线，已中止写入"))
		}
		if err := usbPluginRoot.Mkdir("data", 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return failInPlace(err)
		}
	} else {
		dataDir := filepath.Join(heavyRoot, "data")
		if err := os.MkdirAll(dataDir, 0755); err != nil {
			return failInPlace(err)
		}
	}
	var entrySHA string
	var fileDigests map[string]string
	if isUSB {
		if sr, serr := OpenStorageDir(usbPluginRoot, filepath.ToSlash(filepath.Join(usbStageName, "pkg")), false); serr != nil {
			return failInPlace(serr)
		} else {
			fileDigests, err = computeDirDigestsInRoot(sr, rpkg.DefaultMaxFiles, USBMaxExpanded)
			_ = sr.Close()
			if err != nil {
				return failInPlace(err)
			}
			if rel := entryFileRel(rep.Manifest); rel != "" {
				var ok bool
				entrySHA, ok = fileDigests[rel]
				if !ok || entrySHA == "" {
					return failInPlace(fmt.Errorf("%w: 入口文件缺失", ErrUSBIntegrity))
				}
			}
		}
	} else {
		// Keep one compact checksum on flash, including the expanded entry for
		// packages whose install-time decompression changes the file set.
		fileDigests = rep.FileDigests
		if rep.Manifest.EntryMode == rpkg.EntryModeXZRuntime {
			entrySHA = fileDigests[entryFileRel(rep.Manifest)]
		} else if rep.Manifest.Entry != "" && fileDigests[rep.Manifest.Entry] == "" {
			root, e := os.OpenRoot(pkg)
			if e != nil {
				return failInPlace(e)
			}
			fileDigests, err = computeDirDigestsInRoot(root, rpkg.DefaultMaxFiles, rpkg.MaxExpanded)
			root.Close()
			if err != nil {
				return failInPlace(err)
			}
		}
	}
	if err := os.Mkdir(config, 0700); err != nil {
		return failInPlace(err)
	}
	if existing != nil {
		if err := m.copyConfigLocked(m.configDir(id), config); err != nil {
			return failInPlace(err)
		}
	}
	var oldSecrets []string
	removedAnySecret := false
	if existing != nil {
		oldSecrets = unionStrings(existing.rec.SecretKeys, schemaSecretKeys(existing.rec.TrustedSchema))
		oldSecrets = unionStrings(oldSecrets, schemaSecretKeys(existing.schema))
		newSecretSet := map[string]bool{}
		for _, k := range schemaSecretKeys(rep.Schema) {
			newSecretSet[k] = true
		}
		for _, k := range oldSecrets {
			if !newSecretSet[k] {
				removedAnySecret = true
				break
			}
		}
		if removedAnySecret {
			// H3: delete previously generated config files, legacy pkg/templates outputs,
			// and legacy main.json so historical secrets never survive in ConfigBundle or PreserveMain.
			toDelete := map[string]bool{"main.json": true}
			for _, gf := range existing.rec.GeneratedConfigFiles {
				if clean, cerr := rpkg.SafeRelPath(gf); cerr == nil {
					toDelete[clean] = true
				}
			}
			legacyTpls, terr := m.legacyTemplateOutputsLocked(id, usbPluginRoot)
			if terr != nil {
				return failInPlace(terr)
			}
			for _, gf := range legacyTpls {
				toDelete[gf] = true
			}
			for rel := range toDelete {
				if rerr := os.Remove(filepath.Join(config, filepath.FromSlash(rel))); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					return failInPlace(rerr)
				}
			}
		}
	}
	for _, cf := range rep.Manifest.ConfigFiles {
		dst := filepath.Join(config, cf.Name)
		if _, err := os.Stat(dst); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return failInPlace(err)
		}
		seed := []byte(cf.Default)
		if len(seed) == 0 {
			seed, err = os.ReadFile(filepath.Join(pkg, "defaults", cf.Name))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return failInPlace(err)
			}
		}
		if err := m.checkFlashLocked(int64(len(seed)) + 8192); err != nil {
			return failInPlace(err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return failInPlace(err)
		}
		if err := os.WriteFile(dst, seed, 0600); err != nil {
			return failInPlace(err)
		}
	}

	rec := &pluginRecord{
		ID:              id,
		Manifest:        rep.Manifest,
		packageSource:   packageSource{SignatureStatus: rep.SignatureStatus, Publisher: rep.Publisher, MarketRepo: marketRepo, MarketAssetID: marketAsset},
		PackageSHA256:   rep.SHA256,
		EntrySHA256:     entrySHA,
		TrustedSchema:   cloneUISchema(rep.Schema),
		SchemaRecorded:  true,
		SecretKeys:      schemaSecretKeys(rep.Schema),
		StorageLocation: target,
		USBVolumeID:     usbVolID,
		InstalledAt:     m.o.Now().UTC().Format(time.RFC3339),
	}
	rec.TreeSHA256 = treeChecksum(fileDigests)
	if isUSB {
		rec.TrustedManifest = cloneManifest(&rep.Manifest)
		rec.InstalledFileDigests = fileDigests
	}
	if rep.SignatureStatus == rpkg.SigVerified && rep.Manifest.Files != nil {
		rec.PublisherPubKey = append(ed25519.PublicKey(nil), pubKey...)
	}
	vals := rpkg.Defaults(rep.Schema)
	if existing != nil {
		rec.Autostart = existing.rec.Autostart
		rec.Network = existing.rec.Network
		rec.MCPEnabled = existing.rec.MCPEnabled
		rec.CustomIcon = existing.rec.CustomIcon
		rec.CustomIconHash = existing.rec.CustomIconHash
		rec.AutoUpdate = existing.rec.AutoUpdate && rec.trustedMarket() && existing.rec.Publisher == rec.Publisher && rec.MarketRepo == existing.rec.MarketRepo
		if !removedAnySecret {
			rec.GeneratedConfigFiles = slices.Clone(existing.rec.GeneratedConfigFiles)
		}
		if !inPlace {
			rec.PreviousSource = existing.rec.packageSource
			rec.PreviousVersion = existing.rec.Manifest.Version
			rec.PreviousSHA = existing.rec.PackageSHA256
			rec.PrevEntrySHA256 = existing.rec.EntrySHA256
			if isUSB {
				if existing.rec.TrustedManifest != nil {
					rec.PrevManifest = cloneManifest(existing.rec.TrustedManifest)
				} else {
					rec.PrevManifest = cloneManifest(&existing.rec.Manifest)
				}
				rec.PrevFileDigests = maps.Clone(existing.rec.InstalledFileDigests)
			}
			if existing.rec.TrustedSchema != nil {
				rec.PrevSchema = cloneUISchema(existing.rec.TrustedSchema)
			} else {
				rec.PrevSchema = cloneUISchema(existing.schema)
			}
			rec.PrevSecretKeys = slices.Clone(existing.rec.SecretKeys)
			rec.PrevGeneratedConfigFiles = slices.Clone(existing.rec.GeneratedConfigFiles)
		}
		// H3: scrub deleted keys and downgraded secret->text keys on upgrade.
		vals = scrubValuesForSchemaUpgrade(existing.values, existing.schema, oldSecrets, rep.Schema)
	} else {
		rec.MCPEnabled = rep.Manifest.MCP != nil && rep.Manifest.MCP.ExposeStatus
		if ns := rep.Manifest.Network; ns != nil {
			dnsTaken, redirTaken := false, false
			for _, other := range m.plugins {
				if other == nil || other.rec == nil {
					continue
				}
				if !(other.proc.alive() || other.rec.Autostart) {
					continue
				}
				norm := normalizeNetworkConfig(other.rec.Network)
				if norm.DNSScope == "lan" {
					dnsTaken = true
				}
				if norm.RedirectScope == "lan" {
					redirTaken = true
				}
			}
			wantDNS := declaresDNSHook(ns)
			wantRedir := declaresRedirectHook(ns)
			if wantDNS && wantRedir {
				if !dnsTaken && !redirTaken {
					rec.Network.DNSScope = "lan"
					rec.Network.RedirectScope = "lan"
				} else {
					rec.Network.DNSScope = "off"
					rec.Network.RedirectScope = "off"
				}
			} else {
				if wantDNS {
					if !dnsTaken {
						rec.Network.DNSScope = "lan"
					} else {
						rec.Network.DNSScope = "off"
					}
				}
				if wantRedir {
					if !redirTaken {
						rec.Network.RedirectScope = "lan"
					} else {
						rec.Network.RedirectScope = "off"
					}
				}
			}
		}
	}
	if err := m.saveValuesLocked(filepath.Join(stage, "values.json"), vals); err != nil {
		return failInPlace(err)
	}
	if !inPlace && existing != nil && existing.proc != nil {
		if err := m.stopLocked(ctx, existing); err != nil {
			if existing.proc == nil || !existing.proc.alive() {
				stoppedExisting = true
			}
			return failInPlace(err)
		}
		stoppedExisting = true
	}
	mp := &managedPlugin{
		rec:    rec,
		schema: rep.Schema,
		values: vals,
		logs:   newLogRing(logBufferBytes),
		state:  "stopped",
		etag:   newNonce(),
	}
	if existing != nil {
		mp.logs = existing.logs
		mp.gen = existing.gen
	}
	if err := m.switchVersionLocked(mp, heavyStage, stage, false, inPlace); err != nil {
		return failInPlace(err)
	}
	// Evict superseded version's unreferenced .exec-cache before starting the
	// new binary so upgrades avoid a double-peak in tmpfs and wasted retries.
	m.pruneExecCacheLocked()
	m.emitEvent("plugin.install", "success")

	// Auto-restart if previously running; rollback automatically on immediate failure.
	if wasRunning {
		if err := m.startLocked(ctx, mp); err != nil {
			if err == context.Canceled {
				return m.itemLocked(mp), err
			}
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rbCancel()
			if inPlace {
				if ramBak != "" {
					rbErr := restoreFromRAM(rbCtx)
					m.publishLocked()
					if rbErr != nil {
						return m.itemLocked(m.plugins[id]), fmt.Errorf("新版本启动失败，且从内存备份恢复旧版 v%s 失败: %w", oldVer, errors.Join(err, rbErr))
					}
					return m.itemLocked(existing), fmt.Errorf("新版本启动失败，已自动从内存备份恢复旧版 v%s: %w", oldVer, err)
				}
				m.publishLocked()
				return m.itemLocked(mp), fmt.Errorf("新版本已就地替换，但启动失败（请查看日志）: %w", err)
			}
			if isUSBRecord(mp.rec) && !m.pluginDirsLocked(mp.rec).usbOK {
				mp.state = "waiting_usb"
				mp.lastErr = ""
				mp.etag = newNonce()
				m.publishLocked()
				return m.itemLocked(mp), err
			}
			rbErr := m.rollbackLocked(rbCtx, mp, false)
			if rbErr == nil {
				rbErr = m.startLocked(rbCtx, mp)
			}
			m.publishLocked()
			if rbErr != nil {
				return m.itemLocked(mp), fmt.Errorf("升级失败，旧版恢复失败: %w", errors.Join(err, rbErr))
			}
			return m.itemLocked(mp), fmt.Errorf("新版本启动失败，已自动回退至 %s: %w", mp.rec.Manifest.Version, err)
		}
	}
	// After a healthy dual-slot upgrade, reclaim large or low-headroom rollback snapshots automatically.
	if !inPlace && existing != nil {
		var prevPkgBytes int64
		if isUSB {
			if pr, perr := OpenStorageDir(usbPluginRoot, "pkg.prev", false); perr == nil {
				prevPkgBytes = dirSizeBytesInRoot(pr)
				_ = pr.Close()
			}
		} else {
			prevPkgBytes = util.DirSizeBytes(filepath.Join(heavyRoot, "pkg.prev"))
		}
		freeNow, freeErr := freeFn(freePath)
		shouldReclaim := (!isUSB && prevPkgBytes >= autoReclaimPrevMinBytes) || (freeErr == nil && freeNow < floor+autoReclaimHeadroomBytes)
		if shouldReclaim {
			if isUSB {
				_ = removeAllConfined(usbPluginRoot, "pkg.prev")
			} else {
				_ = os.RemoveAll(filepath.Join(heavyRoot, "pkg.prev"))
			}
			_ = os.RemoveAll(filepath.Join(internalRoot, "config.prev"))
			_ = os.RemoveAll(filepath.Join(internalRoot, "values.json.prev"))
			mp.rec.PreviousVersion = ""
			mp.rec.PreviousSHA = ""
			mp.rec.PrevEntrySHA256 = ""
			mp.rec.PrevManifest = nil
			mp.rec.PrevFileDigests = nil
			mp.rec.PrevSchema = nil
			mp.rec.PrevSecretKeys = nil
			mp.rec.PrevGeneratedConfigFiles = nil
			mp.rec.PreviousSource = packageSource{}
			_ = m.saveLocked()
		}
	}
	if auto != nil {
		mp.updateStatus = "updated"
		mp.latestVersion = ""
	}
	m.pruneExecCacheLocked()
	m.publishLocked()
	return m.itemLocked(mp), nil
}

// InstallScript creates or updates an inline shell-script service plugin.
func (m *Manager) InstallScript(ctx context.Context, spec ScriptSpec) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		id = "custom-script"
	}
	if !rpkg.ValidID(id) {
		return Item{}, fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = id
	}
	if r := []rune(name); len(r) > 64 {
		name = string(r[:64])
	}
	runScript := strings.ReplaceAll(spec.RunScript, "\r\n", "\n")
	if strings.TrimSpace(runScript) == "" {
		return Item{}, errors.New("启动脚本不能为空")
	}
	if strings.ContainsRune(runScript, 0) {
		return Item{}, errors.New("启动脚本包含非法空字节")
	}
	if !strings.HasPrefix(runScript, "#!") {
		runScript = "#!/bin/sh\n" + runScript
	}
	if len(runScript) > maxRunScriptBytes {
		return Item{}, errors.New("启动脚本超过 32 KiB 限制")
	}
	stopScript := strings.ReplaceAll(spec.StopScript, "\r\n", "\n")
	if strings.TrimSpace(stopScript) == "" {
		stopScript = ""
	} else {
		if strings.ContainsRune(stopScript, 0) {
			return Item{}, errors.New("停止脚本包含非法空字节")
		}
		if !strings.HasPrefix(stopScript, "#!") {
			stopScript = "#!/bin/sh\n" + stopScript
		}
		if len(stopScript) > maxStopScriptBytes {
			return Item{}, errors.New("停止脚本超过 16 KiB 限制")
		}
	}
	configRaw := strings.ReplaceAll(spec.ConfigRaw, "\r\n", "\n")
	if strings.ContainsRune(configRaw, 0) {
		return Item{}, errors.New("配置内容包含非法空字节")
	}
	if len(configRaw) > maxConfigRawBytes {
		return Item{}, errors.New("配置内容超过 64 KiB 限制")
	}
	configFile := strings.TrimSpace(spec.ConfigFile)
	if configFile == "" && configRaw != "" {
		configFile = "config.conf"
	}
	if configFile != "" {
		clean, err := rpkg.SafeRelPath(configFile)
		if err != nil {
			return Item{}, fmt.Errorf("配置文件路径无效: %w", err)
		}
		configFile = clean
	}
	memMB := spec.MemoryMB
	if memMB == 0 {
		memMB = 32
	}
	if memMB < 0 || memMB > 512 {
		return Item{}, fmt.Errorf("内存上限 %d MiB 超出范围 (0..512)", memMB)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	existing := m.plugins[id]
	if spec.CreateOnly && existing != nil {
		return Item{}, fmt.Errorf("插件 ID %q 已存在，请更换 ID 或编辑现有脚本", id)
	}
	if existing != nil && (existing.startDone != nil || existing.stopping || existing.reloading) {
		return Item{}, ErrBusy
	}
	if existing != nil && !existing.rec.InlineScript {
		return Item{}, errors.New("该 ID 已由 .rpkg 插件包占用，请通过上传新包升级或先卸载")
	}
	if existing != nil && isUSBRecord(existing.rec) {
		return Item{}, errors.New("请先将脚本插件迁回机内再编辑")
	}
	rev := int64(1)
	if existing != nil {
		rev = existing.rec.Manifest.Revision + 1
	}
	manifest := rpkg.Manifest{
		Format:      rpkg.FormatVersion,
		ID:          id,
		Name:        name,
		Version:     "1.0.0",
		Revision:    rev,
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindService,
		Entry:       "bin/run.sh",
		ConfigFile:  configFile,
		MemoryMB:    memMB,
		CPUAffinity: spec.CPUAffinity,
		Restart:     "on_failure",
	}
	if stopScript != "" {
		manifest.Stop = "bin/stop.sh"
	}
	if configFile != "" {
		manifest.ConfigFiles = []rpkg.ConfigFile{{Name: configFile}}
	}
	if err := manifest.NormalizeAndValidate(); err != nil {
		return Item{}, err
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Item{}, err
	}
	totalBytes := int64(len(manifestJSON)) + int64(len(runScript)) + int64(len(stopScript)) + int64(len(configRaw))
	if err := m.checkFlashLocked(totalBytes + 64*1024); err != nil {
		return Item{}, err
	}

	root := m.pluginRoot(id)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return Item{}, err
	}
	stage, err := os.MkdirTemp(root, ".stage-*")
	if err != nil {
		return Item{}, err
	}
	defer os.RemoveAll(stage)
	pkg, cfg := filepath.Join(stage, "pkg"), filepath.Join(stage, "config")
	if err := os.MkdirAll(filepath.Join(pkg, "bin"), 0o755); err != nil {
		return Item{}, err
	}
	if err := os.WriteFile(filepath.Join(pkg, "manifest.json"), manifestJSON, 0o600); err != nil {
		return Item{}, err
	}
	if err := os.WriteFile(filepath.Join(pkg, "bin", "run.sh"), []byte(runScript), 0o755); err != nil {
		return Item{}, err
	}
	if stopScript != "" {
		if err := os.WriteFile(filepath.Join(pkg, "bin", "stop.sh"), []byte(stopScript), 0o755); err != nil {
			return Item{}, err
		}
	}
	if err := os.MkdirAll(m.dataDir(id), 0o755); err != nil {
		return Item{}, err
	}
	if err := os.Mkdir(cfg, 0o700); err != nil {
		return Item{}, err
	}
	if existing != nil {
		if err := m.copyConfigLocked(m.configDir(id), cfg); err != nil {
			return Item{}, err
		}
	}
	if existing != nil && configFile == "" && existing.rec.Manifest.ConfigFile != "" {
		if oldCfg, err := rpkg.SafeRelPath(existing.rec.Manifest.ConfigFile); err == nil {
			_ = os.Remove(filepath.Join(cfg, filepath.FromSlash(oldCfg)))
		}
	}
	if configFile != "" {
		dst := filepath.Join(cfg, filepath.FromSlash(configFile))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return Item{}, err
		}
		if err := os.WriteFile(dst, []byte(configRaw), 0o600); err != nil {
			return Item{}, err
		}
	}

	sumBuf := make([]byte, 0, len(manifestJSON)+len(runScript)+len(stopScript))
	sumBuf = append(sumBuf, manifestJSON...)
	sumBuf = append(sumBuf, runScript...)
	sumBuf = append(sumBuf, stopScript...)
	rec := &pluginRecord{
		ID:             id,
		Manifest:       manifest,
		packageSource:  packageSource{SignatureStatus: rpkg.SigUnsigned, InlineScript: true},
		PackageSHA256:  rpkg.Digest(sumBuf),
		SchemaRecorded: true,
		Autostart:      spec.Autostart,
		InstalledAt:    m.o.Now().UTC().Format(time.RFC3339),
	}
	digests := map[string]string{"manifest.json": rpkg.Digest(manifestJSON), "bin/run.sh": rpkg.Digest([]byte(runScript))}
	if stopScript != "" {
		digests["bin/stop.sh"] = rpkg.Digest([]byte(stopScript))
	}
	rec.TreeSHA256 = treeChecksum(digests)
	vals := map[string]any{}
	wasRunning := existing != nil && existing.proc.alive()
	prevAutostart := false
	if existing != nil {
		prevAutostart = existing.rec.Autostart
		rec.Network = existing.rec.Network
		rec.MCPEnabled = existing.rec.MCPEnabled
		rec.CustomIcon = existing.rec.CustomIcon
		rec.CustomIconHash = existing.rec.CustomIconHash
		rec.PreviousSource = existing.rec.packageSource
		rec.PreviousVersion = existing.rec.Manifest.Version
		rec.PreviousSHA = existing.rec.PackageSHA256
		vals = existing.values
	}
	if err := m.saveValuesLocked(filepath.Join(stage, "values.json"), vals); err != nil {
		return Item{}, err
	}
	if existing != nil && existing.proc != nil {
		if err := m.stopLocked(ctx, existing); err != nil {
			return Item{}, err
		}
	}
	mp := &managedPlugin{
		rec:    rec,
		values: vals,
		logs:   newLogRing(logBufferBytes),
		state:  "stopped",
		etag:   newNonce(),
	}
	if existing != nil {
		mp.logs = existing.logs
		mp.gen = existing.gen
	}
	if err := m.switchVersionLocked(mp, stage, stage, false, false); err != nil {
		if wasRunning && existing != nil {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = m.startLocked(rbCtx, existing)
			rbCancel()
			m.publishLocked()
		}
		return Item{}, err
	}
	m.emitEvent("plugin.install", "success")

	if wasRunning {
		if err := m.startLocked(ctx, mp); err != nil {
			if err == context.Canceled {
				return m.itemLocked(mp), err
			}
			rbErr := m.rollbackLocked(ctx, mp, false)
			if rbErr == nil {
				mp.rec.Autostart = prevAutostart
				rbErr = m.saveLocked()
			}
			if rbErr == nil {
				rbErr = m.startLocked(ctx, mp)
			}
			m.publishLocked()
			if rbErr != nil {
				return m.itemLocked(mp), fmt.Errorf("脚本重启失败，旧版恢复失败: %w", errors.Join(err, rbErr))
			}
			return m.itemLocked(mp), fmt.Errorf("新脚本启动失败，已自动回退至旧版本: %w", err)
		}
	}
	m.publishLocked()
	return m.itemLocked(mp), nil
}

func (m *Manager) saveValuesLocked(path string, vals map[string]any) error {
	if vals == nil {
		vals = map[string]any{}
	}
	b, err := json.MarshalIndent(vals, "", "  ")
	if err != nil {
		return err
	}
	if err := m.checkFlashLocked(int64(len(b)) + 8192); err != nil {
		return err
	}
	return util.AtomicWriteFile(path, b, 0600)
}

// Configure updates plugin form values, raw config files, network hooks, and flags.
func (m *Manager) Configure(ctx context.Context, id string, patch ConfigPatch) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	return m.configureLocked(ctx, p, patch)
}

// ApplyRecipeConfig atomically applies a backup recipe's flags, network hooks,
// and non-secret form values under Manager's lock. Existing secrets on the
// target plugin are always preserved.
func (m *Manager) ApplyRecipeConfig(ctx context.Context, id string, expectedETag string, values map[string]any, netCfg *NetworkConfig, autostart, mcpEnabled, autoUpdate *bool) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if p.startDone != nil || p.stopping || p.reloading {
		return Item{}, ErrBusy
	}
	if expectedETag != "" && p.etag != expectedETag {
		return Item{}, fmt.Errorf("%w: 插件配置已变更，请刷新后重试", ErrBusy)
	}
	if len(values) > 0 && p.schema == nil {
		return Item{}, errors.New("当前插件未提供配置表单定义，已拒绝写入配方值")
	}
	patch := ConfigPatch{
		Autostart:  autostart,
		MCPEnabled: mcpEnabled,
		AutoUpdate: autoUpdate,
	}
	if netCfg != nil {
		cp := NetworkConfig{
			DNSScope:      netCfg.DNSScope,
			RedirectScope: netCfg.RedirectScope,
			Devices:       slices.Clone(netCfg.Devices),
		}
		patch.Network = &cp
	}
	if p.schema != nil && len(values) > 0 {
		secretSet := map[string]bool{}
		for _, k := range p.rec.SecretKeys {
			if k != "" {
				secretSet[k] = true
			}
		}
		for _, k := range schemaSecretKeys(p.schema) {
			secretSet[k] = true
		}
		declared := map[string]rpkg.UIField{}
		for _, f := range p.schema.AllFields() {
			declared[f.Key] = f
		}
		filtered := make(map[string]any, len(values))
		for k, v := range values {
			if secretSet[k] {
				continue
			}
			if _, ok := declared[k]; !ok {
				continue
			}
			filtered[k] = v
		}
		if len(filtered) > 0 {
			patch.Values = filtered
		}
	}
	return m.configureLocked(ctx, p, patch)
}

func (m *Manager) configureLocked(ctx context.Context, p *managedPlugin, patch ConfigPatch) (Item, error) {
	id := p.rec.ID
	if p.startDone != nil || p.stopping || p.reloading {
		return Item{}, ErrBusy
	}
	running := p.state == "running" && p.proc != nil && p.proc.alive()
	prevRec := *p.rec
	prevRec.Network.Devices = append([]string(nil), p.rec.Network.Devices...)
	prevRec.SecretKeys = slices.Clone(p.rec.SecretKeys)
	prevRec.GeneratedConfigFiles = slices.Clone(p.rec.GeneratedConfigFiles)
	prevNet := normalizeNetworkConfig(prevRec.Network)
	prevVals := maps.Clone(p.values)
	prevETag := p.etag
	configChanged := patch.Values != nil || len(patch.Files) > 0
	netChanged := false
	var candidateNet NetworkConfig
	if patch.Network != nil {
		candidateNet = normalizeNetworkConfig(*patch.Network)
		netChanged = candidateNet.DNSScope != prevNet.DNSScope ||
			candidateNet.RedirectScope != prevNet.RedirectScope ||
			!slices.Equal(candidateNet.Devices, prevNet.Devices)
		// M12: check network scope conflicts BEFORE persisting any config changes.
		if (running || patch.Restart) && netChanged {
			if err := m.checkNetworkScopeConflictsForLocked(p, candidateNet); err != nil {
				return Item{}, err
			}
		}
	}
	var writeSize int64
	for _, content := range patch.Files {
		writeSize += int64(len(content)) + 4096
	}
	if err := m.checkFlashLocked(writeSize + 8192); err != nil {
		return Item{}, err
	}
	var validated map[string]any
	if patch.Values != nil {
		var err error
		validated, err = rpkg.ValidateValues(p.schema, patch.Values, p.values)
		if err != nil {
			return Item{}, err
		}
	}
	if len(patch.Files) > 0 {
		allowed := map[string]bool{}
		for _, cf := range p.rec.Manifest.ConfigFiles {
			allowed[cf.Name] = true
		}
		for name, content := range patch.Files {
			clean, err := rpkg.SafeRelPath(name)
			if err != nil {
				return Item{}, err
			}
			if len(allowed) > 0 && !allowed[clean] {
				return Item{}, fmt.Errorf("未声明的配置文件 %q", clean)
			}
			if len(content) > 2<<20 {
				return Item{}, errors.New("配置文件超过 2 MiB 限制")
			}
			if err := m.checkFlashLocked(int64(len(content)) + 8192); err != nil {
				return Item{}, err
			}
		}
	}
	// M12: snapshot on-disk values.json and config/ files before mutating so any
	// later write, render, save, reload, network, or restart failure rolls back cleanly.
	var (
		hasPrevValues   bool
		prevValuesBytes []byte
		prevConfigSnap  map[string]cfgFileSnap
	)
	if patch.Values != nil {
		if b, err := os.ReadFile(m.valuesPath(id)); err == nil {
			hasPrevValues = true
			prevValuesBytes = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return Item{}, err
		}
	}
	if configChanged {
		var snapErr error
		prevConfigSnap, snapErr = snapshotConfigDir(m.configDir(id))
		if snapErr != nil {
			return Item{}, snapErr
		}
	}
	rollbackConfig := func(rbErr error, restartOld bool, reapplyLive bool) (Item, error) {
		*p.rec = prevRec
		p.values = prevVals
		p.etag = prevETag
		if patch.Values != nil {
			if hasPrevValues {
				_ = util.AtomicWriteFile(m.valuesPath(id), prevValuesBytes, 0o600)
			} else {
				_ = os.Remove(m.valuesPath(id))
			}
		}
		if configChanged {
			_ = restoreConfigDir(m.configDir(id), prevConfigSnap)
		}
		_ = m.saveLocked()
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer rbCancel()
		didStart := false
		if reapplyLive && p.proc != nil && p.proc.alive() {
			if p.rec.Manifest.Reload == "sighup" {
				if sigErr := killProcessGroup(p.proc.pid, syscall.SIGHUP); sigErr != nil {
					rbErr = errors.Join(rbErr, fmt.Errorf("恢复旧配置重载失败: %w", sigErr))
				}
			} else {
				if stopErr := m.stopLocked(rbCtx, p); stopErr != nil {
					rbErr = errors.Join(rbErr, fmt.Errorf("恢复旧配置停止失败: %w", stopErr))
				} else if m.plugins[id] == p && !(isUSBRecord(p.rec) && !m.pluginDirsLocked(p.rec).usbOK) {
					didStart = true
					if startErr := m.startLocked(rbCtx, p); startErr != nil {
						rbErr = errors.Join(rbErr, fmt.Errorf("恢复旧配置重启失败: %w", startErr))
					}
				}
			}
		} else if restartOld && (p.proc == nil || !p.proc.alive()) {
			if !(isUSBRecord(p.rec) && !m.pluginDirsLocked(p.rec).usbOK) {
				didStart = true
				if startErr := m.startLocked(rbCtx, p); startErr != nil {
					rbErr = errors.Join(rbErr, fmt.Errorf("恢复旧配置重启失败: %w", startErr))
				}
			}
		}
		if !didStart && running && netChanged {
			if prevNet.DNSScope == "lan" || prevNet.DNSScope == "devices" || prevNet.RedirectScope == "lan" || prevNet.RedirectScope == "devices" {
				_ = m.syncNetworkLocked(rbCtx, p)
			} else {
				_ = m.detachNetworkLocked(rbCtx, id)
			}
		}
		p.etag = prevETag
		p.lastErr = rbErr.Error()
		m.publishLocked()
		return m.itemLocked(p), rbErr
	}

	if patch.Values != nil {
		if err := m.saveValuesLocked(m.valuesPath(id), validated); err != nil {
			return Item{}, err
		}
		p.values = validated
		p.rec.SecretKeys = unionStrings(p.rec.SecretKeys, schemaSecretKeys(p.schema))
	}
	if len(patch.Files) > 0 {
		for name, content := range patch.Files {
			clean, err := rpkg.SafeRelPath(name)
			if err != nil {
				return rollbackConfig(err, false, false)
			}
			dst := filepath.Join(m.configDir(id), filepath.FromSlash(clean))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return rollbackConfig(err, false, false)
			}
			if err := util.AtomicWriteFile(dst, []byte(content), 0o600); err != nil {
				return rollbackConfig(err, false, false)
			}
		}
	}
	if patch.Autostart != nil {
		p.rec.Autostart = *patch.Autostart
	}
	if patch.MCPEnabled != nil {
		p.rec.MCPEnabled = *patch.MCPEnabled
	}
	if patch.AutoUpdate != nil {
		p.rec.AutoUpdate = *patch.AutoUpdate && p.rec.trustedMarket()
	}
	if patch.Network != nil {
		p.rec.Network = candidateNet
	}
	p.etag = newNonce()
	if err := m.saveLocked(); err != nil {
		return rollbackConfig(err, false, false)
	}

	// Re-render templates only when values/files changed & reconcile live state.
	if configChanged {
		if !isUSBRecord(p.rec) || m.pluginDirsLocked(p.rec).usbOK {
			if err := m.renderConfigLocked(p); err != nil {
				return rollbackConfig(err, false, false)
			}
		}
	}
	running = p.state == "running" && p.proc != nil && p.proc.alive()
	if running {
		if patch.Restart {
			reloaded := false
			if configChanged && p.rec.Manifest.Reload != "" {
				if p.rec.Manifest.Reload == "sighup" {
					if err := killProcessGroup(p.proc.pid, syscall.SIGHUP); err == nil {
						reloaded = true
					}
				} else {
					dirs := m.pluginDirsLocked(p.rec)
					if dirs.usbOK {
						// M16: run synchronous reload script WITHOUT holding m.mu to avoid /v1/summary deadlock.
						manifest := p.rec.Manifest
						reloadCmd := manifest.Reload
						vars := m.pluginVarsWithDirs(manifest, p.notifyToken, p.ports, p.depDir, p.depBin, dirs)
						logs := p.logs
						execCap := dirs.execCapable
						myGen := p.gen
						myProc := p.proc
						var cmdPath, cacheDigest string
						var rerr error
						if isUSBRecord(p.rec) {
							expManifest := p.rec.TrustedManifest
							if expManifest == nil {
								expManifest = &p.rec.Manifest
							}
							if _, _, verr := m.verifyUSBSlotWithDigestsLocked(p.rec, "pkg", expManifest, p.rec.InstalledFileDigests, p.rec.EntrySHA256, reloadCmd); verr != nil {
								rerr = verr
							} else if execCap {
								cmdPath = filepath.Join(vars["RPKG_PKG_DIR"], filepath.FromSlash(reloadCmd))
							} else {
								cmdPath, cacheDigest, rerr = m.stageUSBExecPathLocked(ctx, p.rec, reloadCmd, "")
							}
						} else if execCap {
							cmdPath = filepath.Join(vars["RPKG_PKG_DIR"], filepath.FromSlash(reloadCmd))
						} else {
							cmdPath, cacheDigest, rerr = m.resolveExecPathLocked(ctx, vars["RPKG_PKG_DIR"], reloadCmd, "", false)
						}
						if rerr == nil && cmdPath != "" {
							m.pinCacheDigestLocked(cacheDigest)
							p.reloading = true
							m.mu.Unlock()
							res := runOneShotAt(ctx, manifest, cmdPath, nil, vars, 5*time.Second)
							if res.Output != "" {
								_, _ = logs.Write([]byte(res.Output))
							}
							m.mu.Lock()
							p.reloading = false
							m.unpinCacheDigestLocked(cacheDigest)
							if m.plugins[id] != p || p.gen != myGen || p.proc != myProc {
								return m.itemLocked(p), context.Canceled
							}
							if res.OK {
								reloaded = true
							}
						}
					}
				}
			}
			if reloaded {
				if netChanged {
					if err := m.syncNetworkLocked(ctx, p); err != nil {
						return rollbackConfig(err, false, true)
					}
				}
			} else {
				if err := m.stopLocked(ctx, p); err != nil {
					return rollbackConfig(err, p.proc == nil || !p.proc.alive(), false)
				}
				if m.plugins[id] != p {
					return Item{}, context.Canceled
				}
				p.crashes = nil
				p.retryAt = time.Time{}
				if err := m.startLocked(ctx, p); err != nil {
					if err == context.Canceled {
						return m.itemLocked(p), err
					}
					return rollbackConfig(err, true, false)
				}
			}
		} else if netChanged {
			if err := m.syncNetworkLocked(ctx, p); err != nil {
				return rollbackConfig(err, false, false)
			}
		}
	} else if patch.Restart && p.rec.Manifest.Kind != rpkg.KindPage && p.rec.Manifest.Kind != rpkg.KindRuntime {
		p.crashes = nil
		p.retryAt = time.Time{}
		if err := m.startLocked(ctx, p); err != nil {
			if configChanged || netChanged || patch.Autostart != nil || patch.MCPEnabled != nil || patch.AutoUpdate != nil {
				return rollbackConfig(err, false, false)
			}
			m.publishLocked()
			return m.itemLocked(p), err
		}
	}
	if p.rec.Manifest.Kind == rpkg.KindTask && p.rec.Manifest.Schedule != "" {
		if p.rec.Autostart {
			if sched, err := rpkg.ParseSchedule(p.rec.Manifest.Schedule); err == nil && p.nextRunAt.IsZero() {
				p.nextRunAt = sched.Next(m.o.Now())
			}
		} else {
			p.nextRunAt = time.Time{}
		}
	}
	m.publishLocked()
	return m.itemLocked(p), nil
}

func normalizeNetworkConfig(nc NetworkConfig) NetworkConfig {
	switch strings.ToLower(strings.TrimSpace(nc.DNSScope)) {
	case "lan", "devices":
		nc.DNSScope = strings.ToLower(strings.TrimSpace(nc.DNSScope))
	default:
		nc.DNSScope = "off"
	}
	switch strings.ToLower(strings.TrimSpace(nc.RedirectScope)) {
	case "lan", "devices":
		nc.RedirectScope = strings.ToLower(strings.TrimSpace(nc.RedirectScope))
	default:
		nc.RedirectScope = "off"
	}
	var clean []string
	seen := map[string]bool{}
	for _, d := range nc.Devices {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		clean = append(clean, d)
	}
	nc.Devices = clean
	return nc
}

func (m *Manager) renderConfigLocked(p *managedPlugin) error {
	return m.renderConfigWithVarsLocked(p, p.ports, p.depDir, p.depBin)
}

func (m *Manager) renderConfigWithVarsLocked(p *managedPlugin, ap activePorts, depDir, depBin string) error {
	dirs := m.pluginDirsLocked(p.rec)
	if !dirs.usbOK {
		return ErrUSBUnavailable
	}
	extra := map[string]string{
		"RPKG_ID":           p.rec.ID,
		"RPKG_DATA_DIR":     dirs.dataDir,
		"RPKG_RUNTIME_DIR":  m.runtimeDir(p.rec.ID),
		"RPKG_LAN_IP":       m.o.LANIP.String(),
		"RPKG_LAN_BRIDGE":   m.o.LANBridge,
		"RPKG_STORAGE_TIER": dirs.storageTier,
	}
	if dirs.usbDir != "" {
		extra["RPKG_USB_DIR"] = dirs.usbDir
	}
	if box := strings.TrimSpace(m.o.BuiltinBoxPath); box != "" {
		extra["RPKG_BUILTIN_BOX"] = box
	}
	if depDir != "" {
		extra["RPKG_DEP_DIR"] = depDir
	}
	if depBin != "" {
		extra["RPKG_DEP_BIN"] = depBin
	}
	if ap.adminPort > 0 {
		extra["RPKG_ADMIN_PORT"] = strconv.Itoa(ap.adminPort)
	}
	if ap.adminSocket != "" {
		extra["RPKG_ADMIN_SOCKET"] = ap.adminSocket
	}
	if ap.dnsPort > 0 {
		extra["RPKG_PLUGIN_DNS_PORT"] = strconv.Itoa(ap.dnsPort)
	}
	if ap.redirectTCP > 0 {
		extra["RPKG_REDIRECT_TCP_PORT"] = strconv.Itoa(ap.redirectTCP)
	}
	if ap.redirectUDP > 0 {
		extra["RPKG_REDIRECT_UDP_PORT"] = strconv.Itoa(ap.redirectUDP)
	}
	opts := rpkg.RenderOptions{CheckSpace: m.checkFlashLocked}
	for _, cf := range p.rec.Manifest.ConfigFiles {
		if cf.Name == "main.json" && p.schema == nil {
			opts.PreserveMain = true
		}
	}
	rendered, err := rpkg.RenderTemplatesWithFiles(dirs.pkgDir, m.configDir(p.rec.ID), p.values, extra, opts)
	if err != nil {
		return err
	}
	if len(rendered) > 0 {
		merged := unionStrings(p.rec.GeneratedConfigFiles, rendered)
		if !slices.Equal(merged, p.rec.GeneratedConfigFiles) {
			prevGen := p.rec.GeneratedConfigFiles
			p.rec.GeneratedConfigFiles = merged
			if saveErr := m.saveLocked(); saveErr != nil {
				p.rec.GeneratedConfigFiles = prevGen
				return saveErr
			}
		}
	}
	return nil
}

// Start starts a plugin, runs net_up (if privileged), and attaches DNS/REDIRECT hooks.
// Starting a non-page plugin uses unless-stopped semantics and persists autostart=true
// unless later disabled via Configure or stopped with clearAutostart=true.
func (m *Manager) Start(ctx context.Context, id string) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if p.rec.Manifest.Kind == rpkg.KindRuntime {
		return m.itemLocked(p), errors.New("公共组件无需单独启动，由依赖它的插件自动调用")
	}
	if p.stopping || p.reloading {
		return m.itemLocked(p), ErrBusy
	}
	depVolID := m.dependentUSBVolumeLocked(p)
	if m.isVolumeEjectingLocked(depVolID) {
		return m.itemLocked(p), ErrBusy
	}
	p.crashes = nil
	p.retryAt = time.Time{}
	m.setVolumeEjectedLocked(depVolID, false)
	err := m.startLocked(ctx, p)
	if err == nil && p.rec.Manifest.Kind != rpkg.KindPage && !p.rec.Autostart {
		p.rec.Autostart = true
		if saveErr := m.saveLocked(); saveErr != nil {
			p.rec.Autostart = false
		} else {
			p.etag = newNonce()
		}
	}
	if err == nil && p.rec.Manifest.Kind == rpkg.KindTask && p.rec.Manifest.Schedule != "" && p.rec.Autostart {
		if sched, sErr := rpkg.ParseSchedule(p.rec.Manifest.Schedule); sErr == nil {
			p.nextRunAt = sched.Next(m.o.Now())
		}
	}
	m.publishLocked()
	if err != nil {
		m.emitEvent("plugin.start", "failed")
		return m.itemLocked(p), err
	}
	m.emitEvent("plugin.start", "success")
	return m.itemLocked(p), nil
}

func (m *Manager) startLocked(ctx context.Context, p *managedPlugin) error {
	if p.rec.Manifest.Kind == rpkg.KindRuntime {
		return errors.New("公共组件无需单独启动")
	}
	if p.stopping || p.reloading {
		return ErrBusy
	}
	depVolID := m.dependentUSBVolumeLocked(p)
	if m.isVolumeEjectingLocked(depVolID) {
		return ErrBusy
	}
	if m.isVolumeEjectedLocked(depVolID) {
		if p.state != "usb_detached" {
			p.state = "waiting_usb"
		}
		p.lastErr = ErrUSBUnavailable.Error()
		p.etag = newNonce()
		return ErrUSBUnavailable
	}
	dirs := m.pluginDirsLocked(p.rec)
	if isUSBRecord(p.rec) {
		if !dirs.usbOK {
			if p.state != "usb_detached" {
				p.state = "waiting_usb"
			}
			p.lastErr = ErrUSBUnavailable.Error()
			p.etag = newNonce()
			return ErrUSBUnavailable
		}
		expManifest := p.rec.TrustedManifest
		if expManifest == nil {
			expManifest = &p.rec.Manifest
		}
		reqFiles := []string{entryFileRel(p.rec.Manifest)}
		if p.rec.Manifest.Privileged && p.rec.Manifest.Network != nil && p.rec.Manifest.Network.NetUp != "" {
			reqFiles = append(reqFiles, p.rec.Manifest.Network.NetUp)
		}
		if _, _, verr := m.verifyUSBSlotWithDigestsLocked(p.rec, "pkg", expManifest, p.rec.InstalledFileDigests, p.rec.EntrySHA256, reqFiles...); verr != nil {
			p.usbQuarantined = true
			p.state = "failed"
			p.lastErr = ErrUSBIntegrity.Error()
			p.etag = newNonce()
			return ErrUSBIntegrity
		}
		p.usbQuarantined = false
		m.refreshUSBSchemaLocked(p)
	} else if depVolID != "" && !m.isUSBVolumeMountedLocked(depVolID) {
		// M6: flash plugin hard-depending on a detached USB runtime waits for USB.
		if p.state != "usb_detached" {
			p.state = "waiting_usb"
		}
		p.lastErr = ErrUSBUnavailable.Error()
		p.etag = newNonce()
		return ErrUSBUnavailable
	}
	if err := m.checkRequirementsLocked(p.rec.Manifest.Requires); err != nil {
		p.state = "failed"
		p.lastErr = err.Error()
		p.etag = newNonce()
		return err
	}
	if p.rec.Manifest.Kind == rpkg.KindPage {
		p.state = "running"
		p.lastErr = ""
		p.etag = newNonce()
		return nil
	}
	if p.startDone != nil {
		return ErrBusy
	}
	if p.proc != nil {
		if p.proc.alive() {
			return nil
		}
		// An explicit start may beat the next crash-monitor tick.
		if err := m.stopLocked(ctx, p); err != nil {
			return err
		}
	}
	if err := m.checkNetworkScopeConflictsLocked(p); err != nil {
		p.state, p.lastErr = "failed", err.Error()
		return err
	}
	depDir, depBin, err := m.resolveDependencyVarsLocked(ctx, p.rec.Manifest)
	if err != nil {
		p.state, p.lastErr = "failed", err.Error()
		return err
	}
	depDigest := m.execCacheDigestFromPath(depBin)
	m.pinCacheDigestLocked(depDigest)
	var entryPath, entryDigest string
	if isUSBRecord(p.rec) && (!dirs.execCapable || p.rec.Manifest.EntryMode == rpkg.EntryModeXZRuntime) {
		entryPath, entryDigest, err = m.stageUSBExecPathLocked(ctx, p.rec, p.rec.Manifest.Entry, p.rec.Manifest.EntryMode)
	} else {
		entryPath, entryDigest, err = m.resolveExecPathLocked(ctx, dirs.pkgDir, p.rec.Manifest.Entry, p.rec.Manifest.EntryMode, dirs.execCapable)
	}
	m.unpinCacheDigestLocked(depDigest)
	if err != nil {
		p.state, p.lastErr = "failed", err.Error()
		return err
	}
	lanIP := ""
	if m.o.LANIP.IsValid() {
		lanIP = m.o.LANIP.String()
	}
	ap, err := m.allocatePluginPortsLocked(p, lanIP)
	if err != nil {
		p.state, p.lastErr = "failed", err.Error()
		return err
	}
	if err := m.renderConfigWithVarsLocked(p, ap, depDir, depBin); err != nil {
		p.state = "failed"
		p.lastErr = "配置模板渲染失败: " + err.Error()
		return err
	}
	notifyToken := ""
	if m.notify != nil {
		if p.notifyToken != "" {
			m.notify.revoke(p.notifyToken)
		}
		notifyToken = m.notify.issue(p.rec.ID, p.rec.Manifest.Name, p.rec.Manifest.HostAPI)
		p.notifyToken = notifyToken
	}
	usbDataDir, usbDataVolID := m.prepareUSBDataDirWithVolumeLocked(p.rec)
	dirs.usbDataDir = usbDataDir
	vars := m.pluginVarsWithDirs(p.rec.Manifest, notifyToken, ap, depDir, depBin, dirs)
	targets := pluginListeners(p.rec.Manifest, vars["RPKG_LAN_IP"], ap)
	for _, target := range targets {
		if err := target.checkAvailable(); err != nil {
			if p.notifyToken != "" {
				m.notify.revoke(p.notifyToken)
				p.notifyToken = ""
			}
			p.state, p.lastErr = "failed", err.Error()
			return fmt.Errorf("插件监听端口不可用: %w", err)
		}
	}
	poolCeilingMB := hostPluginMemoryCeilingMB(m.o.HWTier, m.o.HostRAMMB)
	rp, err := startProcessEntry(p.rec.Manifest, entryPath, vars, p.logs, poolCeilingMB, m.o.DisableCgroup)
	if err != nil {
		if p.notifyToken != "" {
			m.notify.revoke(p.notifyToken)
			p.notifyToken = ""
		}
		p.state = "failed"
		p.lastErr = err.Error()
		return err
	}
	p.gen++
	p.proc, p.ports, p.depDir, p.depBin = rp, ap, depDir, depBin
	p.entryXZDigest = entryDigest
	p.usbDataDir, p.usbDataVolID = usbDataDir, usbDataVolID
	p.healthFails, p.healthState, p.healthProbing = 0, "", false
	p.runtimeSummary = nil
	p.state, p.lastErr, p.etag = "starting", "", newNonce()
	manifest := p.rec.Manifest
	boot, cancel := context.WithCancel(ctx)
	done := make(chan bool, 1)
	p.startDone, p.cancelStart = done, cancel
	logs := p.logs
	m.mu.Unlock()
	err = rp.waitReady(boot, manifest.Kind, targets)
	ran := false
	var netUpDigest string
	if ns := manifest.Network; err == nil && rp.alive() && manifest.Privileged && ns != nil && ns.NetUp != "" {
		m.mu.Lock()
		if p.startDone != done {
			cancel()
			done <- false
			return context.Canceled
		}
		var netUpPath string
		var stageErr error
		if isUSBRecord(p.rec) {
			if !dirs.execCapable {
				netUpPath, netUpDigest, stageErr = m.stageUSBExecPathLocked(boot, p.rec, ns.NetUp, "")
			} else {
				netUpPath = filepath.Join(dirs.pkgDir, filepath.FromSlash(ns.NetUp))
			}
		} else if !dirs.execCapable {
			netUpPath, netUpDigest, stageErr = m.resolveExecPathLocked(boot, dirs.pkgDir, ns.NetUp, "", false)
		} else {
			netUpPath = filepath.Join(dirs.pkgDir, filepath.FromSlash(ns.NetUp))
		}
		if stageErr == nil {
			m.pinCacheDigestLocked(netUpDigest)
		}
		m.mu.Unlock()
		if stageErr != nil {
			err = fmt.Errorf("net_up 准备失败: %w", stageErr)
		} else {
			res := runOneShotAt(boot, manifest, netUpPath, nil, m.pluginVarsWithDirs(manifest, notifyToken, ap, depDir, depBin, dirs), 15*time.Second)
			ran = res.started
			if res.Output != "" {
				_, _ = logs.Write([]byte(res.Output))
			}
			if !res.OK {
				err = fmt.Errorf("net_up 钩子执行失败 (exit %d)", res.ExitCode)
			}
		}
	}
	done <- ran
	m.mu.Lock()
	m.unpinCacheDigestLocked(netUpDigest)
	cancel()
	if p.startDone != done {
		return context.Canceled
	} // Stop already took ownership.
	p.netUpRan, p.startDone, p.cancelStart = <-done, nil, nil
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !rp.alive() {
		if manifest.Kind == rpkg.KindTask {
			p.lastRunAt = m.o.Now()
			ok := rp.exitErr == nil
			p.lastRunOK = &ok
			if ok {
				return m.stopLocked(ctx, p)
			}
		}
		err = errors.New("进程在接入网络前退出")
	}
	if err == nil {
		err = m.syncNetworkLocked(ctx, p)
	}
	if err != nil {
		if manifest.Kind == rpkg.KindTask {
			p.lastRunAt = m.o.Now()
			ok := false
			p.lastRunOK = &ok
		}
		err = errors.Join(err, m.stopLocked(ctx, p))
		p.state, p.lastErr, p.runtimeSummary = "failed", err.Error(), nil
		return err
	}
	if manifest.Healthcheck != nil {
		p.healthState = "healthy"
		p.healthLastProbe = m.o.Now()
	}
	p.state, p.etag = "running", newNonce()
	return nil
}

func (m *Manager) syncNetworkLocked(ctx context.Context, p *managedPlugin) error {
	n := m.o.Network
	if n == nil {
		return nil
	}
	if err := m.checkNetworkScopeConflictsLocked(p); err != nil {
		return err
	}
	id, s, c := p.rec.ID, p.rec.Manifest.Network, p.rec.Network
	enabled := func(scope string) bool { return scope == "lan" || scope == "devices" }
	// Never serve new DNS answers while rebuilding the forwarding path.
	if active, _, _ := n.PluginDNSStats(id); active {
		n.DetachPluginDNS(id)
	}
	dnsPort := p.ports.dnsPort
	if dnsPort == 0 && s != nil {
		dnsPort = s.DNSPort
	}
	redirTCP := p.ports.redirectTCP
	if redirTCP == 0 && s != nil {
		redirTCP = s.RedirectTCPPort
	}
	redirUDP := p.ports.redirectUDP
	if redirUDP == 0 && s != nil {
		redirUDP = s.RedirectUDPPort
	}
	var err error
	if s != nil && (redirTCP > 0 || redirUDP > 0) && enabled(c.RedirectScope) {
		_, _, err = n.AttachPluginRedirect(ctx, id, redirTCP, redirUDP, c.RedirectScope, c.Devices, s.RedirectCIDRs)
	} else if active, _, _ := n.PluginRedirectState(id); active {
		err = n.DetachPluginRedirect(ctx, id)
	}
	if err == nil && s != nil && dnsPort > 0 && enabled(c.DNSScope) {
		err = n.AttachPluginDNS(id, dnsPort, c.DNSScope, c.Devices)
	}
	if err != nil {
		return fmt.Errorf("插件网络接入失败: %w", errors.Join(err, m.detachNetworkLocked(ctx, id)))
	}
	return nil
}

func (m *Manager) detachNetworkLocked(ctx context.Context, id string) error {
	if m.o.Network == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	m.o.Network.DetachPluginDNS(id)
	return m.o.Network.DetachPluginRedirect(cleanup, id)
}

// Stop stops a running plugin, tears down network hooks, and clears autostart if requested.
func (m *Manager) Stop(ctx context.Context, id string, clearAutostart bool) (Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	p.retryAt = time.Time{}
	var saveErr error
	if clearAutostart && p.rec.Autostart {
		p.rec.Autostart = false
		p.nextRunAt = time.Time{}
		saveErr = m.saveLocked()
	}
	err := errors.Join(saveErr, m.stopLocked(ctx, p))
	if m.plugins[id] == p {
		m.evictStoppedPluginExecCacheLocked(p)
	}
	m.publishLocked()
	m.emitEvent("plugin.stop", outcomeStr(err))
	return m.itemLocked(p), err
}

func (m *Manager) quarantineUSB(id string, gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil || p.gen != gen || !isUSBRecord(p.rec) || p.usbQuarantined {
		return
	}
	m.quarantineUSBLocked(p)
}

func (m *Manager) quarantineUSBLocked(p *managedPlugin) {
	id := p.rec.ID
	p.usbQuarantined = true
	p.retryAt = time.Time{}
	qCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := m.stopLocked(qCtx, p)
	if m.plugins[id] != p {
		return
	}
	p.state, p.lastErr, p.etag = "failed", errors.Join(ErrUSBIntegrity, err).Error(), newNonce()
	m.publishLocked()
}

func (m *Manager) stopLocked(ctx context.Context, p *managedPlugin) error {
	id := p.rec.ID
	for p.stopping {
		ch := p.stopDone
		m.mu.Unlock()
		if ch != nil {
			<-ch
		}
		m.mu.Lock()
		if m.plugins[id] != p {
			return nil
		}
	}
	stopDone := make(chan struct{})
	p.stopping = true
	p.stopDone = stopDone
	myGen := p.gen
	defer func() {
		p.stopping = false
		p.stopDone = nil
		close(stopDone)
	}()

	if p.startDone != nil {
		done := p.startDone
		cancel := p.cancelStart
		p.startDone = nil
		p.cancelStart = nil
		cancel()
		m.mu.Unlock()
		ran := <-done
		m.mu.Lock()
		p.netUpRan = ran
	}
	err := m.detachNetworkLocked(ctx, id)
	notifyToken := p.notifyToken
	curPorts, depDir, depBin := p.ports, p.depDir, p.depBin
	dirs := m.pluginDirsLocked(p.rec)
	manifest := p.rec.Manifest
	logs := p.logs
	// Never execute hooks from a quarantined package.
	hooksOK := dirs.usbOK && !p.usbQuarantined
	runNetDown := p.netUpRan && hooksOK && manifest.Network != nil && manifest.Network.NetDown != ""
	p.netUpRan = false
	proc := p.proc
	p.proc = nil
	runStopHook := proc != nil && hooksOK && manifest.Stop != ""
	var stopHookRel string
	if runStopHook {
		clean, pathErr := rpkg.SafeRelPath(manifest.Stop)
		if pathErr != nil {
			err = errors.Join(err, errors.New("stop 钩子路径无效"))
			runStopHook = false
		} else {
			stopHookRel = clean
		}
	}
	var netDownPath, stopHookPath string
	var pinnedDigests []string
	if depDig := m.execCacheDigestFromPath(depBin); depDig != "" && (runNetDown || runStopHook) {
		m.pinCacheDigestLocked(depDig)
		pinnedDigests = append(pinnedDigests, depDig)
	}
	if runNetDown {
		if dirs.execCapable {
			netDownPath = filepath.Join(dirs.pkgDir, filepath.FromSlash(manifest.Network.NetDown))
		} else {
			var resolved, dig string
			var rerr error
			if isUSBRecord(p.rec) {
				resolved, dig, rerr = m.stageUSBExecPathLocked(context.WithoutCancel(ctx), p.rec, manifest.Network.NetDown, "")
			} else {
				resolved, dig, rerr = m.resolveExecPathLocked(context.WithoutCancel(ctx), dirs.pkgDir, manifest.Network.NetDown, "", false)
			}
			if rerr == nil {
				netDownPath = resolved
				m.pinCacheDigestLocked(dig)
				if dig != "" {
					pinnedDigests = append(pinnedDigests, dig)
				}
			} else {
				err = errors.Join(err, rerr)
				runNetDown = false
			}
		}
	}
	if runStopHook {
		if dirs.execCapable {
			stopHookPath = filepath.Join(dirs.pkgDir, filepath.FromSlash(stopHookRel))
		} else {
			var resolved, dig string
			var rerr error
			if isUSBRecord(p.rec) {
				resolved, dig, rerr = m.stageUSBExecPathLocked(context.WithoutCancel(ctx), p.rec, stopHookRel, "")
			} else {
				resolved, dig, rerr = m.resolveExecPathLocked(context.WithoutCancel(ctx), dirs.pkgDir, stopHookRel, "", false)
			}
			if rerr == nil {
				stopHookPath = resolved
				m.pinCacheDigestLocked(dig)
				if dig != "" {
					pinnedDigests = append(pinnedDigests, dig)
				}
			} else {
				err = errors.Join(err, rerr)
				runStopHook = false
			}
		}
	}
	vars := m.pluginVarsWithDirs(manifest, notifyToken, curPorts, depDir, depBin, dirs)
	if proc != nil || runNetDown || runStopHook {
		p.state = "stopping"
	}

	// M16: release m.mu while executing synchronous net_down, proc.stop, and stop hooks
	// so hooks calling $RPKG_HOST_API/v1/summary never deadlock.
	m.mu.Unlock()
	var netDownRes, stopHookRes ActionResult
	var procStopErr error
	bgCtx := context.WithoutCancel(ctx)
	if runNetDown {
		netDownRes = runOneShotAt(bgCtx, manifest, netDownPath, nil, vars, 15*time.Second)
	}
	if proc != nil {
		procStopErr = proc.stop(bgCtx)
	}
	if procStopErr == nil && runStopHook {
		stopHookRes = runOneShotAt(bgCtx, manifest, stopHookPath, nil, vars, 5*time.Second)
	}
	m.mu.Lock()
	for _, dig := range pinnedDigests {
		m.unpinCacheDigestLocked(dig)
	}
	if runNetDown {
		if netDownRes.Output != "" {
			_, _ = logs.Write([]byte(netDownRes.Output))
		}
		if !netDownRes.OK {
			err = errors.Join(err, fmt.Errorf("net_down 钩子执行失败 (exit %d)", netDownRes.ExitCode))
		}
	}
	if procStopErr != nil {
		if m.plugins[id] == p && p.gen == myGen {
			p.proc = proc
			p.state, p.lastErr, p.etag = "failed", errors.Join(err, procStopErr).Error(), newNonce()
		}
		return errors.Join(err, procStopErr)
	}
	if runStopHook {
		if stopHookRes.Output != "" {
			_, _ = logs.Write([]byte(stopHookRes.Output))
		}
		if !stopHookRes.OK {
			err = errors.Join(err, fmt.Errorf("stop 钩子执行失败 (exit %d)", stopHookRes.ExitCode))
		}
	}
	if m.plugins[id] != p || p.gen != myGen {
		return err
	}
	if notifyToken != "" && p.notifyToken == notifyToken {
		m.notify.revoke(notifyToken)
		p.notifyToken = ""
	}
	p.gen++
	p.ports = activePorts{}
	p.depDir = ""
	p.depBin = ""
	p.usbDataDir = ""
	p.usbDataVolID = ""
	if depBin != "" {
		m.pruneExecCacheLocked()
	}
	p.healthFails, p.healthState, p.healthProbing = 0, "", false
	p.runtimeSummary = nil
	dir := m.runtimeDir(id)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "cache" || !e.IsDir() {
			err = errors.Join(err, os.RemoveAll(filepath.Join(dir, e.Name())))
		}
	}
	p.state, p.etag = "stopped", newNonce()
	if err != nil {
		p.state, p.lastErr = "failed", err.Error()
	}
	return err
}

// Restart stops and starts a plugin cleanly.
func (m *Manager) Restart(ctx context.Context, id string) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if p.stopping || p.reloading {
		return m.itemLocked(p), ErrBusy
	}
	depVolID := m.dependentUSBVolumeLocked(p)
	if m.isVolumeEjectingLocked(depVolID) {
		return m.itemLocked(p), ErrBusy
	}
	if err := m.stopLocked(ctx, p); err != nil {
		return m.itemLocked(p), err
	}
	if m.plugins[id] != p {
		return Item{}, ErrNotFound
	}
	p.crashes = nil
	p.retryAt = time.Time{}
	m.setVolumeEjectedLocked(depVolID, false)
	err := m.startLocked(ctx, p)
	m.publishLocked()
	return m.itemLocked(p), err
}

// Rollback restores pkg.prev and config.prev for a plugin.
func (m *Manager) Rollback(ctx context.Context, id string) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if p.startDone != nil || p.stopping || p.reloading {
		return Item{}, ErrBusy
	}
	if err := m.rollbackLocked(ctx, p, true); err != nil {
		return Item{}, err
	}
	m.pruneExecCacheLocked()
	m.publishLocked()
	m.emitEvent("plugin.rollback", "success")
	return m.itemLocked(p), nil
}

// ClearRollback deletes a plugin's rollback snapshot (pkg.prev, config.prev,
// values.json.prev) and clears its rollback metadata. It is idempotent when no
// rollback snapshot exists.
func (m *Manager) ClearRollback(id string) (freed int64, item Item, err error) {
	if err := m.guardErr(); err != nil {
		return 0, Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return 0, Item{}, ErrNotFound
	}
	if p.startDone != nil || p.stopping || p.reloading {
		return 0, Item{}, ErrBusy
	}
	rec := p.rec
	hadMeta := rec.PreviousVersion != "" ||
		rec.PreviousSHA != "" ||
		rec.PrevEntrySHA256 != "" ||
		rec.PrevManifest != nil ||
		len(rec.PrevFileDigests) > 0 ||
		rec.PrevSchema != nil ||
		len(rec.PrevSecretKeys) > 0 ||
		len(rec.PrevGeneratedConfigFiles) > 0 ||
		rec.PreviousSource.SignatureStatus != "" ||
		rec.PreviousSource.Publisher != "" ||
		rec.PreviousSource.MarketRepo != "" ||
		rec.PreviousSource.MarketAssetID != 0 ||
		rec.PreviousSource.AutoUpdate ||
		len(rec.PreviousSource.PublisherPubKey) > 0 ||
		rec.PreviousSource.InlineScript

	internalRoot := m.pluginRoot(id)
	if isUSBRecord(rec) {
		mnt, _, _, ok := m.usbActiveForLocked(rec)
		if !ok {
			if hadMeta {
				return 0, Item{}, ErrUSBUnavailable
			}
		} else {
			if m.isVolumeEjectingLocked(rec.USBVolumeID) {
				return 0, Item{}, ErrBusy
			}
			metaRoot, pluginsRoot, pluginRoot, oerr := openUSBPluginRoot(mnt, rec.USBVolumeID, id, false)
			if oerr != nil && !errors.Is(oerr, os.ErrNotExist) {
				return 0, Item{}, oerr
			}
			if oerr == nil {
				defer metaRoot.Close()
				defer pluginsRoot.Close()
				defer pluginRoot.Close()
				if pr, perr := OpenStorageDir(pluginRoot, "pkg.prev", false); perr == nil {
					freed += dirSizeBytesInRoot(pr)
					_ = pr.Close()
				} else if !errors.Is(perr, os.ErrNotExist) {
					return 0, Item{}, perr
				}
				if rerr := removeAllConfined(pluginRoot, "pkg.prev"); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					return 0, Item{}, rerr
				}
			}
		}
	} else {
		prevPkg := m.prevPkgDir(id)
		if _, serr := os.Lstat(prevPkg); serr == nil {
			freed += util.DirSizeBytes(prevPkg)
			if rerr := os.RemoveAll(prevPkg); rerr != nil {
				return 0, Item{}, rerr
			}
		} else if !errors.Is(serr, os.ErrNotExist) {
			return 0, Item{}, serr
		}
	}
	prevCfg := filepath.Join(internalRoot, "config.prev")
	if _, serr := os.Lstat(prevCfg); serr == nil {
		freed += util.DirSizeBytes(prevCfg)
		if rerr := os.RemoveAll(prevCfg); rerr != nil {
			return 0, Item{}, rerr
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return 0, Item{}, serr
	}
	prevVals := filepath.Join(internalRoot, "values.json.prev")
	if info, serr := os.Lstat(prevVals); serr == nil {
		if info.Mode().IsRegular() {
			freed += info.Size()
		}
		if rerr := os.Remove(prevVals); rerr != nil {
			return 0, Item{}, rerr
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return 0, Item{}, serr
	}
	if hadMeta || freed > 0 {
		prevRec := *rec
		prevETag := p.etag
		rec.PreviousVersion = ""
		rec.PreviousSHA = ""
		rec.PrevEntrySHA256 = ""
		rec.PrevManifest = nil
		rec.PrevFileDigests = nil
		rec.PrevSchema = nil
		rec.PrevSecretKeys = nil
		rec.PrevGeneratedConfigFiles = nil
		rec.PreviousSource = packageSource{}
		p.etag = newNonce()
		if err := m.saveLocked(); err != nil {
			*rec = prevRec
			p.etag = prevETag
			return freed, m.itemLocked(p), err
		}
		m.publishLocked()
	}
	return freed, m.itemLocked(p), nil
}

func (m *Manager) rollbackLocked(ctx context.Context, p *managedPlugin, clearAutostart bool) error {
	id := p.rec.ID
	var prevManifest rpkg.Manifest
	var prevSchema *rpkg.UISchema
	if isUSBRecord(p.rec) {
		if _, _, _, ok := m.usbActiveForLocked(p.rec); !ok {
			return ErrUSBUnavailable
		}
		if p.rec.PreviousVersion == "" {
			return errors.New("没有可回退的旧版本")
		}
		// H4 + H5: verify previous USB slot against trusted internal PrevManifest & PrevFileDigests.
		// A missing or damaged rollback slot must NOT quarantine the healthy active plugin.
		if p.rec.PrevManifest == nil || len(p.rec.PrevFileDigests) == 0 {
			return ErrUSBIntegrity
		}
		var verr error
		prevManifest, _, verr = m.verifyUSBSlotWithDigestsLocked(p.rec, "pkg.prev", p.rec.PrevManifest, p.rec.PrevFileDigests, p.rec.PrevEntrySHA256)
		if verr != nil {
			return ErrUSBIntegrity
		}
		prevSchema = cloneUISchema(p.rec.PrevSchema)
	} else {
		prevDir, ok := m.prevPkgDirForLocked(p.rec)
		if !ok {
			return ErrUSBUnavailable
		}
		if _, err := os.Stat(prevDir); err != nil {
			return errors.New("没有可回退的旧版本")
		}
		manifestRaw, err := os.ReadFile(filepath.Join(prevDir, "manifest.json"))
		if err != nil {
			return err
		}
		prevManifest, err = rpkg.ParseManifest(manifestRaw)
		if err != nil {
			return err
		}
		schemaRaw, err := os.ReadFile(filepath.Join(prevDir, "ui-schema.json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		prevSchema, err = rpkg.ParseUISchema(schemaRaw)
		if err != nil {
			return err
		}
	}
	// A2: verify target rollback version remains compatible with host, requirements, and dependencies.
	if m.o.HostVersion != "" && prevManifest.MinHostVersion != "" && !rpkg.HostVersionSatisfies(m.o.HostVersion, prevManifest.MinHostVersion) {
		return fmt.Errorf("%w: 回退版本要求 ZTEPlus >= %s（当前 %s）", ErrIncompatibleHost, prevManifest.MinHostVersion, m.o.HostVersion)
	}
	if err := m.checkRequirementsLocked(prevManifest.Requires); err != nil {
		return err
	}
	if _, depErr := m.checkDependencyErrLocked(prevManifest); depErr != nil {
		return depErr
	}
	// M7: protect hard runtime dependents before stopping or rolling back.
	if p.rec.Manifest.Kind == rpkg.KindRuntime {
		if err := m.checkRuntimeDependentsForChangeLocked(id, prevManifest); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(m.valuesPath(id) + ".prev")
	if err != nil {
		return err
	}
	var vals map[string]any
	if err = json.Unmarshal(raw, &vals); err != nil {
		return err
	}
	if err = m.stopLocked(ctx, p); err != nil {
		return err
	}
	rec := *p.rec
	rec.Manifest, rec.PackageSHA256, rec.packageSource = prevManifest, rec.PreviousSHA, rec.PreviousSource
	rec.EntrySHA256 = rec.PrevEntrySHA256
	if isUSBRecord(&rec) {
		rec.TrustedManifest = cloneManifest(&prevManifest)
		rec.InstalledFileDigests = maps.Clone(p.rec.PrevFileDigests)
	}
	rec.TrustedSchema = cloneUISchema(prevSchema)
	rec.SchemaRecorded = true
	rec.SecretKeys = unionStrings(p.rec.PrevSecretKeys, schemaSecretKeys(prevSchema))
	rec.GeneratedConfigFiles = slices.Clone(p.rec.PrevGeneratedConfigFiles)
	rec.PreviousVersion, rec.PreviousSHA, rec.PreviousSource = "", "", packageSource{}
	rec.PrevEntrySHA256, rec.PrevManifest, rec.PrevFileDigests = "", nil, nil
	rec.PrevSchema, rec.PrevSecretKeys, rec.PrevGeneratedConfigFiles = nil, nil, nil
	if clearAutostart {
		rec.Autostart = false
	}
	staged := *p
	staged.rec, staged.schema, staged.values, staged.etag, staged.usbQuarantined, staged.entryXZDigest = &rec, prevSchema, vals, newNonce(), false, ""
	staged.updateStatus, staged.latestVersion = "", ""
	if err = m.switchVersionLocked(&staged, "", "", true, false); err != nil {
		return err
	}
	*p = staged
	m.plugins[id] = p
	return nil
}

// Remove stops and uninstalls a plugin, clearing its own pkg, config, data, and runtime directories.
func (m *Manager) Remove(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return ErrNotFound
	}
	if p.startDone != nil || p.stopping || p.reloading {
		return ErrBusy
	}
	if p.rec.Manifest.Kind == rpkg.KindRuntime {
		if users := m.dependedByLocked(id); len(users) > 0 {
			return fmt.Errorf("%w: %s", ErrDependencyInUse, strings.Join(users, ", "))
		}
	}
	if err := m.stopLocked(ctx, p); err != nil {
		return err
	}
	if m.plugins[id] != p {
		return ErrNotFound
	}
	if err := os.RemoveAll(m.runtimeDir(id)); err != nil {
		return err
	}
	if isUSBRecord(p.rec) {
		if mnt, vid, _, ok := m.usbActiveForLocked(p.rec); ok {
			if err := removeUSBPluginDir(mnt, vid, id); err != nil {
				return err
			}
			m.clearPendingUSBCleanupLocked(vid, id)
		} else if p.rec.USBVolumeID != "" {
			// M4: record offline uninstall for deferred cleanup upon volume reattach.
			m.addPendingUSBCleanupLocked(p.rec.USBVolumeID, id)
		}
	}
	if err := os.RemoveAll(m.pluginRoot(id)); err != nil {
		return err
	}
	delete(m.plugins, id)
	kept := m.order[:0]
	for _, x := range m.order {
		if x != id {
			kept = append(kept, x)
		}
	}
	m.order = kept
	m.pruneExecCacheLocked()
	err := m.saveLocked()
	m.publishLocked()
	m.emitEvent("plugin.uninstall", outcomeStr(err))
	return err
}

// Autostart launches every plugin marked autostart=true and restores its network/DNS hooks.
func (m *Manager) Autostart(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.o.Now()
	ids := slices.Clone(m.order)
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		p := m.plugins[id]
		if p == nil || !p.rec.Autostart || p.rec.Manifest.Kind == rpkg.KindRuntime {
			continue
		}
		depVolID := m.dependentUSBVolumeLocked(p)
		if isUSBRecord(p.rec) {
			if _, _, _, ok := m.usbActiveForLocked(p.rec); !ok || m.isVolumeEjectedLocked(depVolID) || m.isVolumeEjectingLocked(depVolID) {
				p.state = "waiting_usb"
				p.lastErr = ""
				p.etag = newNonce()
				continue
			}
			if _, verr := m.verifyUSBSlotLocked(p.rec, "pkg", p.rec.Manifest.Version, p.rec.EntrySHA256); verr != nil {
				p.usbQuarantined = true
				p.state = "failed"
				p.lastErr = ErrUSBIntegrity.Error()
				p.etag = newNonce()
				continue
			}
			p.usbQuarantined = false
			m.refreshUSBSchemaLocked(p)
		} else if depVolID != "" && (!m.isUSBVolumeMountedLocked(depVolID) || m.isVolumeEjectedLocked(depVolID) || m.isVolumeEjectingLocked(depVolID)) {
			// M6: flash plugin hard-depending on detached/ejected USB runtime waits without failing.
			p.state = "waiting_usb"
			p.lastErr = ""
			p.etag = newNonce()
			continue
		}
		if p.rec.Manifest.Kind == rpkg.KindTask && p.rec.Manifest.Schedule != "" {
			if sched, err := rpkg.ParseSchedule(p.rec.Manifest.Schedule); err == nil {
				p.nextRunAt = sched.Next(now)
			}
			continue
		}
		_ = m.startLocked(ctx, p)
	}
	m.publishLocked()
}

// EjectUSB cleanly stops all active USB-resident plugins and flash plugins
// hard-depending on a runtime on the active USB volume, latches the volume
// as ejected until physical detach+reattach (or explicit Start/Restart), and
// waits for any in-flight custom actions on that volume to finish (returning
// ErrBusy if ctx expires first).
func (m *Manager) EjectUSB(ctx context.Context) error {
	m.mu.Lock()
	curMnt, volID, _, _, hasAttachedVol, known := m.probeUSBVolumeLocked(true)
	if !known || (hasAttachedVol && volID == "") {
		m.mu.Unlock()
		return ErrUSBUnavailable
	}
	if hasAttachedVol {
		m.ejectingVolumes[volID] = true
		waitCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			waitCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		for m.hasActiveActionForVolumeLocked(volID) {
			ch := m.actionWaitChLocked()
			m.mu.Unlock()
			select {
			case <-ch:
			case <-waitCtx.Done():
				if cancel != nil {
					cancel()
				}
				m.mu.Lock()
				delete(m.ejectingVolumes, volID)
				m.mu.Unlock()
				return ErrBusy
			}
			m.mu.Lock()
		}
		if cancel != nil {
			cancel()
		}
	}
	// Stop hard dependents FIRST so their stop/net_down hooks can still reach USB runtimes.
	var dependents, residents []*managedPlugin
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil {
			continue
		}
		depVol := m.dependentUSBVolumeLocked(p)
		if !isUSBRecord(p.rec) {
			hardDep := depVol != "" && (!hasAttachedVol || depVol == volID)
			// An injected path remains usable even when the plugin has yet to write its first file.
			dataDep := hasAttachedVol && p.usbDataVolID == volID && p.usbDataDir != ""
			if hardDep || dataDep || (hasAttachedVol && m.pluginActiveDepUsesUSBVolumeLocked(p, volID, curMnt)) {
				dependents = append(dependents, p)
			}
			continue
		}
		if hasAttachedVol && depVol != volID {
			continue
		}
		residents = append(residents, p)
	}
	targets := append(dependents, residents...)
	var firstErr error
	for _, p := range targets {
		if m.plugins[p.rec.ID] != p {
			continue
		}
		p.retryAt = time.Time{}
		p.crashes = nil
		wasActive := p.proc != nil || p.startDone != nil || p.stopping || p.state == "running" || p.state == "starting" || p.state == "backoff" || p.state == "stopping"
		if p.stopping {
			waitCtx := ctx
			var cancel context.CancelFunc
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				waitCtx, cancel = context.WithTimeout(ctx, 30*time.Second)
			}
			timedOut := false
			for p.stopping {
				ch := p.stopDone
				if ch == nil {
					break
				}
				m.mu.Unlock()
				select {
				case <-ch:
					m.mu.Lock()
				case <-waitCtx.Done():
					m.mu.Lock()
					timedOut = true
				}
				if timedOut || m.plugins[p.rec.ID] != p {
					break
				}
			}
			if cancel != nil {
				cancel()
			}
			if timedOut {
				if hasAttachedVol {
					delete(m.ejectingVolumes, volID)
				}
				m.publishLocked()
				m.mu.Unlock()
				m.emitEvent("plugin.usb_eject", "failed")
				return ErrBusy
			}
			if m.plugins[p.rec.ID] != p {
				continue
			}
		}
		if wasActive {
			if p.proc != nil || p.startDone != nil {
				err := m.stopLocked(ctx, p)
				if err != nil && firstErr == nil {
					firstErr = err
				}
				if m.plugins[p.rec.ID] == p {
					p.state = "usb_detached"
					if err == nil {
						p.lastErr = ""
					}
					p.etag = newNonce()
				}
			} else {
				p.state = "usb_detached"
				p.lastErr = ""
				p.etag = newNonce()
			}
		}
	}
	if hasAttachedVol {
		// H6: volume-level latch covers ALL plugins on this volume (running, stopped, idle scheduled, waiting_usb, dependents).
		m.setVolumeEjectedLocked(volID, true)
		delete(m.ejectingVolumes, volID)
	}
	m.publishLocked()
	m.mu.Unlock()
	m.emitEvent("plugin.usb_eject", outcomeStr(firstErr))
	return firstErr
}

type pendingHostEvent struct {
	kind    string
	payload map[string]any
}

func (m *Manager) syncUSBStateLocked() (events []pendingHostEvent, changed bool) {
	curMnt, curVolID, curExec, curRO, curPresent, curKnown := m.probeUSBVolumeLocked(false)
	if !curKnown {
		return nil, false
	}
	physVolID := ""
	if curPresent {
		physVolID = curVolID
	}
	m.clearEjectedExceptLocked(physVolID)
	curOK := curPresent && !curRO && curVolID != "" && curMnt != ""
	prevVolID := m.observedUSBVolID
	becameWritable := curOK && (physVolID != prevVolID || !m.observedUSBWritable)
	if physVolID != prevVolID && prevVolID != "" {
		events = append(events, pendingHostEvent{
			kind:    "usb_detached",
			payload: map[string]any{"volume_id": prevVolID},
		})
	}
	if becameWritable {
		events = append(events, pendingHostEvent{
			kind: "usb_mounted",
			payload: map[string]any{
				"volume_id":    curVolID,
				"mount_point":  curMnt,
				"exec_capable": curExec,
			},
		})
	}
	changed = physVolID != prevVolID || curOK != m.observedUSBWritable
	m.observedUSBVolID, m.observedUSBWritable = physVolID, curOK
	if curOK && !m.isVolumeEjectingLocked(curVolID) && !m.isVolumeEjectedLocked(curVolID) {
		if m.flushPendingUSBCleanupLocked(curMnt, curVolID) {
			changed = true
		}
		// M19 + H4: on volume reattach, verify & refresh schema for ALL plugins bound to this volume (including stopped ones).
		if becameWritable {
			for _, id := range m.order {
				p := m.plugins[id]
				if p == nil || !isUSBRecord(p.rec) || p.rec.USBVolumeID != curVolID {
					continue
				}
				if _, verr := m.verifyUSBSlotLocked(p.rec, "pkg", p.rec.Manifest.Version, p.rec.EntrySHA256); verr != nil {
					p.usbQuarantined = true
					p.state = "failed"
					p.lastErr = ErrUSBIntegrity.Error()
					p.etag = newNonce()
					changed = true
					continue
				}
				p.usbQuarantined = false
				if p.lastErr == ErrUSBIntegrity.Error() {
					p.lastErr = ""
				}
				m.refreshUSBSchemaLocked(p)
				changed = true
			}
		}
	}
	return events, changed
}

// Tick monitors running processes, scheduled tasks, healthchecks, crash backoff & circuit breaking, and refreshes summaries.
func (m *Manager) Tick(ctx context.Context) {
	m.mu.Lock()
	now := m.o.Now()
	hostEvents, changed := m.syncUSBStateLocked()
	hasRunning := false
	ids := slices.Clone(m.order)
	for _, id := range ids {
		p := m.plugins[id]
		if p == nil || p.rec.Manifest.Kind == rpkg.KindRuntime || p.stopping || p.reloading {
			continue
		}
		depVolID := m.dependentUSBVolumeLocked(p)
		if isUSBRecord(p.rec) || depVolID != "" {
			mnt, vid, _, ro, present, known := m.probeUSBVolumeLocked(false)
			if !known {
				continue
			}
			usbOK := present && !ro && mnt != "" && vid != "" && vid == depVolID &&
				m.usbDataDirStillValidLocked(p, mnt, vid, ro, present)
			if !usbOK {
				if p.proc != nil || p.startDone != nil || p.state == "running" || p.state == "starting" || p.state == "backoff" {
					_ = m.stopLocked(ctx, p)
					if m.plugins[id] != p {
						continue
					}
					p.crashes = nil
					p.retryAt = time.Time{}
					if isUSBRecord(p.rec) {
						p.state = "usb_detached"
					} else {
						p.state = "waiting_usb"
					}
					p.lastErr = ""
					p.etag = newNonce()
					changed = true
					m.emitEvent("plugin.usb_detached", "success")
				}
				continue
			}
			if m.isVolumeEjectedLocked(depVolID) || m.isVolumeEjectingLocked(depVolID) {
				continue
			}
			if p.state == "waiting_usb" || p.state == "usb_detached" {
				if isUSBRecord(p.rec) && p.usbQuarantined {
					continue
				}
				if isUSBRecord(p.rec) {
					m.refreshUSBSchemaLocked(p)
				}
				if !p.rec.Autostart {
					p.state = "stopped"
					p.lastErr = ""
					p.etag = newNonce()
					changed = true
					continue
				}
				if p.rec.Manifest.Kind == rpkg.KindPage {
					p.state = "running"
					p.lastErr = ""
					p.etag = newNonce()
					changed = true
					continue
				}
				if p.rec.Manifest.Kind == rpkg.KindTask && p.rec.Manifest.Schedule != "" {
					if sched, err := rpkg.ParseSchedule(p.rec.Manifest.Schedule); err == nil {
						p.nextRunAt = sched.Next(now)
					}
					p.state = "stopped"
					p.lastErr = ""
					p.etag = newNonce()
					changed = true
					continue
				}
				if p.usbStarting || p.startDone != nil || p.proc != nil {
					continue
				}
				p.usbStarting = true
				changed = true
				go func(plugID string, target *managedPlugin, vol string) {
					m.mu.Lock()
					defer m.mu.Unlock()
					target.usbStarting = false
					if m.plugins[plugID] != target || !target.rec.Autostart || m.isVolumeEjectedLocked(vol) || m.isVolumeEjectingLocked(vol) || (target.state != "waiting_usb" && target.state != "usb_detached") || ctx.Err() != nil || m.guardErr() != nil {
						return
					}
					_ = m.startLocked(ctx, target)
					m.publishLocked()
				}(id, p, depVolID)
				continue
			}
		}
		if !isUSBRecord(p.rec) && depVolID == "" && p.usbDataVolID != "" && p.usbDataDir != "" &&
			(p.proc != nil || p.startDone != nil || p.state == "running" || p.state == "starting") {
			mnt, vid, _, ro, present, known := m.probeUSBVolumeLocked(false)
			if known && !m.usbDataDirStillValidLocked(p, mnt, vid, ro, present) {
				if err := m.stopLocked(ctx, p); err != nil {
					if m.plugins[id] != p {
						continue
					}
					p.lastErr = "USB 异常断开，停止插件失败，稍后重试: " + err.Error()
					p.etag = newNonce()
					changed = true
					continue
				}
				if m.plugins[id] != p {
					continue
				}
				p.crashes = nil
				p.retryAt = time.Time{}
				p.state = "usb_detached"
				p.lastErr = ""
				p.etag = newNonce()
				changed = true
				m.emitEvent("plugin.usb_detached", "success")
			}
		}
		if p.state == "usb_detached" && !isUSBRecord(p.rec) && depVolID == "" {
			if !m.canRecoverFlashLocked() {
				continue
			}
			if !p.rec.Autostart {
				p.state = "stopped"
				p.lastErr = ""
				p.etag = newNonce()
				changed = true
				continue
			}
			if p.rec.Manifest.Kind == rpkg.KindPage {
				p.state = "running"
				p.lastErr = ""
				p.etag = newNonce()
				changed = true
				continue
			}
			if p.rec.Manifest.Kind == rpkg.KindTask && p.rec.Manifest.Schedule != "" {
				if sched, err := rpkg.ParseSchedule(p.rec.Manifest.Schedule); err == nil {
					p.nextRunAt = sched.Next(now)
				}
				p.state = "stopped"
				p.lastErr = ""
				p.etag = newNonce()
				changed = true
				continue
			}
			if p.usbStarting || p.startDone != nil || p.proc != nil {
				continue
			}
			p.usbStarting = true
			changed = true
			go func(plugID string, target *managedPlugin) {
				m.mu.Lock()
				defer m.mu.Unlock()
				target.usbStarting = false
				if m.plugins[plugID] != target || !target.rec.Autostart || !m.canRecoverFlashLocked() || target.state != "usb_detached" || ctx.Err() != nil || m.guardErr() != nil {
					return
				}
				_ = m.startLocked(ctx, target)
				m.publishLocked()
			}(id, p)
			continue
		}
		if p.rec.Manifest.Kind == rpkg.KindPage {
			continue
		}
		if p.rec.Manifest.Kind == rpkg.KindTask && p.rec.Manifest.Schedule != "" && p.rec.Autostart && p.proc == nil && p.startDone == nil {
			if m.isVolumeEjectedLocked(depVolID) || m.isVolumeEjectingLocked(depVolID) {
				continue
			}
			if sched, err := rpkg.ParseSchedule(p.rec.Manifest.Schedule); err == nil {
				if p.nextRunAt.IsZero() {
					p.nextRunAt = sched.Next(now)
				} else if !now.Before(p.nextRunAt) {
					p.nextRunAt = sched.Next(now)
					changed = true
					go func(taskID string, target *managedPlugin, vol string) {
						m.mu.Lock()
						defer m.mu.Unlock()
						if m.plugins[taskID] == target && target.rec.Autostart && target.proc == nil && target.startDone == nil && !target.stopping && !m.isVolumeEjectedLocked(vol) && !m.isVolumeEjectingLocked(vol) && ctx.Err() == nil && m.guardErr() == nil {
							_ = m.startLocked(ctx, target)
							m.publishLocked()
						}
					}(id, p, depVolID)
				}
			}
		}
		if p.state == "running" && p.proc != nil && p.proc.alive() {
			hasRunning = true
			if hc := p.rec.Manifest.Healthcheck; hc != nil && !p.healthProbing {
				interval := time.Duration(hc.IntervalS) * time.Second
				if interval <= 0 {
					interval = 30 * time.Second
				}
				if now.Sub(p.proc.started) >= interval && now.Sub(p.healthLastProbe) >= interval {
					p.healthProbing = true
					p.healthLastProbe = now
					hcCopy := *hc
					apCopy := p.ports
					procRef := p.proc
					lanIP := ""
					if m.o.LANIP.IsValid() {
						lanIP = m.o.LANIP.String()
					}
					go func(plugID string, target *managedPlugin, proc *runningProc, spec rpkg.HealthcheckSpec, ap activePorts, lan string) {
						alive := proc.alive() && (proc.pid <= 0 || !errors.Is(syscall.Kill(proc.pid, 0), syscall.ESRCH))
						err := probeHealthcheckTarget(ctx, &spec, ap, lan, alive)
						m.mu.Lock()
						defer m.mu.Unlock()
						target.healthProbing = false
						if m.plugins[plugID] != target || target.proc != proc || target.state != "running" {
							return
						}
						if err == nil {
							target.healthFails = 0
							target.healthState = "healthy"
							return
						}
						target.healthFails++
						_, _ = target.logs.Write([]byte(fmt.Sprintf("[healthcheck] 探测失败 (%d/%d): %v\n", target.healthFails, spec.Retries, err)))
						if target.healthFails < spec.Retries {
							return
						}
						target.healthState = "unhealthy"
						ts := m.o.Now()
						recent := target.crashes[:0]
						for _, c := range target.crashes {
							if ts.Sub(c) <= maxCrashWindow {
								recent = append(recent, c)
							}
						}
						recent = append(recent, ts)
						target.crashes = recent
						_ = m.stopLocked(ctx, target)
						if m.plugins[plugID] != target {
							return
						}
						target.lastErr = fmt.Sprintf("探活连续失败 %d 次: %v", spec.Retries, err)
						m.emitEvent("plugin.healthcheck", "failed")
						if target.rec.Manifest.Restart != "on_failure" || len(target.crashes) >= maxCrashesBeforeBreak {
							target.state = "failed"
							if len(target.crashes) >= maxCrashesBeforeBreak {
								target.lastErr = "5 分钟内连续探活或退出异常，已触发熔断保护"
							}
						} else {
							delay := time.Duration(1<<min(len(target.crashes), 4)) * time.Second
							target.retryAt = ts.Add(delay)
							target.state = "backoff"
						}
						target.etag = newNonce()
						m.publishLocked()
					}(id, p, procRef, hcCopy, apCopy, lanIP)
				}
			}
		}
		if p.state == "running" && p.proc != nil && !p.proc.alive() {
			changed = true
			p.proc.mu.Lock()
			exitErr := p.proc.exitErr
			started := p.proc.started
			p.proc.mu.Unlock()
			if err := m.stopLocked(ctx, p); err != nil {
				continue
			}
			if m.plugins[id] != p {
				continue
			}
			if p.rec.Manifest.Kind == rpkg.KindTask {
				p.lastRunAt = now
				ok := exitErr == nil
				p.lastRunOK = &ok
				if ok {
					continue
				}
			}

			if now.Sub(started) >= healthyResetDuration {
				p.crashes = nil
			}
			// Prune old crash timestamps outside the 5-minute window.
			recent := p.crashes[:0]
			for _, ts := range p.crashes {
				if now.Sub(ts) <= maxCrashWindow {
					recent = append(recent, ts)
				}
			}
			recent = append(recent, now)
			p.crashes = recent

			if exitErr != nil {
				p.lastErr = "进程意外退出: " + exitErr.Error()
			} else {
				p.lastErr = "进程意外退出"
			}
			m.emitEvent("plugin.exit", "failed")

			if p.rec.Manifest.Restart != "on_failure" || len(p.crashes) >= maxCrashesBeforeBreak {
				p.state = "failed"
				if len(p.crashes) >= maxCrashesBeforeBreak {
					p.lastErr = "5 分钟内连续异常退出，已触发熔断保护"
				}
				p.etag = newNonce()
			} else {
				delay := time.Duration(1<<min(len(p.crashes), 4)) * time.Second
				p.retryAt = now.Add(delay)
				p.state = "backoff"
				p.etag = newNonce()
			}
		} else if p.state == "backoff" && !p.retryAt.IsZero() && !now.Before(p.retryAt) {
			if m.isVolumeEjectedLocked(depVolID) || m.isVolumeEjectingLocked(depVolID) {
				continue
			}
			changed = true
			p.retryAt = time.Time{}
			// A slow restart must not stall crash cleanup for other plugins.
			go func(plugID string, target *managedPlugin, vol string) {
				m.mu.Lock()
				defer m.mu.Unlock()
				if m.plugins[plugID] == target && target.state == "backoff" && !m.isVolumeEjectedLocked(vol) && !m.isVolumeEjectingLocked(vol) && ctx.Err() == nil && m.guardErr() == nil {
					_ = m.startLocked(ctx, target)
					m.publishLocked()
				}
			}(id, p, depVolID)
		}
	}
	if changed || hasRunning {
		m.publishLocked()
	}
	m.mu.Unlock()
	for _, ev := range hostEvents {
		m.PublishHostEvent(ev.kind, ev.payload)
	}
}

// Logs returns the ring-buffered stdout/stderr output for plugin id.
func (m *Manager) Logs(id string) (string, error) {
	m.mu.Lock()
	p := m.plugins[id]
	m.mu.Unlock()
	if p == nil {
		return "", ErrNotFound
	}
	return p.logs.String(), nil
}

// RedactedLogTail returns the last maxLines lines (capped at maxBytes) of plugin logs
// with common credential patterns scrubbed.
func (m *Manager) RedactedLogTail(id string, maxLines, maxBytes int) (string, error) {
	if maxLines <= 0 {
		maxLines = defaultLogTailLines
	}
	if maxBytes <= 0 {
		maxBytes = defaultLogTailBytes
	}
	raw, err := m.Logs(id)
	if err != nil || raw == "" {
		return raw, err
	}
	for len(raw) > 0 && !utf8.RuneStart(raw[0]) {
		raw = raw[1:]
	}
	trimmed := strings.TrimSuffix(raw, "\n")
	lines := strings.Split(trimmed, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	for i, line := range lines {
		lines[i] = scrubLogLine(line)
	}
	out := strings.Join(lines, "\n")
	if len(out) > maxBytes {
		start := len(out) - maxBytes
		for start < len(out) && !utf8.RuneStart(out[start]) {
			start++
		}
		out = out[start:]
	}
	return out, nil
}

const maxMCPErrorBytes = 200

// SanitizeMCPError returns a single-line, redacted, UTF-8-safe error summary
// suitable for exposing over MCP tools.
func SanitizeMCPError(msg string) string {
	msg = strings.ReplaceAll(msg, "\r\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.TrimSpace(scrubLogLine(msg))
	if len(msg) <= maxMCPErrorBytes {
		return msg
	}
	const ellipsis = "…"
	cut := maxMCPErrorBytes - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut] + ellipsis
}

var secretLogKeys = append([]string{
	"authorization",
	"client_secret",
	"access_token",
	"private_key",
	"auth_token",
	"access_key",
	"set-cookie",
	"x-api-key",
	"api_key",
	"api-key",
	"apikey",
}, sensitiveKeyTokens...)

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func hasASCIIPrefixFold(s string, idx int, prefix string) bool {
	if idx+len(prefix) > len(s) {
		return false
	}
	for k := 0; k < len(prefix); k++ {
		if asciiLower(s[idx+k]) != prefix[k] {
			return false
		}
	}
	return true
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isSecretValueEnd(b byte) bool {
	switch b {
	case ' ', '\t', ',', ';', '&', '"', '\'', '}', ')', ']', '\r', '\n':
		return true
	}
	return false
}

func isURLAuthDelim(b byte) bool {
	switch b {
	case '/', '?', '#', ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

func isIdentKeyChar(b byte) bool {
	return isASCIIAlphaNum(b) || b == '.' || b == '_' || b == '-'
}

func keyContainsSensitiveToken(lowerKey string) bool {
	for _, tok := range secretLogKeys {
		if strings.Contains(lowerKey, tok) {
			return true
		}
	}
	return false
}

func isCookieLogKey(lowerKey string) bool {
	return lowerKey == "cookie" || lowerKey == "set-cookie" ||
		strings.HasSuffix(lowerKey, "-cookie") || strings.HasSuffix(lowerKey, "_cookie")
}

func scrubLogLine(line string) string {
	var b strings.Builder
	i := 0
	for i < len(line) {
		// Embedded URL credentials: scheme://user:pass@host -> scheme://[REDACTED]@host
		if strings.HasPrefix(line[i:], "://") {
			authStart := i + 3
			atIdx := -1
			k := authStart
			for k < len(line) && !isURLAuthDelim(line[k]) {
				if line[k] == '@' {
					atIdx = k
				}
				k++
			}
			if atIdx > authStart && strings.IndexByte(line[authStart:atIdx], ':') >= 0 {
				b.WriteString("://[REDACTED]")
				i = atIdx
				continue
			}
		}
		if isIdentKeyChar(line[i]) && (i == 0 || !isIdentKeyChar(line[i-1])) {
			keyEnd := i
			for keyEnd < len(line) && isIdentKeyChar(line[keyEnd]) {
				keyEnd++
			}
			lowerKey := strings.ToLower(line[i:keyEnd])
			j := keyEnd
			// Optional closing quote around JSON key before separator.
			if j < len(line) && (line[j] == '"' || line[j] == '\'') {
				j++
			}
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			isSep := j < len(line) && (line[j] == '=' || (line[j] == ':' && !strings.HasPrefix(line[j:], "://")))
			if lowerKey == "bearer" && !isSep {
				// Standalone "Bearer <token>" separated by whitespace.
				wsStart := keyEnd
				if wsStart < len(line) && (line[wsStart] == ' ' || line[wsStart] == '\t') {
					j = wsStart
					for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
						j++
					}
					valStart := j
					for j < len(line) && !isSecretValueEnd(line[j]) {
						j++
					}
					if j > valStart {
						b.WriteString(line[i:valStart])
						b.WriteString("[REDACTED]")
						i = j
						continue
					}
				}
			} else if isSep && keyContainsSensitiveToken(lowerKey) {
				j++
				for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
					j++
				}
				var quote byte
				if j < len(line) && (line[j] == '"' || line[j] == '\'') {
					quote = line[j]
					j++
				}
				if lowerKey == "authorization" {
					if hasASCIIPrefixFold(line, j, "bearer ") {
						j += len("bearer ")
					} else if hasASCIIPrefixFold(line, j, "basic ") {
						j += len("basic ")
					}
					for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
						j++
					}
				}
				valStart := j
				if quote != 0 {
					for j < len(line) && line[j] != quote {
						if line[j] == '\\' && j+1 < len(line) {
							j += 2
							continue
						}
						j++
					}
				} else if isCookieLogKey(lowerKey) {
					for j < len(line) && line[j] != '\n' && line[j] != '\r' {
						j++
					}
				} else {
					for j < len(line) && !isSecretValueEnd(line[j]) {
						j++
					}
				}
				if j > valStart {
					b.WriteString(line[i:valStart])
					b.WriteString("[REDACTED]")
					i = j
					continue
				}
			}
			b.WriteString(line[i:keyEnd])
			i = keyEnd
			continue
		}
		b.WriteByte(line[i])
		i++
	}
	return b.String()
}

// RunAction executes a manifest-declared custom action button.
func (m *Manager) RunAction(ctx context.Context, id, actionID string) (ActionResult, error) {
	if err := m.guardErr(); err != nil {
		return ActionResult{}, err
	}
	m.mu.Lock()
	p := m.plugins[id]
	if p == nil {
		m.mu.Unlock()
		return ActionResult{}, ErrNotFound
	}
	if p.rec.Manifest.Kind == rpkg.KindPage {
		m.mu.Unlock()
		return ActionResult{}, errors.New("静态页面插件不支持执行动作")
	}
	volID := m.dependentUSBVolumeLocked(p)
	if m.isVolumeEjectingLocked(volID) {
		m.mu.Unlock()
		return ActionResult{}, ErrBusy
	}
	if m.isVolumeEjectedLocked(volID) {
		m.mu.Unlock()
		return ActionResult{}, ErrUSBUnavailable
	}
	var spec *rpkg.ActionSpec
	for i := range p.rec.Manifest.Actions {
		if p.rec.Manifest.Actions[i].ID == actionID {
			cp := p.rec.Manifest.Actions[i]
			spec = &cp
			break
		}
	}
	if spec == nil {
		m.mu.Unlock()
		return ActionResult{}, errors.New("未找到指定的插件动作")
	}
	manifest := p.rec.Manifest
	curPorts := p.ports
	dirs := m.pluginDirsLocked(p.rec)
	if !dirs.usbOK {
		m.mu.Unlock()
		return ActionResult{}, ErrUSBUnavailable
	}
	if isUSBRecord(p.rec) {
		expManifest := p.rec.TrustedManifest
		if expManifest == nil {
			expManifest = &p.rec.Manifest
		}
		if _, _, verr := m.verifyUSBSlotWithDigestsLocked(p.rec, "pkg", expManifest, p.rec.InstalledFileDigests, p.rec.EntrySHA256, spec.Command); verr != nil {
			m.quarantineUSBLocked(p)
			m.mu.Unlock()
			return ActionResult{}, ErrUSBIntegrity
		}
		p.usbQuarantined = false
	}
	depDir, depBin, depErr := m.resolveDependencyVarsLocked(ctx, manifest)
	if depErr != nil {
		m.mu.Unlock()
		return ActionResult{}, depErr
	}
	depDigest := m.execCacheDigestFromPath(depBin)
	m.pinCacheDigestLocked(depDigest)
	// H7: also account for an optional USB runtime volume actually resolved for a flash plugin action.
	actionVolID := volID
	if actionVolID == "" && manifest.RequiresPkg != nil && manifest.RequiresPkg.Optional && depDir != "" {
		if dep := m.plugins[manifest.RequiresPkg.ID]; dep != nil && isUSBRecord(dep.rec) && dep.rec.USBVolumeID != "" {
			actionVolID = dep.rec.USBVolumeID
		}
	}
	var cmdPath, cacheDigest string
	if isUSBRecord(p.rec) {
		if dirs.execCapable {
			cmdPath = filepath.Join(dirs.pkgDir, filepath.FromSlash(spec.Command))
		} else {
			var rerr error
			cmdPath, cacheDigest, rerr = m.stageUSBExecPathLocked(ctx, p.rec, spec.Command, "")
			if rerr != nil {
				m.unpinCacheDigestLocked(depDigest)
				m.mu.Unlock()
				return ActionResult{}, rerr
			}
			m.pinCacheDigestLocked(cacheDigest)
		}
	} else if dirs.execCapable {
		cmdPath = filepath.Join(dirs.pkgDir, filepath.FromSlash(spec.Command))
	} else {
		var rerr error
		cmdPath, cacheDigest, rerr = m.resolveExecPathLocked(ctx, dirs.pkgDir, spec.Command, "", false)
		if rerr != nil {
			m.unpinCacheDigestLocked(depDigest)
			m.mu.Unlock()
			return ActionResult{}, rerr
		}
		m.pinCacheDigestLocked(cacheDigest)
	}
	var usbDataVolID string
	dirs.usbDataDir, usbDataVolID = m.prepareUSBDataDirWithVolumeLocked(p.rec)
	if actionVolID == "" && usbDataVolID != "" {
		actionVolID = usbDataVolID
	}
	// H7: track in-flight action against the plugin and its resolved USB volume
	// (including any active RPKG_USB_DATA_DIR bound by a flash plugin).
	m.activeActions[id]++
	if actionVolID != "" {
		m.activeActionVols[actionVolID]++
	}
	actionTok := ""
	if m.notify != nil {
		actionTok = m.notify.issue(manifest.ID, manifest.Name, manifest.HostAPI)
	}
	vars := m.pluginVarsWithDirs(manifest, actionTok, curPorts, depDir, depBin, dirs)
	m.mu.Unlock()

	defer func() {
		if actionTok != "" {
			m.notify.revoke(actionTok)
		}
		m.mu.Lock()
		m.unpinCacheDigestLocked(cacheDigest)
		m.unpinCacheDigestLocked(depDigest)
		if m.activeActions[id] <= 1 {
			delete(m.activeActions, id)
		} else {
			m.activeActions[id]--
		}
		if actionVolID != "" {
			if m.activeActionVols[actionVolID] <= 1 {
				delete(m.activeActionVols, actionVolID)
			} else {
				m.activeActionVols[actionVolID]--
			}
		}
		m.notifyActionDoneLocked()
		m.mu.Unlock()
	}()
	res := runOneShotAt(ctx, manifest, cmdPath, spec.Args, vars, time.Duration(spec.Timeout)*time.Second)
	return res, nil
}

// Placements returns all installed plugins that declare a Web UI mount.
func (m *Manager) Placements() []Placement {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Placement{}
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil || p.rec.Manifest.WebUI == nil {
			continue
		}
		ui := p.rec.Manifest.WebUI
		running := p.rec.Manifest.Kind == rpkg.KindPage || (p.proc != nil && p.proc.alive())
		title := ui.Title
		if title == "" {
			title = p.rec.Manifest.Name
		}
		direct := ""
		if ui.Port > 0 && m.o.LANIP.IsValid() && exposesLANPort(p.rec.Manifest.Network, ui.Port) {
			direct = fmt.Sprintf("http://%s:%d%s", m.o.LANIP.String(), ui.Port, ui.Path)
		}
		_, _, iconURL, _ := m.iconMetaLocked(p)
		out = append(out, Placement{
			ID:          id,
			Title:       title,
			Mount:       ui.Mount,
			WebUIPath:   "/api/v1/rpkg-ui/" + id + "/",
			DirectUIURL: direct,
			IconURL:     iconURL,
			Running:     running,
			Kind:        p.rec.Manifest.Kind,
		})
	}
	return out
}

func isSafeCustomIconName(name string) bool {
	switch name {
	case "icon.png", "icon.webp", "icon.jpg", "icon.svg":
		return true
	default:
		return false
	}
}

func (m *Manager) iconMetaLocked(p *managedPlugin) (filePath, filename, url string, hasCustom bool) {
	if p == nil || p.rec == nil {
		return "", "", "", false
	}
	id := p.rec.ID
	if name := p.rec.CustomIcon; isSafeCustomIconName(name) {
		full := filepath.Join(m.pluginRoot(id), name)
		if info, err := os.Lstat(full); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= rpkg.MaxIconSize {
			tag := p.rec.CustomIconHash
			if tag == "" && len(p.etag) >= 8 {
				tag = p.etag[:8]
			}
			return full, name, "/api/v1/rpkg/" + id + "/icon?v=" + tag, true
		}
	}
	if rel := p.rec.Manifest.Icon; rel != "" {
		if pkgDir, ok := m.pkgDirForLocked(p.rec); ok {
			if clean, err := rpkg.ValidIconPath(rel); err == nil {
				full := filepath.Join(pkgDir, filepath.FromSlash(clean))
				if info, err := os.Lstat(full); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= rpkg.MaxIconSize {
					tag := p.rec.PackageSHA256
					if len(tag) > 12 {
						tag = tag[:12]
					}
					if tag == "" && len(p.etag) >= 8 {
						tag = p.etag[:8]
					}
					return full, clean, "/api/v1/rpkg/" + id + "/icon?v=" + tag, false
				}
			}
		}
	}
	return "", "", "", false
}

// Icon reads the active custom or package-bundled icon for a plugin.
func (m *Manager) Icon(id string) ([]byte, string, error) {
	m.mu.Lock()
	p := m.plugins[id]
	if p == nil {
		m.mu.Unlock()
		return nil, "", ErrNotFound
	}
	fullPath, filename, _, hasCustom := m.iconMetaLocked(p)
	isUSB := isUSBRecord(p.rec) && !hasCustom
	var usbMount, usbVolID string
	var usbEjected bool
	var expectedDigests map[string]string
	var gen uint64
	if isUSB {
		gen = p.gen
		if mnt, vid, _, ok := m.usbActiveForLocked(p.rec); ok {
			usbMount, usbVolID = mnt, vid
			usbEjected = m.isVolumeEjectedLocked(vid) || m.isVolumeEjectingLocked(vid)
		} else {
			usbEjected = m.isVolumeEjectedLocked(p.rec.USBVolumeID) || m.isVolumeEjectingLocked(p.rec.USBVolumeID)
		}
		expectedDigests = maps.Clone(p.rec.InstalledFileDigests)
	}
	m.mu.Unlock()
	if fullPath == "" {
		return nil, "", ErrNotFound
	}
	var raw []byte
	if isUSB {
		if usbEjected || usbMount == "" || usbVolID == "" {
			return nil, "", ErrNotFound
		}
		var err error
		raw, _, err = verifyAndReadSingleUSBFile(usbMount, usbVolID, id, expectedDigests, filename, rpkg.MaxIconSize)
		if err != nil {
			if errors.Is(err, ErrUSBIntegrity) {
				m.quarantineUSB(id, gen)
			}
			return nil, "", ErrNotFound
		}
	} else {
		info, err := os.Lstat(fullPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > rpkg.MaxIconSize {
			return nil, "", ErrNotFound
		}
		raw, err = os.ReadFile(fullPath)
		if err != nil {
			return nil, "", ErrNotFound
		}
	}
	_, mimeType, err := rpkg.DetectIconMIME(filename, raw)
	if err != nil {
		return nil, "", ErrNotFound
	}
	return raw, mimeType, nil
}

// SetIcon saves a validated user-uploaded custom icon for an installed plugin.
func (m *Manager) SetIcon(id, filename string, raw []byte) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	ext, _, err := rpkg.DetectIconMIME(filename, raw)
	if err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if p.startDone != nil || p.stopping || p.reloading {
		return Item{}, ErrBusy
	}
	if err := m.checkFlashLocked(int64(len(raw)) + 16384); err != nil {
		return Item{}, err
	}
	newName := "icon" + ext
	dst := filepath.Join(m.pluginRoot(id), newName)
	oldName := p.rec.CustomIcon
	oldHash := p.rec.CustomIconHash
	oldETag := p.etag
	var prevSameBytes []byte
	hadPrevSame := false
	if oldName == newName {
		if b, err := os.ReadFile(dst); err == nil {
			prevSameBytes = b
			hadPrevSame = true
		}
	}
	if err := util.AtomicWriteFile(dst, raw, 0o644); err != nil {
		return Item{}, err
	}
	p.rec.CustomIcon = newName
	p.rec.CustomIconHash = rpkg.Digest(raw)[:12]
	p.etag = newNonce()
	if err := m.saveLocked(); err != nil {
		p.rec.CustomIcon = oldName
		p.rec.CustomIconHash = oldHash
		p.etag = oldETag
		if hadPrevSame {
			_ = util.AtomicWriteFile(dst, prevSameBytes, 0o644)
		} else {
			_ = os.Remove(dst)
		}
		return Item{}, err
	}
	if oldName != "" && oldName != newName && isSafeCustomIconName(oldName) {
		_ = os.Remove(filepath.Join(m.pluginRoot(id), oldName))
	}
	m.publishLocked()
	return m.itemLocked(p), nil
}

// ClearIcon removes any user-uploaded custom icon, reverting to the package icon or default.
func (m *Manager) ClearIcon(id string) (Item, error) {
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if p.startDone != nil || p.stopping || p.reloading {
		return Item{}, ErrBusy
	}
	oldName := p.rec.CustomIcon
	if oldName == "" {
		return m.itemLocked(p), nil
	}
	oldHash := p.rec.CustomIconHash
	oldETag := p.etag
	p.rec.CustomIcon = ""
	p.rec.CustomIconHash = ""
	p.etag = newNonce()
	if err := m.saveLocked(); err != nil {
		p.rec.CustomIcon = oldName
		p.rec.CustomIconHash = oldHash
		p.etag = oldETag
		return Item{}, err
	}
	if isSafeCustomIconName(oldName) {
		_ = os.Remove(filepath.Join(m.pluginRoot(id), oldName))
	}
	m.publishLocked()
	return m.itemLocked(p), nil
}

// MCPStatus returns opt-in MCP read-only status tools for installed plugins.
func (m *Manager) MCPStatus() []MCPStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []MCPStatus
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil || p.rec.Manifest.Kind == rpkg.KindPage || p.rec.Manifest.Kind == rpkg.KindRuntime {
			continue
		}
		running := p.state == "running" && p.proc != nil && p.proc.alive()
		var rss int64
		var cg bool
		if running {
			rss = int64(core.ProcessRSS(p.proc.pid))
			cg = p.proc.cgActive
		}
		var netStatus NetworkStatus
		if m.o.Network != nil {
			netStatus.DNSActive, netStatus.DNSAnswered, netStatus.DNSFallback = m.o.Network.PluginDNSStats(id)
			netStatus.RedirectActive, netStatus.RedirectChain, netStatus.IPv6NAT = m.o.Network.PluginRedirectState(id)
		}
		rtSummary := SanitizeMCPSummary(p.runtimeSummary)
		toolName := "plugin_status_" + strings.ReplaceAll(id, "-", "_")
		out = append(out, MCPStatus{
			ID:             id,
			Name:           p.rec.Manifest.Name,
			Revision:       p.rec.Manifest.Revision,
			Publisher:      p.rec.Publisher,
			Tool:           toolName,
			Enabled:        p.rec.MCPEnabled,
			Available:      running,
			State:          p.state,
			RSSBytes:       rss,
			CgroupActive:   cg,
			CPUAffinity:    p.rec.Manifest.CPUAffinity,
			CrashCount:     len(p.crashes),
			LastError:      SanitizeMCPError(p.lastErr),
			HealthState:    p.healthState,
			RuntimeSummary: rtSummary,
			Network:        netStatus,
		})
	}
	return out
}

// ReclaimStoppedRuntimeCache removes regenerable tmpfs cache/ directories
// belonging to stopped plugins (and orphaned runtime directories that do not
// belong to any installed plugin). Running or starting plugins and hidden
// temporary staging directories (e.g. .rpkg-upgrade-bak-*) are never touched.
// Returns the approximate number of bytes reclaimed.
func (m *Manager) ReclaimStoppedRuntimeCache() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reclaimStoppedRuntimeCacheLocked()
}

func (m *Manager) reclaimStoppedRuntimeCacheLocked() int64 {
	known := make(map[string]bool, len(m.plugins))
	active := make(map[string]bool, len(m.plugins))
	for id, p := range m.plugins {
		if p == nil {
			continue
		}
		known[id] = true
		if p.proc != nil || p.startDone != nil || p.reloading {
			active[id] = true
		}
	}
	var reclaimed int64
	entries, err := os.ReadDir(m.o.Runtime)
	if err != nil {
		return 0
	}
	sumDir := func(root string) int64 {
		var total int64
		_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, werr error) error {
			if werr == nil && !d.IsDir() {
				if info, ierr := d.Info(); ierr == nil {
					total += info.Size()
				}
			}
			return nil
		})
		return total
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := entry.Name()
		if strings.HasPrefix(id, ".") || active[id] {
			continue
		}
		target := filepath.Join(m.o.Runtime, id, "cache")
		if !known[id] {
			target = filepath.Join(m.o.Runtime, id)
		}
		if fi, statErr := os.Stat(target); statErr == nil && fi.IsDir() {
			reclaimed += sumDir(target)
			_ = os.RemoveAll(target)
		}
	}
	// A3: under reclamation pressure, evict all .exec-cache entries not backing
	// an active operation or currently running/starting/reloading plugin.
	reclaimed += m.pruneExecCachePressureLocked()
	return reclaimed
}

// StopAll stops every running plugin and tears down all plugin network hooks.
func (m *Manager) StopAll(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	targets := make([]*managedPlugin, 0, len(m.order))
	for _, id := range m.order {
		if p := m.plugins[id]; p != nil {
			targets = append(targets, p)
		}
	}
	var firstErr error
	for _, p := range targets {
		if m.plugins[p.rec.ID] != p {
			continue
		}
		p.retryAt = time.Time{}
		if err := m.stopLocked(ctx, p); err != nil && firstErr == nil {
			firstErr = err
		}
		if m.plugins[p.rec.ID] == p {
			m.evictStoppedPluginExecCacheLocked(p)
		}
	}
	m.publishLocked()
	return firstErr
}

// DisableAll clears autostart on every plugin and persists registry.json.
func (m *Manager) DisableAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.quarantined > 0 {
		return errors.New("插件登记存在隔离记录，请先核查原件后再恢复管理")
	}
	for _, id := range m.order {
		if p := m.plugins[id]; p != nil {
			p.rec.Autostart = false
		}
	}
	err := m.saveLocked()
	m.publishLocked()
	return err
}

// RescueItems returns Companion-compatible rescue records.
func (m *Manager) RescueItems() ([]RescueItem, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]RescueItem, 0, len(m.order))
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil {
			continue
		}
		running := p.state == "running" && p.proc != nil && p.proc.alive()
		business := "unknown"
		if running {
			business = "ok"
		} else if p.state == "failed" {
			business = "degraded"
		}
		items = append(items, RescueItem{
			ID:         id,
			Package:    id,
			Version:    p.rec.Manifest.Version,
			ETag:       p.etag,
			Authorized: p.rec.Autostart,
			Autostart:  p.rec.Autostart,
			Running:    running,
			Previous:   p.rec.PreviousVersion,
			Failures:   len(p.crashes),
			Business:   business,
		})
	}
	return items, m.quarantined, m.guardErr()
}

// RescueAction handles stop / revoke / remove / rollback from local ctl rescue.
func (m *Manager) RescueAction(ctx context.Context, op, id, etag string) error {
	m.mu.Lock()
	p := m.plugins[id]
	if p == nil || (etag != "" && p.etag != etag) {
		m.mu.Unlock()
		return errors.New("插件状态已变化或未找到")
	}
	m.mu.Unlock()
	switch op {
	case "stop", "revoke":
		_, err := m.Stop(ctx, id, true)
		return err
	case "remove":
		return m.Remove(ctx, id)
	case "rollback":
		_, err := m.Rollback(ctx, id)
		return err
	default:
		return errors.New("未知的救援操作")
	}
}

// UpdateTargets returns plugins installed from GitHub marketplace repos.
func (m *Manager) UpdateTargets() []UpdateTarget {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []UpdateTarget
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil || p.rec.MarketRepo == "" {
			continue
		}
		diskBytes, _, _ := m.storageBytesLocked(p.rec)
		out = append(out, UpdateTarget{
			ETag:                  p.etag,
			ID:                    id,
			Version:               p.rec.Manifest.Version,
			Repo:                  p.rec.MarketRepo,
			AssetID:               p.rec.MarketAssetID,
			Auto:                  p.rec.AutoUpdate && p.rec.trustedMarket(),
			Verified:              p.rec.trustedMarket(),
			DiskBytes:             diskBytes,
			StorageLocation:       normalizeStorageLocation(p.rec.StorageLocation),
			RequiresSharedRuntime: p.rec.Manifest.RequiresPkg != nil && !p.rec.Manifest.RequiresPkg.Optional,
			IsRuntime:             p.rec.Manifest.Kind == rpkg.KindRuntime,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsRuntime != out[j].IsRuntime {
			return out[i].IsRuntime
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// UpdateStatus records the latest in-RAM marketplace update check status.
func (m *Manager) UpdateStatus(t UpdateTarget, status string) {
	m.SetUpdateResult(t, status, "")
}

func (p *managedPlugin) matchesUpdate(t UpdateTarget) bool {
	return p != nil && p.rec.MarketRepo == t.Repo && p.rec.MarketAssetID == t.AssetID && p.rec.Manifest.Version == t.Version && (t.ETag == "" || p.etag == t.ETag)
}

// SetUpdateResult records the latest in-RAM marketplace update check status
// along with the remote release version when an update is available.
func (m *Manager) SetUpdateResult(t UpdateTarget, status, latestVersion string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.plugins[t.ID]; p.matchesUpdate(t) {
		p.updateStatus = status
		if status == "available" || status == "manual" {
			p.latestVersion = strings.TrimSpace(latestVersion)
		} else {
			p.latestVersion = ""
		}
	}
}

// AutoInstall upgrades a marketplace-tracked plugin when auto_update is enabled.
func (m *Manager) AutoInstall(ctx context.Context, t UpdateTarget, assetID int64, r io.ReaderAt, size int64) error {
	m.mu.Lock()
	p := m.plugins[t.ID]
	if p == nil || !p.rec.trustedMarket() || !t.Auto || !p.rec.AutoUpdate {
		m.mu.Unlock()
		return rpkg.ErrInvalidSignature
	}
	key := p.rec.PublisherPubKey
	m.mu.Unlock()
	_, err := m.install(ctx, r, size, key, t.Repo, assetID, &t, InstallOptions{CheckDeps: true})
	return err
}

// EventTargets returns running plugins for automation views.
func (m *Manager) EventTargets() []EventTarget {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []EventTarget
	for _, id := range m.order {
		p := m.plugins[id]
		if p != nil && p.proc != nil && p.proc.alive() {
			out = append(out, EventTarget{Target: "plugin:" + id, ID: id, Name: p.rec.Manifest.Name})
		}
	}
	return out
}

// Deliver writes a lightweight event line into the plugin's runtime events file.
func (m *Manager) Deliver(target, trigger string) error {
	id, ok := strings.CutPrefix(target, "plugin:")
	if !ok {
		return ErrNotFound
	}
	m.mu.Lock()
	p := m.plugins[id]
	running := p != nil && p.proc != nil && p.proc.alive()
	m.mu.Unlock()
	if !running {
		return ErrNotFound
	}
	dir := m.runtimeDir(id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	line := fmt.Sprintf(`{"time":%d,"trigger":%q}`+"\n", m.o.Now().Unix(), trigger)
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(line)
	cerr := f.Close()
	return errors.Join(werr, cerr)
}

func outcomeStr(err error) string {
	if err != nil {
		return "failed"
	}
	return "success"
}

func (r *pluginRecord) trustedMarket() bool {
	return r.MarketRepo != "" && r.MarketAssetID > 0 && r.SignatureStatus == rpkg.SigVerified && len(r.PublisherPubKey) == ed25519.PublicKeySize && rpkg.Digest(r.PublisherPubKey) == r.Publisher
}

// Keep the original tree intact until the new package, config and values are ready.
func (m *Manager) copyConfigLocked(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("不支持的配置文件: %s", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if err = m.checkFlashLocked(info.Size() + 8192); err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0600)
	})
}

// Switch all three paths together. Undo successful renames if any later
// rename or the atomic registry write fails.
func exposesLANPort(netSpec *rpkg.NetworkSpec, port int) bool {
	if netSpec == nil || port <= 0 {
		return false
	}
	wantNum := strconv.Itoa(port)
	wantTCP := wantNum + "/tcp"
	for _, spec := range netSpec.LANPorts {
		norm := strings.ToLower(strings.TrimSpace(spec))
		if norm == wantNum || norm == wantTCP {
			return true
		}
	}
	return false
}

type cfgFileSnap struct {
	data []byte
	mode os.FileMode
}

func snapshotConfigDir(dir string) (map[string]cfgFileSnap, error) {
	snap := map[string]cfgFileSnap{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			if errors.Is(werr, os.ErrNotExist) && p == dir {
				return nil
			}
			return werr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		snap[filepath.ToSlash(rel)] = cfgFileSnap{data: b, mode: info.Mode().Perm()}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func restoreConfigDir(dir string, snap map[string]cfgFileSnap) error {
	var firstErr error
	// Remove any regular files created since the snapshot was taken.
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		if _, existed := snap[filepath.ToSlash(rel)]; !existed {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && firstErr == nil {
				firstErr = rerr
			}
		}
		return nil
	})
	for rel, entry := range snap {
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil && firstErr == nil {
			firstErr = err
			continue
		}
		mode := entry.mode
		if mode == 0 {
			mode = 0o600
		}
		if err := util.AtomicWriteFile(dst, entry.data, mode); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func copyFileRegular(src, dst string, perm os.FileMode) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("不支持的非普通文件: %s", filepath.Base(src))
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return util.AtomicWriteFile(dst, data, perm)
}

func copyDirRegular(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			info, infoErr := d.Info()
			mode := os.FileMode(0o755)
			if infoErr == nil {
				mode = info.Mode().Perm() | 0o700
			}
			return os.MkdirAll(target, mode)
		}
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if filepath.IsAbs(link) {
				return fmt.Errorf("不支持绝对符号链接: %s", rel)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(rel), link))
			if resolved == ".." || strings.HasPrefix(resolved, ".."+string(os.PathSeparator)) {
				return fmt.Errorf("符号链接越界: %s", rel)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("不支持的插件文件类型: %s", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}

func formatSpaceError(free, need, floor int64) error {
	mib := func(b int64) string {
		if b < 0 {
			b = 0
		}
		return fmt.Sprintf("%.1f MiB", float64(b)/(1024*1024))
	}
	return fmt.Errorf("%w（当前可用 %s，本次需约 %s，安全底线 %s；可先在「系统与维护 → 版本更新」清理旧版备份或卸载不用的插件）",
		ErrSpace, mib(free), mib(need), mib(floor))
}

func (m *Manager) switchVersionLocked(next *managedPlugin, heavyStage, internalStage string, rollback, inPlace bool) (err error) {
	id := next.rec.ID
	old := m.plugins[id]
	internalRoot := m.pluginRoot(id)
	isUSB := isUSBRecord(next.rec)
	var usbMetaRoot, usbPluginsRoot, usbPluginRoot *os.Root
	var usbStageRel string
	if isUSB {
		mnt, _, _, ok := m.usbActiveForLocked(next.rec)
		if !ok {
			return ErrUSBUnavailable
		}
		usbMetaRoot, usbPluginsRoot, usbPluginRoot, err = openUSBPluginRoot(mnt, next.rec.USBVolumeID, id, false)
		if err != nil {
			return err
		}
		defer usbMetaRoot.Close()
		defer usbPluginsRoot.Close()
		defer usbPluginRoot.Close()
		if !rollback && heavyStage != "" {
			usbStageRel = filepath.Base(heavyStage)
		}
		// Ensure existing pkg/pkg.prev are not symlinks before moving.
		for _, sub := range []string{"pkg", "pkg.prev"} {
			if info, lerr := usbPluginRoot.Lstat(sub); lerr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
				return fmt.Errorf("%w: .zteplus/plugins/%s/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id, sub)
			}
		}
	}
	type moveRec struct {
		root *os.Root // nil for internal OS path renames
		from string
		to   string
	}
	var moved []moveRec
	moveOS := func(from, to string) error {
		if e := os.Rename(from, to); e != nil {
			return e
		}
		moved = append(moved, moveRec{from: from, to: to})
		return nil
	}
	moveRoot := func(r *os.Root, from, to string) error {
		if e := r.Rename(from, to); e != nil {
			return e
		}
		moved = append(moved, moveRec{root: r, from: from, to: to})
		return nil
	}
	defer func() {
		if err == nil {
			return
		}
		for i := len(moved) - 1; i >= 0; i-- {
			mv := moved[i]
			if mv.root != nil {
				err = errors.Join(err, mv.root.Rename(mv.to, mv.from))
			} else {
				err = errors.Join(err, os.Rename(mv.to, mv.from))
			}
		}
	}()
	// Slot 0: pkg (confined via os.Root on USB).
	if isUSB {
		live := "pkg"
		from, to := filepath.ToSlash(filepath.Join(usbStageRel, "pkg")), "pkg.prev"
		if rollback {
			from, to = "pkg.prev", "pkg.old"
		}
		if old != nil {
			if rollback {
				if err = removeAllConfined(usbPluginRoot, to); err != nil {
					return err
				}
				if err = moveRoot(usbPluginRoot, live, to); err != nil {
					return err
				}
			} else if inPlace {
				discard := filepath.ToSlash(filepath.Join(usbStageRel, "pkg.discard"))
				if err = moveRoot(usbPluginRoot, live, discard); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			} else {
				discard := filepath.ToSlash(filepath.Join(usbStageRel, "pkg.discard"))
				if err = moveRoot(usbPluginRoot, to, discard); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				if err = moveRoot(usbPluginRoot, live, to); err != nil {
					return err
				}
			}
		}
		if err = moveRoot(usbPluginRoot, from, live); err != nil {
			return err
		}
	} else {
		live := filepath.Join(internalRoot, "pkg")
		from, to := filepath.Join(heavyStage, "pkg"), live+".prev"
		if rollback {
			from, to = to, live+".old"
		}
		if old != nil {
			if rollback {
				if err = os.RemoveAll(to); err != nil {
					return err
				}
				if err = moveOS(live, to); err != nil {
					return err
				}
			} else if inPlace {
				if err = moveOS(live, filepath.Join(heavyStage, "pkg.discard")); err != nil && !os.IsNotExist(err) {
					return err
				}
			} else {
				if err = moveOS(to, filepath.Join(heavyStage, "pkg.discard")); err != nil && !os.IsNotExist(err) {
					return err
				}
				if err = moveOS(live, to); err != nil {
					return err
				}
			}
		}
		if err = moveOS(from, live); err != nil {
			return err
		}
	}
	// Slots 1 & 2: internal config and values.json.
	for _, name := range []string{"config", "values.json"} {
		live := filepath.Join(internalRoot, name)
		from, to := filepath.Join(internalStage, name), live+".prev"
		if rollback {
			from, to = to, live+".old"
		}
		if old != nil {
			if rollback {
				if err = os.RemoveAll(to); err != nil {
					return err
				}
				if err = moveOS(live, to); err != nil {
					return err
				}
			} else if inPlace {
				if err = moveOS(live, filepath.Join(internalStage, name+".discard")); err != nil && !os.IsNotExist(err) {
					return err
				}
			} else {
				if err = moveOS(to, filepath.Join(internalStage, name+".discard")); err != nil && !os.IsNotExist(err) {
					return err
				}
				if err = moveOS(live, to); err != nil {
					return err
				}
			}
		}
		if err = moveOS(from, live); err != nil {
			return err
		}
	}
	m.plugins[id] = next
	if old == nil {
		m.order = append(m.order, id)
		sort.Strings(m.order)
	}
	if err = m.saveLocked(); err != nil {
		if old != nil {
			m.plugins[id] = old
		} else {
			delete(m.plugins, id)
			i := sort.SearchStrings(m.order, id)
			m.order = append(m.order[:i], m.order[i+1:]...)
		}
		return err
	}
	if rollback {
		for _, mv := range moved {
			if strings.HasSuffix(mv.to, ".old") {
				if mv.root != nil {
					_ = removeAllConfined(mv.root, mv.to)
				} else {
					_ = os.RemoveAll(mv.to)
				}
			}
		}
	}
	return nil
}
