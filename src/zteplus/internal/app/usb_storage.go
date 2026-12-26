package app

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/rpkghost"
	"zteplus/internal/usbstore"
)

// USBStorageStatus reports discovered external USB volumes and the currently
// bound ZTEPlus extension volume (if any).
type USBStorageStatus struct {
	Events        bool              `json:"events"`
	PluginLogs    bool              `json:"plugin_logs"`
	Ejected       bool              `json:"ejected,omitempty"`
	LogError      string            `json:"log_error,omitempty"`
	Archived      uint64            `json:"archived,omitempty"`
	Merged        uint64            `json:"merged,omitempty"`
	DroppedBytes  uint64            `json:"dropped_bytes,omitempty"`
	BoundVolumeID string            `json:"bound_volume_id,omitempty"`
	ActiveVolume  *usbstore.Volume  `json:"active_volume,omitempty"`
	Volumes       []usbstore.Volume `json:"volumes"`
	Beta          bool              `json:"beta"`
}

type usbProbeCacheEntry struct {
	mu       sync.Mutex
	gen      uint64
	checked  time.Time
	vols     []usbstore.Volume
	discover func() ([]usbstore.Volume, error)
}

func (a *App) discoverUSBVolumes(force bool) []usbstore.Volume {
	c := &a.usbProbe
	now := a.now()
	c.mu.Lock()
	if !force && !c.checked.IsZero() && now.Sub(c.checked) < 2*time.Second {
		out := make([]usbstore.Volume, len(c.vols))
		copy(out, c.vols)
		c.mu.Unlock()
		return out
	}
	gen := c.gen
	discover := c.discover
	c.mu.Unlock()

	var (
		vols []usbstore.Volume
		err  error
	)
	if discover != nil {
		vols, err = discover()
	} else {
		vols, err = usbstore.DiscoverVolumes(nil, nil)
	}
	if err != nil {
		vols = nil
	}
	done := a.now()
	out := make([]usbstore.Volume, len(vols))
	copy(out, vols)
	c.mu.Lock()
	if c.gen == gen {
		c.vols = vols
		c.checked = done
	}
	c.mu.Unlock()
	return out
}

func (a *App) invalidateUSBCache() {
	c := &a.usbProbe
	c.mu.Lock()
	c.gen++
	c.checked = time.Time{}
	c.vols = nil
	c.mu.Unlock()
}

// ActiveUSBFreeSpace returns the free space in bytes of the currently bound
// writable USB volume (using the 2s cached probe).
func (a *App) ActiveUSBFreeSpace() (int64, bool) {
	boundID := strings.TrimSpace(a.store.Plugins().USBVolumeID)
	if boundID == "" {
		return 0, false
	}
	vols := a.discoverUSBVolumes(false)
	vol, ok := usbstore.ResolveBoundVolume(vols, boundID)
	if !ok || vol.ReadOnly {
		return 0, false
	}
	return max(0, vol.FreeBytes), true
}

func (a *App) activeUSBVolume() (mountPoint, volumeID string, execCapable bool) {
	boundID := strings.TrimSpace(a.store.Plugins().USBVolumeID)
	if boundID == "" {
		return "", "", false
	}
	vols := a.discoverUSBVolumes(false)
	vol, ok := usbstore.ResolveBoundVolume(vols, boundID)
	if !ok || vol.ReadOnly {
		return "", "", false
	}
	return vol.MountPoint, vol.VolumeID, vol.ExecCapable
}

// USBStorageStatus returns discovered external USB mounts and active binding state.
func (a *App) USBStorageStatus() USBStorageStatus {
	settings := a.store.Plugins()
	boundID := strings.TrimSpace(settings.USBVolumeID)
	vols := a.discoverUSBVolumes(true)
	if vols == nil {
		vols = []usbstore.Volume{}
	}
	st := USBStorageStatus{
		Events: settings.USBEvents, PluginLogs: settings.USBPluginLogs,
		BoundVolumeID: boundID,
		Volumes:       vols,
		Beta:          true,
	}
	if boundID != "" {
		a.usbBackupMu.Lock()
		st.LogError, st.Archived, st.Merged, st.DroppedBytes = a.usbLog.problem, a.usbLog.archived, a.usbLog.merged, a.usbLog.lost
		a.usbBackupMu.Unlock()
		if m := a.pluginHost.signed.Load(); m != nil {
			st.Ejected = m.IsVolumeEjected(boundID)
		}
		if vol, ok := usbstore.ResolveBoundVolume(vols, boundID); ok {
			cp := vol
			st.ActiveVolume = &cp
		}
	}
	return st
}

// OpenUSBStageRoot re-probes and verifies the bound USB volume live, ensures
// .stage exists as a non-symlink directory inside the confined .zteplus root,
// and returns the confined *os.Root handle together with its path. Callers
// must close the returned *os.Root.
func (a *App) OpenUSBStageRoot() (*os.Root, string, error) {
	vol, meta, err := a.verifyActiveUSBVolume()
	if err != nil {
		return nil, "", err
	}
	defer meta.Close()
	stage, err := rpkghost.OpenStorageDir(meta, ".stage", true)
	if err != nil {
		return nil, "", err
	}
	return stage, filepath.Join(vol.MountPoint, usbstore.MetaDir, ".stage"), nil
}

// ActiveUSBStageDir re-probes and verifies the bound USB volume live, ensures
// .stage exists inside the confined .zteplus root (rejecting symlinks), and
// returns its path so large USB plugin uploads never exhaust /tmp tmpfs.
func (a *App) ActiveUSBStageDir() (string, error) {
	root, dir, err := a.OpenUSBStageRoot()
	if err != nil {
		return "", err
	}
	_ = root.Close()
	return dir, nil
}

func (a *App) publishUSBMounted(mountPoint, volID string, execCapable bool) {
	m := a.pluginHost.signed.Load()
	if m == nil {
		return
	}
	var emit bool
	a.hostEvents.mu.Lock()
	if a.hostEvents.lastPublishedUSBID != volID {
		a.hostEvents.lastPublishedUSBID = volID
		emit = true
	}
	a.hostEvents.mu.Unlock()
	if emit {
		m.PublishHostEvent("usb_mounted", map[string]any{
			"mount_point":  mountPoint,
			"volume_id":    volID,
			"exec_capable": execCapable,
		})
	}
}

// BindUSBVolume verifies that mountPoint is a discovered writable USB volume,
// initializes its isolated .zteplus/volume-id marker, and persists the binding.
func (a *App) BindUSBVolume(mountPoint string) (USBStorageStatus, error) {
	if err := a.pluginMutationError(); err != nil {
		return USBStorageStatus{}, err
	}
	release, ok := a.TryPackageWork()
	if !ok {
		return USBStorageStatus{}, rpkghost.ErrBusy
	}
	defer release()
	clean := filepath.Clean(strings.TrimSpace(mountPoint))
	vols := a.discoverUSBVolumes(true)
	var matched *usbstore.Volume
	for i := range vols {
		if filepath.Clean(vols[i].MountPoint) == clean {
			matched = &vols[i]
			break
		}
	}
	if matched == nil {
		return USBStorageStatus{}, errors.New("未检测到该 USB 挂载点，请刷新后重试")
	}
	if matched.ReadOnly {
		return USBStorageStatus{}, usbstore.ErrReadOnly
	}
	if prevID := strings.TrimSpace(a.store.Plugins().USBVolumeID); prevID != "" && prevID != matched.VolumeID {
		if _, prevActive := usbstore.ResolveBoundVolume(vols, prevID); prevActive {
			return USBStorageStatus{}, errors.New("请先解除当前 USB 扩展盘绑定后再更换新卷")
		}
		for _, item := range a.RPKGList().Items {
			if item.StorageLocation == rpkghost.StorageUSB && strings.TrimSpace(item.USBVolumeID) == prevID {
				return USBStorageStatus{}, errors.New("请先解除当前 USB 扩展盘绑定后再更换新卷")
			}
		}
	}
	volID, err := usbstore.BindVolume(matched.MountPoint, nil)
	if err != nil {
		return USBStorageStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		if c.Plugins.USBVolumeID != volID {
			c.Plugins.USBEvents, c.Plugins.USBPluginLogs = false, false
		}
		c.Plugins.USBVolumeID = volID
		return nil
	}); err != nil {
		return USBStorageStatus{}, err
	}
	a.invalidateUSBCache()
	return a.USBStorageStatus(), nil
}

func (a *App) ejectUSBVolumeWithWork(ctx context.Context, emitDetached bool) error {
	a.usbBackupMu.Lock()
	defer a.usbBackupMu.Unlock()
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return nil
	}
	_, volID, _ := a.activeUSBVolume()
	alreadyEjected := volID != "" && m.IsVolumeEjected(volID)
	var vol usbstore.Volume
	var meta *os.Root
	if p := a.store.Plugins(); !alreadyEjected && volID != "" && (p.USBEvents || p.USBPluginLogs) {
		vol, meta, _ = a.verifyActiveUSBVolume()
	}
	err := m.EjectUSB(ctx)
	if meta != nil {
		if write := a.pendingUSBLogs(m); write != nil {
			write(vol, meta)
		}
		meta.Close()
	}
	if err == nil {
		a.hostEvents.mu.Lock()
		a.hostEvents.lastPublishedUSBID = ""
		a.hostEvents.mu.Unlock()
		if emitDetached && !alreadyEjected {
			m.PublishHostEvent("usb_detached", map[string]any{"ejected": true})
		}
	}
	a.invalidateUSBCache()
	return err
}

// EjectUSBVolume gracefully stops all USB-resident plugins before physical removal
// without unmounting stock firmware Samba/FTP shares. It enforces lock order
// packageWork -> pluginHost.mu -> m.mu and returns rpkghost.ErrBusy while a
// package upload or download is active.
func (a *App) EjectUSBVolume(ctx context.Context) error {
	release, ok := a.TryPackageWork()
	if !ok {
		return rpkghost.ErrBusy
	}
	defer release()
	return a.ejectUSBVolumeWithWork(ctx, true)
}

// UnbindUSBVolume stops USB-resident plugins and clears the saved USB volume ID.
func (a *App) UnbindUSBVolume(ctx context.Context) (USBStorageStatus, error) {
	if err := a.pluginMutationError(); err != nil {
		return USBStorageStatus{}, err
	}
	release, ok := a.TryPackageWork()
	if !ok {
		return USBStorageStatus{}, rpkghost.ErrBusy
	}
	defer release()
	// Defer usb_detached emission to rpkghost.syncUSBStateLocked on the next tick
	// when clearing USBVolumeID transitions the observed volume to absent.
	if err := a.ejectUSBVolumeWithWork(ctx, false); err != nil {
		return USBStorageStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Plugins.USBVolumeID = ""
		c.Plugins.USBEvents, c.Plugins.USBPluginLogs = false, false
		return nil
	}); err != nil {
		return USBStorageStatus{}, err
	}
	a.invalidateUSBCache()
	return a.USBStorageStatus(), nil
}

// USBStorageStatusAny adapts USBStorageStatus for package server without import cycles.
func (a *App) USBStorageStatusAny() any { return a.USBStorageStatus() }

// BindUSBVolumeAny adapts BindUSBVolume for package server without import cycles.
func (a *App) BindUSBVolumeAny(mountPoint string) (any, error) { return a.BindUSBVolume(mountPoint) }

// UnbindUSBVolumeAny adapts UnbindUSBVolume for package server without import cycles.
func (a *App) UnbindUSBVolumeAny(ctx context.Context) (any, error) { return a.UnbindUSBVolume(ctx) }

// RPKGInstallWithOptions installs a plugin archive onto either internal flash
// or the active bound USB extension volume.
func (a *App) RPKGInstallWithOptions(ctx context.Context, r io.ReaderAt, size int64, key ed25519.PublicKey, repo string, assetID int64, opts rpkghost.InstallOptions) (rpkghost.Item, error) {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	defer a.invalidateStorage()
	opts.CheckDeps = true
	item, err := m.InstallWithOptions(ctx, r, size, key, repo, assetID, opts)
	a.recordOutcome("plugin.install", err)
	return item, err
}

// RPKGMoveStorage serializes copies with uploads, USB backups, logs and eject.
func (a *App) RPKGMoveStorage(ctx context.Context, id, etag, target, volume string) (rpkghost.Item, error) {
	release, ok := a.TryPackageWork()
	if !ok {
		return rpkghost.Item{}, rpkghost.ErrBusy
	}
	defer release()
	a.usbBackupMu.Lock()
	defer a.usbBackupMu.Unlock()
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return rpkghost.Item{}, rpkghost.ErrUnavailable
	}
	if volume == "" || volume != a.store.Plugins().USBVolumeID {
		return rpkghost.Item{}, rpkghost.ErrUSBUnavailable
	}
	a.invalidateUSBCache()
	defer a.invalidateStorage()
	return m.MoveStorage(ctx, id, etag, target)
}
