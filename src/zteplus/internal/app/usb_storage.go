package app

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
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
	BoundVolumeID string            `json:"bound_volume_id,omitempty"`
	ActiveVolume  *usbstore.Volume  `json:"active_volume,omitempty"`
	Volumes       []usbstore.Volume `json:"volumes"`
	Beta          bool              `json:"beta"`
}

type usbProbeCacheEntry struct {
	mu      sync.Mutex
	checked time.Time
	vols    []usbstore.Volume
}

func (a *App) discoverUSBVolumes(force bool) []usbstore.Volume {
	c := &a.usbProbe
	now := a.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && !c.checked.IsZero() && now.Sub(c.checked) < 2*time.Second {
		out := make([]usbstore.Volume, len(c.vols))
		copy(out, c.vols)
		return out
	}
	vols, err := usbstore.DiscoverVolumes(nil, nil)
	if err != nil {
		vols = nil
	}
	c.vols = vols
	c.checked = now
	out := make([]usbstore.Volume, len(vols))
	copy(out, vols)
	return out
}

func (a *App) invalidateUSBCache() {
	c := &a.usbProbe
	c.mu.Lock()
	c.checked = time.Time{}
	c.vols = nil
	c.mu.Unlock()
}

// ActiveUSBFreeSpace returns the free space in bytes of the currently bound
// writable USB volume (using the 2s cached probe).
func (a *App) ActiveUSBFreeSpace() (int64, bool) {
	boundID := strings.TrimSpace(a.store.Get().Plugins.USBVolumeID)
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
	boundID := strings.TrimSpace(a.store.Get().Plugins.USBVolumeID)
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
	boundID := strings.TrimSpace(a.store.Get().Plugins.USBVolumeID)
	vols := a.discoverUSBVolumes(true)
	if vols == nil {
		vols = []usbstore.Volume{}
	}
	st := USBStorageStatus{
		BoundVolumeID: boundID,
		Volumes:       vols,
		Beta:          true,
	}
	if boundID != "" {
		if vol, ok := usbstore.ResolveBoundVolume(vols, boundID); ok {
			cp := vol
			st.ActiveVolume = &cp
		}
	}
	return st
}

// ActiveUSBStageDir returns a writable staging directory on the active bound USB
// volume so large USB plugin uploads never exhaust /tmp tmpfs.
func (a *App) ActiveUSBStageDir() (string, error) {
	mnt, _, _ := a.activeUSBVolume()
	if mnt == "" {
		return "", rpkghost.ErrUSBUnavailable
	}
	return filepath.Join(mnt, usbstore.MetaDir, ".stage"), nil
}

// BindUSBVolume verifies that mountPoint is a discovered writable USB volume,
// initializes its isolated .zteplus/volume-id marker, and persists the binding.
func (a *App) BindUSBVolume(mountPoint string) (USBStorageStatus, error) {
	if err := a.pluginMutationError(); err != nil {
		return USBStorageStatus{}, err
	}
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
	volID, err := usbstore.BindVolume(matched.MountPoint, nil)
	if err != nil {
		return USBStorageStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Plugins.USBVolumeID = volID
		return nil
	}); err != nil {
		return USBStorageStatus{}, err
	}
	a.invalidateUSBCache()
	if m := a.pluginHost.signed.Load(); m != nil {
		m.PublishHostEvent("usb_mounted", map[string]any{
			"mount_point":  matched.MountPoint,
			"volume_id":    volID,
			"exec_capable": matched.ExecCapable,
		})
	}
	return a.USBStorageStatus(), nil
}

// EjectUSBVolume gracefully stops all USB-resident plugins before physical removal
// without unmounting stock firmware Samba/FTP shares.
func (a *App) EjectUSBVolume(ctx context.Context) error {
	h := &a.pluginHost
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.signed.Load()
	if m == nil {
		return nil
	}
	err := m.EjectUSB(ctx)
	m.PublishHostEvent("usb_detached", map[string]any{"ejected": true})
	a.invalidateUSBCache()
	return err
}

// UnbindUSBVolume stops USB-resident plugins and clears the saved USB volume ID.
func (a *App) UnbindUSBVolume(ctx context.Context) (USBStorageStatus, error) {
	if err := a.pluginMutationError(); err != nil {
		return USBStorageStatus{}, err
	}
	if err := a.EjectUSBVolume(ctx); err != nil {
		return USBStorageStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Plugins.USBVolumeID = ""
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
	item, err := m.InstallWithOptions(ctx, r, size, key, repo, assetID, opts)
	a.recordOutcome("plugin.install", err)
	return item, err
}
