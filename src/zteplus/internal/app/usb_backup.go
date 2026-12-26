package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/usbstore"
	"zteplus/internal/util"
)

const (
	usbBackupsDir       = "backups"
	usbBackupPrefix     = "zteplus-backup-"
	usbBackupSuffix     = ".zteplus"
	maxUSBBackupsRetain = 10
	// maxUSBBackupBytes caps both written and read USB backup files (base64
	// encoding of the sealed <=14 MiB ZTEP0 payload), matching the 20 MiB
	// panel restore upload ceiling while keeping router RAM bounded.
	maxUSBBackupBytes int64 = 20 << 20
)

// USBBackupEntry describes one panel configuration backup stored in
// <usb>/.zteplus/backups/.
type USBBackupEntry = server.USBBackupEntry

func (a *App) verifyActiveUSBVolume() (usbstore.Volume, *os.Root, error) {
	boundID := strings.TrimSpace(a.store.Plugins().USBVolumeID)
	if boundID == "" {
		return usbstore.Volume{}, nil, rpkghost.ErrUSBUnavailable
	}
	if m := a.pluginHost.signed.Load(); m != nil && m.IsVolumeEjected(boundID) {
		return usbstore.Volume{}, nil, rpkghost.ErrUSBUnavailable
	}
	vols := a.discoverUSBVolumes(true)
	vol, ok := usbstore.ResolveBoundVolume(vols, boundID)
	if !ok || vol.ReadOnly {
		return usbstore.Volume{}, nil, rpkghost.ErrUSBUnavailable
	}
	metaRoot, err := usbstore.VerifyVolumeAt(vol.MountPoint, boundID)
	if err != nil {
		return usbstore.Volume{}, nil, rpkghost.ErrUSBUnavailable
	}
	return vol, metaRoot, nil
}

// parseUSBBackupSeq extracts ("YYYYMMDD-HHMMSS", seq, ok) from generated backup
// filenames so same-second or coarse-mtime filesystems (e.g. FAT32) still sort
// monotonically newest-first.
func parseUSBBackupSeq(name string) (base string, seq int, ok bool) {
	if !strings.HasPrefix(name, usbBackupPrefix) || !strings.HasSuffix(name, usbBackupSuffix) {
		return "", 0, false
	}
	mid := name[len(usbBackupPrefix) : len(name)-len(usbBackupSuffix)]
	// Expect YYYYMMDD-HHMMSS (15 chars) optionally followed by -N.
	if len(mid) < 15 || mid[8] != '-' {
		return "", 0, false
	}
	for i := 0; i < 15; i++ {
		if i == 8 {
			continue
		}
		if mid[i] < '0' || mid[i] > '9' {
			return "", 0, false
		}
	}
	base = mid[:15]
	rest := mid[15:]
	if rest == "" {
		return base, 1, true
	}
	if !strings.HasPrefix(rest, "-") || len(rest) < 2 {
		return "", 0, false
	}
	n, err := strconv.Atoi(rest[1:])
	if err != nil || n < 2 {
		return "", 0, false
	}
	return base, n, true
}

type usbBackupItemMeta struct {
	entry   USBBackupEntry
	modTime time.Time
}

func listUSBBackupsFromRoot(backupsRoot *os.Root) ([]USBBackupEntry, error) {
	dir, err := backupsRoot.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	list := make([]usbBackupItemMeta, 0, len(entries))
	for _, de := range entries {
		name := de.Name()
		if !server.ValidUSBBackupName(name) {
			continue
		}
		fi, err := backupsRoot.Lstat(name)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		mt := fi.ModTime().UTC()
		list = append(list, usbBackupItemMeta{
			entry: USBBackupEntry{
				Name:      name,
				SizeBytes: fi.Size(),
				ModTime:   mt.Format(time.RFC3339),
			},
			modTime: mt,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if !a.modTime.Equal(b.modTime) {
			return a.modTime.After(b.modTime)
		}
		baseA, seqA, okA := parseUSBBackupSeq(a.entry.Name)
		baseB, seqB, okB := parseUSBBackupSeq(b.entry.Name)
		if okA && okB {
			if baseA != baseB {
				return baseA > baseB
			}
			if seqA != seqB {
				return seqA > seqB
			}
		}
		return a.entry.Name > b.entry.Name
	})
	out := make([]USBBackupEntry, len(list))
	for i := range list {
		out[i] = list[i].entry
	}
	return out, nil
}

func nextUSBBackupFilename(backupsRoot *os.Root, ts string) (string, error) {
	dir, err := backupsRoot.Open(".")
	if err != nil {
		return "", err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return "", err
	}
	maxSeq := 0
	for _, de := range entries {
		if base, seq, ok := parseUSBBackupSeq(de.Name()); ok && base == ts && seq > maxSeq {
			maxSeq = seq
		}
	}
	startSeq := maxSeq + 1
	for seq := startSeq; seq < startSeq+1000; seq++ {
		var candidate string
		if seq == 1 {
			candidate = usbBackupPrefix + ts + usbBackupSuffix
		} else {
			candidate = fmt.Sprintf("%s%s-%d%s", usbBackupPrefix, ts, seq, usbBackupSuffix)
		}
		_, err := backupsRoot.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("同秒内 USB 备份数量过多，请稍后重试")
}

// USBBackupStatus reports whether a bound writable USB volume is ready for
// backups along with its mount point and stored backup list.
func (a *App) USBBackupStatus() (server.USBBackupStatus, error) {
	vol, metaRoot, err := a.verifyActiveUSBVolume()
	if err != nil {
		if errors.Is(err, rpkghost.ErrUSBUnavailable) {
			return server.USBBackupStatus{
				Available: false,
				Items:     []USBBackupEntry{},
			}, nil
		}
		return server.USBBackupStatus{}, err
	}
	defer metaRoot.Close()

	backupsRoot, err := rpkghost.OpenStorageDir(metaRoot, usbBackupsDir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return server.USBBackupStatus{
				Available:  true,
				MountPoint: vol.MountPoint,
				Items:      []USBBackupEntry{},
			}, nil
		}
		return server.USBBackupStatus{}, err
	}
	defer backupsRoot.Close()

	items, err := listUSBBackupsFromRoot(backupsRoot)
	if err != nil {
		return server.USBBackupStatus{}, err
	}
	return server.USBBackupStatus{
		Available:  true,
		MountPoint: vol.MountPoint,
		Items:      items,
	}, nil
}

// ListUSBBackups lists regular zteplus-backup-*.zteplus files inside the active
// bound USB volume's .zteplus/backups directory, sorted newest first.
func (a *App) ListUSBBackups() ([]USBBackupEntry, error) {
	_, metaRoot, err := a.verifyActiveUSBVolume()
	if err != nil {
		return nil, rpkghost.ErrUSBUnavailable
	}
	defer metaRoot.Close()

	backupsRoot, err := rpkghost.OpenStorageDir(metaRoot, usbBackupsDir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []USBBackupEntry{}, nil
		}
		return nil, err
	}
	defer backupsRoot.Close()

	return listUSBBackupsFromRoot(backupsRoot)
}

// SyncBackupToUSB exports the current secret-free portable configuration via
// the existing backup pipeline and writes it atomically into
// <usb>/.zteplus/backups/zteplus-backup-YYYYMMDD-HHMMSS.zteplus, retaining only
// the newest 10 snapshots and preserving at least usbstore.MinBindBytes free.
func (a *App) SyncBackupToUSB(ctx context.Context, includeSecrets bool) (USBBackupEntry, error) {
	if ctx != nil && ctx.Err() != nil {
		return USBBackupEntry{}, ctx.Err()
	}
	if includeSecrets {
		return USBBackupEntry{}, server.ErrUSBBackupSecretsUnsupported
	}

	a.usbBackupMu.Lock()
	defer a.usbBackupMu.Unlock()

	vol, metaRoot, err := a.verifyActiveUSBVolume()
	if err != nil {
		return USBBackupEntry{}, err
	}
	defer metaRoot.Close()

	p, err := a.captureExportSettings()
	if err != nil {
		return USBBackupEntry{}, err
	}
	sealed, err := (server.BackupRequest{Action: "export"}).Seal(p)
	if err != nil {
		return USBBackupEntry{}, err
	}
	payload := []byte(base64.StdEncoding.EncodeToString(sealed.Data))
	if int64(len(payload)) > maxUSBBackupBytes {
		return USBBackupEntry{}, errors.New("备份超过 20 MiB 上限，请精简本地订阅或过滤列表")
	}

	free := vol.FreeBytes
	if a.usbProbe.discover == nil {
		liveFree, err := util.FreeSpace(vol.MountPoint)
		if err != nil {
			return USBBackupEntry{}, fmt.Errorf("检查 USB 可用空间失败: %w", err)
		}
		free = min(free, liveFree)
	}
	if free < int64(len(payload)) || free-int64(len(payload)) < usbstore.MinBindBytes {
		return USBBackupEntry{}, fmt.Errorf("%w（写入后需至少保留 64 MiB 可用空间）", usbstore.ErrInsufficientSpace)
	}

	backupsRoot, err := rpkghost.OpenStorageDir(metaRoot, usbBackupsDir, true)
	if err != nil {
		return USBBackupEntry{}, err
	}
	defer backupsRoot.Close()

	ts := a.now().UTC().Format("20060102-150405")
	name, err := nextUSBBackupFilename(backupsRoot, ts)
	if err != nil {
		return USBBackupEntry{}, err
	}
	if err := usbstore.WriteFile(backupsRoot, name, payload, 0600); err != nil {
		return USBBackupEntry{}, fmt.Errorf("写入 USB 备份失败: %w", err)
	}

	fi, err := backupsRoot.Lstat(name)
	if err != nil {
		return USBBackupEntry{}, fmt.Errorf("读取已写入 USB 备份状态失败: %w", err)
	}
	created := USBBackupEntry{
		Name:      name,
		SizeBytes: fi.Size(),
		ModTime:   fi.ModTime().UTC().Format(time.RFC3339),
	}

	// Prune older snapshots beyond the 10-file retention cap strictly within backupsRoot.
	if items, listErr := listUSBBackupsFromRoot(backupsRoot); listErr == nil && len(items) > maxUSBBackupsRetain {
		for _, old := range items[maxUSBBackupsRetain:] {
			if old.Name == name {
				continue
			}
			if oldInfo, statErr := backupsRoot.Lstat(old.Name); statErr == nil && oldInfo.Mode()&os.ModeSymlink == 0 && oldInfo.Mode().IsRegular() {
				_ = backupsRoot.Remove(old.Name)
			}
		}
	}
	return created, nil
}

// ReadUSBBackup reads a validated regular backup file from the active bound
// USB volume's .zteplus/backups directory with symlink and size enforcement.
func (a *App) ReadUSBBackup(name string) ([]byte, error) {
	if !server.ValidUSBBackupName(name) {
		return nil, server.ErrUSBBackupInvalidName
	}
	_, metaRoot, err := a.verifyActiveUSBVolume()
	if err != nil {
		return nil, rpkghost.ErrUSBUnavailable
	}
	defer metaRoot.Close()

	backupsRoot, err := rpkghost.OpenStorageDir(metaRoot, usbBackupsDir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, server.ErrUSBBackupNotFound
		}
		return nil, err
	}
	defer backupsRoot.Close()

	fi, err := backupsRoot.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, server.ErrUSBBackupNotFound
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: USB 备份文件不是普通文件或为符号链接", rpkghost.ErrUSBIntegrity)
	}
	if fi.Size() > maxUSBBackupBytes {
		return nil, server.ErrUSBBackupTooLarge
	}

	f, err := backupsRoot.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	openInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !openInfo.Mode().IsRegular() || !os.SameFile(fi, openInfo) {
		return nil, fmt.Errorf("%w: USB 备份文件在读取期间发生变化或不是普通文件", rpkghost.ErrUSBIntegrity)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxUSBBackupBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxUSBBackupBytes {
		return nil, server.ErrUSBBackupTooLarge
	}
	return data, nil
}

// DeleteUSBBackup safely removes a single validated regular backup file from
// the active bound USB volume's .zteplus/backups directory.
func (a *App) DeleteUSBBackup(name string) error {
	if !server.ValidUSBBackupName(name) {
		return server.ErrUSBBackupInvalidName
	}
	a.usbBackupMu.Lock()
	defer a.usbBackupMu.Unlock()

	_, metaRoot, err := a.verifyActiveUSBVolume()
	if err != nil {
		return rpkghost.ErrUSBUnavailable
	}
	defer metaRoot.Close()

	backupsRoot, err := rpkghost.OpenStorageDir(metaRoot, usbBackupsDir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return server.ErrUSBBackupNotFound
		}
		return err
	}
	defer backupsRoot.Close()

	fi, err := backupsRoot.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return server.ErrUSBBackupNotFound
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: 拒绝删除符号链接或非普通文件", rpkghost.ErrUSBIntegrity)
	}
	if err := backupsRoot.Remove(name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return server.ErrUSBBackupNotFound
		}
		return err
	}
	return nil
}
