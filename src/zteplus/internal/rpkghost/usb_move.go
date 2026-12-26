package rpkghost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"zteplus/internal/flashguard"
	"zteplus/internal/rpkg"
	"zteplus/internal/usbstore"
)

// MoveStorage reuses the host's existing heavy root (pkg, pkg.prev and
// data). Only the registry selects the live tree. Never merge two databases
// or retire the original before all slots and the registry have committed.
func (m *Manager) MoveStorage(ctx context.Context, id, etag, target string) (Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.guardErr(); err != nil {
		return Item{}, err
	}
	p := m.plugins[id]
	if p == nil {
		return Item{}, ErrNotFound
	}
	if target != StorageInternal && target != StorageUSB {
		return Item{}, errors.New("无效的存储位置")
	}
	if etag == "" || etag != p.etag || p.proc != nil || p.startDone != nil || p.stopping || p.reloading || p.usbStarting || p.state == "backoff" || p.state == "running" || m.activeActions[id] != 0 || m.quarantined != 0 {
		return Item{}, ErrBusy
	}
	old := p.rec
	if target == normalizeStorageLocation(old.StorageLocation) {
		return m.itemLocked(p), nil
	}
	if old.Manifest.Kind == rpkg.KindRuntime {
		for _, q := range m.plugins {
			if dep := q.rec.Manifest.RequiresPkg; dep != nil && dep.ID == id && (q.proc != nil || q.startDone != nil || q.stopping || q.reloading || m.activeActions[q.rec.ID] > 0) {
				return Item{}, ErrDependencyInUse
			}
		}
	}
	toUSB := target == StorageUSB
	if !toUSB && old.Manifest.Requires != nil && old.Manifest.Requires.Storage == rpkg.StorageUSBRequired {
		return Item{}, ErrUSBRequired
	}
	mount, vid, _, ok := m.usbActiveForLocked(old)
	if !ok || vid == "" || m.isVolumeEjectedLocked(vid) || m.isVolumeEjectingLocked(vid) {
		return Item{}, ErrUSBUnavailable
	}
	if slices.Contains(m.pendingUSBCleanup[vid], id) {
		return Item{}, ErrBusy
	}
	if err := m.checkFlashLocked(16384); err != nil {
		return Item{}, err
	}
	local, err := os.OpenRoot(m.pluginRoot(id))
	if err != nil {
		return Item{}, err
	}
	defer local.Close()
	meta, parent, usb, err := openUSBPluginRoot(mount, vid, id, toUSB)
	if err != nil {
		return Item{}, err
	}
	defer meta.Close()
	defer parent.Close()
	defer usb.Close()

	next := *old
	next.StorageLocation = target
	src, dst := local, usb
	if toUSB {
		next.USBVolumeID = vid
		next.TrustedManifest = cloneManifest(&old.Manifest)
		next.TrustedSchema = cloneUISchema(p.schema)
		next.SchemaRecorded = true
	} else {
		src, dst = usb, local
		next.USBVolumeID = ""
		next.TrustedManifest, next.PrevManifest = nil, nil
		next.InstalledFileDigests, next.PrevFileDigests = nil, nil
	}
	type slotCopy struct {
		name           string
		source, target os.FileInfo
	}
	var copied []slotCopy
	committed := false
	defer func() {
		if !committed {
			for _, slot := range copied {
				if curr, e := dst.Lstat(slot.name); e == nil && os.SameFile(curr, slot.target) {
					_ = removeAllConfined(dst, slot.name)
				}
			}
		}
	}()
	check := func(size int64) error {
		if !toUSB {
			return m.checkFlashLocked(size + 65536)
		}
		free, err := m.o.USBFree(mount)
		if err != nil || free-USBFloorBytes-65536 < size {
			return ErrSpace
		}
		return nil
	}
	for _, slot := range []string{"pkg", "pkg.prev", "data"} {
		if slot == "pkg.prev" && old.PreviousVersion == "" {
			continue
		}
		if err = check(4096); err != nil {
			return Item{}, err
		}
		if err = dst.Mkdir(slot, 0700); err != nil {
			if errors.Is(err, os.ErrExist) {
				return Item{}, errors.New("目标已有同名目录，已保留两边的原件")
			}
			return Item{}, err
		}
		targetInfo, e := dst.Lstat(slot)
		if e != nil {
			return Item{}, e
		}
		sourceInfo, e := src.Lstat(slot)
		copied = append(copied, slotCopy{slot, sourceInfo, targetInfo})
		if e != nil {
			return Item{}, e
		}
		sums, manifest, err := copyStorageSlot(ctx, src, dst, slot, check, toUSB)
		if err != nil {
			return Item{}, err
		}
		if slot == "data" {
			continue
		}
		prev := slot == "pkg.prev"
		version, want := old.Manifest.Version, old.InstalledFileDigests
		if prev {
			version, want = old.PreviousVersion, old.PrevFileDigests
		}
		if manifest.ID != id || manifest.Version != version || (!toUSB && !maps.Equal(want, sums)) {
			return Item{}, ErrUSBIntegrity
		}
		if !toUSB && manifest.Requires != nil && manifest.Requires.Storage == rpkg.StorageUSBRequired {
			return Item{}, ErrUSBRequired
		}
		if toUSB {
			entry := sums[entryFileRel(manifest)]
			if manifest.Entry != "" && entry == "" {
				return Item{}, ErrUSBIntegrity
			}
			if prev {
				next.PrevManifest, next.PrevFileDigests, next.PrevEntrySHA256 = cloneManifest(&manifest), sums, entry
			} else {
				next.InstalledFileDigests, next.EntrySHA256 = sums, entry
			}
			if _, err = m.verifyUSBSlotLocked(&next, slot, version, entry); err != nil {
				return Item{}, err
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return Item{}, err
	}
	if err = m.guardErr(); err != nil {
		return Item{}, err
	}
	if now, v, _, ok := m.usbActiveForLocked(old); !ok || now != mount || v != vid {
		return Item{}, ErrUSBUnavailable
	}
	if err = usbstore.SyncDir(dst, "."); err != nil {
		return Item{}, err
	}
	// A cached mount path can survive a hot swap. Reopen the marker and
	// compare the live directory and every slot before switching ownership.
	if err = check(0); err != nil {
		return Item{}, err
	}
	liveMeta, liveParent, live, err := openUSBPluginRoot(mount, vid, id, false)
	if err != nil {
		return Item{}, ErrUSBUnavailable
	}
	liveMeta.Close()
	liveParent.Close()
	current, e := live.Stat(".")
	live.Close()
	original, oe := usb.Stat(".")
	if e != nil || oe != nil || !os.SameFile(current, original) {
		return Item{}, ErrUSBUnavailable
	}
	for _, slot := range copied {
		from, e1 := src.Lstat(slot.name)
		to, e2 := dst.Lstat(slot.name)
		if e1 != nil || e2 != nil || !os.SameFile(from, slot.source) || !os.SameFile(to, slot.target) {
			return Item{}, ErrUSBIntegrity
		}
	}
	p.rec = &next
	if err = m.saveLocked(); err != nil {
		p.rec = old
		return Item{}, err
	}
	committed = true
	p.usbQuarantined = false
	p.etag = newNonce()
	p.state, p.lastErr = "stopped", ""
	for _, slot := range copied {
		if curr, e := src.Lstat(slot.name); e == nil && os.SameFile(curr, slot.source) {
			err = errors.Join(err, removeAllConfined(src, slot.name))
		} else {
			err = errors.Join(err, ErrUSBIntegrity)
		}
	}
	m.pruneExecCacheLocked()
	m.publishLocked()
	if err != nil {
		err = errors.Join(errors.New("已迁移，请检查原目录清理失败的文件"), err)
	}
	return m.itemLocked(p), err
}

// Stream each regular file once and verify the destination. File digests
// for USB code live in the existing flash registry, never beside the code.
func copyStorageSlot(ctx context.Context, from, to *os.Root, slot string, check func(int64) error, toUSB bool) (map[string]string, rpkg.Manifest, error) {
	var manifest rpkg.Manifest
	src, err := OpenStorageDir(from, slot, false)
	if err != nil {
		return nil, manifest, err
	}
	defer src.Close()
	dst, err := OpenStorageDir(to, slot, false)
	if err != nil {
		return nil, manifest, err
	}
	defer dst.Close()
	parent, err := from.Stat(".")
	if err != nil {
		return nil, manifest, err
	}
	dev, hasDev := fileDevID(parent)
	sums := make(map[string]string)
	err = fs.WalkDir(src.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if id, ok := fileDevID(info); hasDev && (!ok || id != dev) {
			return ErrUSBIntegrity
		}
		if name == "." {
			return nil
		}
		if !info.Mode().IsRegular() && !info.IsDir() {
			return ErrUSBIntegrity
		}
		if info.Size() < 0 || info.Size() > 1<<60 {
			return ErrSpace
		}
		release, err := flashguard.Guard(filepath.Join(dst.Name(), name), info.Size()+4096)
		if err != nil {
			return err
		}
		defer release()
		if err = check(info.Size() + 4096); err != nil {
			return err
		}
		if info.IsDir() {
			if err = dst.Mkdir(name, 0700); err != nil {
				return err
			}
			return usbstore.SyncDir(dst, filepath.Dir(name))
		}
		in, err := src.Open(name)
		if err != nil {
			return err
		}
		defer in.Close()
		if actual, e := in.Stat(); e != nil || !os.SameFile(info, actual) {
			return ErrUSBIntegrity
		}
		mode := os.FileMode(0600)
		if slot != "data" && (info.Mode()&0111 != 0 || strings.HasPrefix(name, "bin/") || strings.HasPrefix(name, "scripts/")) {
			mode = 0700
		}
		out, err := dst.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, info.Size()+1))
		if err == nil {
			err = out.Sync()
		}
		if err = errors.Join(err, out.Close()); err != nil {
			return err
		}
		if n != info.Size() {
			return ErrUSBIntegrity
		}
		sum := hex.EncodeToString(h.Sum(nil))
		if slot != "data" {
			sums[name] = sum
		}
		// USB package trees are verified as a whole by the existing slot
		// verifier. Data and flash returns have no such verification pass.
		if slot == "data" || !toUSB {
			got, sz, err := fileSHA256InRootBounded(dst, name, n+1)
			if err != nil {
				return err
			}
			if sz != n || got != sum {
				return ErrUSBIntegrity
			}
		}
		return usbstore.SyncDir(dst, filepath.Dir(name))
	})
	if err == nil && slot != "data" {
		var b []byte
		trusted := dst
		if toUSB {
			trusted = src
		}
		b, err = ReadStorageFile(trusted, "manifest.json", rpkg.MaxManifestSize)
		if err == nil {
			manifest, err = rpkg.ParseManifest(b)
		}
	}
	return sums, manifest, err
}
