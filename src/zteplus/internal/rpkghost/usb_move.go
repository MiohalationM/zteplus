package rpkghost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	slots := []string{"pkg", "data"}
	if old.PreviousVersion != "" {
		slots = []string{"pkg", "pkg.prev", "data"}
	}
	snapshots := make(map[string]moveSnapshot)
	originals := make(map[string]os.FileInfo)
	for _, slot := range slots {
		info, e := src.Lstat(slot)
		if e != nil {
			return Item{}, e
		}
		originals[slot] = info
		snap, e := snapshotMoveSlot(ctx, src, slot)
		if e != nil {
			return Item{}, e
		}
		snapshots[slot] = snap
		if slot == "data" {
			continue
		}
		source, want := old.packageSource, old.InstalledFileDigests
		if slot == "pkg.prev" {
			source, want = old.PreviousSource, old.PrevFileDigests
		}
		sums := snap.digests()
		if !toUSB {
			if !maps.Equal(sums, want) {
				return Item{}, ErrUSBIntegrity
			}
		} else if source.TreeSHA256 == "" {
			if err := verifyLegacySlot(src, slot, old, sums); err != nil {
				return Item{}, err
			}
		} else if treeChecksum(sums) != source.TreeSHA256 {
			return Item{}, ErrUSBIntegrity
		}
	}
	verifySource := func() error {
		for _, slot := range slots {
			now, e := snapshotMoveSlot(ctx, src, slot)
			curr, statErr := src.Lstat(slot)
			if e != nil || statErr != nil || !os.SameFile(curr, originals[slot]) || !maps.Equal(now, snapshots[slot]) {
				return errors.Join(errors.New("迁移期间源目录发生变化，已保留原件"), ErrUSBIntegrity, e, statErr)
			}
		}
		return nil
	}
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
	if err = check(8192); err != nil {
		return Item{}, err
	}
	stage, err := beginMove(dst)
	if err != nil {
		return Item{}, err
	}
	defer stage.Close()
	published := map[string]os.FileInfo{}
	committed := false
	defer func() {
		if !committed {
			for slot, info := range published {
				if curr, e := dst.Lstat(slot); e == nil && os.SameFile(curr, info) {
					_ = removeAllConfined(dst, slot)
				}
			}
		}
		_ = removeAllConfined(dst, moveStage)
	}()
	for _, slot := range slots {
		if err = check(4096); err != nil {
			return Item{}, err
		}
		if err = stage.Mkdir(slot, 0700); err != nil {
			return Item{}, err
		}
		sums, manifest, err := copyStorageSlot(ctx, src, stage, slot, check, toUSB)
		if err != nil {
			return Item{}, err
		}
		if !maps.Equal(sums, snapshots[slot].digests()) {
			return Item{}, ErrUSBIntegrity
		}
		if slot == "data" {
			continue
		}
		prev := slot == "pkg.prev"
		version := old.Manifest.Version
		if prev {
			version = old.PreviousVersion
		}
		if manifest.ID != id || manifest.Version != version {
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
		} else if prev {
			next.PreviousSource.TreeSHA256 = treeChecksum(sums)
		} else {
			next.TreeSHA256 = treeChecksum(sums)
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
	if err = usbstore.SyncDir(stage, "."); err != nil {
		return Item{}, err
	}
	for _, slot := range slots {
		// A legacy interrupted mkdir may leave an empty slot. Remove only
		// empty directories; never merge or overwrite a populated target.
		if info, e := dst.Lstat(slot); e == nil {
			if !info.IsDir() || dst.Remove(slot) != nil {
				return Item{}, errors.New("目标已有同名目录，已保留两边的原件")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return Item{}, e
		}
		info, e := stage.Lstat(slot)
		if e != nil {
			return Item{}, e
		}
		if err = dst.Rename(filepath.Join(moveStage, slot), slot); err != nil {
			return Item{}, err
		}
		published[slot] = info
		if toUSB && slot != "data" {
			version, entry := next.Manifest.Version, next.EntrySHA256
			if slot == "pkg.prev" {
				version, entry = next.PreviousVersion, next.PrevEntrySHA256
			}
			if _, err = m.verifyUSBSlotLocked(&next, slot, version, entry); err != nil {
				return Item{}, err
			}
		}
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
	for slot, info := range published {
		to, e := dst.Lstat(slot)
		if e != nil || !os.SameFile(to, info) {
			return Item{}, ErrUSBIntegrity
		}
	}
	if err = verifySource(); err != nil {
		return Item{}, err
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
	if err = verifySource(); err == nil {
		for _, slot := range slots {
			if err = snapshots[slot].retire(src, slot, originals[slot]); err != nil {
				break
			}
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
		sums[name] = sum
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

// A reserved staging directory and marker distinguish interrupted copies
// from arbitrary existing destination trees.
const moveStage = ".move-stage"

func beginMove(dst *os.Root) (*os.Root, error) {
	if err := dst.Mkdir(moveStage, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		old, e := OpenStorageDir(dst, moveStage, false)
		if e != nil {
			return nil, e
		}
		marker, e := old.Lstat(".pending")
		old.Close()
		if e == nil && marker.IsDir() {
			if e = removeAllConfined(dst, moveStage); e != nil {
				return nil, e
			}
		} else if e = dst.Remove(moveStage); e != nil {
			return nil, e
		}
		if e = dst.Mkdir(moveStage, 0700); e != nil {
			return nil, e
		}
	}
	stage, err := OpenStorageDir(dst, moveStage, false)
	if err != nil {
		return nil, err
	}
	if err = stage.Mkdir(".pending", 0700); err == nil {
		err = usbstore.SyncDir(stage, ".")
	}
	if err == nil {
		err = usbstore.SyncDir(dst, ".")
	}
	if err != nil {
		stage.Close()
		return nil, err
	}
	return stage, nil
}

type moveFile struct {
	size, mtime int64
	hash        string
}
type moveSnapshot map[string]moveFile

func snapshotMoveSlot(ctx context.Context, parent *os.Root, slot string) (moveSnapshot, error) {
	root, err := OpenStorageDir(parent, slot, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	base, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	dev, known := fileDevID(base)
	result := moveSnapshot{}
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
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
		if id, ok := fileDevID(info); known && (!ok || id != dev) {
			return ErrUSBIntegrity
		}
		file := moveFile{size: info.Size(), mtime: info.ModTime().UnixNano()}
		if !info.IsDir() {
			if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 1<<60 {
				return ErrUSBIntegrity
			}
			sum, n, e := fileSHA256InRootBounded(root, path, info.Size()+1)
			if e != nil {
				return e
			}
			if n != info.Size() {
				return ErrUSBIntegrity
			}
			file.hash = sum
		}
		result[path] = file
		return nil
	})
	return result, err
}

func (s moveSnapshot) digests() map[string]string {
	sums := map[string]string{}
	for name, f := range s {
		if f.hash != "" {
			sums[name] = f.hash
		}
	}
	return sums
}

// Delete only listed names, children first. A late new file makes rmdir
// fail instead of being swept up by a recursive directory removal.
func (s moveSnapshot) retire(parent *os.Root, slot string, original os.FileInfo) error {
	root, err := OpenStorageDir(parent, slot, false)
	if err != nil {
		return err
	}
	defer root.Close()
	if current, e := root.Stat("."); e != nil || !os.SameFile(current, original) {
		return ErrUSBIntegrity
	}
	for _, path := range slices.Backward(slices.Sorted(maps.Keys(s))) {
		if path == "." {
			continue
		}
		f := s[path]
		info, e := root.Lstat(path)
		if e != nil {
			return e
		}
		if f.hash != "" {
			if !info.Mode().IsRegular() || info.Size() != f.size || info.ModTime().UnixNano() != f.mtime {
				return ErrUSBIntegrity
			}
		} else if !info.IsDir() {
			return ErrUSBIntegrity
		}
		if e = root.Remove(path); e != nil {
			return e
		}
	}
	return parent.Remove(slot)
}

func treeChecksum(sums map[string]string) string {
	// encoding/json sorts map keys, making this independent of walk order.
	raw, _ := json.Marshal(sums)
	return rpkg.Digest(raw)
}

func verifyLegacySlot(src *os.Root, slot string, rec *pluginRecord, sums map[string]string) error {
	root, err := OpenStorageDir(src, slot, false)
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := ReadStorageFile(root, "manifest.json", rpkg.MaxManifestSize)
	if err != nil {
		return err
	}
	manifest, err := rpkg.ParseManifest(raw)
	if err != nil {
		return ErrUSBIntegrity
	}
	source, want := rec.packageSource, rec.PackageSHA256
	if slot == "pkg.prev" {
		source, want = rec.PreviousSource, rec.PreviousSHA
	}
	if source.InlineScript {
		for _, path := range []string{"bin/run.sh", "bin/stop.sh"} {
			if path == "bin/stop.sh" && manifest.Stop == "" {
				continue
			}
			b, e := ReadStorageFile(root, path, maxRunScriptBytes)
			if e != nil {
				return e
			}
			raw = append(raw, b...)
			delete(sums, path)
		}
		if len(sums) == 1 && rpkg.Digest(raw) == want {
			return nil
		}
	} else if len(source.PublisherPubKey) > 0 && manifest.Files != nil {
		sig, e := ReadStorageFile(root, "signature.sig", 64)
		if e != nil || !rpkg.VerifyManifest(raw, sig, source.PublisherPubKey) {
			return ErrUSBIntegrity
		}
		delete(sums, "manifest.json")
		delete(sums, "signature.sig")
		if maps.Equal(sums, manifest.Files) {
			return nil
		}
	} else if slot == "pkg" && rec.Manifest.Files != nil {
		delete(sums, "manifest.json")
		delete(sums, "signature.sig")
		if maps.Equal(sums, rec.Manifest.Files) {
			return nil
		}
	}
	return errors.Join(ErrUSBIntegrity, errors.New("无法核验旧安装的文件摘要，请重新安装插件后再迁移"))
}
