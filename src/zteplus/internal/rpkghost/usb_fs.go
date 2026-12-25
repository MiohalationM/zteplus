package rpkghost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"zteplus/internal/rpkg"
	"zteplus/internal/usbstore"
)

func openUSBPluginsRoot(mountPoint, volID string, create bool) (metaRoot, pluginsRoot *os.Root, err error) {
	metaRoot, err = usbstore.VerifyVolumeAt(mountPoint, volID)
	if err != nil {
		return nil, nil, err
	}
	info, err := metaRoot.Lstat("plugins")
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			_ = metaRoot.Close()
			return nil, nil, err
		}
		if mkErr := metaRoot.Mkdir("plugins", 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			_ = metaRoot.Close()
			return nil, nil, mkErr
		}
		info, err = metaRoot.Lstat("plugins")
		if err != nil {
			_ = metaRoot.Close()
			return nil, nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		_ = metaRoot.Close()
		return nil, nil, fmt.Errorf("%w: .zteplus/plugins 不是普通目录或为符号链接", ErrUSBIntegrity)
	}
	pluginsRoot, err = metaRoot.OpenRoot("plugins")
	if err != nil {
		_ = metaRoot.Close()
		return nil, nil, err
	}
	openedInfo, err := pluginsRoot.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(info, openedInfo) {
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: .zteplus/plugins 在打开期间发生变化", ErrUSBIntegrity)
	}
	return metaRoot, pluginsRoot, nil
}

func openUSBPluginRoot(mountPoint, volID, id string, create bool) (metaRoot, pluginsRoot, pluginRoot *os.Root, err error) {
	if !rpkg.ValidID(id) {
		return nil, nil, nil, fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	metaRoot, pluginsRoot, err = openUSBPluginsRoot(mountPoint, volID, create)
	if err != nil {
		return nil, nil, nil, err
	}
	info, err := pluginsRoot.Lstat(id)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			_ = pluginsRoot.Close()
			_ = metaRoot.Close()
			return nil, nil, nil, err
		}
		if mkErr := pluginsRoot.Mkdir(id, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			_ = pluginsRoot.Close()
			_ = metaRoot.Close()
			return nil, nil, nil, mkErr
		}
		info, err = pluginsRoot.Lstat(id)
		if err != nil {
			_ = pluginsRoot.Close()
			_ = metaRoot.Close()
			return nil, nil, nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		return nil, nil, nil, fmt.Errorf("%w: .zteplus/plugins/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id)
	}
	pluginRoot, err = pluginsRoot.OpenRoot(id)
	if err != nil {
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		return nil, nil, nil, err
	}
	openedInfo, err := pluginRoot.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(info, openedInfo) {
		_ = pluginRoot.Close()
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		if err != nil {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("%w: .zteplus/plugins/%s 在打开期间发生变化", ErrUSBIntegrity, id)
	}
	return metaRoot, pluginsRoot, pluginRoot, nil
}

func openSubdirNoSymlink(parent *os.Root, name string, create bool) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			return nil, err
		}
		if mkErr := parent.Mkdir(name, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, mkErr
		}
		info, err = parent.Lstat(name)
		if err != nil {
			return nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: %s 不是普通目录或为符号链接", ErrUSBIntegrity, name)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	openedInfo, err := sub.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(info, openedInfo) {
		_ = sub.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s 在打开期间发生变化", ErrUSBIntegrity, name)
	}
	return sub, nil
}

func removeAllConfined(parent *os.Root, name string) error {
	if parent == nil {
		return errors.New("rpkg: nil root")
	}
	baseInfo, err := parent.Stat(".")
	if err != nil {
		return err
	}
	baseDev, hasDev := fileDevID(baseInfo)
	return removeAllConfinedDev(parent, name, baseDev, hasDev)
}

func removeAllConfinedDev(parent *os.Root, name string, expectedDev uint64, checkDev bool) error {
	clean, err := rpkg.SafeRelPath(name)
	if err != nil {
		return err
	}
	info, err := parent.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if checkDev {
		if dev, ok := fileDevID(info); !ok || dev != expectedDev {
			return fmt.Errorf("%w: %s 跨越设备挂载边界，已拒绝递归删除", ErrUSBIntegrity, clean)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return parent.Remove(clean)
	}
	sub, err := parent.OpenRoot(clean)
	if err != nil {
		return err
	}
	openedInfo, err := sub.Stat(".")
	if err != nil {
		_ = sub.Close()
		return err
	}
	if !os.SameFile(info, openedInfo) {
		_ = sub.Close()
		return fmt.Errorf("%w: %s 在删除期间发生变化", ErrUSBIntegrity, clean)
	}
	if checkDev {
		if dev, ok := fileDevID(openedInfo); !ok || dev != expectedDev {
			_ = sub.Close()
			return fmt.Errorf("%w: %s 跨越设备挂载边界，已拒绝递归删除", ErrUSBIntegrity, clean)
		}
	}
	dir, err := sub.Open(".")
	if err != nil {
		_ = sub.Close()
		return err
	}
	entries, readErr := dir.ReadDir(-1)
	_ = dir.Close()
	if readErr != nil {
		_ = sub.Close()
		return readErr
	}
	for _, entry := range entries {
		if err := removeAllConfinedDev(sub, entry.Name(), expectedDev, checkDev); err != nil {
			_ = sub.Close()
			return err
		}
	}
	if err := sub.Close(); err != nil {
		return err
	}
	return parent.Remove(clean)
}

func removeUSBPluginDir(mountPoint, volID, id string) error {
	if !rpkg.ValidID(id) {
		return fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	metaRoot, pluginsRoot, err := openUSBPluginsRoot(mountPoint, volID, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()

	baseInfo, err := metaRoot.Stat(".")
	if err != nil {
		return err
	}
	baseDev, hasDev := fileDevID(baseInfo)
	info, err := pluginsRoot.Lstat(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: 拒绝清理符号链接或非目录 .zteplus/plugins/%s", ErrUSBIntegrity, id)
	}
	return removeAllConfinedDev(pluginsRoot, id, baseDev, hasDev)
}

// ensureUSBNoOrphanDir clears ONLY leftover pkg/ and pkg.prev/ slots from an
// unrecorded pre-existing USB plugin directory while preserving data/ intact.
func ensureUSBNoOrphanDir(mountPoint, volID, id string) error {
	if !rpkg.ValidID(id) {
		return fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	metaRoot, pluginsRoot, err := openUSBPluginsRoot(mountPoint, volID, true)
	if err != nil {
		return err
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()

	baseInfo, err := metaRoot.Stat(".")
	if err != nil {
		return err
	}
	baseDev, hasDev := fileDevID(baseInfo)
	info, err := pluginsRoot.Lstat(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: .zteplus/plugins/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id)
	}
	pluginRoot, err := openSubdirNoSymlink(pluginsRoot, id, false)
	if err != nil {
		return err
	}
	defer pluginRoot.Close()

	// Preserve data/ intact; only refuse if data/ is a symlink or non-directory.
	if dInfo, derr := pluginRoot.Lstat("data"); derr == nil {
		if dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
			return fmt.Errorf("%w: .zteplus/plugins/%s/data 不是普通目录或为符号链接", ErrUSBIntegrity, id)
		}
	}
	for _, sub := range []string{"pkg", "pkg.prev"} {
		sInfo, lerr := pluginRoot.Lstat(sub)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return lerr
		}
		if sInfo.Mode()&os.ModeSymlink != 0 || !sInfo.IsDir() {
			return fmt.Errorf("%w: .zteplus/plugins/%s/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id, sub)
		}
		quarantine := ".orphan-" + sub + "-" + newNonce()[:8]
		target := quarantine
		if err := pluginRoot.Rename(sub, quarantine); err != nil {
			target = sub
		}
		if err := removeAllConfinedDev(pluginRoot, target, baseDev, hasDev); err != nil {
			return err
		}
	}
	return nil
}

func readRegularFileFromRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	clean, err := rpkg.SafeRelPath(rel)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
	}
	f, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return nil, fmt.Errorf("%w: %s 在读取期间发生变化", ErrUSBIntegrity, clean)
	}
	if maxBytes > 0 {
		raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) > maxBytes {
			return nil, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
		}
		return raw, nil
	}
	return io.ReadAll(f)
}

func fileSHA256InRoot(root *os.Root, rel string) (string, error) {
	clean, err := rpkg.SafeRelPath(rel)
	if err != nil {
		return "", err
	}
	info, err := root.Lstat(clean)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	f, err := root.Open(clean)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return "", fmt.Errorf("%w: %s 在校验期间发生变化", ErrUSBIntegrity, clean)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func entryFileRel(m rpkg.Manifest) string {
	if m.Entry == "" {
		return ""
	}
	if m.EntryMode == rpkg.EntryModeXZRuntime {
		return m.Entry + ".xz"
	}
	return m.Entry
}

func computeEntrySHA256(pkgDir string, m rpkg.Manifest) (string, error) {
	rel := entryFileRel(m)
	if rel == "" {
		return "", nil
	}
	return fileSHA256(filepath.Join(pkgDir, filepath.FromSlash(rel)))
}

func computeEntrySHA256InRoot(slotRoot *os.Root, m rpkg.Manifest) (string, error) {
	rel := entryFileRel(m)
	if rel == "" {
		return "", nil
	}
	return fileSHA256InRoot(slotRoot, rel)
}

func fileSHA256InRootBounded(root *os.Root, rel string, maxBytes int64) (string, int64, error) {
	clean, err := rpkg.SafeRelPath(rel)
	if err != nil {
		return "", 0, err
	}
	info, err := root.Lstat(clean)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return "", 0, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
	}
	f, err := root.Open(clean)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return "", 0, fmt.Errorf("%w: %s 在校验期间发生变化", ErrUSBIntegrity, clean)
	}
	h := sha256.New()
	var n int64
	if maxBytes > 0 {
		n, err = io.Copy(h, io.LimitReader(f, maxBytes+1))
		if err != nil {
			return "", 0, err
		}
		if n > maxBytes {
			return "", 0, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
		}
	} else {
		n, err = io.Copy(h, f)
		if err != nil {
			return "", 0, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func computeDirDigestsInRoot(slotRoot *os.Root, maxFiles int, maxTotalBytes int64) (map[string]string, error) {
	if maxFiles <= 0 {
		maxFiles = rpkg.DefaultMaxFiles
	}
	if maxTotalBytes <= 0 {
		maxTotalBytes = USBMaxExpanded
	}
	digests := map[string]string{}
	var totalBytes int64
	var walk func(rel string) error
	walk = func(rel string) error {
		d, err := slotRoot.Open(rel)
		if err != nil {
			return err
		}
		entries, readErr := d.ReadDir(-1)
		_ = d.Close()
		if readErr != nil {
			return readErr
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: 插件目录包含符号链接 %s", ErrUSBIntegrity, e.Name())
			}
			child := e.Name()
			if rel != "." {
				child = rel + "/" + e.Name()
			}
			clean, cerr := rpkg.SafeRelPath(child)
			if cerr != nil {
				return fmt.Errorf("%w: 非法文件路径 %s", ErrUSBIntegrity, child)
			}
			info, lerr := slotRoot.Lstat(clean)
			if lerr != nil {
				return lerr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: 插件目录包含符号链接 %s", ErrUSBIntegrity, clean)
			}
			if info.IsDir() {
				if err := walk(clean); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%w: 插件目录包含非普通文件 %s", ErrUSBIntegrity, clean)
			}
			if len(digests) >= maxFiles {
				return fmt.Errorf("%w: 插件文件数量超过上限", ErrUSBIntegrity)
			}
			rem := maxTotalBytes - totalBytes
			if rem < 0 {
				return fmt.Errorf("%w: 插件总大小超过上限", ErrUSBIntegrity)
			}
			sum, sz, serr := fileSHA256InRootBounded(slotRoot, clean, rem)
			if serr != nil {
				return serr
			}
			totalBytes += sz
			digests[clean] = sum
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	return digests, nil
}

func stageExecFileFromRoot(ctx context.Context, slotRoot *os.Root, rel, entryMode, expectedDigest, cacheRoot string, maxBudget int64, freeFn func(string) (int64, error)) (string, string, error) {
	if rel == "" {
		return "", "", nil
	}
	isXZ := entryMode == rpkg.EntryModeXZRuntime
	targetRel := rel
	maxCap := int64(USBMaxExpanded)
	if isXZ {
		targetRel = rel + ".xz"
		maxCap = rpkg.MaxExpanded
	}
	clean, err := rpkg.SafeRelPath(targetRel)
	if err != nil {
		return "", "", err
	}
	fi, err := slotRoot.Lstat(clean)
	if err != nil {
		return "", "", fmt.Errorf("入口程序不存在: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	if fi.Size() < 0 || fi.Size() > maxCap {
		return "", "", fmt.Errorf("%w: %s 超过执行缓存大小上限", ErrUSBIntegrity, clean)
	}
	f, err := slotRoot.Open(clean)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(fi, fInfo) {
		return "", "", fmt.Errorf("%w: %s 在读取期间发生变化", ErrUSBIntegrity, clean)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxCap+1))
	if err != nil {
		return "", "", fmt.Errorf("读取入口程序失败: %w", err)
	}
	if n > maxCap {
		return "", "", fmt.Errorf("%w: %s 超过执行缓存大小上限", ErrUSBIntegrity, clean)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if expectedDigest != "" && sum != expectedDigest {
		return "", "", fmt.Errorf("%w: %s 文件摘要不匹配", ErrUSBIntegrity, clean)
	}
	dir := filepath.Join(cacheRoot, sum)
	target := filepath.Join(dir, filepath.Base(rel))
	if cfi, err := os.Stat(target); err == nil && cfi.Mode().IsRegular() && cfi.Size() > 0 && (isXZ || cfi.Size() == n) {
		if cfi.Mode().Perm()&0o111 == 0 {
			_ = os.Chmod(target, 0o755)
		}
		return target, sum, nil
	}
	allowed, err := execCacheCopyLimit(cacheRoot, n, maxBudget, maxCap, freeFn)
	if err != nil {
		return "", "", err
	}
	if !isXZ && n > allowed {
		return "", "", fmt.Errorf("%w: 复制入口超出执行缓存预算", ErrSpace)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", fmt.Errorf("创建执行缓存目录失败: %w", err)
	}
	tmpPath := target + ".tmp-" + newNonce()[:8]
	if isXZ {
		if err := rpkg.DecompressXZReader(ctx, f, tmpPath, allowed); err != nil {
			_ = os.Remove(tmpPath)
			if errors.Is(err, rpkg.ErrTooLarge) && allowed < maxCap {
				return "", "", fmt.Errorf("%w: 解压运行时入口超出执行缓存预算", ErrSpace)
			}
			return "", "", fmt.Errorf("运行时解压入口失败: %w", err)
		}
	} else {
		dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return "", "", fmt.Errorf("复制入口至执行缓存失败: %w", err)
		}
		written, copyErr := io.Copy(dst, io.LimitReader(f, allowed+1))
		closeErr := dst.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmpPath)
			return "", "", fmt.Errorf("复制入口至执行缓存失败: %w", errors.Join(copyErr, closeErr))
		}
		if written > allowed {
			_ = os.Remove(tmpPath)
			return "", "", fmt.Errorf("%w: 复制入口超出执行缓存预算", ErrSpace)
		}
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		if cfi, statErr := os.Stat(target); statErr == nil && cfi.Mode().IsRegular() {
			return target, sum, nil
		}
		return "", "", err
	}
	return target, sum, nil
}

func cloneManifest(m *rpkg.Manifest) *rpkg.Manifest {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var cp rpkg.Manifest
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil
	}
	return &cp
}

func (m *Manager) verifyUSBSlotLocked(rec *pluginRecord, slotName, expectedVer, expectedEntrySHA string) (rpkg.Manifest, error) {
	var expManifest *rpkg.Manifest
	var expDigests map[string]string
	if slotName == "pkg.prev" {
		expManifest = rec.PrevManifest
		expDigests = rec.PrevFileDigests
	} else {
		if rec.TrustedManifest != nil {
			expManifest = rec.TrustedManifest
		} else {
			expManifest = &rec.Manifest
		}
		expDigests = rec.InstalledFileDigests
	}
	if expManifest == nil || (expectedVer != "" && expManifest.Version != expectedVer) {
		return rpkg.Manifest{}, fmt.Errorf("%w: 缺少受信任的内部清单记录", ErrUSBIntegrity)
	}
	manifest, _, err := m.verifyUSBSlotWithDigestsLocked(rec, slotName, expManifest, expDigests, expectedEntrySHA)
	return manifest, err
}

func (m *Manager) verifyUSBSlotWithDigestsLocked(rec *pluginRecord, slotName string, expectedManifest *rpkg.Manifest, expectedDigests map[string]string, expectedEntrySHA string, requiredFiles ...string) (rpkg.Manifest, map[string]string, error) {
	if expectedManifest == nil || len(expectedDigests) == 0 {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: 缺少受信任的文件摘要记录", ErrUSBIntegrity)
	}
	mnt, _, _, ok := m.usbActiveForLocked(rec)
	if !ok {
		return rpkg.Manifest{}, nil, ErrUSBUnavailable
	}
	metaRoot, pluginsRoot, pluginRoot, err := openUSBPluginRoot(mnt, rec.USBVolumeID, rec.ID, false)
	if err != nil {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()
	defer pluginRoot.Close()

	// Ensure data/ is not a symlink either if it exists.
	if dInfo, derr := pluginRoot.Lstat("data"); derr == nil {
		if dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
			return rpkg.Manifest{}, nil, fmt.Errorf("%w: data 不是普通目录或为符号链接", ErrUSBIntegrity)
		}
	}

	slotRoot, err := openSubdirNoSymlink(pluginRoot, slotName, false)
	if err != nil {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer slotRoot.Close()

	manifestRaw, err := readRegularFileFromRoot(slotRoot, "manifest.json", rpkg.MaxManifestSize)
	if err != nil {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: 读取 manifest.json 失败: %v", ErrUSBIntegrity, err)
	}
	manifest, err := rpkg.ParseManifest(manifestRaw)
	if err != nil {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: manifest.json 无效: %v", ErrUSBIntegrity, err)
	}
	if manifest.ID != rec.ID || manifest.Version != expectedManifest.Version || manifest.Entry != expectedManifest.Entry || manifest.EntryMode != expectedManifest.EntryMode {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: ID、版本或入口声明不匹配", ErrUSBIntegrity)
	}
	actualDigests, err := computeDirDigestsInRoot(slotRoot, rpkg.DefaultMaxFiles, USBMaxExpanded)
	if err != nil {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	if _, hasManifest := actualDigests["manifest.json"]; !hasManifest || !maps.Equal(actualDigests, expectedDigests) {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: 插件文件内容摘要与安装记录不一致", ErrUSBIntegrity)
	}
	entryRel := entryFileRel(*expectedManifest)
	if entryRel != "" {
		gotEntrySHA, exists := actualDigests[entryRel]
		if !exists {
			return rpkg.Manifest{}, nil, fmt.Errorf("%w: 入口文件缺失", ErrUSBIntegrity)
		}
		if expectedEntrySHA != "" && gotEntrySHA != expectedEntrySHA {
			return rpkg.Manifest{}, nil, fmt.Errorf("%w: 入口文件摘要不匹配", ErrUSBIntegrity)
		}
	}
	for _, req := range requiredFiles {
		if req == "" {
			continue
		}
		clean, cerr := rpkg.SafeRelPath(req)
		if cerr != nil {
			return rpkg.Manifest{}, nil, fmt.Errorf("%w: 非法文件路径 %s", ErrUSBIntegrity, req)
		}
		if _, exists := actualDigests[clean]; !exists {
			return rpkg.Manifest{}, nil, fmt.Errorf("%w: 目标文件 %s 不在受信任摘要记录中", ErrUSBIntegrity, clean)
		}
	}
	trusted := cloneManifest(expectedManifest)
	if trusted == nil {
		return rpkg.Manifest{}, nil, fmt.Errorf("%w: 无法复制受信任清单", ErrUSBIntegrity)
	}
	return *trusted, actualDigests, nil
}

const maxUSBStaticAssetBytes int64 = 4 << 20 // 4 MiB cap for USB-served static Web UI assets

// verifyAndReadSingleUSBFile verifies and reads one file from a USB plugin's
// confined pkg/ root against its trusted digest in expectedDigests without
// re-hashing the entire package directory.
func verifyAndReadSingleUSBFile(mountPoint, volID, id string, expectedDigests map[string]string, rel string, maxBytes int64) ([]byte, time.Time, error) {
	if len(expectedDigests) == 0 {
		return nil, time.Time{}, fmt.Errorf("%w: 缺少受信任的文件摘要记录", ErrUSBIntegrity)
	}
	clean, err := rpkg.SafeRelPath(path.Clean(rel))
	if err != nil {
		return nil, time.Time{}, err
	}
	wantSHA, ok := expectedDigests[clean]
	if !ok || wantSHA == "" {
		return nil, time.Time{}, os.ErrNotExist
	}
	metaRoot, pluginsRoot, pluginRoot, err := openUSBPluginRoot(mountPoint, volID, id, false)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()
	defer pluginRoot.Close()

	pkgRoot, err := openSubdirNoSymlink(pluginRoot, "pkg", false)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer pkgRoot.Close()

	info, err := pkgRoot.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, time.Time{}, fmt.Errorf("%w: %s 文件缺失", ErrUSBIntegrity, clean)
		}
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	limit := maxBytes
	if limit <= 0 {
		limit = maxUSBStaticAssetBytes
	}
	if info.Size() > limit {
		return nil, time.Time{}, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
	}
	f, err := pkgRoot.Open(clean)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return nil, time.Time{}, fmt.Errorf("%w: %s 在读取期间发生变化", ErrUSBIntegrity, clean)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if int64(len(raw)) > limit {
		return nil, time.Time{}, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != wantSHA {
		return nil, time.Time{}, fmt.Errorf("%w: %s 文件摘要不匹配", ErrUSBIntegrity, clean)
	}
	return raw, fInfo.ModTime(), nil
}

func collectTemplateOutputsInRoot(pkgRoot *os.Root) ([]string, error) {
	if pkgRoot == nil {
		return nil, nil
	}
	tplRoot, err := openSubdirNoSymlink(pkgRoot, "templates", false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer tplRoot.Close()
	var outs []string
	var walk func(rel string) error
	walk = func(rel string) error {
		d, err := tplRoot.Open(rel)
		if err != nil {
			return err
		}
		entries, readErr := d.ReadDir(-1)
		_ = d.Close()
		if readErr != nil {
			return readErr
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: templates 目录包含符号链接 %s", ErrUSBIntegrity, e.Name())
			}
			child := e.Name()
			if rel != "." {
				child = rel + "/" + e.Name()
			}
			clean, cerr := rpkg.SafeRelPath(child)
			if cerr != nil {
				return fmt.Errorf("%w: templates 非法路径 %s", ErrUSBIntegrity, child)
			}
			info, lerr := tplRoot.Lstat(clean)
			if lerr != nil {
				return lerr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: templates 目录包含符号链接 %s", ErrUSBIntegrity, clean)
			}
			if info.IsDir() {
				if err := walk(clean); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			outRel := strings.TrimSuffix(clean, ".tmpl")
			if outClean, oerr := rpkg.SafeRelPath(outRel); oerr == nil {
				outs = append(outs, outClean)
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	return outs, nil
}

func (m *Manager) legacyTemplateOutputsLocked(id string, usbPluginRoot *os.Root) ([]string, error) {
	if usbPluginRoot != nil {
		pkgRoot, err := openSubdirNoSymlink(usbPluginRoot, "pkg", false)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		defer pkgRoot.Close()
		return collectTemplateOutputsInRoot(pkgRoot)
	}
	pkgPath := m.pkgDir(id)
	info, err := os.Lstat(pkgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: 旧版插件目录 %s 不是普通目录或为符号链接", ErrUSBIntegrity, id)
	}
	pkgRoot, err := os.OpenRoot(pkgPath)
	if err != nil {
		return nil, err
	}
	defer pkgRoot.Close()
	return collectTemplateOutputsInRoot(pkgRoot)
}

func isSecretField(f rpkg.UIField) bool {
	return f.Secret || f.Type == "secret" || f.Type == "password"
}

func schemaSecretKeys(schema *rpkg.UISchema) []string {
	if schema == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range schema.AllFields() {
		if isSecretField(f) && f.Key != "" && !seen[f.Key] {
			seen[f.Key] = true
			out = append(out, f.Key)
		}
	}
	sort.Strings(out)
	return out
}

func unionStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func cloneUISchema(schema *rpkg.UISchema) *rpkg.UISchema {
	if schema == nil {
		return nil
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil
	}
	var cp rpkg.UISchema
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil
	}
	return &cp
}

// scrubValuesForSchemaUpgrade drops any key from oldVals that is either not
// declared in newSchema OR was previously marked secret (in oldSchema or
// prevSecretKeys) and is no longer marked secret in newSchema.
func scrubValuesForSchemaUpgrade(oldVals map[string]any, oldSchema *rpkg.UISchema, prevSecretKeys []string, newSchema *rpkg.UISchema) map[string]any {
	out := map[string]any{}
	if newSchema == nil {
		return out
	}
	oldSecrets := map[string]bool{}
	for _, k := range prevSecretKeys {
		if k != "" {
			oldSecrets[k] = true
		}
	}
	for _, k := range schemaSecretKeys(oldSchema) {
		oldSecrets[k] = true
	}
	newFields := map[string]rpkg.UIField{}
	for _, f := range newSchema.AllFields() {
		newFields[f.Key] = f
	}
	for k, v := range oldVals {
		nf, declared := newFields[k]
		if !declared {
			continue
		}
		if oldSecrets[k] && !isSecretField(nf) {
			continue
		}
		out[k] = v
	}
	// Populate defaults for newly introduced fields that aren't present and
	// were not scrubbed due to secret downgrade.
	for _, f := range newSchema.AllFields() {
		if _, exists := out[f.Key]; exists {
			continue
		}
		if oldSecrets[f.Key] && !isSecretField(f) {
			continue
		}
		if _, hadOld := oldVals[f.Key]; !hadOld && f.Default != nil {
			out[f.Key] = f.Default
		}
	}
	return out
}

var sensitiveKeyTokens = []string{
	"passphrase",
	"credential",
	"password",
	"private",
	"session",
	"passwd",
	"secret",
	"cookie",
	"bearer",
	"token",
	"auth",
	"key",
}

func isSensitiveSummaryKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	for _, pat := range sensitiveKeyTokens {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// SanitizeMCPSummary returns a deep-cleaned copy of sum safe for exposure over
// MCP tools. Text, metric keys, and metric values are sanitized with
// SanitizeMCPError, and values whose key matches sensitive patterns are redacted.
func SanitizeMCPSummary(sum *RuntimeSummary) *RuntimeSummary {
	if sum == nil {
		return nil
	}
	cp := &RuntimeSummary{
		Text:      SanitizeMCPError(sum.Text),
		UpdatedAt: sum.UpdatedAt,
	}
	if len(sum.Metrics) > 0 {
		clean := make(map[string]string, len(sum.Metrics))
		for k, v := range sum.Metrics {
			ck := SanitizeMCPError(k)
			if ck == "" {
				continue
			}
			if isSensitiveSummaryKey(k) || isSensitiveSummaryKey(ck) {
				clean[ck] = "[REDACTED]"
			} else {
				clean[ck] = SanitizeMCPError(v)
			}
		}
		if len(clean) > 0 {
			cp.Metrics = clean
		}
	}
	return cp
}

func clonePendingUSBCleanup(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for volID, ids := range in {
		if volID == "" || len(ids) == 0 {
			continue
		}
		out[volID] = slices.Clone(ids)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dirSizeBytesInRoot(root *os.Root) int64 {
	var total int64
	var walk func(rel string)
	walk = func(rel string) {
		f, err := root.Open(rel)
		if err != nil {
			return
		}
		entries, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			child := e.Name()
			if rel != "." {
				child = rel + "/" + e.Name()
			}
			if e.IsDir() {
				walk(child)
				continue
			}
			if info, ierr := e.Info(); ierr == nil && info.Mode().IsRegular() {
				total += info.Size()
			}
		}
	}
	walk(".")
	return total
}
