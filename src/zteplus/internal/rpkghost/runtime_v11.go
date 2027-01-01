package rpkghost

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/rpkg"
	"zteplus/internal/util"
)

const (
	dynamicPortMin = 18000
	dynamicPortMax = 19999

	execCacheHeadroomBytes        = int64(8 << 20)
	compactExecCacheHeadroomBytes = int64(4 << 20)
)

type portKey struct {
	proto string
	port  int
}

type activePorts struct {
	adminPort   int
	adminSocket string
	dnsPort     int
	redirectTCP int
	redirectUDP int
}

type execCachePolicy struct {
	maxBudget  int64
	headroom   int64
	memFloor   int64
	freeFn     func(string) (int64, error)
	memAvailFn func() (int64, error)
	usbHint    bool
}

func (m *Manager) execCacheRoot() string {
	return filepath.Join(m.o.Runtime, ".exec-cache")
}

func (m *Manager) execCachePolicy(usbHint bool) execCachePolicy {
	headroom := m.o.ExecCacheHeadroomBytes
	if headroom <= 0 {
		if strings.EqualFold(m.o.HWTier, "compact") {
			headroom = compactExecCacheHeadroomBytes
		} else {
			headroom = execCacheHeadroomBytes
		}
	}
	memAvailFn := m.o.MemAvailable
	if memAvailFn == nil && m.o.ExecCacheMemFloorBytes > 0 {
		memAvailFn = util.MemAvailable
	}
	return execCachePolicy{
		maxBudget:  m.o.MaxExecCacheBytes,
		headroom:   headroom,
		memFloor:   m.o.ExecCacheMemFloorBytes,
		freeFn:     m.o.Free,
		memAvailFn: memAvailFn,
		usbHint:    usbHint,
	}
}

func (m *Manager) pinCacheDigestLocked(digest string) {
	if digest != "" {
		m.activeCacheDigests[digest]++
	}
}

func (m *Manager) unpinCacheDigestLocked(digest string) {
	if digest == "" {
		return
	}
	if m.activeCacheDigests[digest] <= 1 {
		delete(m.activeCacheDigests, digest)
	} else {
		m.activeCacheDigests[digest]--
	}
}

func (m *Manager) execCacheDigestFromPath(p string) string {
	if p == "" {
		return ""
	}
	prefix := filepath.Clean(m.execCacheRoot()) + string(filepath.Separator)
	clean := filepath.Clean(p)
	rest, ok := strings.CutPrefix(clean, prefix)
	if !ok {
		return ""
	}
	digest, _, _ := strings.Cut(rest, string(filepath.Separator))
	if isHexSHA256(digest) {
		return digest
	}
	return ""
}

func (m *Manager) resolveExecPathLocked(ctx context.Context, pkgDir, entry, entryMode string, execCapable bool) (path, digest string, err error) {
	pol := m.execCachePolicy(!execCapable)
	path, digest, err = resolveEntryExecPathPolicy(ctx, pkgDir, entry, entryMode, m.execCacheRoot(), execCapable, pol)
	if errors.Is(err, ErrSpace) {
		if m.pruneExecCacheLocked() > 0 {
			path, digest, err = resolveEntryExecPathPolicy(ctx, pkgDir, entry, entryMode, m.execCacheRoot(), execCapable, pol)
		}
		if errors.Is(err, ErrSpace) && m.reclaimStoppedRuntimeCacheLocked() > 0 {
			path, digest, err = resolveEntryExecPathPolicy(ctx, pkgDir, entry, entryMode, m.execCacheRoot(), execCapable, pol)
		}
	}
	return path, digest, err
}

func (m *Manager) stageUSBExecPathLocked(ctx context.Context, rec *pluginRecord, rel, entryMode string) (path, digest string, err error) {
	if rel == "" {
		return "", "", nil
	}
	targetRel := rel
	if entryMode == rpkg.EntryModeXZRuntime {
		targetRel = rel + ".xz"
	}
	clean, err := rpkg.SafeRelPath(targetRel)
	if err != nil {
		return "", "", err
	}
	expectedDigest, ok := rec.InstalledFileDigests[clean]
	if !ok || expectedDigest == "" {
		return "", "", fmt.Errorf("%w: 目标文件 %s 不在受信任摘要记录中", ErrUSBIntegrity, clean)
	}
	mnt, _, _, usbOK := m.usbActiveForLocked(rec)
	if !usbOK {
		return "", "", ErrUSBUnavailable
	}
	metaRoot, pluginsRoot, pluginRoot, err := openUSBPluginRoot(mnt, rec.USBVolumeID, rec.ID, false)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()
	defer pluginRoot.Close()
	pkgRoot, err := OpenStorageDir(pluginRoot, "pkg", false)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer pkgRoot.Close()

	pol := m.execCachePolicy(true)
	path, digest, err = stageExecFileFromRootPolicy(ctx, pkgRoot, rel, entryMode, expectedDigest, m.execCacheRoot(), pol)
	if errors.Is(err, ErrSpace) {
		if m.pruneExecCacheLocked() > 0 {
			path, digest, err = stageExecFileFromRootPolicy(ctx, pkgRoot, rel, entryMode, expectedDigest, m.execCacheRoot(), pol)
		}
		if errors.Is(err, ErrSpace) && m.reclaimStoppedRuntimeCacheLocked() > 0 {
			path, digest, err = stageExecFileFromRootPolicy(ctx, pkgRoot, rel, entryMode, expectedDigest, m.execCacheRoot(), pol)
		}
	}
	return path, digest, err
}

// resolveEntryExecPath returns the runnable path for a plugin or runtime entry.
// Under entry_mode == "xz_runtime", <entry>.xz stays compressed on flash and is
// unpacked once by SHA-256 into tmpfs (.exec-cache) for zero-copy sharing.
func resolveEntryExecPath(ctx context.Context, pkgDir, entry, entryMode, cacheRoot string) (string, error) {
	return resolveEntryExecPathWithExec(ctx, pkgDir, entry, entryMode, cacheRoot, true)
}

// resolveEntryExecPathWithExec extends resolveEntryExecPath for non-exec USB
// filesystems (e.g. exFAT/NTFS/vfat or noexec mounts) by staging a
// content-addressed executable copy into tmpfs (.exec-cache/<sha256>/).
func resolveEntryExecPathWithExec(ctx context.Context, pkgDir, entry, entryMode, cacheRoot string, execCapable bool) (string, error) {
	p, _, err := resolveEntryExecPathBudget(ctx, pkgDir, entry, entryMode, cacheRoot, execCapable, 0, nil)
	return p, err
}

type execCacheBudgetInfo struct {
	allowed      int64
	used         int64
	maxBudget    int64
	headroom     int64
	tmpfsFree    int64
	hasTmpfs     bool
	limitedByFS  bool
	memAvail     int64
	memFloor     int64
	hasMem       bool
	limitedByMem bool
	usbHint      bool
}

func execCacheCopyLimit(cacheRoot string, needBytes, maxBudget, maxCap int64, freeFn func(string) (int64, error)) (int64, error) {
	info, err := execCacheCopyLimitInfo(cacheRoot, needBytes, maxBudget, maxCap, freeFn)
	return info.allowed, err
}

func execCacheCopyLimitInfo(cacheRoot string, needBytes, maxBudget, maxCap int64, freeFn func(string) (int64, error)) (execCacheBudgetInfo, error) {
	return execCacheCopyLimitInfoPolicy(cacheRoot, needBytes, maxCap, execCachePolicy{
		maxBudget: maxBudget,
		headroom:  execCacheHeadroomBytes,
		freeFn:    freeFn,
	})
}

func execCacheUSBHintSuffix(usbHint bool) string {
	if !usbHint {
		return ""
	}
	return "；大体积 USB 插件建议改用 ext4 分区直接运行，不占内存执行缓存"
}

func execCacheCopyLimitInfoPolicy(cacheRoot string, needBytes, maxCap int64, pol execCachePolicy) (execCacheBudgetInfo, error) {
	headroom := pol.headroom
	if headroom <= 0 {
		headroom = execCacheHeadroomBytes
	}
	info := execCacheBudgetInfo{
		allowed:   maxCap,
		maxBudget: pol.maxBudget,
		headroom:  headroom,
		usbHint:   pol.usbHint,
	}
	mib := func(v int64) float64 { return float64(max(v, 0)) / (1024 * 1024) }
	usbHint := execCacheUSBHintSuffix(pol.usbHint)
	if pol.maxBudget > 0 {
		used := util.DirSizeBytes(cacheRoot)
		info.used = used
		rem := pol.maxBudget - used
		if rem <= 0 || (needBytes > 0 && needBytes > rem) {
			if used > 0 {
				return execCacheBudgetInfo{}, newSpaceErrorf("内存执行缓存空间不足（已用 %.1f / 上限 %.1f MiB，剩余 %.1f MiB；请停止其他插件释放缓存%s）",
					mib(used), mib(pol.maxBudget), mib(rem), usbHint)
			}
			return execCacheBudgetInfo{}, newSpaceErrorf("内存执行缓存空间不足（单机上限 %.1f MiB；大体积 USB 插件建议关闭 xz_runtime 并在 ext4 分区直接运行）",
				mib(pol.maxBudget))
		}
		if rem < info.allowed {
			info.allowed = rem
		}
	}
	if pol.freeFn != nil {
		parent := filepath.Dir(cacheRoot)
		free, err := pol.freeFn(parent)
		if err != nil {
			return execCacheBudgetInfo{}, newSpaceErrorf("无法检测内存运行盘（tmpfs）剩余空间: %v", err)
		}
		info.tmpfsFree = free
		info.hasTmpfs = true
		remFree := free - headroom
		if remFree <= 0 || (needBytes > 0 && needBytes > remFree) {
			return execCacheBudgetInfo{}, newSpaceErrorf("内存运行盘（tmpfs）剩余空间不足（当前可用 %.1f MiB，需预留 %.1f MiB 安全余量；请停止其他插件释放缓存%s）",
				mib(free), mib(headroom), usbHint)
		}
		if remFree < info.allowed {
			info.allowed = remFree
			info.limitedByFS = true
		}
	}
	if pol.memFloor > 0 && pol.memAvailFn != nil {
		avail, err := pol.memAvailFn()
		if err != nil {
			if !errors.Is(err, errors.ErrUnsupported) {
				return execCacheBudgetInfo{}, newSpaceErrorf("无法读取系统可用内存: %v", err)
			}
		} else {
			info.memAvail = avail
			info.memFloor = pol.memFloor
			info.hasMem = true
			remMem := avail - pol.memFloor
			if remMem <= 0 || (needBytes > 0 && needBytes > remMem) {
				return execCacheBudgetInfo{}, newSpaceErrorf("系统可用内存不足，无法写入插件执行缓存（当前可用 %.1f MiB，需保留 %.1f MiB 系统底线；请停止其他插件释放内存%s）",
					mib(avail), mib(pol.memFloor), usbHint)
			}
			if remMem < info.allowed {
				info.allowed = remMem
				info.limitedByMem = true
				info.limitedByFS = false
			}
		}
	}
	return info, nil
}

func formatExecCacheOverflow(action string, info execCacheBudgetInfo) error {
	mib := func(v int64) float64 { return float64(max(v, 0)) / (1024 * 1024) }
	usbHint := execCacheUSBHintSuffix(info.usbHint)
	headroom := info.headroom
	if headroom <= 0 {
		headroom = execCacheHeadroomBytes
	}
	if info.limitedByMem && info.hasMem {
		return newSpaceErrorf("系统可用内存不足，%s超出插件执行缓存可用余量（本次可用 %.1f MiB，系统可用 %.1f MiB，需保留 %.1f MiB 系统底线；请停止其他插件释放内存%s）",
			action, mib(info.allowed), mib(info.memAvail), mib(info.memFloor), usbHint)
	}
	if info.limitedByFS && info.hasTmpfs {
		return newSpaceErrorf("内存运行盘（tmpfs）空间不足，%s超出可用余量（本次可用 %.1f MiB，tmpfs 剩余 %.1f MiB，需预留 %.1f MiB%s）",
			action, mib(info.allowed), mib(info.tmpfsFree), mib(headroom), usbHint)
	}
	if info.maxBudget > 0 {
		if info.used > 0 {
			return newSpaceErrorf("内存执行缓存空间不足，%s超出预算（本次可用 %.1f MiB，缓存已用 %.1f / %.1f MiB；请停止其他插件释放缓存%s）",
				action, mib(info.allowed), mib(info.used), mib(info.maxBudget), usbHint)
		}
		return newSpaceErrorf("内存执行缓存空间不足，%s超出单机上限（上限 %.1f MiB；大体积 USB 插件建议关闭 xz_runtime 并在 ext4 分区直接运行）",
			action, mib(info.maxBudget))
	}
	return newSpaceErrorf("内存执行缓存空间不足，%s超出可用预算（本次可用 %.1f MiB%s）", action, mib(info.allowed), usbHint)
}

func resolveEntryExecPathBudget(ctx context.Context, pkgDir, entry, entryMode, cacheRoot string, execCapable bool, maxBudget int64, freeFn func(string) (int64, error)) (string, string, error) {
	return resolveEntryExecPathPolicy(ctx, pkgDir, entry, entryMode, cacheRoot, execCapable, execCachePolicy{
		maxBudget: maxBudget,
		headroom:  execCacheHeadroomBytes,
		freeFn:    freeFn,
		usbHint:   !execCapable,
	})
}

func resolveEntryExecPathPolicy(ctx context.Context, pkgDir, entry, entryMode, cacheRoot string, execCapable bool, pol execCachePolicy) (string, string, error) {
	if entry == "" {
		return "", "", nil
	}
	if entryMode != rpkg.EntryModeXZRuntime {
		p := filepath.Join(pkgDir, filepath.FromSlash(entry))
		fi, err := os.Stat(p)
		if err != nil {
			return "", "", fmt.Errorf("入口程序不存在: %w", err)
		}
		if execCapable {
			return p, "", nil
		}
		if !fi.Mode().IsRegular() {
			return "", "", fmt.Errorf("入口程序不是普通文件: %s", entry)
		}
		if fi.Size() > USBMaxExpanded {
			return "", "", fmt.Errorf("入口程序超过执行缓存大小上限: %d", fi.Size())
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return "", "", fmt.Errorf("读取入口程序失败: %w", err)
		}
		dir := filepath.Join(cacheRoot, sum)
		target := filepath.Join(dir, filepath.Base(entry))
		if cfi, err := os.Stat(target); err == nil && cfi.Mode().IsRegular() && cfi.Size() == fi.Size() {
			if cfi.Mode().Perm()&0o111 == 0 {
				_ = os.Chmod(target, 0o755)
			}
			return target, sum, nil
		}
		info, err := execCacheCopyLimitInfoPolicy(cacheRoot, fi.Size(), USBMaxExpanded, pol)
		if err != nil {
			return "", "", err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", "", fmt.Errorf("创建执行缓存目录失败: %w", err)
		}
		tmpPath := target + ".tmp-" + newNonce()[:8]
		if err := copyExecFile(p, tmpPath, info.allowed); err != nil {
			_ = os.Remove(tmpPath)
			_ = os.Remove(dir)
			if errors.Is(err, rpkg.ErrTooLarge) && info.allowed < USBMaxExpanded {
				return "", "", formatExecCacheOverflow("复制入口", info)
			}
			return "", "", fmt.Errorf("复制入口至执行缓存失败: %w", err)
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
	xzPath := filepath.Join(pkgDir, filepath.FromSlash(entry+".xz"))
	sum, err := fileSHA256(xzPath)
	if err != nil {
		return "", "", fmt.Errorf("读取压缩入口失败: %w", err)
	}
	dir := filepath.Join(cacheRoot, sum)
	target := filepath.Join(dir, filepath.Base(entry))
	if fi, err := os.Stat(target); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 {
		if fi.Mode().Perm()&0o111 == 0 {
			_ = os.Chmod(target, 0o755)
		}
		return target, sum, nil
	}
	var xzSize int64
	if xfi, xerr := os.Stat(xzPath); xerr == nil {
		xzSize = xfi.Size()
	}
	info, err := execCacheCopyLimitInfoPolicy(cacheRoot, xzSize, rpkg.MaxExpanded, pol)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", fmt.Errorf("创建运行时缓存目录失败: %w", err)
	}
	tmpPath := target + ".tmp-" + newNonce()[:8]
	if err := rpkg.DecompressXZFile(ctx, xzPath, tmpPath, info.allowed); err != nil {
		_ = os.Remove(tmpPath)
		_ = os.Remove(dir)
		if errors.Is(err, rpkg.ErrTooLarge) && info.allowed < rpkg.MaxExpanded {
			return "", "", formatExecCacheOverflow("解压运行时入口", info)
		}
		return "", "", fmt.Errorf("运行时解压入口失败: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		// Another goroutine/plugin may have completed the identical content-addressed file.
		if fi, statErr := os.Stat(target); statErr == nil && fi.Mode().IsRegular() {
			return target, sum, nil
		}
		return "", "", err
	}
	return target, sum, nil
}

func isHexSHA256(name string) bool {
	if len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (m *Manager) referencedExecCacheDigestsLocked() map[string]bool {
	refs := map[string]bool{}
	for digest, count := range m.activeCacheDigests {
		if count > 0 && digest != "" {
			refs[digest] = true
		}
	}
	for _, p := range m.plugins {
		if p == nil || p.rec == nil {
			continue
		}
		if p.rec.EntrySHA256 != "" {
			refs[p.rec.EntrySHA256] = true
		}
		// Inactive rollback slots stay compressed on flash and re-decompress on
		// demand; live processes using a superseded runtime stay pinned via
		// p.depBin and activeCacheDigests until they stop or restart.
		if p.depBin != "" && (p.proc != nil || p.startDone != nil) {
			if dig := m.execCacheDigestFromPath(p.depBin); dig != "" {
				refs[dig] = true
			}
		}
		dirs := m.pluginDirsLocked(p.rec)
		if !dirs.usbOK {
			continue
		}
		if p.rec.EntrySHA256 == "" && p.rec.Manifest.Entry != "" && (p.rec.Manifest.EntryMode == rpkg.EntryModeXZRuntime || !dirs.execCapable) {
			if sum, err := computeEntrySHA256(dirs.pkgDir, p.rec.Manifest); err == nil && sum != "" {
				refs[sum] = true
			}
		}
		if !dirs.execCapable {
			for _, a := range p.rec.Manifest.Actions {
				if isUSBRecord(p.rec) {
					if sum := p.rec.InstalledFileDigests[a.Command]; sum != "" {
						refs[sum] = true
					}
				} else if sum, err := fileSHA256(filepath.Join(dirs.pkgDir, filepath.FromSlash(a.Command))); err == nil && sum != "" {
					refs[sum] = true
				}
			}
		}
	}
	return refs
}

func (m *Manager) runningExecCacheDigestsLocked() map[string]bool {
	refs := map[string]bool{}
	for digest, count := range m.activeCacheDigests {
		if count > 0 && digest != "" {
			refs[digest] = true
		}
	}
	for _, p := range m.plugins {
		if p == nil || p.rec == nil {
			continue
		}
		if p.proc == nil && p.startDone == nil && !p.reloading {
			continue
		}
		if p.entryXZDigest != "" {
			refs[p.entryXZDigest] = true
		}
		if p.rec.EntrySHA256 != "" {
			refs[p.rec.EntrySHA256] = true
		}
		if p.depBin != "" {
			if dig := m.execCacheDigestFromPath(p.depBin); dig != "" {
				refs[dig] = true
			}
		}
	}
	return refs
}

func (m *Manager) pruneExecCacheWithRefsLocked(refs map[string]bool) int64 {
	cacheRoot := m.execCacheRoot()
	entries, err := os.ReadDir(cacheRoot)
	if err != nil {
		return 0
	}
	var reclaimed int64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if !isHexSHA256(name) || refs[name] {
			continue
		}
		dir := filepath.Join(cacheRoot, name)
		reclaimed += util.DirSizeBytes(dir)
		_ = os.RemoveAll(dir)
	}
	return reclaimed
}

func (m *Manager) pruneExecCacheLocked() int64 {
	return m.pruneExecCacheWithRefsLocked(m.referencedExecCacheDigestsLocked())
}

// pruneExecCachePressureLocked evicts all .exec-cache entries not backing an
// active operation or currently running/starting/reloading plugin. Safe because
// compressed .xz payloads remain intact on flash and re-decompress on next start.
func (m *Manager) pruneExecCachePressureLocked() int64 {
	return m.pruneExecCacheWithRefsLocked(m.runningExecCacheDigestsLocked())
}

// evictStoppedPluginExecCacheLocked immediately frees .exec-cache entries owned
// solely by an explicitly stopped non-runtime plugin so stopping a large binary
// returns tmpfs RAM immediately instead of waiting for ErrSpace.
func (m *Manager) evictStoppedPluginExecCacheLocked(p *managedPlugin) int64 {
	if p == nil || p.rec == nil || p.rec.Manifest.Kind == rpkg.KindRuntime {
		return 0
	}
	if p.proc != nil || p.startDone != nil || p.reloading {
		return 0
	}
	running := m.runningExecCacheDigestsLocked()
	candidates := make([]string, 0, 2)
	if isHexSHA256(p.entryXZDigest) {
		candidates = append(candidates, p.entryXZDigest)
	}
	if isHexSHA256(p.rec.EntrySHA256) && p.rec.EntrySHA256 != p.entryXZDigest {
		candidates = append(candidates, p.rec.EntrySHA256)
	}
	var reclaimed int64
	cacheRoot := m.execCacheRoot()
	for _, dig := range candidates {
		if running[dig] {
			continue
		}
		dir := filepath.Join(cacheRoot, dig)
		if size := util.DirSizeBytes(dir); size > 0 {
			reclaimed += size
			_ = os.RemoveAll(dir)
		}
	}
	p.entryXZDigest = ""
	return reclaimed
}

func copyExecFile(srcPath, dstPath string, limit int64) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, limit+1))
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		return errors.Join(copyErr, closeErr)
	}
	if n > limit {
		return rpkg.ErrTooLarge
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func OfficialAppletNameForPlugin(consumerID string) string {
	switch consumerID {
	case "wireguard":
		return "wg-panel"
	case "tailscale":
		return "tailscale-ui"
	default:
		return consumerID
	}
}

func (m *Manager) builtinSatisfiesDepLocked(consumerID string, dep *rpkg.PackageDependency) bool {
	if dep == nil || dep.ID != "zteplus-box" || strings.TrimSpace(m.o.BuiltinBoxPath) == "" || len(m.o.BuiltinApplets) == 0 {
		return false
	}
	if dep.MinVersion != "" && m.o.HostVersion != "" && !rpkg.HostVersionSatisfies(m.o.HostVersion, dep.MinVersion) {
		return false
	}
	want := OfficialAppletNameForPlugin(consumerID)
	for _, name := range m.o.BuiltinApplets {
		if name == consumerID || name == want {
			return true
		}
	}
	return false
}

func (m *Manager) dependedByLocked(runtimeID string) []string {
	var users []string
	for _, id := range m.order {
		p := m.plugins[id]
		if p == nil || p.rec.Manifest.RequiresPkg == nil || p.rec.Manifest.RequiresPkg.Optional {
			continue
		}
		if p.rec.Manifest.RequiresPkg.ID != runtimeID {
			continue
		}
		if m.builtinSatisfiesDepLocked(id, p.rec.Manifest.RequiresPkg) {
			continue
		}
		users = append(users, id)
	}
	sort.Strings(users)
	return users
}

func (m *Manager) checkDependencyLocked(manifest rpkg.Manifest) (dep *managedPlugin, missing string) {
	dep, depErr := m.checkDependencyErrLocked(manifest)
	if depErr != nil {
		return nil, depErr.Detail
	}
	return dep, ""
}

func (m *Manager) checkDependencyErrLocked(manifest rpkg.Manifest) (dep *managedPlugin, depErr *MissingDependencyError) {
	req := manifest.RequiresPkg
	if req == nil {
		return nil, nil
	}
	if m.builtinSatisfiesDepLocked(manifest.ID, req) {
		return nil, nil
	}
	miss := func(installedVer, reason, msg string) (*managedPlugin, *MissingDependencyError) {
		if req.Optional {
			return nil, nil
		}
		return nil, &MissingDependencyError{
			ID:               req.ID,
			MinVersion:       req.MinVersion,
			InstalledVersion: installedVer,
			Repo:             req.Repo,
			Reason:           reason,
			Detail:           msg,
		}
	}
	cand := m.plugins[req.ID]
	if cand == nil {
		if req.MinVersion != "" {
			return miss("", "missing", fmt.Sprintf("%s (>= %s)", req.ID, req.MinVersion))
		}
		return miss("", "missing", req.ID)
	}
	candVer := cand.rec.Manifest.Version
	if cand.rec.Manifest.Kind != rpkg.KindRuntime {
		return miss(candVer, "missing", fmt.Sprintf("%s (非公共组件)", req.ID))
	}
	if req.MinVersion != "" {
		if cmp, ok := rpkg.CompareSemver(candVer, req.MinVersion); ok {
			if cmp < 0 {
				return miss(candVer, "outdated", fmt.Sprintf("%s (>= %s, 当前 %s)", req.ID, req.MinVersion, candVer))
			}
		} else if candVer != req.MinVersion {
			return miss(candVer, "outdated", fmt.Sprintf("%s (%s, 当前 %s)", req.ID, req.MinVersion, candVer))
		}
	}
	if isUSBRecord(cand.rec) {
		if _, _, _, ok := m.usbActiveForLocked(cand.rec); !ok {
			return miss(candVer, "usb_detached", fmt.Sprintf("%s (USB 存储未挂载)", req.ID))
		}
		if cand.usbQuarantined {
			return miss(candVer, "quarantined", fmt.Sprintf("%s (USB 插件内容校验失败)", req.ID))
		}
	}
	return cand, nil
}

func (m *Manager) checkRuntimeDependentsForChangeLocked(id string, nextManifest rpkg.Manifest) error {
	users := m.dependedByLocked(id)
	if len(users) == 0 {
		return nil
	}
	if nextManifest.Kind != rpkg.KindRuntime {
		return fmt.Errorf("%w: 仍有插件依赖 %s (%s)，目标版本必须保持 kind=runtime", ErrDependencyInUse, id, strings.Join(users, ", "))
	}
	for _, uid := range users {
		u := m.plugins[uid]
		if u == nil || u.rec == nil || u.rec.Manifest.RequiresPkg == nil {
			continue
		}
		req := u.rec.Manifest.RequiresPkg
		if req.MinVersion == "" {
			continue
		}
		if cmp, ok := rpkg.CompareSemver(nextManifest.Version, req.MinVersion); ok {
			if cmp < 0 {
				return fmt.Errorf("%w: 插件 %s 要求 %s >= %s（目标版本 %s）", ErrDependencyInUse, uid, id, req.MinVersion, nextManifest.Version)
			}
		} else if nextManifest.Version != req.MinVersion {
			return fmt.Errorf("%w: 插件 %s 要求 %s %s（目标版本 %s）", ErrDependencyInUse, uid, id, req.MinVersion, nextManifest.Version)
		}
	}
	return nil
}

func (m *Manager) checkRequirementsLocked(req *rpkg.Requirements) error {
	if req == nil {
		return nil
	}
	if m.o.HostRAMMB > 0 && req.MinRAMMB > 0 && m.o.HostRAMMB < req.MinRAMMB {
		return fmt.Errorf("设备内存不足以满足插件要求（需要 >= %d MiB，当前 %d MiB）", req.MinRAMMB, m.o.HostRAMMB)
	}
	if m.o.HostCapabilitiesSet && len(req.Capabilities) > 0 {
		have := make(map[string]bool, len(m.o.HostCapabilities))
		for _, c := range m.o.HostCapabilities {
			have[strings.ToLower(strings.TrimSpace(c))] = true
		}
		var missing []string
		for _, need := range req.Capabilities {
			c := strings.ToLower(strings.TrimSpace(need))
			if c != "" && !have[c] {
				missing = append(missing, need)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("当前设备缺少插件所需能力: %s", strings.Join(missing, ", "))
		}
	}
	return nil
}

func (m *Manager) resolveDependencyVarsLocked(ctx context.Context, manifest rpkg.Manifest) (depDir, depBin string, err error) {
	if manifest.RequiresPkg == nil {
		return "", "", nil
	}
	if m.builtinSatisfiesDepLocked(manifest.ID, manifest.RequiresPkg) {
		return "", "", nil
	}
	dep, depErr := m.checkDependencyErrLocked(manifest)
	if depErr != nil {
		return "", "", depErr
	}
	if dep == nil {
		return "", "", nil
	}
	depDirs := m.pluginDirsLocked(dep.rec)
	if !depDirs.usbOK {
		if manifest.RequiresPkg.Optional {
			return "", "", nil
		}
		return "", "", &MissingDependencyError{
			ID:               dep.rec.ID,
			MinVersion:       manifest.RequiresPkg.MinVersion,
			InstalledVersion: dep.rec.Manifest.Version,
			Repo:             manifest.RequiresPkg.Repo,
			Reason:           "usb_detached",
			Detail:           fmt.Sprintf("%s (USB 存储未挂载)", dep.rec.ID),
		}
	}
	if isUSBRecord(dep.rec) {
		if m.isVolumeEjectingLocked(dep.rec.USBVolumeID) || m.isVolumeEjectedLocked(dep.rec.USBVolumeID) {
			if manifest.RequiresPkg.Optional {
				return "", "", nil
			}
			if m.isVolumeEjectingLocked(dep.rec.USBVolumeID) {
				return "", "", ErrBusy
			}
			return "", "", ErrUSBUnavailable
		}
		expManifest := dep.rec.TrustedManifest
		if expManifest == nil {
			expManifest = &dep.rec.Manifest
		}
		if _, _, verr := m.verifyUSBSlotWithDigestsLocked(dep.rec, "pkg", expManifest, dep.rec.InstalledFileDigests, dep.rec.EntrySHA256, entryFileRel(dep.rec.Manifest)); verr != nil {
			dep.usbQuarantined = true
			dep.state = "failed"
			dep.lastErr = ErrUSBIntegrity.Error()
			dep.etag = newNonce()
			if manifest.RequiresPkg.Optional {
				return "", "", nil
			}
			return "", "", fmt.Errorf("准备公共组件 %s 失败: %w", dep.rec.ID, ErrUSBIntegrity)
		}
		dep.usbQuarantined = false
	}
	depDir = depDirs.pkgDir
	if dep.rec.Manifest.Entry != "" {
		if isUSBRecord(dep.rec) && (!depDirs.execCapable || dep.rec.Manifest.EntryMode == rpkg.EntryModeXZRuntime) {
			depBin, _, err = m.stageUSBExecPathLocked(ctx, dep.rec, dep.rec.Manifest.Entry, dep.rec.Manifest.EntryMode)
		} else {
			if !isUSBRecord(dep.rec) && dep.rec.Manifest.EntryMode == rpkg.EntryModeXZRuntime {
				hint := dep.entryXZDigest
				if hint == "" {
					hint = dep.rec.EntrySHA256
				}
				if isHexSHA256(hint) {
					cached := filepath.Join(m.execCacheRoot(), hint, filepath.Base(dep.rec.Manifest.Entry))
					if fi, serr := os.Stat(cached); serr == nil && fi.Mode().IsRegular() && fi.Size() > 0 {
						if fi.Mode().Perm()&0o111 == 0 {
							_ = os.Chmod(cached, 0o755)
						}
						dep.entryXZDigest = hint
						return depDir, cached, nil
					}
				}
			}
			var digest string
			depBin, digest, err = m.resolveExecPathLocked(ctx, depDir, dep.rec.Manifest.Entry, dep.rec.Manifest.EntryMode, depDirs.execCapable)
			if err == nil && !isUSBRecord(dep.rec) && dep.rec.Manifest.EntryMode == rpkg.EntryModeXZRuntime && digest != "" {
				dep.entryXZDigest = digest
			}
		}
		if err != nil {
			if manifest.RequiresPkg.Optional {
				return "", "", nil
			}
			return "", "", fmt.Errorf("准备公共组件 %s 失败: %w", dep.rec.ID, err)
		}
	}
	return depDir, depBin, nil
}

func declaresDNSHook(ns *rpkg.NetworkSpec) bool {
	return ns != nil && (ns.DNSPort > 0 || ns.AutoDNSPort)
}

func declaresRedirectHook(ns *rpkg.NetworkSpec) bool {
	return ns != nil && (ns.RedirectTCPPort > 0 || ns.AutoRedirectTCP || ns.RedirectUDPPort > 0 || ns.AutoRedirectUDP)
}

func (m *Manager) usedPortsLocked(excludeID string) map[portKey]string {
	used := map[portKey]string{}
	for id, p := range m.plugins {
		if id == excludeID || p == nil {
			continue
		}
		if p.proc == nil && p.startDone == nil {
			continue
		}
		if p.ports.adminPort > 0 {
			used[portKey{"tcp", p.ports.adminPort}] = id
		}
		if p.ports.dnsPort > 0 {
			used[portKey{"udp", p.ports.dnsPort}] = id
			used[portKey{"tcp", p.ports.dnsPort}] = id
		}
		if p.ports.redirectTCP > 0 {
			used[portKey{"tcp", p.ports.redirectTCP}] = id
		}
		if p.ports.redirectUDP > 0 {
			used[portKey{"udp", p.ports.redirectUDP}] = id
		}
	}
	return used
}

func allocateFreePort(network, host string, reserved map[portKey]string) (int, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	span := dynamicPortMax - dynamicPortMin + 1
	var b [2]byte
	_, _ = rand.Read(b[:])
	start := int(binary.LittleEndian.Uint16(b[:])) % span
	for i := 0; i < span; i++ {
		port := dynamicPortMin + (start+i)%span
		if _, taken := reserved[portKey{network, port}]; taken {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if network == "udp" {
			pc, err := net.ListenPacket("udp", addr)
			if err != nil {
				continue
			}
			_ = pc.Close()
			return port, nil
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		return port, nil
	}
	return 0, fmt.Errorf("无法在 %d-%d 范围内分配空闲 %s 端口", dynamicPortMin, dynamicPortMax, network)
}

func (m *Manager) allocatePluginPortsLocked(p *managedPlugin, lanIP string) (activePorts, error) {
	var ap activePorts
	used := m.usedPortsLocked(p.rec.ID)
	claimStatic := func(proto, label string, port int) error {
		if port <= 0 {
			return nil
		}
		pk := portKey{proto: proto, port: port}
		if owner, busy := used[pk]; busy {
			return fmt.Errorf("%w: %s端口 %s/%d 已被插件 %s 占用", ErrPortConflict, label, proto, port, owner)
		}
		used[pk] = p.rec.ID
		return nil
	}
	// Phase 1: reserve ALL static ports before allocating any dynamic port.
	if ui := p.rec.Manifest.WebUI; ui != nil {
		if ui.UnixSocket {
			ap.adminSocket = filepath.Join(m.runtimeDir(p.rec.ID), "ui.sock")
			_ = os.Remove(ap.adminSocket)
		} else if !ui.AutoPort && ui.Port > 0 {
			if err := claimStatic("tcp", "Web 界面", ui.Port); err != nil {
				return activePorts{}, err
			}
			ap.adminPort = ui.Port
		}
	}
	if netSpec := p.rec.Manifest.Network; netSpec != nil {
		if !netSpec.AutoDNSPort && netSpec.DNSPort > 0 {
			if err := claimStatic("udp", "DNS ", netSpec.DNSPort); err != nil {
				return activePorts{}, err
			}
			if err := claimStatic("tcp", "DNS ", netSpec.DNSPort); err != nil {
				return activePorts{}, err
			}
			ap.dnsPort = netSpec.DNSPort
		}
		if !netSpec.AutoRedirectTCP && netSpec.RedirectTCPPort > 0 {
			if err := claimStatic("tcp", "TCP 转发", netSpec.RedirectTCPPort); err != nil {
				return activePorts{}, err
			}
			ap.redirectTCP = netSpec.RedirectTCPPort
		}
		if !netSpec.AutoRedirectUDP && netSpec.RedirectUDPPort > 0 {
			if err := claimStatic("udp", "UDP 转发", netSpec.RedirectUDPPort); err != nil {
				return activePorts{}, err
			}
			ap.redirectUDP = netSpec.RedirectUDPPort
		}
	}
	// Phase 2: allocate dynamic ports avoiding all static & active allocations.
	if ui := p.rec.Manifest.WebUI; ui != nil && ui.AutoPort {
		port, err := allocateFreePort("tcp", "127.0.0.1", used)
		if err != nil {
			return activePorts{}, err
		}
		used[portKey{"tcp", port}] = p.rec.ID
		ap.adminPort = port
	}
	if netSpec := p.rec.Manifest.Network; netSpec != nil {
		if netSpec.AutoDNSPort {
			dnsReserved := make(map[portKey]string, len(used)*2)
			for k, v := range used {
				dnsReserved[k] = v
				dnsReserved[portKey{"udp", k.port}] = v
			}
			port, err := allocateFreePort("udp", "127.0.0.1", dnsReserved)
			if err != nil {
				return activePorts{}, err
			}
			used[portKey{"udp", port}] = p.rec.ID
			used[portKey{"tcp", port}] = p.rec.ID
			ap.dnsPort = port
		}
		bindHost := lanIP
		if bindHost == "" {
			bindHost = "127.0.0.1"
		}
		if netSpec.AutoRedirectTCP {
			port, err := allocateFreePort("tcp", bindHost, used)
			if err != nil {
				return activePorts{}, err
			}
			used[portKey{"tcp", port}] = p.rec.ID
			ap.redirectTCP = port
		}
		if netSpec.AutoRedirectUDP {
			port, err := allocateFreePort("udp", bindHost, used)
			if err != nil {
				return activePorts{}, err
			}
			used[portKey{"udp", port}] = p.rec.ID
			ap.redirectUDP = port
		}
	}
	return ap, nil
}

func (m *Manager) checkNetworkScopeConflictsLocked(p *managedPlugin) error {
	return m.checkNetworkScopeConflictsForLocked(p, p.rec.Network)
}

func (m *Manager) checkNetworkScopeConflictsForLocked(p *managedPlugin, nc NetworkConfig) error {
	netSpec := p.rec.Manifest.Network
	if netSpec == nil {
		return nil
	}
	wantsFullDNS := declaresDNSHook(netSpec) && nc.DNSScope == "lan"
	wantsFullRedir := declaresRedirectHook(netSpec) && nc.RedirectScope == "lan" && len(netSpec.RedirectCIDRs) == 0
	if !wantsFullDNS && !wantsFullRedir {
		return nil
	}
	for id, other := range m.plugins {
		if id == p.rec.ID || other == nil || other.state != "running" || other.proc == nil || !other.proc.alive() {
			continue
		}
		ospec := other.rec.Manifest.Network
		if ospec == nil {
			continue
		}
		if wantsFullDNS && declaresDNSHook(ospec) && other.rec.Network.DNSScope == "lan" {
			return fmt.Errorf("%w: 全屋 DNS 作用域已被运行中的插件 %s 占用，请改为按设备生效或先关闭前者", ErrNetworkConflict, id)
		}
		if wantsFullRedir && declaresRedirectHook(ospec) && other.rec.Network.RedirectScope == "lan" && len(ospec.RedirectCIDRs) == 0 {
			return fmt.Errorf("%w: 全屋透明转发已被运行中的插件 %s 占用，请改用按设备作用域或声明 redirect_cidrs", ErrNetworkConflict, id)
		}
	}
	return nil
}

func probeHealthcheck(ctx context.Context, hc *rpkg.HealthcheckSpec, ap activePorts) error {
	return probeHealthcheckTarget(ctx, hc, ap, "", true)
}

func probeHealthcheckTarget(ctx context.Context, hc *rpkg.HealthcheckSpec, ap activePorts, lanIP string, procAlive bool) error {
	if !procAlive {
		return errors.New("进程已退出")
	}
	if hc == nil {
		return nil
	}
	timeout := time.Duration(hc.TimeoutS) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if hc.HTTPPath != "" {
		var transport *http.Transport
		var targetURL string
		switch {
		case ap.adminSocket != "":
			sock := ap.adminSocket
			transport = &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(dctx, "unix", sock)
				},
			}
			targetURL = "http://unix" + hc.HTTPPath
		case ap.adminPort > 0:
			transport = &http.Transport{DisableKeepAlives: true}
			targetURL = fmt.Sprintf("http://127.0.0.1:%d%s", ap.adminPort, hc.HTTPPath)
		default:
			return errors.New("healthcheck requires active web_ui listener")
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: timeout}
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("healthcheck HTTP %d", resp.StatusCode)
		}
		return nil
	}

	// Probe all active declared listeners (admin, DNS, and redirect TCP/UDP).
	host := lanIP
	if host == "" {
		host = "127.0.0.1"
	}
	probed := false
	if ap.adminSocket != "" {
		probed = true
		if err := probeListener(probeCtx, "unix", ap.adminSocket); err != nil {
			return err
		}
	}
	if ap.adminPort > 0 {
		probed = true
		if err := probeListener(probeCtx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ap.adminPort))); err != nil {
			return err
		}
	}
	if ap.dnsPort > 0 {
		probed = true
		if err := probeListener(probeCtx, "udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ap.dnsPort))); err != nil {
			return err
		}
	}
	if ap.redirectTCP > 0 {
		probed = true
		if err := probeListener(probeCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(ap.redirectTCP))); err != nil {
			return err
		}
	}
	if ap.redirectUDP > 0 {
		probed = true
		if err := probeUDPBound(net.JoinHostPort(host, strconv.Itoa(ap.redirectUDP))); err != nil {
			return err
		}
	}
	if !probed && !procAlive {
		return errors.New("进程已退出")
	}
	return nil
}
