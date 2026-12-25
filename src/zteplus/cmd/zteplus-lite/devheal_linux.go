//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func isZTEStockLinux() bool {
	_, err := os.Stat("/proc/capability/boardtype")
	return err == nil
}

// healShadowedDev restores missing static ZTE factory /dev nodes (such as
// /dev/boardcfg and /dev/switch_dev) when /dev has been shadowed by a bare
// devtmpfs mount. It performs a temporary non-recursive bind mount of "/"
// inside runDir/tmp to read the underlying rootfs /dev without overwriting
// any existing devtmpfs entries.
func healShadowedDev(runDir string) (devHealResult, error) {
	if os.Geteuid() != 0 {
		return devHealResult{Skipped: true, Reason: "not_root"}, nil
	}
	if !isZTEStockLinux() {
		return devHealResult{Skipped: true, Reason: "not_zte_stock"}, nil
	}
	mounts, err := readSmallDevHealFile("/proc/mounts", 64<<10)
	if err != nil {
		return devHealResult{}, fmt.Errorf("devheal: read /proc/mounts: %w", err)
	}
	if !procMountsHasDevtmpfs(string(mounts), "/dev") {
		return devHealResult{Skipped: true, Reason: "dev_not_devtmpfs"}, nil
	}
	_, boardErr := os.Lstat("/dev/boardcfg")
	_, swErr := os.Lstat("/dev/switch_dev")
	if boardErr == nil && swErr == nil {
		return devHealResult{Skipped: true, Reason: "nodes_present"}, nil
	}

	if strings.TrimSpace(runDir) == "" {
		runDir = DefaultRunDir
	}
	tmpBase := filepath.Join(runDir, "tmp")
	if err := os.MkdirAll(tmpBase, 0o700); err != nil {
		return devHealResult{}, fmt.Errorf("devheal: mkdir %s: %w", tmpBase, err)
	}
	origRoot, err := os.MkdirTemp(tmpBase, "orig-root-*")
	if err != nil {
		return devHealResult{}, fmt.Errorf("devheal: mkdtemp: %w", err)
	}
	defer func() { _ = os.Remove(origRoot) }()

	if err := syscall.Mount("/", origRoot, "", syscall.MS_BIND, ""); err != nil {
		return devHealResult{}, fmt.Errorf("devheal: bind mount /: %w", err)
	}
	defer func() {
		if err := syscall.Unmount(origRoot, 0); err != nil {
			_ = syscall.Unmount(origRoot, syscall.MNT_DETACH)
		}
	}()

	origDev := filepath.Join(origRoot, "dev")
	origInfo, err := os.Lstat(origDev)
	if err != nil || !origInfo.Mode().IsDir() {
		return devHealResult{Skipped: true, Reason: "orig_dev_missing"}, nil
	}
	curInfo, err := os.Lstat("/dev")
	if err != nil || !curInfo.Mode().IsDir() {
		return devHealResult{Skipped: true, Reason: "cur_dev_invalid"}, nil
	}
	if os.SameFile(origInfo, curInfo) {
		return devHealResult{Skipped: true, Reason: "same_dev_fs"}, nil
	}

	res := syncMissingDevNodes(origDev, "/dev", maxDevSyncDepth, maxDevSyncEntries, createLinuxSpecialNode)
	return res, nil
}

func readSmallDevHealFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func createLinuxSpecialNode(_, dstPath string, srcInfo os.FileInfo) error {
	mode := srcInfo.Mode()
	st, ok := srcInfo.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return errSkipDevEntry
	}
	perm := uint32(mode.Perm())
	switch {
	case mode&os.ModeDevice != 0 && mode&os.ModeCharDevice != 0:
		if err := syscall.Mknod(dstPath, syscall.S_IFCHR|perm, int(st.Rdev)); err != nil {
			return err
		}
	case mode&os.ModeDevice != 0 && mode&os.ModeCharDevice == 0:
		if err := syscall.Mknod(dstPath, syscall.S_IFBLK|perm, int(st.Rdev)); err != nil {
			return err
		}
	case mode&os.ModeNamedPipe != 0:
		if err := syscall.Mkfifo(dstPath, perm); err != nil {
			return err
		}
	default:
		return errSkipDevEntry
	}
	_ = os.Chmod(dstPath, mode.Perm())
	if st.Uid != 0 || st.Gid != 0 {
		_ = os.Lchown(dstPath, int(st.Uid), int(st.Gid))
	}
	return nil
}
