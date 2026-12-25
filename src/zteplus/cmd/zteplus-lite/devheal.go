package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	legacyLiteSSHScriptPath       = "/status/zteplus-lite/ssh/start.sh"
	maxLegacySSHScriptBytes int64 = 64 << 10
	maxDevSyncDepth               = 3
	maxDevSyncEntries             = 1024
	devHealRecheckDelay           = 30 * time.Second
)

var errSkipDevEntry = errors.New("skip non-device entry")

type devHealResult struct {
	Skipped       bool
	Reason        string
	RestoredNodes int
	RestoredDirs  int
	RestoredLinks int
	Errors        int
}

type specialNodeCreator func(srcPath, dstPath string, srcInfo os.FileInfo) error

func healStockDevAndLegacySSH(runDir string) {
	if !isZTEStockLinux() {
		return
	}
	runShadowedDevHeal(runDir)
	patched, err := patchLegacyLiteSSHScript(legacyLiteSSHScriptPath, FlashFloorBytes, nil)
	if err != nil {
		logMsg("devheal: patch %s skipped: %v", legacyLiteSSHScriptPath, err)
	} else if patched {
		logMsg("devheal: patched legacy %s to preserve factory /dev nodes on reboot", legacyLiteSSHScriptPath)
	}
}

func runShadowedDevHeal(runDir string) {
	res, err := healShadowedDev(runDir)
	if err != nil {
		logMsg("devheal: restore shadowed /dev failed: %v", err)
	} else if !res.Skipped && (res.RestoredNodes > 0 || res.RestoredDirs > 0 || res.RestoredLinks > 0 || res.Errors > 0) {
		logMsg("devheal: restored missing factory /dev entries (nodes=%d dirs=%d links=%d errors=%d)",
			res.RestoredNodes, res.RestoredDirs, res.RestoredLinks, res.Errors)
	}
}

func startDevHealRecheck(ctx context.Context, runDir string, delay time.Duration) <-chan struct{} {
	done := make(chan struct{})
	if !isZTEStockLinux() {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		runShadowedDevHeal(runDir)
	}()
	return done
}

// procMountsHasDevtmpfs reports whether the topmost mount entry on target in
// /proc/mounts has filesystem type "devtmpfs".
func procMountsHasDevtmpfs(raw, target string) bool {
	var lastFS string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if unescapeProcMountPath(fields[1]) == target {
			lastFS = fields[2]
		}
	}
	return lastFS == "devtmpfs"
}

func unescapeProcMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	return strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	).Replace(s)
}

func syncMissingDevNodes(srcRoot, dstRoot string, maxDepth, maxEntries int, createSpecial specialNodeCreator) devHealResult {
	var res devHealResult
	visited := 0
	var walk func(srcDir, dstDir string, depth int)
	walk = func(srcDir, dstDir string, depth int) {
		if depth > maxDepth || visited >= maxEntries {
			return
		}
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			res.Errors++
			return
		}
		for _, entry := range entries {
			if visited >= maxEntries {
				return
			}
			visited++
			name := entry.Name()
			if depth == 0 && name == "pts" {
				continue
			}
			srcPath := filepath.Join(srcDir, name)
			dstPath := filepath.Join(dstDir, name)

			srcInfo, err := os.Lstat(srcPath)
			if err != nil {
				res.Errors++
				continue
			}
			srcMode := srcInfo.Mode()

			dstInfo, dstErr := os.Lstat(dstPath)
			if dstErr == nil {
				// Never overwrite any existing devtmpfs entry (char/block dev,
				// symlink, file). Only recurse when BOTH sides are real dirs.
				if srcMode.IsDir() && dstInfo.Mode().IsDir() {
					walk(srcPath, dstPath, depth+1)
				}
				continue
			}
			if !errors.Is(dstErr, os.ErrNotExist) {
				res.Errors++
				continue
			}

			switch {
			case srcMode.IsDir():
				if err := os.Mkdir(dstPath, srcMode.Perm()); err != nil {
					res.Errors++
					continue
				}
				_ = os.Chmod(dstPath, srcMode&(os.ModePerm|os.ModeSticky|os.ModeSetuid|os.ModeSetgid))
				res.RestoredDirs++
				walk(srcPath, dstPath, depth+1)
			case srcMode&os.ModeSymlink != 0:
				target, err := os.Readlink(srcPath)
				if err != nil {
					res.Errors++
					continue
				}
				if err := os.Symlink(target, dstPath); err != nil {
					res.Errors++
					continue
				}
				res.RestoredLinks++
			default:
				if createSpecial == nil {
					continue
				}
				err := createSpecial(srcPath, dstPath, srcInfo)
				if err == nil {
					res.RestoredNodes++
				} else if !errors.Is(err, errSkipDevEntry) {
					res.Errors++
				}
			}
		}
	}
	walk(srcRoot, dstRoot, 0)
	return res
}

// patchLegacyLiteSSHScript idempotently upgrades a legacy ZTEPlus-Tool
// /status/zteplus-lite/ssh/start.sh whose bare `mount -t devtmpfs devtmpfs /dev`
// shadows factory static device nodes (/dev/boardcfg, /dev/switch_dev, etc.).
//
// It refuses symlinks, non-regular files, unrecognized/customized scripts, and
// writes that would breach the persistent flash floor (>= 2.5 MiB).
func patchLegacyLiteSSHScript(scriptPath string, floorBytes int64, freeSpace func(string) (int64, error)) (bool, error) {
	scriptPath = strings.TrimSpace(scriptPath)
	if scriptPath == "" {
		return false, nil
	}
	if floorBytes <= 0 {
		floorBytes = FlashFloorBytes
	}
	if freeSpace == nil {
		freeSpace = dirFreeBytes
	}

	fi, err := os.Lstat(scriptPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxLegacySSHScriptBytes {
		return false, nil
	}

	f, err := os.Open(scriptPath)
	if err != nil {
		return false, err
	}
	fiOpen, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return false, statErr
	}
	if !fiOpen.Mode().IsRegular() || fiOpen.Size() > maxLegacySSHScriptBytes {
		_ = f.Close()
		return false, nil
	}
	rawBytes, readErr := io.ReadAll(io.LimitReader(f, maxLegacySSHScriptBytes+1))
	_ = f.Close()
	if readErr != nil {
		return false, readErr
	}
	if int64(len(rawBytes)) > maxLegacySSHScriptBytes {
		return false, nil
	}

	patched, ok := patchLegacyLiteSSHContent(string(rawBytes))
	if !ok {
		return false, nil
	}

	dir := filepath.Dir(scriptPath)
	free, err := freeSpace(dir)
	if err != nil {
		return false, fmt.Errorf("devheal: stat flash free space: %w", err)
	}
	need := int64(len(patched))
	if free < floorBytes || free-floorBytes < need {
		return false, fmt.Errorf("devheal: insufficient flash headroom (%d B free, need %d B + %d B floor)", free, need, floorBytes)
	}

	return atomicWriteRegularScript(scriptPath, []byte(patched), 0o755)
}

func atomicWriteRegularScript(scriptPath string, data []byte, perm os.FileMode) (bool, error) {
	dir := filepath.Dir(scriptPath)
	tmp, err := os.CreateTemp(dir, ".start.sh.tmp.*")
	if err != nil {
		return false, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}

	// Re-verify target is still a regular file (not deleted or swapped to a symlink).
	fi, err := os.Lstat(scriptPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, nil
	}

	if err := os.Rename(tmpPath, scriptPath); err != nil {
		return false, err
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return true, err
	}
	return true, nil
}

func patchLegacyLiteSSHContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return "", false
	}
	if !strings.Contains(raw, "BASE=/status/zteplus-lite/ssh") || !strings.Contains(raw, "dropbear") {
		return "", false
	}
	if strings.Contains(raw, "sync_dev_nodes") {
		return "", false
	}

	lines := strings.Split(raw, "\n")
	matchStart := -1
	matches := 0

	for i := 0; i+4 < len(lines); i++ {
		if lines[i] == "    if [ ! -d /dev/pts ]; then" &&
			lines[i+1] == "        mount -t devtmpfs devtmpfs /dev 2>/dev/null" &&
			lines[i+2] == "        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null" &&
			lines[i+3] == "        mount -t devpts devpts /dev/pts 2>/dev/null" &&
			lines[i+4] == "    fi" {
			matches++
			matchStart = i
		}
	}
	if matches != 1 || matchStart < 0 {
		return "", false
	}

	replacement := []string{
		`    sync_dev_nodes() (`,
		`        src_dir="$1"`,
		`        dst_dir="$2"`,
		`        for s in "$src_dir"/*; do`,
		`            [ -e "$s" ] || [ -L "$s" ] || continue`,
		`            name=${s##*/}`,
		`            [ "$name" = "pts" ] && continue`,
		`            d="$dst_dir/$name"`,
		`            if [ -d "$s" ] && [ ! -L "$s" ]; then`,
		`                [ -L "$d" ] && continue`,
		`                if [ ! -e "$d" ]; then`,
		`                    cp -a "$s" "$d" 2>/dev/null`,
		`                elif [ -d "$d" ]; then`,
		`                    sync_dev_nodes "$s" "$d"`,
		`                fi`,
		`            elif [ ! -e "$d" ] && [ ! -L "$d" ]; then`,
		`                cp -a "$s" "$d" 2>/dev/null`,
		`            fi`,
		`        done`,
		`    )`,
		`    if [ ! -d /dev/pts ]; then`,
		`        DEVTMP="/var/run/.zteplus-devtmp-$$"`,
		`        mkdir -p "$DEVTMP" 2>/dev/null`,
		`        if mount -t devtmpfs devtmpfs "$DEVTMP" 2>/dev/null; then`,
		`            sync_dev_nodes /dev "$DEVTMP"`,
		`            [ -d "$DEVTMP/pts" ] || mkdir -p "$DEVTMP/pts" 2>/dev/null`,
		`            mount -t devtmpfs devtmpfs /dev 2>/dev/null`,
		`            umount "$DEVTMP" 2>/dev/null`,
		`        else`,
		`            mount -t devtmpfs devtmpfs /dev 2>/dev/null`,
		`        fi`,
		`        rmdir "$DEVTMP" 2>/dev/null`,
		`        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null`,
		`        mount -t devpts devpts /dev/pts 2>/dev/null`,
		`    fi`,
		`    if grep ' /dev devtmpfs ' /proc/mounts >/dev/null 2>&1 && { [ ! -e /dev/boardcfg ] || [ ! -e /dev/switch_dev ]; }; then`,
		`        ORIGROOT="/var/run/.zteplus-origroot-$$"`,
		`        mkdir -p "$ORIGROOT" 2>/dev/null`,
		`        if mount -o bind / "$ORIGROOT" 2>/dev/null; then`,
		`            [ -d "$ORIGROOT/dev" ] && sync_dev_nodes "$ORIGROOT/dev" /dev`,
		`            umount "$ORIGROOT" 2>/dev/null`,
		`        fi`,
		`        rmdir "$ORIGROOT" 2>/dev/null`,
		`    fi`,
	}

	out := make([]string, 0, len(lines)-5+len(replacement))
	out = append(out, lines[:matchStart]...)
	out = append(out, replacement...)
	out = append(out, lines[matchStart+5:]...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "md5_of() {" && out[i+1] == `    line=$(md5sum "$1" 2>/dev/null) || return 1` {
			out[i+1] = `    line=$(md5sum "$1" 2>/dev/null) || { [ -x /lxc/lxclower/bin/busybox ] && line=$(/lxc/lxclower/bin/busybox md5sum "$1" 2>/dev/null); } || return 1`
			break
		}
	}
	return strings.Join(out, "\n"), true
}
