package platform

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"zteplus/internal/util"
)

const (
	defaultDevHealFloorBytes int64 = 2621440 // 2.5 MiB flash headroom floor
	maxLegacySSHScriptBytes  int64 = 64 << 10
	maxDevSyncDepth                = 3
	maxDevSyncEntries              = 1024
)

var errSkipDevEntry = errors.New("skip non-device entry")

// DevHealResult summarizes one run of HealShadowedDev.
type DevHealResult struct {
	Skipped       bool
	Reason        string
	RestoredNodes int
	RestoredDirs  int
	RestoredLinks int
	Errors        int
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
		mnt := unescapeProcMountPath(fields[1])
		if mnt == target {
			lastFS = fields[2]
		}
	}
	return lastFS == "devtmpfs"
}

func unescapeProcMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	r := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return r.Replace(s)
}

type specialNodeCreator func(srcPath, dstPath string, srcInfo os.FileInfo) error

func syncMissingDevNodes(srcRoot, dstRoot string, maxDepth, maxEntries int, createSpecial specialNodeCreator) DevHealResult {
	var res DevHealResult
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

// PatchLegacySSHDevtmpfsScript idempotently upgrades a legacy ZTEPlus-Tool
// /Plugin/ssh32/start.sh whose bare `mount -t devtmpfs devtmpfs /dev` shadows
// factory static device nodes (/dev/boardcfg, /dev/switch_dev, etc.).
//
// It refuses symlinks, non-regular files, unrecognized/customized scripts, and
// writes that would breach the persistent flash floor (>= 2.5 MiB).
func PatchLegacySSHDevtmpfsScript(scriptPath string, floorBytes int64, freeSpace func(string) (int64, error)) (bool, error) {
	scriptPath = strings.TrimSpace(scriptPath)
	if scriptPath == "" {
		return false, nil
	}
	if floorBytes <= 0 {
		floorBytes = defaultDevHealFloorBytes
	}
	if freeSpace == nil {
		freeSpace = util.FreeSpace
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
	rawBytes, readErr := io.ReadAll(io.LimitReader(f, maxLegacySSHScriptBytes+1))
	_ = f.Close()
	if readErr != nil {
		return false, readErr
	}
	if int64(len(rawBytes)) > maxLegacySSHScriptBytes {
		return false, nil
	}

	patched, ok := patchLegacySSHDevtmpfsContent(string(rawBytes))
	if !ok {
		return false, nil
	}

	free, err := freeSpace(filepath.Dir(scriptPath))
	if err != nil {
		return false, fmt.Errorf("devheal: stat flash free space: %w", err)
	}
	need := int64(len(patched))
	if free < floorBytes || free-need < floorBytes {
		return false, fmt.Errorf("devheal: insufficient flash headroom (%d B free, need %d B + %d B floor)", free, need, floorBytes)
	}

	// Re-verify target is still a regular file (not swapped to a symlink).
	fi2, err := os.Lstat(scriptPath)
	if err != nil {
		return false, err
	}
	if !fi2.Mode().IsRegular() {
		return false, nil
	}

	if err := util.AtomicWriteFile(scriptPath, []byte(patched), 0o755); err != nil {
		return false, err
	}
	return true, nil
}

func patchLegacySSHDevtmpfsContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "#!/bin/sh\n") {
		return "", false
	}
	if !strings.Contains(raw, "BASE=/Plugin/ssh32") || !strings.Contains(raw, "dropbear") {
		return "", false
	}
	if strings.Contains(raw, "sync_dev_nodes") {
		return "", false
	}

	lines := strings.Split(raw, "\n")
	matchStart := -1
	matchEnd := -1
	echoLine := ""
	matches := 0

	for i := 0; i+4 < len(lines); i++ {
		if lines[i] != "    if [ ! -d /dev/pts ]; then" {
			continue
		}
		if lines[i+1] != "        mount -t devtmpfs devtmpfs /dev 2>/dev/null" ||
			lines[i+2] != "        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null" ||
			lines[i+3] != "        mount -t devpts devpts /dev/pts 2>/dev/null" {
			continue
		}
		if lines[i+4] == "    fi" {
			matches++
			matchStart, matchEnd, echoLine = i, i+4, ""
		} else if i+5 < len(lines) &&
			strings.HasPrefix(lines[i+4], `        echo "devpts:`) &&
			lines[i+5] == "    fi" {
			matches++
			matchStart, matchEnd, echoLine = i, i+5, lines[i+4]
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
	}
	if echoLine != "" {
		replacement = append(replacement, echoLine)
	}
	replacement = append(replacement,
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
	)

	out := make([]string, 0, len(lines)-((matchEnd-matchStart)+1)+len(replacement))
	out = append(out, lines[:matchStart]...)
	out = append(out, replacement...)
	out = append(out, lines[matchEnd+1:]...)
	return strings.Join(out, "\n"), true
}
