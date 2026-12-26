//go:build linux

package util

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const tmpfsMagic = 0x01021994

// MemAvailable returns MemAvailable from /proc/meminfo in bytes.
func MemAvailable() (int64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "MemAvailable:" {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || kb < 0 {
				return 0, errors.New("util: invalid MemAvailable")
			}
			return kb << 10, nil
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("util: MemAvailable not found")
}

// GrowTmpfs raises the size cap of the tmpfs mounted exactly at path by extra
// bytes via MS_REMOUNT. It refuses anything that is not a dedicated tmpfs
// mount point and never shrinks the mount. A tmpfs size is only a cap, so this
// reserves no memory; the larger cap lasts until the next reboot.
func GrowTmpfs(path string, extra int64) (int64, error) {
	if extra <= 0 {
		return 0, errors.New("util: tmpfs growth must be positive")
	}
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return 0, err
	}
	if resolved, rerr := filepath.EvalSymlinks(clean); rerr == nil && resolved != "" {
		clean = resolved
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(clean, &st); err != nil {
		return 0, err
	}
	if uint32(st.Type) != tmpfsMagic {
		return 0, errors.New("util: path is not on tmpfs")
	}
	opts, ok := tmpfsMountOptions(clean)
	if !ok {
		return 0, fmt.Errorf("util: path %s is not a tmpfs mount point", clean)
	}
	total := int64(st.Blocks) * int64(st.Bsize)
	if total <= 0 {
		return 0, errors.New("util: unknown tmpfs size")
	}
	next := total + extra
	sizeKiB := (next + 1023) >> 10
	remountFlags := tmpfsRemountFlags(opts) | syscall.MS_REMOUNT
	data := fmt.Sprintf("size=%dk", sizeKiB)
	if err := syscall.Mount("tmpfs", clean, "tmpfs", remountFlags, data); err != nil {
		if err2 := syscall.Mount("", clean, "", remountFlags, data); err2 != nil {
			return 0, fmt.Errorf("remount %s (%s): %w", clean, data, err)
		}
	}
	// Verify the kernel actually raised the tmpfs block limit: some embedded
	// kernels (observed on ZTE Linux 5.4.196) return 0 from MS_REMOUNT while
	// silently leaving size= unchanged.
	var after syscall.Statfs_t
	if err := syscall.Statfs(clean, &after); err != nil {
		return 0, err
	}
	afterTotal := int64(after.Blocks) * int64(after.Bsize)
	if afterTotal <= total {
		return 0, fmt.Errorf("util: kernel ignored tmpfs remount size increase (cap remains %d MiB)", afterTotal>>20)
	}
	return afterTotal, nil
}

func tmpfsMountOptions(path string) (string, bool) {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[2] == "tmpfs" && unescapeMountPath(f[1]) == path {
			return f[3], true
		}
	}
	return "", false
}

func tmpfsRemountFlags(opts string) uintptr {
	var flags uintptr
	for _, opt := range strings.Split(opts, ",") {
		switch opt {
		case "nosuid":
			flags |= syscall.MS_NOSUID
		case "nodev":
			flags |= syscall.MS_NODEV
		case "noexec":
			flags |= syscall.MS_NOEXEC
		case "noatime":
			flags |= syscall.MS_NOATIME
		case "nodiratime":
			flags |= syscall.MS_NODIRATIME
		case "relatime":
			flags |= syscall.MS_RELATIME
		}
	}
	return flags
}

func unescapeMountPath(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}
