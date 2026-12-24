// Package usbstore provides read-only discovery, safe binding, and volume-ID
// resolution for external USB storage mounts without modifying stock firmware
// mountpoints or invoking umount.
package usbstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode"

	"zteplus/internal/util"
)

const (
	// MetaDir is the isolated ZTEPlus metadata directory on a bound USB volume.
	MetaDir = ".zteplus"
	// VolumeIDFile stores the random hex volume identifier inside MetaDir.
	VolumeIDFile = "volume-id"
	// MinBindBytes is the minimum free space required to bind a USB volume (64 MiB).
	MinBindBytes = int64(64 << 20)

	procMountsPath = "/proc/mounts"
	sysBlockPath   = "/sys/block"
)

var (
	// ErrInsufficientSpace indicates a volume has less than MinBindBytes free.
	ErrInsufficientSpace = errors.New("usbstore: USB 存储卷可用空间不足 64 MiB")
	// ErrReadOnly indicates a volume cannot be written to.
	ErrReadOnly = errors.New("usbstore: USB 存储卷只读或不可写")
	// ErrInvalidMountPoint indicates an empty or reserved system/flash path.
	ErrInvalidMountPoint = errors.New("usbstore: 不允许绑定系统或原厂闪存挂载点")
)

// FSReader abstracts filesystem reads needed for /proc/mounts and sysfs inspection.
type FSReader interface {
	ReadFile(path string) ([]byte, error)
	ReadDir(path string) ([]os.DirEntry, error)
	EvalSymlinks(path string) (string, error)
}

// StatFS abstracts filesystem capacity probing.
type StatFS interface {
	Stat(path string) (totalBytes, freeBytes int64, err error)
}

type osFSReader struct{}

func (osFSReader) ReadFile(path string) ([]byte, error)       { return os.ReadFile(path) }
func (osFSReader) ReadDir(path string) ([]os.DirEntry, error) { return os.ReadDir(path) }
func (osFSReader) EvalSymlinks(path string) (string, error)   { return filepath.EvalSymlinks(path) }

type osStatFS struct{}

func (osStatFS) Stat(path string) (int64, int64, error) {
	total, err := util.TotalSpace(path)
	if err != nil {
		return 0, 0, err
	}
	free, err := util.FreeSpace(path)
	if err != nil {
		return 0, 0, err
	}
	return total, free, nil
}

// DefaultFSReader returns the real OS FSReader implementation.
func DefaultFSReader() FSReader { return osFSReader{} }

// DefaultStatFS returns the real OS StatFS implementation.
func DefaultStatFS() StatFS { return osStatFS{} }

// Volume describes a discovered external removable/USB storage mount.
type Volume struct {
	MountPoint  string `json:"mount_point"`
	Device      string `json:"device"`
	FSType      string `json:"fs_type"`
	TotalBytes  int64  `json:"total_bytes"`
	FreeBytes   int64  `json:"free_bytes"`
	ReadOnly    bool   `json:"read_only"`
	NoExec      bool   `json:"no_exec"`
	ExecCapable bool   `json:"exec_capable"`
	VolumeID    string `json:"volume_id,omitempty"`
	Bound       bool   `json:"bound"`
}

// DiscoverVolumes parses /proc/mounts and returns discovered removable/USB mounts.
// Passing nil for fs or stat selects the real OS defaults.
func DiscoverVolumes(fs FSReader, stat StatFS) ([]Volume, error) {
	if fs == nil {
		fs = osFSReader{}
	}
	if stat == nil {
		stat = osStatFS{}
	}
	raw, err := fs.ReadFile(procMountsPath)
	if err != nil {
		return nil, err
	}

	byMount := make(map[string]Volume)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		device := unescapeProcMount(fields[0])
		mountPoint := filepath.Clean(unescapeProcMount(fields[1]))
		fsType := strings.ToLower(unescapeProcMount(fields[2]))
		opts := strings.Split(unescapeProcMount(fields[3]), ",")

		if isIgnoredMount(mountPoint, fsType) || isInternalFlashDevice(device) {
			continue
		}
		if !isRemovableOrUSBMount(fs, device, mountPoint) {
			continue
		}
		total, free, err := stat.Stat(mountPoint)
		if err != nil {
			continue
		}
		ro := hasMountOpt(opts, "ro")
		noExec := hasMountOpt(opts, "noexec")
		execCapable := isPOSIXExecFS(fsType) && !ro && !noExec

		v := Volume{
			MountPoint:  mountPoint,
			Device:      device,
			FSType:      fsType,
			TotalBytes:  total,
			FreeBytes:   free,
			ReadOnly:    ro,
			NoExec:      noExec,
			ExecCapable: execCapable,
		}
		if idRaw, err := fs.ReadFile(filepath.Join(mountPoint, MetaDir, VolumeIDFile)); err == nil {
			if id := strings.TrimSpace(string(idRaw)); validVolumeID(id) {
				v.VolumeID = id
				v.Bound = true
			}
		}
		// Later entries win on duplicate mountpoints, matching VFS stacking order.
		byMount[mountPoint] = v
	}

	vols := make([]Volume, 0, len(byMount))
	for _, v := range byMount {
		vols = append(vols, v)
	}
	sort.Slice(vols, func(i, j int) bool {
		return vols[i].MountPoint < vols[j].MountPoint
	})
	return vols, nil
}

// BindVolume verifies mountPoint is writable with at least MinBindBytes free,
// creates <mountPoint>/.zteplus/, writes a random hex volume-id if absent,
// and returns the VolumeID. Stock mountpoints are never modified or unmounted.
func BindVolume(mountPoint string, stat StatFS) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(mountPoint))
	if clean == "" || clean == "." || isReservedBindTarget(clean) {
		return "", fmt.Errorf("%w: %q", ErrInvalidMountPoint, mountPoint)
	}
	if stat == nil {
		stat = osStatFS{}
	}
	info, err := os.Stat(clean)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: %q 不是目录", ErrInvalidMountPoint, clean)
	}
	_, free, err := stat.Stat(clean)
	if err != nil {
		return "", err
	}
	if free < MinBindBytes {
		return "", fmt.Errorf("%w（当前可用 %.1f MiB）", ErrInsufficientSpace, float64(free)/(1024*1024))
	}

	metaDir := filepath.Join(clean, MetaDir)
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		return "", wrapWriteErr(err)
	}

	idPath := filepath.Join(metaDir, VolumeIDFile)
	if raw, err := os.ReadFile(idPath); err == nil {
		if existing := strings.TrimSpace(string(raw)); validVolumeID(existing) {
			if err := probeWritable(metaDir); err != nil {
				return "", wrapWriteErr(err)
			}
			return existing, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf[:])
	if err := writeFilePortable(idPath, []byte(id+"\n")); err != nil {
		return "", wrapWriteErr(err)
	}
	return id, nil
}

// ResolveBoundVolume finds a volume matching volumeID first, making binding
// resilient to kernel drive-letter drift (e.g. /dev/sda1 -> /dev/sdb1).
func ResolveBoundVolume(vols []Volume, volumeID string) (Volume, bool) {
	want := strings.TrimSpace(volumeID)
	if want == "" {
		return Volume{}, false
	}
	var best Volume
	found := false
	for _, v := range vols {
		if v.VolumeID != want {
			continue
		}
		if !found {
			best = v
			found = true
			continue
		}
		if scoreVolume(v) > scoreVolume(best) {
			best = v
		}
	}
	return best, found
}

func scoreVolume(v Volume) int {
	score := 0
	if !v.ReadOnly {
		score += 2
	}
	if v.ExecCapable {
		score++
	}
	return score
}

func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".write-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	closeErr := f.Close()
	rmErr := os.Remove(name)
	return errors.Join(closeErr, rmErr)
}

// writeFilePortable writes data via temp file + fsync + rename without failing
// when non-POSIX USB filesystems (exFAT/FAT32) reject chmod or directory fsync.
func writeFilePortable(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		_ = os.Remove(tmp)
	}()
	_ = f.Chmod(0o644)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func wrapWriteErr(err error) error {
	if errors.Is(err, syscall.EROFS) || errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
		return fmt.Errorf("%w: %v", ErrReadOnly, err)
	}
	return err
}

func isPOSIXExecFS(fsType string) bool {
	switch fsType {
	case "ext4", "ext3", "f2fs", "btrfs", "xfs":
		return true
	default:
		return false
	}
}

func isPseudoFS(fsType string) bool {
	switch fsType {
	case "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
		"devpts", "debugfs", "tracefs", "securityfs", "pstore", "configfs",
		"fusectl", "mqueue", "hugetlbfs", "ramfs", "squashfs", "overlay",
		"rootfs", "ubifs", "jffs2", "yaffs", "yaffs2", "autofs", "rpc_pipefs",
		"nfsd", "bpf", "nsfs", "efivarfs", "sockfs", "pipefs", "binfmt_misc",
		"selinuxfs":
		return true
	default:
		return false
	}
}

func isIgnoredMount(mountPoint, fsType string) bool {
	if isPseudoFS(fsType) {
		return true
	}
	switch mountPoint {
	case "/", "/Plugin", "/data", "/status", "/tmp", "/var", "/proc", "/sys", "/dev":
		return true
	}
	for _, pfx := range []string{"/proc/", "/sys/", "/dev/", "/Plugin/", "/data/", "/status/"} {
		if strings.HasPrefix(mountPoint, pfx) {
			return true
		}
	}
	if strings.HasPrefix(mountPoint, "/tmp/") && !strings.HasPrefix(mountPoint, "/tmp/mnt/") {
		return true
	}
	if strings.HasPrefix(mountPoint, "/var/") && !strings.HasPrefix(mountPoint, "/var/mnt/") {
		return true
	}
	return false
}

func isReservedBindTarget(mountPoint string) bool {
	switch mountPoint {
	case "/", "/Plugin", "/data", "/status", "/tmp", "/var", "/proc", "/sys", "/dev":
		return true
	}
	for _, pfx := range []string{"/proc/", "/sys/", "/dev/", "/Plugin/", "/data/", "/status/"} {
		if strings.HasPrefix(mountPoint, pfx) {
			return true
		}
	}
	return false
}

func isInternalFlashDevice(device string) bool {
	switch {
	case device == "" || device == "none" || device == "rootfs":
		return true
	case strings.HasPrefix(device, "/dev/mtdblock"),
		strings.HasPrefix(device, "/dev/mtd"),
		strings.HasPrefix(device, "/dev/ubi"),
		strings.HasPrefix(device, "/dev/loop"),
		strings.HasPrefix(device, "/dev/root"),
		strings.HasPrefix(device, "ubi"),
		strings.HasPrefix(device, "mtd"):
		return true
	default:
		return false
	}
}

func hasUSBMountPrefix(mountPoint string) bool {
	return strings.HasPrefix(mountPoint, "/mnt/") ||
		strings.HasPrefix(mountPoint, "/tmp/mnt/") ||
		strings.HasPrefix(mountPoint, "/media/") ||
		strings.HasPrefix(mountPoint, "/var/mnt/")
}

func isRemovableOrUSBMount(fs FSReader, device, mountPoint string) bool {
	if strings.HasPrefix(device, "/dev/sd") || strings.HasPrefix(device, "/dev/mmcblk") {
		return true
	}
	if hasUSBMountPrefix(mountPoint) {
		return true
	}
	return isSysfsRemovableOrUSB(fs, device)
}

func isSysfsRemovableOrUSB(fs FSReader, device string) bool {
	if !strings.HasPrefix(device, "/dev/") {
		return false
	}
	resolved := device
	if realDev, err := fs.EvalSymlinks(device); err == nil && strings.HasPrefix(realDev, "/dev/") {
		resolved = realDev
	}
	disk := baseBlockDevice(filepath.Base(resolved))
	if disk == "" {
		return false
	}
	sysDir := filepath.Join(sysBlockPath, disk)
	if raw, err := fs.ReadFile(filepath.Join(sysDir, "removable")); err == nil {
		if strings.TrimSpace(string(raw)) == "1" {
			return true
		}
	}
	if target, err := fs.EvalSymlinks(sysDir); err == nil {
		if strings.Contains(target, "/usb") {
			return true
		}
	}
	return false
}

// baseBlockDevice converts partition device names to their parent /sys/block entry:
// sda1 -> sda, mmcblk1p2 -> mmcblk1, nvme0n1p1 -> nvme0n1, vda1 -> vda.
func baseBlockDevice(name string) string {
	if name == "" || strings.Contains(name, "/") {
		return ""
	}
	if strings.HasPrefix(name, "mmcblk") || strings.HasPrefix(name, "nvme") {
		if idx := strings.LastIndexByte(name, 'p'); idx > 0 && allDigits(name[idx+1:]) {
			return name[:idx]
		}
		return name
	}
	trimmed := strings.TrimRightFunc(name, unicode.IsDigit)
	if trimmed == "" {
		return name
	}
	return trimmed
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasMountOpt(opts []string, want string) bool {
	for _, opt := range opts {
		if opt == want {
			return true
		}
	}
	return false
}

func unescapeProcMount(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			v := (s[i+1]-'0')*64 + (s[i+2]-'0')*8 + (s[i+3] - '0')
			b.WriteByte(v)
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(b byte) bool {
	return b >= '0' && b <= '7'
}

func validVolumeID(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
