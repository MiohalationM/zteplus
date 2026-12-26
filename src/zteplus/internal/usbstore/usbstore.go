// Package usbstore provides read-only discovery, safe binding, and volume-ID
// resolution for external USB storage mounts without modifying stock firmware
// mountpoints or invoking umount.
package usbstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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

	maxVolumeIDBytes = 128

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
	// ErrVolumeMismatch indicates a mounted volume's volume-id does not match the expected binding.
	ErrVolumeMismatch = errors.New("usbstore: 存储卷 ID 不匹配")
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
		if id, ok := readVolumeID(fs, mountPoint); ok {
			v.VolumeID = id
			v.Bound = true
		}
		// Later entries win on duplicate mountpoints, matching VFS stacking order.
		byMount[mountPoint] = v
	}

	// Firmware can export the same partition through several mount paths.
	// Prefer a writable/executable alias, with a stable lexical tie-break.
	devices := make(map[string]Volume)
	for _, v := range byMount {
		old, ok := devices[v.Device]
		if !ok || scoreVolume(v) > scoreVolume(old) || (scoreVolume(v) == scoreVolume(old) && v.MountPoint < old.MountPoint) {
			devices[v.Device] = v
		}
	}
	vols := make([]Volume, 0, len(devices))
	for _, v := range devices {
		vols = append(vols, v)
	}
	sort.Slice(vols, func(i, j int) bool {
		return vols[i].MountPoint < vols[j].MountPoint
	})
	return vols, nil
}

func cleanBindMountPoint(mountPoint string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(mountPoint))
	if clean == "" || clean == "." || isReservedBindTarget(clean) {
		return "", fmt.Errorf("%w: %q", ErrInvalidMountPoint, mountPoint)
	}
	return clean, nil
}

func openMetaRoot(mountPoint string, create bool) (*os.Root, error) {
	clean, err := cleanBindMountPoint(mountPoint)
	if err != nil {
		return nil, err
	}
	mountRoot, err := os.OpenRoot(clean)
	if err != nil {
		return nil, err
	}
	defer mountRoot.Close()

	return OpenDir(mountRoot, MetaDir, create)
}

// OpenDir pins a directory below an already verified root. Refuse links,
// device crossings and replacements between the check and open.
func OpenDir(parent *os.Root, name string, create bool) (*os.Root, error) {
	parentInfo, err := parent.Stat(".")
	if err != nil {
		return nil, err
	}
	info, err := parent.Lstat(name)
	if create && errors.Is(err, os.ErrNotExist) {
		if e := parent.Mkdir(name, 0755); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, wrapWriteErr(e)
		}
		if err = SyncDir(parent, "."); err != nil {
			return nil, err
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrInvalidMountPoint
	}
	if same, known := sameDevice(parentInfo, info); known && !same {
		return nil, ErrInvalidMountPoint
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		dir.Close()
		return nil, ErrInvalidMountPoint
	}
	return dir, nil
}

// SyncDir tolerates filesystems without directory fsync.
func SyncDir(root *os.Root, name string) error {
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}

// OpenMetaRoot validates mountPoint, rejects symlinked or cross-filesystem
// .zteplus directories, creates .zteplus if absent, and returns a confined
// *os.Root for it. The caller must close the returned root.
func OpenMetaRoot(mountPoint string) (*os.Root, error) {
	return openMetaRoot(mountPoint, true)
}

// OpenExistingMetaRoot performs the same boundary, symlink, and same-device
// checks as OpenMetaRoot without creating .zteplus. Returns os.ErrNotExist if
// .zteplus is absent. The caller must close the returned root.
func OpenExistingMetaRoot(mountPoint string) (*os.Root, error) {
	return openMetaRoot(mountPoint, false)
}

// VerifyVolumeAt safely opens mountPoint/.zteplus, reads volume-id as a
// bounded regular file (<= 128 bytes), verifies it exactly matches
// expectedVolID, and returns the confined *os.Root for .zteplus.
// The caller must close the returned root.
func VerifyVolumeAt(mountPoint, expectedVolID string) (*os.Root, error) {
	want := strings.TrimSpace(expectedVolID)
	if !validVolumeID(want) {
		return nil, fmt.Errorf("%w: 无效的卷 ID", ErrInvalidMountPoint)
	}
	metaRoot, err := OpenExistingMetaRoot(mountPoint)
	if err != nil {
		return nil, err
	}
	id, err := readVolumeIDFromRoot(metaRoot)
	if err != nil {
		_ = metaRoot.Close()
		return nil, err
	}
	if id != want {
		_ = metaRoot.Close()
		return nil, fmt.Errorf("%w: got %q, want %q", ErrVolumeMismatch, id, want)
	}
	return metaRoot, nil
}

func readVolumeID(fs FSReader, mountPoint string) (string, bool) {
	if _, isOS := fs.(osFSReader); isOS {
		metaRoot, err := OpenExistingMetaRoot(mountPoint)
		if err != nil {
			return "", false
		}
		defer metaRoot.Close()
		id, err := readVolumeIDFromRoot(metaRoot)
		if err != nil || !validVolumeID(id) {
			return "", false
		}
		return id, true
	}
	idRaw, err := fs.ReadFile(filepath.Join(mountPoint, MetaDir, VolumeIDFile))
	if err != nil || len(idRaw) > maxVolumeIDBytes {
		return "", false
	}
	id := strings.TrimSpace(string(idRaw))
	if !validVolumeID(id) {
		return "", false
	}
	return id, true
}

func readVolumeIDFromRoot(metaRoot *os.Root) (string, error) {
	info, err := metaRoot.Lstat(VolumeIDFile)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s 不是普通文件", ErrInvalidMountPoint, VolumeIDFile)
	}
	if info.Size() > maxVolumeIDBytes {
		return "", fmt.Errorf("%w: %s 超过 %d 字节上限", ErrInvalidMountPoint, VolumeIDFile, maxVolumeIDBytes)
	}
	f, err := metaRoot.Open(VolumeIDFile)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return "", fmt.Errorf("%w: %s 在读取期间发生变化或不是普通文件", ErrInvalidMountPoint, VolumeIDFile)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxVolumeIDBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxVolumeIDBytes {
		return "", fmt.Errorf("%w: %s 超过 %d 字节上限", ErrInvalidMountPoint, VolumeIDFile, maxVolumeIDBytes)
	}
	return strings.TrimSpace(string(raw)), nil
}

// BindVolume verifies mountPoint is writable with at least MinBindBytes free,
// creates <mountPoint>/.zteplus/ safely within an os.Root boundary, writes a
// random hex volume-id if absent, and returns the VolumeID. Stock mountpoints
// are never modified or unmounted.
func BindVolume(mountPoint string, stat StatFS) (string, error) {
	clean, err := cleanBindMountPoint(mountPoint)
	if err != nil {
		return "", err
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

	metaRoot, err := OpenMetaRoot(clean)
	if err != nil {
		return "", err
	}
	defer metaRoot.Close()

	if existing, err := readVolumeIDFromRoot(metaRoot); err == nil {
		if validVolumeID(existing) {
			if err := probeWritableRoot(metaRoot); err != nil {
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
	if err := WriteFile(metaRoot, VolumeIDFile, []byte(id+"\n"), 0644); err != nil {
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
		if v.Device != best.Device {
			return Volume{}, false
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

func createTempInRoot(root *os.Root, prefix string, perm os.FileMode) (*os.File, string, error) {
	for i := 0; i < 16; i++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(rnd[:])
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err == nil {
			return f, name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", os.ErrExist
}

func probeWritableRoot(root *os.Root) error {
	f, name, err := createTempInRoot(root, ".write-probe-", 0600)
	if err != nil {
		return err
	}
	closeErr := f.Close()
	rmErr := root.Remove(name)
	return errors.Join(closeErr, rmErr)
}

// WriteFile writes data via temp file + fsync + rename inside root
// without failing when non-POSIX USB filesystems (exFAT/FAT32/NTFS) reject
// chmod or directory fsync.
func WriteFile(root *os.Root, name string, data []byte, perm os.FileMode) error {
	f, tmp, err := createTempInRoot(root, "."+filepath.Base(name)+".tmp-", perm)
	if err != nil {
		return err
	}
	defer func() {
		_ = root.Remove(tmp)
	}()
	_ = f.Chmod(perm)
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
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	return SyncDir(root, ".")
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

func isNetworkFS(fsType string) bool {
	switch fsType {
	case "nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "sshfs",
		"9p", "davfs", "davfs2", "afs", "glusterfs", "ceph":
		return true
	default:
		return false
	}
}

func isIgnoredMount(mountPoint, fsType string) bool {
	if isPseudoFS(fsType) || isNetworkFS(fsType) {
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
	removable, isUSB, known := sysfsRemovableState(fs, device)
	if isUSB || removable {
		return true
	}
	if known {
		// Explicitly non-removable and not on a USB bus (e.g. fixed eMMC/SATA/NVMe).
		return false
	}
	if strings.HasPrefix(device, "/dev/mmcblk") {
		// Do not unconditionally accept mmcblk*: require removable=1 or USB topology.
		return false
	}
	if strings.HasPrefix(device, "/dev/sd") {
		return true
	}
	return hasUSBMountPrefix(mountPoint)
}

func sysfsRemovableState(fs FSReader, device string) (removable, isUSB, known bool) {
	if !strings.HasPrefix(device, "/dev/") {
		return false, false, false
	}
	resolved := device
	if realDev, err := fs.EvalSymlinks(device); err == nil && strings.HasPrefix(realDev, "/dev/") {
		resolved = realDev
	}
	disk := baseBlockDevice(filepath.Base(resolved))
	if disk == "" {
		return false, false, false
	}
	sysDir := filepath.Join(sysBlockPath, disk)
	if raw, err := fs.ReadFile(filepath.Join(sysDir, "removable")); err == nil {
		known = true
		removable = strings.TrimSpace(string(raw)) == "1"
	}
	if target, err := fs.EvalSymlinks(sysDir); err == nil {
		isUSB = strings.Contains(target, "/usb")
	}
	return removable, isUSB, known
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
