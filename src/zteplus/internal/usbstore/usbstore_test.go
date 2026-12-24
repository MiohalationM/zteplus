package usbstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeFS struct {
	files    map[string][]byte
	symlinks map[string]string
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	if b, ok := f.files[path]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeFS) ReadDir(string) ([]os.DirEntry, error) {
	return nil, os.ErrNotExist
}

func (f *fakeFS) EvalSymlinks(path string) (string, error) {
	if target, ok := f.symlinks[path]; ok {
		return target, nil
	}
	return "", os.ErrNotExist
}

type fakeStat struct {
	spaces map[string][2]int64
}

func (f *fakeStat) Stat(path string) (int64, int64, error) {
	if sp, ok := f.spaces[path]; ok {
		return sp[0], sp[1], nil
	}
	return 0, 0, os.ErrNotExist
}

func TestDiscoverVolumesClassifiesExecAndFiltersFlash(t *testing.T) {
	const mounts = `
rootfs / rootfs rw 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev 0 0
tmpfs /var tmpfs rw,nosuid,nodev 0 0
/dev/ubi0_1 /Plugin ubifs rw,relatime 0 0
/dev/mtdblock5 /data jffs2 ro,relatime 0 0
/dev/ubi0_2 /status ubifs rw,relatime 0 0
/dev/ubi0_3 /mnt/flash-ubi ubifs rw,relatime 0 0
/dev/sda1 /mnt/usb-ext4 ext4 rw,relatime 0 0
/dev/sdb1 /tmp/mnt/USB\040Drive exfat rw,relatime 0 0
/dev/sdc1 /media/ntfs-disk ntfs3 rw,relatime 0 0
/dev/sdd1 /var/mnt/vfat-stick vfat rw,relatime 0 0
/dev/sde1 /mnt/ext4-noexec ext4 rw,noexec,relatime 0 0
/dev/sdf1 /mnt/ext4-ro ext4 ro,relatime 0 0
/dev/mmcblk1p1 /mnt/sdcard f2fs rw,relatime 0 0
/dev/disk/by-label/BACKUP /srv/usb-custom btrfs rw,relatime 0 0
/dev/nvme0n1p1 /srv/usb-sysfs xfs rw,relatime 0 0
`
	fs := &fakeFS{
		files: map[string][]byte{
			"/proc/mounts":                     []byte(mounts),
			"/mnt/usb-ext4/.zteplus/volume-id": []byte("deadbeef01234567\n"),
			"/sys/block/nvme0n1/removable":     []byte("1\n"),
		},
		symlinks: map[string]string{
			"/dev/disk/by-label/BACKUP": "/dev/vda1",
			"/sys/block/vda":            "/sys/devices/pci0000:00/usb1/1-1/block/vda",
		},
	}
	stat := &fakeStat{
		spaces: map[string][2]int64{
			"/mnt/usb-ext4":       {16 << 30, 12 << 30},
			"/tmp/mnt/USB Drive":  {32 << 30, 20 << 30},
			"/media/ntfs-disk":    {64 << 30, 40 << 30},
			"/var/mnt/vfat-stick": {8 << 30, 4 << 30},
			"/mnt/ext4-noexec":    {16 << 30, 10 << 30},
			"/mnt/ext4-ro":        {16 << 30, 10 << 30},
			"/mnt/sdcard":         {64 << 30, 50 << 30},
			"/srv/usb-custom":     {128 << 30, 100 << 30},
			"/srv/usb-sysfs":      {256 << 30, 200 << 30},
		},
	}

	vols, err := DiscoverVolumes(fs, stat)
	if err != nil {
		t.Fatalf("DiscoverVolumes: %v", err)
	}
	byMount := make(map[string]Volume, len(vols))
	for _, v := range vols {
		byMount[v.MountPoint] = v
	}

	// Internal/pseudo/flash mounts must never appear.
	for _, ignored := range []string{"/", "/proc", "/sys", "/tmp", "/var", "/Plugin", "/data", "/status", "/mnt/flash-ubi"} {
		if _, ok := byMount[ignored]; ok {
			t.Fatalf("expected internal/pseudo mount %q to be ignored", ignored)
		}
	}

	cases := []struct {
		mount       string
		fsType      string
		ro          bool
		noExec      bool
		execCapable bool
		bound       bool
		volID       string
	}{
		{"/mnt/usb-ext4", "ext4", false, false, true, true, "deadbeef01234567"},
		{"/tmp/mnt/USB Drive", "exfat", false, false, false, false, ""},
		{"/media/ntfs-disk", "ntfs3", false, false, false, false, ""},
		{"/var/mnt/vfat-stick", "vfat", false, false, false, false, ""},
		{"/mnt/ext4-noexec", "ext4", false, true, false, false, ""},
		{"/mnt/ext4-ro", "ext4", true, false, false, false, ""},
		{"/mnt/sdcard", "f2fs", false, false, true, false, ""},
		{"/srv/usb-custom", "btrfs", false, false, true, false, ""},
		{"/srv/usb-sysfs", "xfs", false, false, true, false, ""},
	}
	if len(vols) != len(cases) {
		t.Fatalf("got %d volumes (%+v), want %d", len(vols), vols, len(cases))
	}
	for _, tc := range cases {
		v, ok := byMount[tc.mount]
		if !ok {
			t.Fatalf("missing expected volume %q", tc.mount)
		}
		if v.FSType != tc.fsType || v.ReadOnly != tc.ro || v.NoExec != tc.noExec || v.ExecCapable != tc.execCapable || v.Bound != tc.bound || v.VolumeID != tc.volID {
			t.Fatalf("volume %q mismatch: got %+v, want %+v", tc.mount, v, tc)
		}
	}
}

func TestResolveBoundVolumeHandlesDriveLetterDrift(t *testing.T) {
	targetID := "0123456789abcdef0123456789abcdef"
	vols := []Volume{
		{MountPoint: "/mnt/sda1", Device: "/dev/sda1", FSType: "ext4", ExecCapable: true, VolumeID: "aaaaaaaaaaaaaaaa", Bound: true},
		// Originally /dev/sda1, now drifted to /dev/sdb1 and a new mountpoint!
		{MountPoint: "/mnt/sdb1", Device: "/dev/sdb1", FSType: "ext4", ExecCapable: true, VolumeID: targetID, Bound: true},
	}
	got, ok := ResolveBoundVolume(vols, targetID)
	if !ok {
		t.Fatal("expected volume to resolve by volume ID after drive-letter drift")
	}
	if got.Device != "/dev/sdb1" || got.MountPoint != "/mnt/sdb1" {
		t.Fatalf("unexpected resolved volume: %+v", got)
	}
	if _, ok := ResolveBoundVolume(vols, "nonexistent"); ok {
		t.Fatal("expected nonexistent volume ID not to resolve")
	}
	if _, ok := ResolveBoundVolume(vols, ""); ok {
		t.Fatal("expected empty volume ID not to resolve")
	}
}

func TestBindVolumeCreatesStableIDAndChecksSpace(t *testing.T) {
	dir := t.TempDir()

	// Insufficient space (< 64 MiB) is rejected without creating .zteplus.
	lowStat := &fakeStat{spaces: map[string][2]int64{dir: {128 << 20, 63 << 20}}}
	if _, err := BindVolume(dir, lowStat); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("expected ErrInsufficientSpace, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, MetaDir)); !os.IsNotExist(err) {
		t.Fatalf("expected .zteplus not to be created on low space")
	}

	// Reserved stock mountpoints are rejected.
	okStat := &fakeStat{spaces: map[string][2]int64{
		dir:       {16 << 30, 12 << 30},
		"/Plugin": {16 << 30, 12 << 30},
	}}
	for _, bad := range []string{"", "/", "/Plugin", "/data", "/status", "/proc/mounts"} {
		if _, err := BindVolume(bad, okStat); !errors.Is(err, ErrInvalidMountPoint) {
			t.Fatalf("BindVolume(%q) = %v, want ErrInvalidMountPoint", bad, err)
		}
	}

	// First bind creates random hex volume-id.
	id1, err := BindVolume(dir, okStat)
	if err != nil {
		t.Fatalf("BindVolume: %v", err)
	}
	if len(id1) != 32 || !validVolumeID(id1) {
		t.Fatalf("unexpected generated volume-id %q", id1)
	}
	raw, err := os.ReadFile(filepath.Join(dir, MetaDir, VolumeIDFile))
	if err != nil {
		t.Fatalf("read volume-id: %v", err)
	}
	if strings.TrimSpace(string(raw)) != id1 {
		t.Fatalf("stored volume-id = %q, want %q", string(raw), id1)
	}

	// Second bind reuses existing volume-id without overwriting it.
	id2, err := BindVolume(dir, okStat)
	if err != nil {
		t.Fatalf("second BindVolume: %v", err)
	}
	if id2 != id1 {
		t.Fatalf("volume-id changed on re-bind: %q -> %q", id1, id2)
	}
}

func TestUnescapeProcMount(t *testing.T) {
	in := `/tmp/mnt/My\040USB\011Drive\134A\012B`
	want := "/tmp/mnt/My USB\tDrive\\A\nB"
	if got := unescapeProcMount(in); got != want {
		t.Fatalf("unescapeProcMount(%q) = %q, want %q", in, got, want)
	}
}
