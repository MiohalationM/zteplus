//go:build linux

package util

import "syscall"

// FreeSpace returns bytes available to an unprivileged user on the filesystem
// containing path.  It intentionally uses Bavail (not Bfree), matching df(1).
func FreeSpace(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// TotalSpace returns the total size of the filesystem containing path.
func TotalSpace(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Blocks) * int64(st.Bsize), nil
}
