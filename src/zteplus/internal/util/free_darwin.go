//go:build darwin

package util

import "syscall"

// FreeSpace returns bytes available to an unprivileged user on the filesystem
// containing path, matching df(1) for macOS local development and tests.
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
