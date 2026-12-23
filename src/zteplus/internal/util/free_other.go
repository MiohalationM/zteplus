//go:build !windows && !linux && !darwin

package util

import "errors"

// FreeSpace is unavailable on this development platform.
func FreeSpace(path string) (int64, error) {
	return 0, errors.New("util: free space probe is not implemented on this platform")
}

// TotalSpace is unavailable on this development platform.
func TotalSpace(path string) (int64, error) {
	return 0, errors.New("util: total space probe is not implemented on this platform")
}
