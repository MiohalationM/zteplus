//go:build !linux

package util

import "errors"

// MemAvailable is only implemented on Linux routers.
func MemAvailable() (int64, error) {
	return 0, errors.New("util: MemAvailable is not implemented on this platform")
}

// GrowTmpfs is only implemented on Linux routers.
func GrowTmpfs(string, int64) (int64, error) {
	return 0, errors.New("util: tmpfs growth is not implemented on this platform")
}
