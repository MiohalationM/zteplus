package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Coordinate firmware-preserving package changes with the toolbox's SSH
// transaction. Recovery and status queries remain available independently.
func (a *App) beginPackageMaintenance() (func(), error) {
	clean := filepath.Clean(a.binDir)
	if !strings.HasPrefix(clean, "/Plugin/") && !strings.HasPrefix(clean, "/data/") {
		return func() {}, nil
	}
	return claimMaintenance("/tmp/.zteplus-maintenance")
}
func claimMaintenance(path string) (func(), error) {
	if err := os.Mkdir(path, 0700); err != nil {
		return nil, errors.New("设备维护中或无法取得维护锁，请先核对状态")
	}
	return func() { _ = os.Remove(path) }, nil
}
