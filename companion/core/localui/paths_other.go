//go:build !windows

package localui

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// DefaultWorkDir returns the user-facing directory for backups and SSH keys
// (~/Documents/ZTEPlus on macOS and desktop Linux when ~/Documents exists).
func DefaultWorkDir(override string) string {
	if strings.TrimSpace(override) != "" {
		return filepath.Clean(override)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "ZTEPlus"
	}
	docs := filepath.Join(home, "Documents")
	if runtime.GOOS == "darwin" {
		return filepath.Join(docs, "ZTEPlus")
	}
	if fi, statErr := os.Stat(docs); statErr == nil && fi.IsDir() {
		return filepath.Join(docs, "ZTEPlus")
	}
	return filepath.Join(home, "ZTEPlus")
}

// DefaultProfileDir returns the OS app-config directory for encrypted
// credentials (profile.json + .vault.key), kept separate from user Documents.
func DefaultProfileDir() string {
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		return filepath.Join(cfg, "ZTEPlus-Tool")
	}
	return DefaultWorkDir("")
}

// LegacyWorkDir returns the pre-split ~/.zteplus-companion path for
// read-only compatibility with earlier runs.
func LegacyWorkDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".zteplus-companion")
	}
	return ""
}
