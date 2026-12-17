//go:build windows

package localui

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modShell32               = syscall.NewLazyDLL("shell32.dll")
	procSHGetKnownFolderPath = modShell32.NewProc("SHGetKnownFolderPath")
	modOle32                 = syscall.NewLazyDLL("ole32.dll")
	procCoTaskMemFree        = modOle32.NewProc("CoTaskMemFree")
)

// winGUID mirrors Win32 GUID / KNOWNFOLDERID.
type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// FOLDERID_Documents: {FDD39AD0-238F-46AF-ADB4-6C85480369C7}
var folderIDDocuments = winGUID{
	Data1: 0xFDD39AD0,
	Data2: 0x238F,
	Data3: 0x46AF,
	Data4: [8]byte{0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7},
}

func windowsDocumentsDir() string {
	var ptr *uint16
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(&folderIDDocuments)),
		0,
		0,
		uintptr(unsafe.Pointer(&ptr)),
	)
	if hr == 0 && ptr != nil {
		defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(ptr)))
		if s := utf16PtrToString(ptr); s != "" {
			return filepath.Clean(s)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Documents")
	}
	return "."
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	// Bounded scan (Win32 MAX_PATH / extended paths are well below 32768).
	const maxLen = 32768
	slice := unsafe.Slice(p, maxLen)
	n := 0
	for n < maxLen && slice[n] != 0 {
		n++
	}
	return syscall.UTF16ToString(slice[:n])
}

// DefaultWorkDir returns the user-facing directory for backups and SSH keys.
// On Windows this defaults to Documents\ZTEPlus so deleting or moving the
// portable .exe never touches router backups or SSH keys.
func DefaultWorkDir(override string) string {
	if strings.TrimSpace(override) != "" {
		return filepath.Clean(override)
	}
	return filepath.Join(windowsDocumentsDir(), "ZTEPlus")
}

// DefaultProfileDir returns the local-only app data directory where encrypted
// credentials (profile.json, DPAPI-sealed) are stored separately from Documents.
func DefaultProfileDir() string {
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		return filepath.Join(filepath.Clean(local), "ZTEPlus-Tool")
	}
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
