//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	modComdlg32              = syscall.NewLazyDLL("comdlg32.dll")
	procGetOpenFileNameW     = modComdlg32.NewProc("GetOpenFileNameW")
	modShell32               = syscall.NewLazyDLL("shell32.dll")
	procSHBrowseForFolderW   = modShell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW = modShell32.NewProc("SHGetPathFromIDListW")
	modOle32                 = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx       = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize       = modOle32.NewProc("CoUninitialize")
	procCoTaskMemFree        = modOle32.NewProc("CoTaskMemFree")
)

const (
	ofnPathMustExist = 0x00000800
	ofnFileMustExist = 0x00001000
	ofnNoChangeDir   = 0x00000008
	ofnExplorer      = 0x00080000

	bifReturnOnlyFSDirs = 0x00000001
	bifNewDialogStyle   = 0x00000040
	coinitApartment     = 0x2
)

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        unsafe.Pointer
	dwReserved        uint32
	flagsEx           uint32
}

type browseInfoW struct {
	hwndOwner      uintptr
	pidlRoot       uintptr
	pszDisplayName *uint16
	lpszTitle      *uint16
	ulFlags        uint32
	lpfn           uintptr
	lParam         uintptr
	iImage         int32
}

func hasNativePicker() bool  { return true }
func hasNativeOpenDir() bool { return true }

// buildFilterUTF16 builds a Win32 double-null-terminated filter string from
// (label, pattern) pairs, e.g. ["私钥或所有文件", "*.*"].
func buildFilterUTF16(pairs [][2]string) []uint16 {
	var out []uint16
	for _, p := range pairs {
		u1, _ := syscall.UTF16FromString(p[0])
		u2, _ := syscall.UTF16FromString(p[1])
		out = append(out, u1...)
		out = append(out, u2...)
	}
	out = append(out, 0)
	return out
}

// pickLocalFile opens the native Windows Explorer file picker dialog.
func pickLocalFile(title, initialDir string, filters [][2]string) (string, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	buf := make([]uint16, 4096)
	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return "", false, err
	}
	var dirPtr *uint16
	if initialDir != "" {
		if fi, statErr := os.Stat(initialDir); statErr == nil && fi.IsDir() {
			dirPtr, _ = syscall.UTF16PtrFromString(filepath.Clean(initialDir))
		}
	}
	if len(filters) == 0 {
		filters = [][2]string{{"所有文件 (*.*)", "*.*"}}
	}
	filterBuf := buildFilterUTF16(filters)

	ofn := openFileNameW{
		lStructSize:     uint32(unsafe.Sizeof(openFileNameW{})),
		lpstrFilter:     &filterBuf[0],
		nFilterIndex:    1,
		lpstrFile:       &buf[0],
		nMaxFile:        uint32(len(buf)),
		lpstrInitialDir: dirPtr,
		lpstrTitle:      titlePtr,
		flags:           ofnPathMustExist | ofnFileMustExist | ofnNoChangeDir | ofnExplorer,
	}
	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		return "", true, nil // user cancelled
	}
	return syscall.UTF16ToString(buf), false, nil
}

// pickLocalDir opens the native Windows folder picker dialog.
func pickLocalDir(title string) (string, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartment)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return "", false, err
	}
	display := make([]uint16, 260)
	bi := browseInfoW{
		pszDisplayName: &display[0],
		lpszTitle:      titlePtr,
		ulFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return "", true, nil // cancelled
	}
	defer procCoTaskMemFree.Call(pidl)

	pathBuf := make([]uint16, 4096)
	ok, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return "", false, errors.New("无法读取所选目录路径")
	}
	return syscall.UTF16ToString(pathBuf), false, nil
}

// openLocalDir opens a local folder in Windows Explorer.
func openLocalDir(dir string) error {
	clean := filepath.Clean(dir)
	fi, err := os.Stat(clean)
	if err != nil {
		return fmt.Errorf("目录不存在: %w", err)
	}
	if !fi.IsDir() {
		clean = filepath.Dir(clean)
	}
	return exec.Command("explorer.exe", clean).Start()
}
