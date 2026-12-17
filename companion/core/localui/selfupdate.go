package localui

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxToolBinaryBytes = 40 << 20
	maxToolZipBytes    = 40 << 20
	maxAndroidAPKBytes = 48 << 20
)

// ToolSelfUpdateResult reports the outcome of an in-place desktop tool update.
type ToolSelfUpdateResult struct {
	Updated     bool   `json:"updated"`
	Version     string `json:"version"`
	AssetName   string `json:"asset_name"`
	Executable  string `json:"executable"`
	UsedMirror  string `json:"used_mirror,omitempty"`
	Relaunching bool   `json:"relaunching"`
	ManualHint  string `json:"manual_hint,omitempty"`
}

// CleanupStaleSelfUpdateFiles removes leftover *.old binaries created during a
// previous Windows in-place self-update. Best-effort and never fails startup.
func CleanupStaleSelfUpdateFiles() {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return
	}
	if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
		exe = resolved
	}
	oldPath := exe + ".old"
	newPath := exe + ".new"
	_ = os.Remove(newPath)
	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		// On Windows, the previous process may take a few milliseconds to exit
		// after spawning the updated binary; retry cleanup shortly in background.
		go func(p string) {
			time.Sleep(1500 * time.Millisecond)
			_ = os.Remove(p)
		}(oldPath)
	}
}

// ApplyToolSelfUpdate verifies and atomically replaces currentExe with the
// Ed25519+SHA256 verified release payload. Because the file is written directly
// by this already-authorized local process, macOS never attaches a
// com.apple.quarantine attribute and Windows never attaches Zone.Identifier.
func ApplyToolSelfUpdate(currentExe string, payload []byte, assetName, targetOS string) (string, error) {
	if strings.TrimSpace(currentExe) == "" {
		return "", errors.New("无法定位当前程序路径")
	}
	if len(payload) == 0 {
		return "", errors.New("更新包内容为空")
	}
	goos := strings.ToLower(strings.TrimSpace(targetOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos != "windows" && goos != "darwin" && goos != "linux" {
		return "", fmt.Errorf("当前平台（%s）不支持原地自更新，请前往 GitHub Releases 下载安装包", goos)
	}

	exePath := filepath.Clean(currentExe)
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	exeDir := filepath.Dir(exePath)

	// Extract binary (macOS release ships a launcher folder zip containing
	// ZTEPlus-Tool-macOS/zteplus-tool and optional 使用说明.txt).
	binBytes := payload
	var updatedReadme []byte
	if goos == "darwin" && strings.HasSuffix(strings.ToLower(strings.TrimSpace(assetName)), ".zip") {
		var err error
		binBytes, updatedReadme, err = extractMacOSBinaryFromZip(payload)
		if err != nil {
			return "", err
		}
	}

	if err := validatePlatformExecutableMagic(binBytes, goos); err != nil {
		return "", err
	}

	// Pre-check directory writability before touching the existing binary.
	newPath := exePath + ".new"
	perm := os.FileMode(0o755)
	if goos == "windows" {
		perm = 0o644
	}
	if err := writeExecutableFile(newPath, binBytes, perm); err != nil {
		return "", fmt.Errorf("当前程序目录不可写（%s），请手动从 GitHub Releases 下载更新: %w", exeDir, err)
	}

	if goos == "windows" {
		// Windows forbids overwriting a running .exe directly, but allows
		// renaming it aside to .old and moving the replacement into place.
		oldPath := exePath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(exePath, oldPath); err != nil {
			_ = os.Remove(newPath)
			return "", fmt.Errorf("无法备份当前运行中的程序（请关闭其他同目录实例或手动更新）: %w", err)
		}
		if err := os.Rename(newPath, exePath); err != nil {
			// Roll back immediately so the user is never left without a binary.
			_ = os.Rename(oldPath, exePath)
			_ = os.Remove(newPath)
			return "", fmt.Errorf("替换新版程序失败（已自动回滚原版）: %w", err)
		}
		return exePath, nil
	}

	// POSIX (macOS / Linux): rename atomically replaces the directory entry
	// while the running process continues using its unlinked inode.
	if err := os.Rename(newPath, exePath); err != nil {
		_ = os.Remove(newPath)
		return "", fmt.Errorf("替换新版程序失败: %w", err)
	}
	_ = os.Chmod(exePath, 0o755)

	// Best-effort refresh of sibling 使用说明.txt in macOS launcher folder.
	if len(updatedReadme) > 0 {
		readmePath := filepath.Join(exeDir, "使用说明.txt")
		if _, statErr := os.Stat(readmePath); statErr == nil {
			_ = os.WriteFile(readmePath, updatedReadme, 0o644)
		}
	}
	return exePath, nil
}

func writeExecutableFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	_ = os.Chmod(path, perm)
	return nil
}

// CleanupStaleAndroidUpdateAPKs removes any leftover staged APK installers
// under <workDir>/updates/ on Android app startup. Best-effort and never fails.
func CleanupStaleAndroidUpdateAPKs(workDir string) {
	wd := strings.TrimSpace(workDir)
	if wd == "" {
		return
	}
	dir := filepath.Join(filepath.Clean(wd), "updates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.HasSuffix(name, ".apk") || strings.HasSuffix(name, ".apk.tmp") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// StageAndroidAPKUpdate validates an Ed25519+SHA256 verified APK payload (ZIP
// magic + AndroidManifest.xml entry) and atomically writes it under
// <workDir>/updates/<safeName>.apk so Android's FileProvider can hand it to
// the system package installer.
func StageAndroidAPKUpdate(workDir string, payload []byte, assetName string) (string, error) {
	wd := strings.TrimSpace(workDir)
	if wd == "" {
		return "", errors.New("无法定位 Android 应用工作目录")
	}
	if len(payload) < 4 {
		return "", errors.New("下载的 APK 文件为空或过小")
	}
	if len(payload) > maxAndroidAPKBytes {
		return "", errors.New("下载的 APK 超过 48 MiB 大小限制")
	}
	if payload[0] != 'P' || payload[1] != 'K' || payload[2] != 0x03 || payload[3] != 0x04 {
		return "", errors.New("下载的文件不是有效的 Android APK 安装包（缺少 ZIP 头）")
	}
	zr, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return "", fmt.Errorf("下载的 APK 压缩结构无效: %w", err)
	}
	hasManifest := false
	for _, f := range zr.File {
		if f.Name == "AndroidManifest.xml" {
			hasManifest = true
			break
		}
	}
	if !hasManifest {
		return "", errors.New("下载的压缩包缺少 AndroidManifest.xml，已拒绝安装")
	}

	updatesDir := filepath.Join(filepath.Clean(wd), "updates")
	if err := os.MkdirAll(updatesDir, 0o700); err != nil {
		return "", fmt.Errorf("无法创建更新暂存目录: %w", err)
	}
	CleanupStaleAndroidUpdateAPKs(wd)

	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(assetName), "\\", "/"))
	if base == "" || base == "." || base == "/" {
		base = "ZTEPlus-Tool-android-arm64.apk"
	}
	var safe strings.Builder
	for _, r := range base {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			safe.WriteRune(r)
		default:
			safe.WriteByte('_')
		}
	}
	name := strings.TrimLeft(safe.String(), ".")
	if name == "" {
		name = "ZTEPlus-Tool-android-arm64.apk"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".apk") {
		name += ".apk"
	}

	finalPath := filepath.Join(updatesDir, name)
	tmpPath := finalPath + ".tmp"
	if err := writeExecutableFile(tmpPath, payload, 0o600); err != nil {
		return "", fmt.Errorf("写入暂存 APK 失败: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("保存暂存 APK 失败: %w", err)
	}
	return finalPath, nil
}

func extractMacOSBinaryFromZip(zipData []byte) (binary []byte, readme []byte, err error) {
	if len(zipData) > maxToolZipBytes {
		return nil, nil, errors.New("macOS 更新包超过大小限制")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, nil, fmt.Errorf("macOS 更新包不是合法 ZIP 文件: %w", err)
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, nil, errors.New("macOS 更新包含非法符号链接")
		}
		clean := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") {
			return nil, nil, fmt.Errorf("macOS 更新包含非法路径 %q", f.Name)
		}
		base := filepath.Base(clean)
		if base == "zteplus-tool" {
			rc, err := f.Open()
			if err != nil {
				return nil, nil, err
			}
			data, rErr := io.ReadAll(io.LimitReader(rc, maxToolBinaryBytes+1))
			_ = rc.Close()
			if rErr != nil {
				return nil, nil, rErr
			}
			if len(data) > maxToolBinaryBytes {
				return nil, nil, errors.New("更新包内的 zteplus-tool 超过大小限制")
			}
			binary = data
		} else if base == "使用说明.txt" && f.UncompressedSize64 <= 128*1024 {
			if rc, err := f.Open(); err == nil {
				if data, rErr := io.ReadAll(io.LimitReader(rc, 128*1024)); rErr == nil {
					readme = data
				}
				_ = rc.Close()
			}
		}
	}
	if len(binary) == 0 {
		return nil, nil, errors.New("macOS 更新包中未找到 zteplus-tool 可执行文件")
	}
	return binary, readme, nil
}

func validatePlatformExecutableMagic(data []byte, goos string) error {
	if len(data) < 4 {
		return errors.New("下载的程序文件过小，已拒绝替换")
	}
	switch goos {
	case "windows":
		if data[0] != 'M' || data[1] != 'Z' {
			return errors.New("下载的文件不是有效的 Windows 可执行文件（缺少 MZ 头）")
		}
	case "linux":
		if data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
			return errors.New("下载的文件不是有效的 Linux ELF 可执行文件")
		}
	case "darwin":
		// Mach-O 64-bit little/big endian or universal fat binary.
		isMachO := (data[0] == 0xcf && data[1] == 0xfa && data[2] == 0xed && data[3] == 0xfe) ||
			(data[0] == 0xfe && data[1] == 0xed && data[2] == 0xfa && data[3] == 0xcf) ||
			(data[0] == 0xca && data[1] == 0xfe && data[2] == 0xba && data[3] == 0xbe) ||
			(data[0] == 0xbe && data[1] == 0xba && data[2] == 0xfe && data[3] == 0xca)
		if !isMachO {
			return errors.New("下载的文件不是有效的 macOS Mach-O 可执行文件")
		}
	}
	return nil
}
