//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func hasNativePicker() bool {
	if runtime.GOOS == "darwin" {
		return true
	}
	_, err := exec.LookPath("zenity")
	return err == nil
}

func hasNativeOpenDir() bool {
	if runtime.GOOS == "darwin" {
		return true
	}
	_, err := exec.LookPath("xdg-open")
	return err == nil
}

// pickLocalFile opens a native OS file picker on macOS/Linux when available.
func pickLocalFile(title, initialDir string, _ [][2]string) (string, bool, error) {
	switch runtime.GOOS {
	case "darwin":
		script := fmt.Sprintf(`POSIX path of (choose file with prompt %q)`, title)
		out, err := exec.Command("osascript", "-e", script).Output()
		if err != nil {
			return "", true, nil
		}
		return strings.TrimSpace(string(out)), false, nil
	default:
		if _, err := exec.LookPath("zenity"); err == nil {
			args := []string{"--file-selection", "--title=" + title}
			if initialDir != "" {
				args = append(args, "--filename="+filepath.Clean(initialDir)+"/")
			}
			out, err := exec.Command("zenity", args...).Output()
			if err != nil {
				return "", true, nil
			}
			return strings.TrimSpace(string(out)), false, nil
		}
		return "", false, errors.New("当前系统未安装图形文件选择器，请手动输入路径")
	}
}

// pickLocalDir opens a native OS directory picker on macOS/Linux when available.
func pickLocalDir(title string) (string, bool, error) {
	switch runtime.GOOS {
	case "darwin":
		script := fmt.Sprintf(`POSIX path of (choose folder with prompt %q)`, title)
		out, err := exec.Command("osascript", "-e", script).Output()
		if err != nil {
			return "", true, nil
		}
		return strings.TrimSpace(string(out)), false, nil
	default:
		if _, err := exec.LookPath("zenity"); err == nil {
			out, err := exec.Command("zenity", "--file-selection", "--directory", "--title="+title).Output()
			if err != nil {
				return "", true, nil
			}
			return strings.TrimSpace(string(out)), false, nil
		}
		return "", false, errors.New("当前系统未安装图形目录选择器，请手动输入路径")
	}
}

// openLocalDir opens a local directory in Finder / file manager.
func openLocalDir(dir string) error {
	clean := filepath.Clean(dir)
	fi, err := os.Stat(clean)
	if err != nil {
		return fmt.Errorf("目录不存在: %w", err)
	}
	if !fi.IsDir() {
		clean = filepath.Dir(clean)
	}
	if runtime.GOOS == "darwin" {
		return exec.Command("open", clean).Start()
	}
	return exec.Command("xdg-open", clean).Start()
}
