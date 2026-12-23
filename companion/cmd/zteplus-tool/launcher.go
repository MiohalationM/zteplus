package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

type launchEnv struct {
	goos       string
	getEnv     func(string) string
	homeDir    func() (string, error)
	lookPath   func(string) (string, error)
	fileExists func(string) bool
}

func defaultLaunchEnv() launchEnv {
	return launchEnv{
		goos:     runtime.GOOS,
		getEnv:   os.Getenv,
		homeDir:  os.UserHomeDir,
		lookPath: exec.LookPath,
		fileExists: func(p string) bool {
			fi, err := os.Stat(p)
			return err == nil && !fi.IsDir()
		},
	}
}

// launchUI opens targetURL in a chromeless standalone app window (--app=) when
// a supported Chromium-based browser is installed and forceBrowser is false;
// otherwise it falls back to the OS default browser tab.
func launchUI(targetURL string, forceBrowser bool) error {
	env := defaultLaunchEnv()
	if !forceBrowser {
		if bin, args, ok := findAppWindowCommand(env, targetURL); ok {
			if err := exec.Command(bin, args...).Start(); err == nil {
				return nil
			}
		}
	}
	bin, args := defaultBrowserCommand(env.goos, targetURL)
	return exec.Command(bin, args...).Start()
}

// resolveLaunchCommand returns the command and arguments launchUI would run
// first for the given environment (used by tests across all desktop OSes).
func resolveLaunchCommand(env launchEnv, targetURL string, forceBrowser bool) (string, []string) {
	if !forceBrowser {
		if bin, args, ok := findAppWindowCommand(env, targetURL); ok {
			return bin, args
		}
	}
	return defaultBrowserCommand(env.goos, targetURL)
}

func defaultBrowserCommand(goos, targetURL string) (string, []string) {
	switch goos {
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", targetURL}
	case "darwin":
		return "open", []string{targetURL}
	default:
		return "xdg-open", []string{targetURL}
	}
}

func findAppWindowCommand(env launchEnv, targetURL string) (string, []string, bool) {
	appArg := "--app=" + targetURL
	switch env.goos {
	case "windows":
		if bin := findWindowsAppBrowser(env); bin != "" {
			return bin, []string{appArg}, true
		}
	case "darwin":
		if bin := findDarwinAppBrowser(env); bin != "" {
			return bin, []string{appArg}, true
		}
	default:
		if bin := findLinuxAppBrowser(env); bin != "" {
			return bin, []string{appArg}, true
		}
	}
	return "", nil, false
}

func joinWindowsPath(parts ...string) string {
	var clean []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		clean = append(clean, strings.TrimRight(p, `\/`))
	}
	return strings.Join(clean, `\`)
}

func findWindowsAppBrowser(env launchEnv) string {
	pf86 := env.getEnv("ProgramFiles(x86)")
	pf := env.getEnv("ProgramFiles")
	local := env.getEnv("LOCALAPPDATA")

	// 1. Prefer Microsoft Edge (preinstalled on Windows 10/11).
	edgePaths := []string{
		joinWindowsPath(pf86, `Microsoft\Edge\Application\msedge.exe`),
		joinWindowsPath(pf, `Microsoft\Edge\Application\msedge.exe`),
		joinWindowsPath(local, `Microsoft\Edge\Application\msedge.exe`),
	}
	for _, cand := range edgePaths {
		if strings.HasPrefix(cand, `Microsoft\`) {
			continue
		}
		if env.fileExists(cand) {
			return cand
		}
	}
	for _, name := range []string{"msedge.exe", "msedge"} {
		if p, err := env.lookPath(name); err == nil && p != "" {
			return p
		}
	}

	// 2. Fall back to Google Chrome.
	chromePaths := []string{
		joinWindowsPath(pf, `Google\Chrome\Application\chrome.exe`),
		joinWindowsPath(pf86, `Google\Chrome\Application\chrome.exe`),
		joinWindowsPath(local, `Google\Chrome\Application\chrome.exe`),
	}
	for _, cand := range chromePaths {
		if strings.HasPrefix(cand, `Google\`) {
			continue
		}
		if env.fileExists(cand) {
			return cand
		}
	}
	for _, name := range []string{"chrome.exe", "chrome"} {
		if p, err := env.lookPath(name); err == nil && p != "" {
			return p
		}
	}
	return ""
}

func findDarwinAppBrowser(env launchEnv) string {
	candidates := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
	}
	if env.homeDir != nil {
		if home, err := env.homeDir(); err == nil && home != "" {
			candidates = append(candidates,
				filepath.Join(home, "Applications", "Google Chrome.app", "Contents", "MacOS", "Google Chrome"),
				filepath.Join(home, "Applications", "Microsoft Edge.app", "Contents", "MacOS", "Microsoft Edge"),
			)
		}
	}
	for _, cand := range candidates {
		if env.fileExists(cand) {
			return cand
		}
	}
	return ""
}

func findLinuxAppBrowser(env launchEnv) string {
	for _, name := range []string{
		"google-chrome",
		"google-chrome-stable",
		"chromium",
		"chromium-browser",
		"microsoft-edge",
		"microsoft-edge-stable",
	} {
		if p, err := env.lookPath(name); err == nil && p != "" {
			return p
		}
	}
	return ""
}
