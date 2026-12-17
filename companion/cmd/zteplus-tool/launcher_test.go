package main

import (
	"errors"
	"reflect"
	"testing"
)

func TestResolveLaunchCommandWindows(t *testing.T) {
	const u = "http://127.0.0.1:43210/?token=abc"
	envVars := map[string]string{
		"ProgramFiles(x86)": `C:\Program Files (x86)`,
		"ProgramFiles":      `C:\Program Files`,
		"LOCALAPPDATA":      `C:\Users\me\AppData\Local`,
	}
	baseEnv := launchEnv{
		goos:     "windows",
		getEnv:   func(k string) string { return envVars[k] },
		lookPath: func(string) (string, error) { return "", errors.New("not found") },
	}

	// 1. Prefers Edge app window when installed.
	edgePath := `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	env := baseEnv
	env.fileExists = func(p string) bool { return p == edgePath }
	bin, args := resolveLaunchCommand(env, u, false)
	if bin != edgePath || !reflect.DeepEqual(args, []string{"--app=" + u}) {
		t.Fatalf("windows edge = (%q, %v)", bin, args)
	}

	// 2. Falls back to Chrome app window when Edge is absent.
	chromePath := `C:\Program Files\Google\Chrome\Application\chrome.exe`
	env = baseEnv
	env.fileExists = func(p string) bool { return p == chromePath }
	bin, args = resolveLaunchCommand(env, u, false)
	if bin != chromePath || !reflect.DeepEqual(args, []string{"--app=" + u}) {
		t.Fatalf("windows chrome = (%q, %v)", bin, args)
	}

	// 3. Falls back to PATH msedge.exe when standard paths absent.
	env = baseEnv
	env.fileExists = func(string) bool { return false }
	env.lookPath = func(name string) (string, error) {
		if name == "msedge.exe" {
			return `D:\Edge\msedge.exe`, nil
		}
		return "", errors.New("not found")
	}
	bin, args = resolveLaunchCommand(env, u, false)
	if bin != `D:\Edge\msedge.exe` || !reflect.DeepEqual(args, []string{"--app=" + u}) {
		t.Fatalf("windows PATH edge = (%q, %v)", bin, args)
	}

	// 4. --browser forces rundll32 default browser even when Edge exists.
	env = baseEnv
	env.fileExists = func(p string) bool { return p == edgePath }
	bin, args = resolveLaunchCommand(env, u, true)
	if bin != "rundll32" || !reflect.DeepEqual(args, []string{"url.dll,FileProtocolHandler", u}) {
		t.Fatalf("windows --browser = (%q, %v)", bin, args)
	}

	// 5. No Chromium browser falls back to rundll32.
	env = baseEnv
	env.fileExists = func(string) bool { return false }
	bin, args = resolveLaunchCommand(env, u, false)
	if bin != "rundll32" || !reflect.DeepEqual(args, []string{"url.dll,FileProtocolHandler", u}) {
		t.Fatalf("windows fallback = (%q, %v)", bin, args)
	}
}

func TestResolveLaunchCommandDarwin(t *testing.T) {
	const u = "http://127.0.0.1:43210/?token=abc"
	chrome := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	edge := "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"

	env := launchEnv{
		goos:       "darwin",
		homeDir:    func() (string, error) { return "/Users/tester", nil },
		fileExists: func(p string) bool { return p == chrome },
	}
	bin, args := resolveLaunchCommand(env, u, false)
	if bin != chrome || !reflect.DeepEqual(args, []string{"--app=" + u}) {
		t.Fatalf("darwin chrome = (%q, %v)", bin, args)
	}

	env.fileExists = func(p string) bool { return p == edge }
	bin, args = resolveLaunchCommand(env, u, false)
	if bin != edge || !reflect.DeepEqual(args, []string{"--app=" + u}) {
		t.Fatalf("darwin edge = (%q, %v)", bin, args)
	}

	// Fallback to open when neither Chrome nor Edge exists (or --browser).
	env.fileExists = func(string) bool { return false }
	bin, args = resolveLaunchCommand(env, u, false)
	if bin != "open" || !reflect.DeepEqual(args, []string{u}) {
		t.Fatalf("darwin fallback = (%q, %v)", bin, args)
	}

	env.fileExists = func(p string) bool { return p == chrome }
	bin, args = resolveLaunchCommand(env, u, true)
	if bin != "open" || !reflect.DeepEqual(args, []string{u}) {
		t.Fatalf("darwin --browser = (%q, %v)", bin, args)
	}
}

func TestResolveLaunchCommandLinux(t *testing.T) {
	const u = "http://127.0.0.1:43210/?token=abc"
	env := launchEnv{
		goos: "linux",
		lookPath: func(name string) (string, error) {
			if name == "chromium" {
				return "/usr/bin/chromium", nil
			}
			return "", errors.New("not found")
		},
	}
	bin, args := resolveLaunchCommand(env, u, false)
	if bin != "/usr/bin/chromium" || !reflect.DeepEqual(args, []string{"--app=" + u}) {
		t.Fatalf("linux chromium = (%q, %v)", bin, args)
	}

	// --browser forces xdg-open.
	bin, args = resolveLaunchCommand(env, u, true)
	if bin != "xdg-open" || !reflect.DeepEqual(args, []string{u}) {
		t.Fatalf("linux --browser = (%q, %v)", bin, args)
	}

	// Missing Chromium browsers fall back to xdg-open.
	env.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	bin, args = resolveLaunchCommand(env, u, false)
	if bin != "xdg-open" || !reflect.DeepEqual(args, []string{u}) {
		t.Fatalf("linux fallback = (%q, %v)", bin, args)
	}
}
