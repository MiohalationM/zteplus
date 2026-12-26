package mobile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zteplus-companion/core/localui"
)

const localUIShutdownTimeout = 5 * time.Second

// ActivityListener receives coarse-grained workflow busy/idle notifications
// from the embedded local UI server.
//
// Android uses this to keep its ForegroundService notification updated while
// router operations are running so the OS does not suspend the process mid-run.
//
// gomobile bind constraint: exported interfaces may only use primitive scalar
// parameters and return values.
type ActivityListener interface {
	OnActivity(busy bool, summary string)
}

// APKInstaller launches the Android system package installer for an
// Ed25519+SHA256 verified update APK staged under <workDir>/updates/.
//
// gomobile bind constraint: primitive scalar parameters and error return only.
type APKInstaller interface {
	InstallAPK(apkPath string) error
}

// LocalServer wraps a running localui.Instance for gomobile callers.
//
// All fields are unexported so gomobile only binds the primitive accessor
// methods below.
type LocalServer struct {
	mu   sync.Mutex
	inst *localui.Instance
}

// StartLocalUI starts the loopback-only embedded ZTEPlus web UI server for
// Android and returns a handle exposing its authenticated URL and shutdown
// method.
//
// ListenAddr is always pinned to "127.0.0.1:0" and Platform is set to
// "android". A nil listener is allowed.
func StartLocalUI(workDir, profileDir, version string, listener ActivityListener) (*LocalServer, error) {
	return StartLocalUIWithInstaller(workDir, profileDir, version, listener, nil)
}

func ensureWritableTempDir(profileDir, workDir string) {
	if isDirWritable(os.TempDir()) {
		return
	}
	for _, base := range []string{profileDir, workDir} {
		base = strings.TrimSpace(base)
		if base == "" {
			continue
		}
		tmpDir := filepath.Join(base, "tmp")
		if err := os.MkdirAll(tmpDir, 0o700); err == nil && isDirWritable(tmpDir) {
			_ = os.Setenv("TMPDIR", tmpDir)
			return
		}
	}
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// StartLocalUIWithInstaller starts the Android local UI server with an optional
// native APK installer callback enabling verified in-app updates.
func StartLocalUIWithInstaller(workDir, profileDir, version string, listener ActivityListener, installer APKInstaller) (*LocalServer, error) {
	return StartLocalUIForPlatform("android", workDir, profileDir, version, listener, installer)
}

// StartLocalUIForPlatform starts the loopback-only embedded ZTEPlus web UI
// server for the given mobile platform ("android" or "ios").
func StartLocalUIForPlatform(platform, workDir, profileDir, version string, listener ActivityListener, installer APKInstaller) (*LocalServer, error) {
	if version == "" {
		version = Version
	}
	plat := strings.ToLower(strings.TrimSpace(platform))
	if plat == "" {
		plat = "android"
	}
	ensureWritableTempDir(profileDir, workDir)
	if plat == "android" {
		localui.CleanupStaleAndroidUpdateAPKs(workDir)
	}

	var hooks localui.HostHooks
	if listener != nil {
		hooks.OnActivityChange = func(busy bool, summary string) {
			listener.OnActivity(busy, summary)
		}
	}
	if installer != nil && plat == "android" {
		hooks.InstallAPK = func(apkPath string) error {
			return installer.InstallAPK(apkPath)
		}
	}

	inst, err := localui.Start(localui.Options{
		WorkDir:    workDir,
		ProfileDir: profileDir,
		ListenAddr: "127.0.0.1:0",
		Version:    version,
		Platform:   plat,
		Hooks:      hooks,
	})
	if err != nil {
		return nil, err
	}

	return &LocalServer{inst: inst}, nil
}

// Alive reports whether the embedded HTTP server is still actively serving.
func (s *LocalServer) Alive() bool {
	inst := s.instance()
	if inst == nil {
		return false
	}
	select {
	case <-inst.Done():
		return false
	default:
		return true
	}
}

// URL returns the full authenticated local UI URL
// ("http://127.0.0.1:<port>/?token=<token>"), or "" after Stop or server exit.
func (s *LocalServer) URL() string {
	inst := s.instance()
	if inst == nil {
		return ""
	}
	select {
	case <-inst.Done():
		return ""
	default:
		return inst.URL()
	}
}

// BaseURL returns the loopback origin ("http://127.0.0.1:<port>"), or "" after
// Stop or server exit.
func (s *LocalServer) BaseURL() string {
	inst := s.instance()
	if inst == nil {
		return ""
	}
	select {
	case <-inst.Done():
		return ""
	default:
		return inst.BaseURL()
	}
}

// Token returns the random session token protecting the local server, or ""
// after Stop or server exit.
func (s *LocalServer) Token() string {
	inst := s.instance()
	if inst == nil {
		return ""
	}
	select {
	case <-inst.Done():
		return ""
	default:
		return inst.Token()
	}
}

// WorkDir returns the effective backup and SSH key directory in use, or ""
// after Stop.
func (s *LocalServer) WorkDir() string {
	inst := s.instance()
	if inst == nil {
		return ""
	}
	return inst.WorkDir()
}

// Stop gracefully shuts down the embedded local UI server within a bounded
// 5-second timeout. Calling Stop more than once is safe and returns nil.
func (s *LocalServer) Stop() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	inst := s.inst
	s.inst = nil
	s.mu.Unlock()
	if inst == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), localUIShutdownTimeout)
	defer cancel()
	return inst.Close(ctx)
}

func (s *LocalServer) instance() *localui.Instance {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	inst := s.inst
	s.mu.Unlock()
	return inst
}
