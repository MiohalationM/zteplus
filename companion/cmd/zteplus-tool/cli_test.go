package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func TestCLIUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	err := run([]string{"--cli"}, &out, &errOut)
	if err == nil {
		t.Fatal("--cli with no subcommand should fail")
	}
	if !strings.Contains(err.Error(), "用法") {
		t.Fatalf("usage error = %v", err)
	}
}

func TestCLIVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"--version"}, &out, &errOut); err != nil {
		t.Fatalf("--version: %v", err)
	}
	if !strings.Contains(out.String(), Version) {
		t.Fatalf("version output = %q", out.String())
	}
}

func TestBuildVersionOverride(t *testing.T) {
	orig := buildVersion
	t.Cleanup(func() { buildVersion = orig })
	buildVersion = "9.9.9-test"
	var out, errOut bytes.Buffer
	if err := run([]string{"--version"}, &out, &errOut); err != nil {
		t.Fatalf("--version: %v", err)
	}
	if !strings.Contains(out.String(), "9.9.9-test") {
		t.Fatalf("version output = %q, want 9.9.9-test", out.String())
	}
}

func TestCLIProfiles(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"--cli", "--json", "profiles"}, &out, &errOut); err != nil {
		t.Fatalf("profiles: %v", err)
	}
	if !strings.Contains(out.String(), "be5100") {
		t.Fatalf("profiles output = %q", out.String())
	}
}

func TestCLIRejectsUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"--cli", "nope"}, &out, &errOut); err == nil {
		t.Fatal("an unknown subcommand was accepted")
	}
}

func TestCLIKeygen(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "zteplus_ed25519")
	var out, errOut bytes.Buffer
	if err := run([]string{"--cli", "--json", "--ssh-key", keyPath, "keygen"}, &out, &errOut); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if !strings.Contains(out.String(), "ssh-ed25519") {
		t.Fatalf("keygen output = %q", out.String())
	}
	// A second keygen must refuse to overwrite.
	if err := run([]string{"--cli", "--ssh-key", keyPath, "keygen"}, &out, &errOut); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
}

func TestGUIRefusesNonLoopbackViaListenAndAddr(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runGUI("0.0.0.0:0", "", false, false, &out, &errOut); err == nil {
		t.Fatal("the GUI bound a non-loopback address")
	}
	if err := run([]string{"--addr", "0.0.0.0:8080", "--no-open", "--browser"}, &out, &errOut); err == nil {
		t.Fatal("--addr accepted a non-loopback address")
	}
}

func TestProductionDepsIsWired(t *testing.T) {
	deps := productionDeps(workflow.Request{Host: "192.168.5.1"})
	if deps.NewWeb == nil {
		t.Fatal("NewWeb is not wired")
	}
	if deps.OpenSSH == nil {
		t.Fatal("OpenSSH is not wired")
	}
	if deps.OpenTelnet == nil {
		t.Fatal("OpenTelnet is not wired")
	}
	if deps.DownloadArtifact == nil {
		t.Fatal("DownloadArtifact is not wired")
	}
	if deps.Probe != nil {
		t.Fatal("production should leave Probe unset so it dials for real")
	}
	web := deps.NewWeb(workflow.Request{Host: "192.168.5.1"})
	if web == nil {
		t.Fatal("NewWeb returned nil")
	}
	web.CloseIdleConnections()
}

func TestDefaultKeyPathPrefersWorkDir(t *testing.T) {
	dir := t.TempDir()
	got := defaultKeyPath(workflow.Request{WorkDir: dir})
	want := filepath.Join(dir, "keys", "zteplus_ed25519")
	if got != want {
		t.Fatalf("defaultKeyPath = %q, want %q", got, want)
	}
}

type cliFakeWeb struct{ blob []byte }

func (w cliFakeWeb) Login(context.Context, string) error { return nil }
func (w cliFakeWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: "SR7100", Firmware: "V1.0.0.4B8.8000"}, nil
}
func (w cliFakeWeb) DownloadConfig(context.Context) ([]byte, error)         { return w.blob, nil }
func (w cliFakeWeb) UploadConfig(context.Context, []byte) error             { return nil }
func (w cliFakeWeb) WaitForReboot(context.Context, int, func(string)) error { return nil }
func (w cliFakeWeb) CloseIdleConnections()                                  {}

type cliFakeShell struct{}

func (cliFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.4B8.8000\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "0\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k"):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtd7 30720 10240 20480 33% /Plugin\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "echo absent"):
		return "absent\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (cliFakeShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (cliFakeShell) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (cliFakeShell) Close() error                                              { return nil }

func TestCLIInstallDefaultsManifestWhenEitherArtifactMissing(t *testing.T) {
	xml := []byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	blob, err := ztecfg.Encode(xml, ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	localDaemon := filepath.Join(tmp, "zteplus.xz")
	localCore := filepath.Join(tmp, "meow-rs.xz")
	if err := os.WriteFile(localDaemon, []byte("\xfd7zXZ\x00daemon"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localCore, []byte("\xfd7zXZ\x00core"), 0o600); err != nil {
		t.Fatal(err)
	}

	origDeps := cliDeps
	t.Cleanup(func() { cliDeps = origDeps })

	for _, tc := range []struct {
		name string
		opts cliOptions
	}{
		{"only core provided", cliOptions{Command: "install", Host: "192.168.5.1", WebPassword: "pw", CoreXZ: localCore}},
		{"only daemon provided", cliOptions{Command: "install", Host: "192.168.5.1", WebPassword: "pw", ZteplusXZ: localDaemon}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seenURL string
			cliDeps = func(workflow.Request) workflow.Deps {
				return workflow.Deps{
					NewWeb:  func(workflow.Request) workflow.WebAPI { return cliFakeWeb{blob: blob} },
					OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) { return cliFakeShell{}, nil },
					Probe:   func(context.Context, string, int, time.Duration) bool { return false },
					Sleep:   func(context.Context, time.Duration) error { return nil },
					DownloadArtifact: func(_ context.Context, url, _ string) ([]byte, error) {
						seenURL = url
						return nil, context.Canceled
					},
				}
			}
			opts := tc.opts
			opts.WorkDir = t.TempDir()
			var out, errOut bytes.Buffer
			_ = runCLI(&out, opts, &errOut)
			if seenURL != workflow.DefaultManifestURL {
				t.Fatalf("manifest URL fetched = %q, want %q", seenURL, workflow.DefaultManifestURL)
			}
		})
	}
}
