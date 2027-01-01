package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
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

func TestStripMacOSLaunchArgs(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"-psn_0_123456", "--version"}, &out, &errOut); err != nil {
		t.Fatalf("macOS -psn_ flag should be ignored, got err: %v", err)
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
	var env struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID               string                     `json:"id"`
			Model            string                     `json:"model"`
			BoardType        string                     `json:"board_type"`
			NoPluginPlatform bool                       `json:"no_plugin_platform"`
			LitePlatform     bool                       `json:"lite_platform"`
			SupportTier      string                     `json:"support_tier"`
			Capabilities     ztecfg.ProfileCapabilities `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode profiles json: %v (%s)", err, out.String())
	}
	if !env.OK {
		t.Fatalf("profiles ok=false: %s", out.String())
	}
	type profileSnap struct {
		Model            string
		BoardType        string
		NoPluginPlatform bool
		LitePlatform     bool
		SupportTier      string
		Capabilities     ztecfg.ProfileCapabilities
	}
	byID := map[string]profileSnap{}
	for _, p := range env.Data {
		byID[p.ID] = profileSnap{p.Model, p.BoardType, p.NoPluginPlatform, p.LitePlatform, p.SupportTier, p.Capabilities}
	}
	for _, id := range []string{"be5100", "sr7410", "sr7310", "sr7110", "sr7115", "e2631", "sr7011", "sr7420", "sr1010", "sr6110", "sr6211", "sr6001t", "e2631t", "sr6105"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing profile %q in %s", id, out.String())
		}
	}
	if got := byID["sr6001t"]; got.BoardType != "SR6001T" || !got.NoPluginPlatform || got.LitePlatform || got.SupportTier != "tier1_config" || got.Model != "巡天青春版 AX1500 / ZXSLC SR6001_T" {
		t.Fatalf("sr6001t profile = %+v, want board_type=SR6001T no_plugin_platform=true lite_platform=false support_tier=tier1_config", got)
	}
	if caps := byID["sr6001t"].Capabilities; caps.Tier != "tier1_config" || caps.CanSSH || caps.CanManageSSHKeys || caps.CanInstall || caps.InstallProduct != "" || caps.CanLockUpgrade || caps.CanRestoreStandard || caps.CanStockTuning || caps.CanResetPanelPassword || caps.SSHAuthorizedKeysPath != "" {
		t.Fatalf("sr6001t capabilities = %+v", caps)
	}
	if got := byID["e2631t"]; got.BoardType != "E2631T" || !got.NoPluginPlatform || got.LitePlatform || got.SupportTier != "tier1_config" || got.Model != "巡天 AX3000T / ZXHN E2631_T" {
		t.Fatalf("e2631t profile = %+v, want board_type=E2631T no_plugin_platform=true lite_platform=false support_tier=tier1_config", got)
	}
	if caps := byID["e2631t"].Capabilities; caps.Tier != "tier1_config" || caps.CanSSH || caps.CanManageSSHKeys || caps.CanInstall || caps.InstallProduct != "" || caps.CanLockUpgrade || caps.CanRestoreStandard || caps.CanStockTuning || caps.CanResetPanelPassword || caps.SSHAuthorizedKeysPath != "" {
		t.Fatalf("e2631t capabilities = %+v", caps)
	}
	if got := byID["sr7420"]; got.BoardType != "SR7420" || got.Model != "BE7200 Max / ZXSLC SR7420" || got.Capabilities.InstallProduct != "zteplus" {
		t.Fatalf("unexpected BE7200 Max profile: %+v", got)
	}
	if got := byID["sr1010"]; got.BoardType != "SR1010" || got.Model != "星云 MAX / ZXSLC SR1010" || got.SupportTier != "full" || got.Capabilities.InstallProduct != "zteplus" {
		t.Fatalf("unexpected SR1010 profile: %+v", got)
	}
	if got := byID["sr6110"]; got.BoardType != "SR6110" || !got.NoPluginPlatform || !got.LitePlatform || got.SupportTier != "lite_beta" || got.Model != "AX3000 Pro+ / ZXSLC SR6110" {
		t.Fatalf("sr6110 profile = %+v, want board_type=SR6110 no_plugin_platform=true lite_platform=true support_tier=lite_beta", got)
	}
	if caps := byID["sr6110"].Capabilities; caps.Tier != "lite_beta" || caps.InstallProduct != "zteplus-lite-arm64" || caps.LiteArtifactName != "zteplus-lite-arm64.xz" || caps.CanStockTuning || caps.CanResetPanelPassword || caps.SSHAuthorizedKeysPath != "/status/zteplus-lite/ssh/authorized_keys" {
		t.Fatalf("sr6110 capabilities = %+v", caps)
	}
	if got := byID["sr6211"]; got.BoardType != "SR6211" || !got.NoPluginPlatform || !got.LitePlatform || got.SupportTier != "lite_beta" || got.Model != "AX5400 Pro+ / ZXSLC SR6211" {
		t.Fatalf("sr6211 profile = %+v", got)
	}
	if caps := byID["sr6211"].Capabilities; caps.Tier != "lite_beta" || !caps.CanSSH || !caps.CanInstall || caps.InstallProduct != "zteplus-lite-arm64" || caps.LiteArtifactName != "zteplus-lite-arm64.xz" {
		t.Fatalf("sr6211 capabilities = %+v", caps)
	}
	if got := byID["e2631"]; got.BoardType != "E1630" || !got.NoPluginPlatform || !got.LitePlatform || got.SupportTier != "lite_beta" || got.Model == "" {
		t.Fatalf("e2631 profile = %+v, want board_type=E1630 no_plugin_platform=true lite_platform=true support_tier=lite_beta", got)
	}
	if got := byID["sr6105"]; got.BoardType != "SR6105" || !got.NoPluginPlatform || !got.LitePlatform || got.SupportTier != "lite_beta" || got.Model != "晴天 AX3000 / ZXSLC SR6105" {
		t.Fatalf("sr6105 profile = %+v, want board_type=SR6105 no_plugin_platform=true lite_platform=true support_tier=lite_beta", got)
	}
	if caps := byID["sr6105"].Capabilities; caps.Tier != "lite_beta" || !caps.CanSSH || !caps.CanInstall || caps.InstallProduct != "zteplus-lite" || caps.LiteArtifactName != "zteplus-lite-arm5.xz" || caps.CanStockTuning || caps.CanResetPanelPassword {
		t.Fatalf("sr6105 capabilities = %+v", caps)
	}
	if caps := byID["e2631"].Capabilities; caps.Tier != "lite_beta" || caps.InstallProduct != "zteplus-lite" || caps.CanStockTuning || caps.CanResetPanelPassword || caps.SSHAuthorizedKeysPath != "/status/zteplus-lite/ssh/authorized_keys" {
		t.Fatalf("e2631 capabilities = %+v", caps)
	}
	if got := byID["sr7115"]; got.BoardType != "SR7115" || got.NoPluginPlatform || got.LitePlatform || got.SupportTier != "full" || got.Model != "晴天 BE5100 Pro+ / ZXSLC SR7115" || !got.Capabilities.CanSSH || got.Capabilities.InstallProduct != "zteplus" {
		t.Fatalf("sr7115 profile = %+v", got)
	}
	if got := byID["be5100"]; got.NoPluginPlatform || got.LitePlatform || got.SupportTier != "full" || got.Model == "" {
		t.Fatalf("be5100 profile = %+v, want full", got)
	}
	if caps := byID["be5100"].Capabilities; caps.Tier != "full" || caps.InstallProduct != "zteplus" || !caps.CanStockTuning || !caps.CanResetPanelPassword || caps.SSHAuthorizedKeysPath != "/Plugin/ssh32/dbd/authorized_keys" {
		t.Fatalf("be5100 capabilities = %+v", caps)
	}
	if !strings.Contains(out.String(), `"support_tier": "lite_beta"`) || !strings.Contains(out.String(), `"lite_platform": true`) || !strings.Contains(out.String(), `"no_plugin_platform": true`) || !strings.Contains(out.String(), `"capabilities"`) {
		t.Fatalf("profiles json missing expected keys: %s", out.String())
	}

	// Plain --cli profiles also includes board_type, no_plugin_platform, lite_platform, support_tier, and capabilities.
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--cli", "profiles"}, &out, &errOut); err != nil {
		t.Fatalf("plain profiles: %v", err)
	}
	if !strings.Contains(out.String(), `"support_tier": "lite_beta"`) || !strings.Contains(out.String(), `"lite_platform": true`) || !strings.Contains(out.String(), `"no_plugin_platform": true`) || !strings.Contains(out.String(), `"board_type": "E1630"`) || !strings.Contains(out.String(), `"capabilities"`) {
		t.Fatalf("plain profiles missing lite_beta/capabilities fields: %s", out.String())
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

func TestCLIInstallDefaultsManifestWhenArtifactMissing(t *testing.T) {
	xml := []byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	blob, err := ztecfg.Encode(xml, ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}

	origDeps := cliDeps
	t.Cleanup(func() { cliDeps = origDeps })

	for _, tc := range []struct {
		name string
		opts cliOptions
	}{
		{"no local daemon provided", cliOptions{Command: "install", Host: "192.168.5.1", WebPassword: "pw"}},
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
			wantURL := "https://dl.zteplus.org/latest/manifest.json"
			if seenURL != wantURL {
				t.Fatalf("manifest URL fetched = %q, want %q", seenURL, wantURL)
			}
		})
	}
}

type cliRestoreFakeShell struct {
	removedSSH32 bool
}

func (s *cliRestoreFakeShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo"):
		return "<Tbl name=\"PluginInfo\" RowCount=\"1\">\n" +
			"<Row No=\"0\"><DM name=\"ID\" val=\"ssh32\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/ssh32/start.sh\"/></Row>\n" +
			"</Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil
	case strings.Contains(cmd, "rm -rf "+workflow.SSH32Dir):
		s.removedSSH32 = true
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (*cliRestoreFakeShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (*cliRestoreFakeShell) DownloadBytes(context.Context, string) ([]byte, error) {
	return nil, errors.New("not found")
}
func (*cliRestoreFakeShell) Close() error { return nil }

func TestCLIRestoreDeletePreExistingSSHFlag(t *testing.T) {
	origDeps := cliDeps
	t.Cleanup(func() { cliDeps = origDeps })

	for _, tc := range []struct {
		name        string
		extraFlags  []string
		wantSSHKept bool
		wantRemoved bool
	}{
		{
			name:        "without_flag_keeps_unknown_ssh32",
			extraFlags:  nil,
			wantSSHKept: true,
			wantRemoved: false,
		},
		{
			name:        "with_flag_removes_unknown_ssh32",
			extraFlags:  []string{"--delete-pre-existing-ssh"},
			wantSSHKept: false,
			wantRemoved: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := &cliRestoreFakeShell{}
			cliDeps = func(workflow.Request) workflow.Deps {
				return workflow.Deps{
					OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil },
					Probe:   func(context.Context, string, int, time.Duration) bool { return false },
					Sleep:   func(context.Context, time.Duration) error { return nil },
				}
			}
			args := []string{
				"--cli", "--json",
				"--host", "192.168.5.1",
				"--work-dir", t.TempDir(),
				"--tier", "full",
				"--confirm-full",
			}
			args = append(args, tc.extraFlags...)
			args = append(args, "restore")

			var out, errOut bytes.Buffer
			if err := run(args, &out, &errOut); err != nil {
				t.Fatalf("run(%v): %v (stderr=%s)", args, err, errOut.String())
			}
			// --json emits NDJSON progress events followed by the final {"ok":true,"data":{...}} object.
			dec := json.NewDecoder(&out)
			var lastObj json.RawMessage
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					t.Fatalf("decode CLI JSON stream: %v", err)
				}
				lastObj = raw
			}
			var env struct {
				OK   bool                   `json:"ok"`
				Data workflow.RestoreResult `json:"data"`
			}
			if err := json.Unmarshal(lastObj, &env); err != nil {
				t.Fatalf("unmarshal CLI final output: %v (%s)", err, string(lastObj))
			}
			if !env.OK {
				t.Fatalf("CLI returned ok=false: %s", string(lastObj))
			}
			if env.Data.SSHKept != tc.wantSSHKept || sh.removedSSH32 != tc.wantRemoved {
				t.Fatalf("SSHKept=%v (want %v) removedSSH32=%v (want %v)",
					env.Data.SSHKept, tc.wantSSHKept, sh.removedSSH32, tc.wantRemoved)
			}
		})
	}
}

func TestCLIFlagsAfterSubcommandHelpAndExplicitHostGuard(t *testing.T) {
	origDeps := cliDeps
	t.Cleanup(func() { cliDeps = origDeps })

	dialed := false
	cliDeps = func(req workflow.Request) workflow.Deps {
		return workflow.Deps{
			OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
				dialed = true
				return &cliRestoreFakeShell{}, nil
			},
			NewWeb: func(workflow.Request) workflow.WebAPI {
				dialed = true
				return cliFakeWeb{}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
	}

	// 1. "--cli restore -h" must return flag.ErrHelp and NEVER execute restore.
	var out, errOut bytes.Buffer
	if err := run([]string{"--cli", "restore", "-h"}, &out, &errOut); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--cli restore -h: err=%v, want flag.ErrHelp", err)
	}
	if dialed {
		t.Fatal("--cli restore -h unexpectedly dialed the router")
	}

	// 2. Mutating commands without explicit --host must fail closed.
	for _, cmd := range []string{"restore", "install", "ssh", "telnet", "lock-upgrade", "reset-panel-password"} {
		out.Reset()
		errOut.Reset()
		err := run([]string{"--cli", cmd}, &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "--host") {
			t.Fatalf("--cli %s without --host: err=%v, want explicit --host error", cmd, err)
		}
		if dialed {
			t.Fatalf("--cli %s without --host unexpectedly dialed the router", cmd)
		}
	}

	// 3. Flags placed after subcommand are parsed properly (e.g. "--cli profiles --json").
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--cli", "profiles", "--json"}, &out, &errOut); err != nil {
		t.Fatalf("--cli profiles --json: %v", err)
	}
	if !strings.Contains(out.String(), `"ok": true`) || !strings.Contains(out.String(), "sr7310") || !strings.Contains(out.String(), "sr7110") || !strings.Contains(out.String(), "e2631") || !strings.Contains(out.String(), "sr1010") || !strings.Contains(out.String(), "sr6110") || !strings.Contains(out.String(), "sr6211") || !strings.Contains(out.String(), "sr6001t") || !strings.Contains(out.String(), "e2631t") || !strings.Contains(out.String(), "sr6105") {
		t.Fatalf("unexpected --cli profiles --json output: %s", out.String())
	}
	var profEnv struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID           string                     `json:"id"`
			BoardType    string                     `json:"board_type"`
			SupportTier  string                     `json:"support_tier"`
			Capabilities ztecfg.ProfileCapabilities `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &profEnv); err != nil {
		t.Fatalf("decode --cli profiles --json: %v", err)
	}
	foundSR1010 := false
	for _, p := range profEnv.Data {
		if p.ID == "sr1010" {
			foundSR1010 = true
			if p.BoardType != "SR1010" || p.SupportTier != "full" || p.Capabilities.InstallProduct != "zteplus" {
				t.Fatalf("--cli profiles --json sr1010 = %+v", p)
			}
		}
	}
	if !foundSR1010 {
		t.Fatalf("--cli profiles --json missing sr1010: %s", out.String())
	}

	// 4. Extra positional args fail closed.
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--cli", "profiles", "unexpected"}, &out, &errOut); err == nil {
		t.Fatal("extra positional arg should be rejected")
	}

	// 5. Flags placed after "restore" bind the intended --host (never silently default to 192.168.5.1).
	var seenHost string
	cliDeps = func(req workflow.Request) workflow.Deps {
		seenHost = req.Host
		return workflow.Deps{
			OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
				return &cliRestoreFakeShell{}, nil
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--cli", "restore", "--host", "192.168.6.1", "--json", "--work-dir", t.TempDir()}, &out, &errOut); err != nil {
		t.Fatalf("--cli restore --host 192.168.6.1: %v", err)
	}
	if seenHost != "192.168.6.1" {
		t.Fatalf("seenHost = %q, want 192.168.6.1", seenHost)
	}
}

type cliQDUUForeignShell struct {
	cmds []string
}

func (s *cliQDUUForeignShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	s.cmds = append(s.cmds, cmd)
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.2B4.8000\n", "", 0, nil
	case strings.Contains(cmd, "boardtype"):
		return "type : SR7011\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "0 11\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k "):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtdblock10 30720 4160 26560 14% /Plugin\n", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p QDCfg"):
		return `<Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>` + "\n", "", 0, nil
	case strings.Contains(cmd, "echo zteplus; else echo foreign"):
		return "foreign\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "then echo exists; elif [ -e "):
		return "absent\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -d "):
		return "no\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (*cliQDUUForeignShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (*cliQDUUForeignShell) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (*cliQDUUForeignShell) Close() error                                              { return nil }

type cliSR7011FakeWeb struct {
	cliFakeWeb
}

func (cliSR7011FakeWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: "BE3600 Pro", Firmware: "V1.0.0.2B4.8000"}, nil
}

func TestCLIChainStockUUFlagForSSHAndInstall(t *testing.T) {
	sr, ok := ztecfg.ProfileByID("sr7011")
	if !ok {
		t.Fatal("sr7011 profile missing")
	}
	srXML := []byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE3600 Pro"/></Row></Tbl><Tbl name="QDCfg" RowCount="1"><Row No="0"><DM name="QdUUplugindEnable" val="1"/></Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	srBlob, err := ztecfg.Encode(srXML, sr.Keys[0], sr.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	origDeps := cliDeps
	t.Cleanup(func() { cliDeps = origDeps })
	cliDeps = func(workflow.Request) workflow.Deps {
		return workflow.Deps{
			NewWeb: func(workflow.Request) workflow.WebAPI {
				return &cliSR7011FakeWeb{cliFakeWeb: cliFakeWeb{blob: srBlob}}
			},
			OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
				return &cliQDUUForeignShell{}, nil
			},
			DownloadArtifact: func(context.Context, string, string) ([]byte, error) {
				return nil, errors.New("reached download")
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
	}

	// Default install without --chain-stock-uu fails with ErrStockUUConflict.
	var out, errOut bytes.Buffer
	if err := run([]string{"--cli", "install", "--host", "192.168.5.1", "--password", "pw", "--profile", "sr7011", "--work-dir", t.TempDir()}, &out, &errOut); !errors.Is(err, workflow.ErrStockUUConflict) {
		t.Fatalf("install without --chain-stock-uu err = %v, want ErrStockUUConflict", err)
	}

	// With --chain-stock-uu, install passes the UU check and reaches DownloadArtifact.
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--cli", "install", "--chain-stock-uu", "--host", "192.168.5.1", "--password", "pw", "--profile", "sr7011", "--work-dir", t.TempDir()}, &out, &errOut); err == nil || errors.Is(err, workflow.ErrStockUUConflict) {
		t.Fatalf("install with --chain-stock-uu err = %v, expected to pass UU check", err)
	}

	// Default ssh without --chain-stock-uu fails with ErrStockUUConflict.
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--cli", "ssh", "--host", "192.168.5.1", "--password", "pw", "--profile", "sr7011", "--work-dir", t.TempDir()}, &out, &errOut); !errors.Is(err, workflow.ErrStockUUConflict) {
		t.Fatalf("ssh without --chain-stock-uu err = %v, want ErrStockUUConflict", err)
	}

	// With --chain-stock-uu, ssh passes the foreign UU check (does not return ErrStockUUConflict).
	out.Reset()
	errOut.Reset()
	err = run([]string{"--cli", "ssh", "--chain-stock-uu", "--host", "192.168.5.1", "--password", "pw", "--profile", "sr7011", "--work-dir", t.TempDir()}, &out, &errOut)
	if errors.Is(err, workflow.ErrStockUUConflict) {
		t.Fatalf("ssh with --chain-stock-uu still hit ErrStockUUConflict: %v", err)
	}
}
