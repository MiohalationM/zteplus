package workflow

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
)

func TestLockUpgradeSwitchesStandalone(t *testing.T) {
	env := newTestEnv(t)
	res, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, env.emit())
	if err != nil {
		t.Fatalf("LockUpgradeSwitches: %v", err)
	}
	if res.Total != 4 || res.Changed != 4 || res.AlreadyClosed != 0 {
		t.Fatalf("unexpected first result: %+v", res)
	}
	for _, sw := range UpgradeSwitches {
		key := sw[0] + "." + sw[2]
		if got := env.shell.switches[key]; got != "0" {
			t.Fatalf("%s = %q, want 0", key, got)
		}
	}

	// Second call is idempotent and reports all 4 already closed.
	res2, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("second LockUpgradeSwitches: %v", err)
	}
	if res2.Total != 4 || res2.Changed != 0 || res2.AlreadyClosed != 4 {
		t.Fatalf("unexpected second result: %+v", res2)
	}
}

func TestLockUpgradeSwitchesRequiresSSH(t *testing.T) {
	env := newTestEnv(t)
	env.sshOpen = false
	if _, err := LockUpgradeSwitches(context.Background(), env.req(), env.deps, nil); err == nil {
		t.Fatal("LockUpgradeSwitches succeeded without SSH")
	}
}

func TestSetupSSHReusesKeyAndForceKeyBacksUpOld(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())

	// First run creates a new key.
	res1, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
		DropbearPath: tree,
		LockUpgrade:  true,
	}, env.emit())
	if err != nil {
		t.Fatalf("first SetupSSH: %v", err)
	}
	if res1.KeyReused {
		t.Fatal("first run reported KeyReused=true")
	}

	// Second run reuses the exact same key (same fingerprint).
	res2, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
		DropbearPath: tree,
		LockUpgrade:  true,
	}, env.emit())
	if err != nil {
		t.Fatalf("second SetupSSH: %v", err)
	}
	if !res2.KeyReused {
		t.Fatal("second run did not reuse existing key")
	}
	if res2.Fingerprint != res1.Fingerprint {
		t.Fatalf("fingerprint changed without ForceKey: %s vs %s", res2.Fingerprint, res1.Fingerprint)
	}

	// Third run with ForceKey=true archives the previous key and generates a new one.
	res3, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
		DropbearPath: tree,
		LockUpgrade:  true,
		ForceKey:     true,
	}, env.emit())
	if err != nil {
		t.Fatalf("third SetupSSH (ForceKey): %v", err)
	}
	if res3.KeyReused {
		t.Fatal("ForceKey=true reported KeyReused=true")
	}
	if res3.Fingerprint == res1.Fingerprint {
		t.Fatal("ForceKey=true did not generate a new fingerprint")
	}
	entries, err := os.ReadDir(filepath.Dir(res3.KeyPath))
	if err != nil {
		t.Fatal(err)
	}
	foundBak := false
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak-") {
			foundBak = true
			break
		}
	}
	if !foundBak {
		t.Fatalf("ForceKey=true did not archive previous key in %s", filepath.Dir(res3.KeyPath))
	}
}

func TestInstallZTEPlusDeduplicatesBackupsAcrossFullFlow(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	daemon, core := installFixtures(t)

	// Start with SSH down and Telnet down, simulating a brand-new stock router.
	sshReady := false
	telnetReady := false
	downloads := 0
	origNewWeb := env.deps.NewWeb
	env.deps.NewWeb = func(req Request) WebAPI {
		return &countingWebAPI{
			inner: origNewWeb(req),
			onDownload: func() {
				downloads++
			},
			onUpload: func() {
				telnetReady = true
			},
		}
	}
	env.deps.OpenTelnet = func(ctx context.Context, req Request) (Transport, error) {
		if !telnetReady {
			return nil, errors.New("telnet closed")
		}
		// Once dropbear start.sh runs via Telnet, SSH becomes ready.
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, "ssh32/start.sh") {
					sshReady = true
				}
			},
		}, nil
	}
	consoleUp := false
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		if !sshReady {
			return nil, errors.New("ssh closed")
		}
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, AppDir+"/start.sh") {
					consoleUp = true
				}
			},
		}, nil
	}
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == ConsolePort && consoleUp
	}

	res, err := InstallZTEPlus(context.Background(), env.req(), env.deps, InstallOptions{
		ZteplusXZPath:    daemon,
		CoreXZPath:       core,
		CoreName:         "meow-rs",
		SetupSSHIfNeeded: true,
		SSHOptions: SetupSSHOptions{
			DropbearPath: tree,
			LockUpgrade:  true,
		},
	}, env.emit())
	if err != nil {
		t.Fatalf("InstallZTEPlus full 1-click flow: %v", err)
	}
	if !res.Installed {
		t.Fatal("expected Installed=true")
	}
	if res.KeyPath == "" {
		t.Fatal("expected InstallResult.KeyPath to be populated")
	}
	if downloads != 1 {
		t.Fatalf("stock config.bin downloaded %d times, want 1 (deduplicated)", downloads)
	}
	entries, err := os.ReadDir(filepath.Join(env.workDir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("backup dirs created = %d, want 1", len(entries))
	}
}

type countingWebAPI struct {
	inner      WebAPI
	onDownload func()
	onUpload   func()
}

func (c *countingWebAPI) Login(ctx context.Context, pw string) error { return c.inner.Login(ctx, pw) }
func (c *countingWebAPI) DeviceInfo(ctx context.Context) (WebDeviceInfo, error) {
	return c.inner.DeviceInfo(ctx)
}
func (c *countingWebAPI) DownloadConfig(ctx context.Context) ([]byte, error) {
	if c.onDownload != nil {
		c.onDownload()
	}
	return c.inner.DownloadConfig(ctx)
}
func (c *countingWebAPI) UploadConfig(ctx context.Context, blob []byte) error {
	if err := c.inner.UploadConfig(ctx, blob); err != nil {
		return err
	}
	if c.onUpload != nil {
		c.onUpload()
	}
	return nil
}
func (c *countingWebAPI) WaitForReboot(ctx context.Context, port int, p func(string)) error {
	return c.inner.WaitForReboot(ctx, port, p)
}
func (c *countingWebAPI) CloseIdleConnections() { c.inner.CloseIdleConnections() }

type hookShell struct {
	*fakeShell
	onRun func(string)
}

func (h *hookShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if h.onRun != nil {
		h.onRun(cmd)
	}
	return h.fakeShell.Run(ctx, cmd)
}

func TestSetupSSHRetriesPostRebootTelnetEOFUntilReady(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	sshReady := false
	telnetAttempts := 0

	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		if !sshReady {
			return nil, errors.New("ssh closed")
		}
		return env.shell, nil
	}
	env.deps.OpenTelnet = func(ctx context.Context, req Request) (Transport, error) {
		telnetAttempts++
		if telnetAttempts < 14 {
			return nil, errors.New("telnet: 等待登录提示失败: EOF")
		}
		return &hookShell{
			fakeShell: env.shell,
			onRun: func(cmd string) {
				if strings.Contains(cmd, "ssh32/start.sh") {
					sshReady = true
				}
			},
		}, nil
	}

	res, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{
		DropbearPath: tree,
		LockUpgrade:  true,
	}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH failed despite telnet becoming ready on attempt 14: %v", err)
	}
	if !res.Verified || telnetAttempts != 14 {
		t.Fatalf("verified=%v attempts=%d, want true / 14", res.Verified, telnetAttempts)
	}
}

func TestSetupSSHStopsImmediatelyOnTelnetAuthFailed(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	telnetAttempts := 0
	env.deps.OpenSSH = func(ctx context.Context, req Request) (Transport, error) {
		return nil, errors.New("ssh closed")
	}
	env.deps.OpenTelnet = func(ctx context.Context, req Request) (Transport, error) {
		telnetAttempts++
		return nil, telnet.ErrAuthFailed
	}
	_, err := SetupSSH(context.Background(), env.req(), env.deps, SetupSSHOptions{DropbearPath: tree}, nil)
	if err == nil {
		t.Fatal("expected auth failure")
	}
	if telnetAttempts != 1 {
		t.Fatalf("expected immediate stop on ErrAuthFailed, got %d attempts", telnetAttempts)
	}
}

func TestPatchDropbearAuthKeysDir(t *testing.T) {
	in := []byte("hdr\x00/opt/etc/dropbear/dropbear_ed25519_host_key\x00pad\x00/opt/etc/dropbear\x00%s must be owned")
	out := patchDropbearAuthKeysDir(in)
	if len(out) != len(in) {
		t.Fatalf("length changed: %d vs %d", len(out), len(in))
	}
	if !bytes.Contains(out, []byte("/opt/etc/dropbear/dropbear_ed25519_host_key\x00")) {
		t.Fatal("host key path was unexpectedly altered")
	}
	if !bytes.Contains(out, []byte("\x00/Plugin/ssh32/dbd\x00")) {
		t.Fatalf("authorized_keys dir was not patched: %q", out)
	}
	if bytes.Contains(out, []byte("\x00/opt/etc/dropbear\x00")) {
		t.Fatal("old NUL-terminated /opt/etc/dropbear remained")
	}
	// Idempotent on second call.
	if !bytes.Equal(patchDropbearAuthKeysDir(out), out) {
		t.Fatal("patchDropbearAuthKeysDir is not idempotent")
	}
}
