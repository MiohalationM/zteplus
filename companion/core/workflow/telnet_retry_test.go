package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
)

type timeoutRecord struct {
	cmd     string
	timeout time.Duration
}

type timeoutInjectTransport struct {
	Transport
	onCmd          func(cmd string) error
	minTimeoutSeen []timeoutRecord
}

func (t *timeoutInjectTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if t.onCmd != nil {
		if err := t.onCmd(cmd); err != nil {
			return "", "", 1, err
		}
	}
	return t.Transport.Run(ctx, cmd)
}

func (t *timeoutInjectTransport) RunWithTimeout(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
	t.minTimeoutSeen = append(t.minTimeoutSeen, timeoutRecord{cmd: cmd, timeout: timeout})
	return t.Run(ctx, cmd)
}

func TestUploadFileLiteCurlTimeoutPropagatesAndDisablesBatchHTTPPull(t *testing.T) {
	origHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = origHook }()

	var serverStarts atomic.Int32
	liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
		serverStarts.Add(1)
		return "http://127.0.0.1:65432/test", func() {}, nil
	}

	sh := newLiteFakeShell(8192)
	injected := &timeoutInjectTransport{
		Transport: sh,
		onCmd: func(cmd string) error {
			if strings.HasPrefix(cmd, "curl ") {
				return fmt.Errorf("%w after 15s", telnet.ErrTimeout)
			}
			return nil
		},
	}

	batchCtx := withLiteHTTPPullState(context.Background())
	err := uploadFileLite(batchCtx, injected, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644)
	if !errors.Is(err, telnet.ErrTimeout) {
		t.Fatalf("uploadFileLite curl timeout err = %v, want telnet.ErrTimeout", err)
	}
	// Must NOT have continued writing printf chunks onto the poisoned Telnet stream.
	for _, cmd := range sh.seen {
		if strings.HasPrefix(cmd, "printf '") || strings.HasPrefix(cmd, ": > ") {
			t.Fatalf("uploadFileLite sent follow-up command %q after curl transport timeout", cmd)
		}
	}
	// Verify per-command timeouts explicitly: curl gets >= 15s (> --max-time 8) and mkdir gets >= 25s.
	foundCurlTimeout := false
	foundMkdirTimeout := false
	for _, rec := range injected.minTimeoutSeen {
		if strings.HasPrefix(rec.cmd, "curl ") && rec.timeout >= liteTelnetCurlTimeout {
			foundCurlTimeout = true
		}
		if strings.HasPrefix(rec.cmd, "mkdir -p ") && rec.timeout >= liteTelnetWriteTimeout {
			foundMkdirTimeout = true
		}
	}
	if !foundCurlTimeout || !foundMkdirTimeout {
		t.Fatalf("expected curl>=%s (%v) and mkdir>=%s (%v), got %+v",
			liteTelnetCurlTimeout, foundCurlTimeout, liteTelnetWriteTimeout, foundMkdirTimeout, injected.minTimeoutSeen)
	}
	if !liteHTTPPullDisabled(batchCtx) {
		t.Fatal("expected batch HTTP pull to be disabled after curl transport timeout")
	}

	// Next upload in the same batch (e.g. after reconnect) skips curl immediately.
	sh2 := newLiteFakeShell(8192)
	if err := uploadFileLite(batchCtx, sh2, "127.0.0.1", "/owdptsplugin/bin/owdpts/bin/.version", []byte("99.0.0\n"), 0o644); err != nil {
		t.Fatalf("retry uploadFileLite: %v", err)
	}
	if serverStarts.Load() != 1 {
		t.Fatalf("ephemeral server started %d times, want 1 (skipped after failure)", serverStarts.Load())
	}
	if string(sh2.files["/owdptsplugin/bin/owdpts/bin/.version"]) != "99.0.0\n" {
		t.Fatalf("uploaded content = %q", sh2.files["/owdptsplugin/bin/owdpts/bin/.version"])
	}
}

func TestUploadFileLiteSkipsCurlAcrossBatchAfterNonZeroExit(t *testing.T) {
	origHook := liteEphemeralServerHook
	defer func() { liteEphemeralServerHook = origHook }()

	var serverStarts atomic.Int32
	liteEphemeralServerHook = func(host string, data []byte) (string, func(), error) {
		serverStarts.Add(1)
		return "http://127.0.0.1:65432/test", func() {}, nil
	}

	sh := newLiteFakeShell(8192)
	sh.failCurl = true
	batchCtx := withLiteHTTPPullState(context.Background())

	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		path := "/owdptsplugin/bin/owdpts/" + name
		if err := uploadFileLite(batchCtx, sh, "127.0.0.1", path, []byte("hello-"+name), 0o644); err != nil {
			t.Fatalf("upload %s: %v", name, err)
		}
		if string(sh.files[path]) != "hello-"+name {
			t.Fatalf("%s content mismatch: %q", name, sh.files[path])
		}
	}
	if serverStarts.Load() != 1 {
		t.Fatalf("curl attempted %d times across 3 files after first failure, want 1", serverStarts.Load())
	}
}

func TestSetupSSHLiteRetriesAfterTransientTelnetTimeoutOnOwdptsVersion(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	workDir := t.TempDir()
	blob := syntheticSR6211ConfigBlob(t, false)
	sh := newSR6211FakeShell(4700)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}

	var telnetOpens atomic.Int32
	var sshReady atomic.Bool
	var injectedOnce atomic.Bool

	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenSSH: func(ctx context.Context, req Request) (Transport, error) {
			if !sshReady.Load() {
				return nil, errors.New("ssh not running yet")
			}
			return sh, nil
		},
		OpenTelnet: func(ctx context.Context, req Request) (Transport, error) {
			n := telnetOpens.Add(1)
			if n == 1 {
				// Simulate Issue #29: first Telnet session times out specifically when
				// writing /owdptsplugin/bin/owdpts/bin/.version after /status writes.
				return &timeoutInjectTransport{
					Transport: sh,
					onCmd: func(cmd string) error {
						if strings.Contains(cmd, "/owdptsplugin/bin/owdpts/bin/.version") && injectedOnce.CompareAndSwap(false, true) {
							return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
						}
						return nil
					},
				}, nil
			}
			// Reconnected Telnet session succeeds cleanly and starts Dropbear.
			return &timeoutInjectTransport{
				Transport: sh,
				onCmd: func(cmd string) error {
					if strings.Contains(cmd, liteSSHStartPath) {
						sshReady.Store(true)
					}
					return nil
				},
			}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return sshReady.Load() },
		Sleep: func(ctx context.Context, d time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "sr6211",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	res, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH(SR6211 with transient .version timeout) failed: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified after automatic reconnect retry")
	}
	if !injectedOnce.Load() {
		t.Fatal("expected timeout fault to be injected on /owdptsplugin/bin/owdpts/bin/.version")
	}
	if got := telnetOpens.Load(); got != 2 {
		t.Fatalf("OpenTelnet calls = %d, want 2 (initial + reconnect without reboot)", got)
	}
	if string(sh.files[LiteHookDir+"/bin/.version"]) != liteHookVersionContent {
		t.Fatalf(".version content = %q, want %q", sh.files[LiteHookDir+"/bin/.version"], liteHookVersionContent)
	}
}

type uploadFaultTransport struct {
	Transport
	onUpload func(remotePath string) error
}

func (u *uploadFaultTransport) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	if u.onUpload != nil {
		if err := u.onUpload(remotePath); err != nil {
			return err
		}
	}
	return u.Transport.UploadBytes(ctx, remotePath, data, perm)
}

func TestSetupSSHRetriesAfterTransientTelnetTimeoutOnPluginPlatform(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: stockBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
	}
	sh := newFakeShell()

	var telnetOpens atomic.Int32
	var sshReady atomic.Bool
	var injectedOnce atomic.Bool

	deps := Deps{
		NewWeb: func(Request) WebAPI { return web },
		OpenSSH: func(ctx context.Context, req Request) (Transport, error) {
			if !sshReady.Load() {
				return nil, errors.New("ssh not running yet")
			}
			return sh, nil
		},
		OpenTelnet: func(ctx context.Context, req Request) (Transport, error) {
			n := telnetOpens.Add(1)
			if n == 1 {
				return &uploadFaultTransport{
					Transport: sh,
					onUpload: func(remotePath string) error {
						if strings.HasSuffix(remotePath, "/start.sh") && injectedOnce.CompareAndSwap(false, true) {
							return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
						}
						return nil
					},
				}, nil
			}
			return &timeoutInjectTransport{
				Transport: sh,
				onCmd: func(cmd string) error {
					if strings.Contains(cmd, SSH32Dir+"/start.sh") {
						sshReady.Store(true)
					}
					return nil
				},
			}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return sshReady.Load() },
		Sleep: func(ctx context.Context, d time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "be5100",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	res, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err != nil {
		t.Fatalf("SetupSSH with transient upload timeout failed: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified after automatic reconnect retry")
	}
	if !injectedOnce.Load() {
		t.Fatal("expected upload timeout fault to be injected")
	}
	if got := telnetOpens.Load(); got != 2 {
		t.Fatalf("OpenTelnet calls = %d, want 2 (initial + reconnect)", got)
	}
	if !bytes.Contains(sh.files[SSH32Dir+"/start.sh"], []byte("sync_dev_nodes")) {
		t.Fatal("expected ssh32/start.sh uploaded on retry")
	}
}

func TestSetupSSHAbortsFailClosedWhenDirProbeTimesOutAndReconnectFails(t *testing.T) {
	workDir := t.TempDir()
	stockBlob := newStockConfig(t)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: stockBlob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
	}
	sh := newFakeShell()
	sh.files[SSH32Dir+"/dbd/authorized_keys"] = []byte("ssh-ed25519 AAAAexisting\n")

	var telnetOpens atomic.Int32
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			if telnetOpens.Add(1) > 1 {
				return nil, errors.New("reconnect refused")
			}
			return &timeoutInjectTransport{
				Transport: sh,
				onCmd: func(cmd string) error {
					if strings.HasPrefix(cmd, "test -d "+SSH32Dir) {
						return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
					}
					return nil
				},
			}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "be5100",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "保护原有密钥") {
		t.Fatalf("expected fail-closed dir probe error, got %v", err)
	}
	if string(sh.files[SSH32Dir+"/dbd/authorized_keys"]) != "ssh-ed25519 AAAAexisting\n" {
		t.Fatal("existing authorized_keys was modified after failed dir probe")
	}
}

func TestSetupSSHLiteRetryRechecksFlashFloorAndSurfacesRollbackFailure(t *testing.T) {
	origHook := liteEphemeralServerHook
	liteEphemeralServerHook = makeLoopbackHTTPPullHook(t)
	defer func() { liteEphemeralServerHook = origHook }()

	workDir := t.TempDir()
	blob := syntheticSR6211ConfigBlob(t, false)
	sh := newSR6211FakeShell(4700)
	web := &fakeWeb{
		password:   "stock-admin-password",
		configBlob: blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"},
	}

	var telnetOpens atomic.Int32
	deps := Deps{
		NewWeb:  func(Request) WebAPI { return web },
		OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("ssh closed") },
		OpenTelnet: func(context.Context, Request) (Transport, error) {
			n := telnetOpens.Add(1)
			if n == 1 {
				return &timeoutInjectTransport{
					Transport: sh,
					onCmd: func(cmd string) error {
						if strings.Contains(cmd, "/owdptsplugin/bin/owdpts/bin/.version") {
							// Shrink free space below 2.5 MiB floor before retry runs.
							sh.statusFreeKB = 2500
							return fmt.Errorf("%w after 10s", telnet.ErrTimeout)
						}
						return nil
					},
				}, nil
			}
			return sh, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}

	req := Request{
		Host:        "192.168.5.1",
		ProfileID:   "sr6211",
		WebPassword: "stock-admin-password",
		WorkDir:     workDir,
		SSHKeyPath:  filepath.Join(workDir, "keys", "zteplus_ed25519"),
	}
	_, err := SetupSSH(context.Background(), req, deps, SetupSSHOptions{LockUpgrade: true}, nil)
	if !errors.Is(err, ErrFlashFloor) {
		t.Fatalf("expected ErrFlashFloor on low-space retry, got %v", err)
	}
}
