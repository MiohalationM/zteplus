package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
	"zteplus-companion/core/ztecfg"
)

func TestFlashBarrierRequiresPositiveEvidence(t *testing.T) {
	for _, tc := range []struct {
		id, out string
		rc      int
		pass    bool
	}{
		{"sr6211", "/status rw\n/owdptsplugin/bin ro\nREADY", 0, false},
		{"sr6211", "NEED_BIN\n/status rw\nREADY", 0, false},
		{"sr6211", "NEED_BIN\n/status rw\n/owdptsplugin/bin rw\nREADY", 0, true},
		{"sr6211", "/Plugin rw\nREADY", 0, false},
		{"be5100", "/Plugin rw\n/status ro\nREADY", 0, true},
		{"be5100", "/Plugin rw\nREADY", 1, false},
		{"be5100", "/Plugin rw", 0, false},
		{"be5100", "/Plugin relatime\nREADY", 0, false},
		{"e2633", "/tmpapp rw,relatime\nREADY", 0, true},
		{"e2633", "/tmpapp ro,relatime\nREADY", 0, false},
		{"e2633", "/status rw\nREADY", 0, false},
		{"e2633", "NEED_BIN\n/tmpapp rw\n/owdptsplugin/bin ro\nREADY", 0, true},
		{"", "", 0, false}, {"auto", "READY", 0, false}, {"auto", "/status rw\nREADY", 0, true}, {"auto", "/tmpapp rw\nREADY", 0, true},
	} {
		tr := newPWFakeTransport()
		calls := 0
		tr.onRun = func(string) (string, string, int, error) { calls++; return tc.out, "", tc.rc, nil }
		_, err := waitForPostRebootFlashReady(context.Background(), tr, Request{ProfileID: tc.id}, Deps{Sleep: func(context.Context, time.Duration) error { return nil }}, nil)
		if (err == nil) != tc.pass || (!tc.pass && calls != 6) {
			t.Errorf("%+v calls=%d err=%v", tc, calls, err)
		}
	}
}

func TestLiteProbeAndLockReconnectFailure(t *testing.T) {
	sh := newSR6211FakeShell(4700)
	web := &fakeWeb{password: "pw", configBlob: syntheticSR6211ConfigBlob(t, false), deviceInfo: WebDeviceInfo{Model: "ZXSLC SR6211", Firmware: "V1.0.0.7B6.8000"}}
	dials := 0
	deps := Deps{NewWeb: func(Request) WebAPI { return web }, OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("offline") },
		OpenTelnet: func(ctx context.Context, _ Request) (Transport, error) {
			dials++
			if dials > 1 {
				return nil, errors.New("reconnect refused")
			}
			return &timeoutInjectTransport{Transport: sh, onCmd: func(cmd string) error {
				if strings.HasPrefix(cmd, "test -d "+LiteSSHDir) {
					return telnet.ErrTimeout
				}
				return nil
			}}, nil
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false }, Sleep: func(context.Context, time.Duration) error { return nil }}
	_, err := SetupSSH(context.Background(), Request{ProfileID: "sr6211", WebPassword: "pw", WorkDir: t.TempDir()}, deps, SetupSSHOptions{}, nil)
	if !errors.Is(err, telnet.ErrTimeout) || !strings.Contains(err.Error(), "维护锁可能残留") || dials < 3 {
		t.Fatalf("dials=%d err=%v", dials, err)
	}
}

func TestWriteTimeoutClassification(t *testing.T) {
	tr := &timeoutInjectTransport{Transport: newFakeShell(), onCmd: func(string) error { return telnet.ErrTimeout }}
	ctx := context.Background()
	for _, err := range []error{(&sshStartup{}).deploy(ctx, tr, ""), uploadFileLite(ctx, tr, "", LiteDir+"/test", []byte("x"), 0600)} {
		if !isRetryableTelnetError(err) || !errors.Is(err, telnet.ErrTimeout) || errors.Is(err, ErrFlashFloor) {
			t.Fatal(err)
		}
	}
}

type interruptedMove struct {
	Transport
	path   string
	cancel context.CancelFunc
	dead   bool
	t      *testing.T
}

func (m *interruptedMove) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if m.dead {
		m.t.Fatalf("reused disconnected stream: %s", cmd)
	}
	out, stderr, rc, err := m.Transport.Run(ctx, cmd)
	if strings.HasPrefix(cmd, "mv "+shellQuote(m.path)+" ") && strings.Contains(cmd, "&& sync") {
		if m.cancel != nil {
			m.cancel()
			return "", "", 1, ctx.Err()
		}
		m.dead = true
		return "", "", 1, telnet.ErrClosed
	}
	return out, stderr, rc, err
}

func TestStockMoveCancelledDuringSync(t *testing.T) {
	for _, path := range []string{QDUUConfPath, QDUUPluginPath} {
		sh := newSR7011FakeShell()
		sh.files[QDUUPluginPath] = []byte("stock-bin")
		sh.files[QDUUConfPath] = []byte("stock-conf")
		ctx, cancel := context.WithCancel(context.Background())
		m := &interruptedMove{Transport: sh, path: path, cancel: cancel, t: t}
		err := deployQDUUHookWithOptions(ctx, m, "", true)
		cancel()
		if !errors.Is(err, context.Canceled) || string(sh.files[QDUUPluginPath]) != "stock-bin" || string(sh.files[QDUUConfPath]) != "stock-conf" {
			t.Fatalf("cancel at %s: %v", path, err)
		}
	}
	sh := newSR7011FakeShell()
	delete(sh.files, QDUUPluginPath)
	q := qduuChanges{backedUpStockBin: true}
	if err := q.rollbackWithErr(context.Background(), sh); err == nil || !q.backedUpStockBin {
		t.Fatalf("lost pending restore: %v", err)
	}
}

func TestStockRecoveryAfterTwoDisconnects(t *testing.T) {
	for _, mode := range []string{"restore", "existing", "probe", "unreachable", "stop"} {
		t.Run(mode, func(t *testing.T) {
			sh := newSR7011FakeShell()
			sh.files[QDUUPluginPath] = []byte("stock-bin")
			sh.files[QDUUConfPath] = []byte("stock-conf")
			if mode == "existing" {
				sh.dirs[SSH32Dir] = true
			}
			profile, _ := ztecfg.ProfileByID("sr7011")
			dials := 0
			req := Request{Host: "127.0.0.1", ProfileID: "sr7011", TelnetPassword: "test", WorkDir: t.TempDir()}
			deps := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return nil, errors.New("offline") }, Sleep: func(context.Context, time.Duration) error { return nil }, Probe: func(context.Context, string, int, time.Duration) bool { return false }}
			deps.OpenTelnet = func(ctx context.Context, _ Request) (Transport, error) {
				dials++
				if dials == 3 {
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("unbounded recovery")
					}
					if mode == "unreachable" {
						return nil, errors.New("offline")
					}
					return sh, nil
				}
				if mode == "stop" || (dials == 2 && mode == "probe") {
					failed := false
					return &timeoutInjectTransport{Transport: sh, onCmd: func(cmd string) error {
						if failed {
							t.Fatalf("used dead connection for %s", cmd)
						}
						if (mode == "probe" && strings.HasPrefix(cmd, "test -f "+SSH32Dir+"/dropbear ")) || (mode == "stop" && cmd == stopDropbearCmdForProfile(profile, false)) {
							failed = true
							return telnet.ErrTimeout
						}
						return nil
					}}, nil
				}
				return &interruptedMove{Transport: sh, path: QDUUPluginPath, t: t}, nil
			}
			first, _ := deps.OpenTelnet(context.Background(), req)
			_, err := setupStaticARM64SSH(context.Background(), req, deps, SetupSSHOptions{ChainStockUU: true}, profile, nil, first, true, nil, nil)
			if mode == "probe" {
				if !errors.Is(err, telnet.ErrTimeout) || !strings.Contains(err.Error(), "核验已上传") {
					t.Fatalf("probe err=%v", err)
				}
			} else if dials != 3 || err == nil {
				t.Fatalf("dials=%d err=%v", dials, err)
			}
			if mode == "unreachable" {
				if !errors.Is(err, telnet.ErrClosed) || !strings.Contains(err.Error(), "恢复原厂 UU") {
					t.Fatal(err)
				}
			} else if string(sh.files[QDUUPluginPath]) != "stock-bin" || string(sh.files[QDUUConfPath]) != "stock-conf" {
				t.Fatalf("stock lost: %v", err)
			}
		})
	}
}

func TestLiteAndQDUUDiagnostics(t *testing.T) {
	p, _ := ztecfg.ProfileByID("sr7011")
	for _, cmd := range []string{stopLiteDropbearBody(), stopDropbearCmdForProfile(p, false)} {
		if len(cmd)+97 >= 800 {
			t.Fatal(len(cmd))
		}
	}
	if !strings.Contains(sshVerifyNetDiagCmd, `$4=="tcp"`) || len(liteVerifyDiagCmd)+97 > 480 || !strings.Contains(liteVerifyDiagCmd, liteDropbearPIDFile) || !strings.Contains(liteVerifyDiagCmd, liteSSHLogFile) {
		t.Fatal("invalid diagnostic command")
	}
	for _, fail := range []string{"ipt_drop=", "WANCIP", ""} {
		tr := newPWFakeTransport()
		dead := false
		tr.onRun = func(cmd string) (string, string, int, error) {
			if dead {
				t.Fatalf("command after timeout: %s", cmd)
			}
			if fail != "" && strings.Contains(cmd, fail) {
				dead = true
				return "", "", 1, telnet.ErrTimeout
			}
			switch {
			case cmd == liteVerifyDiagCmd:
				return "alive=yes listen=0.0.0.0:22,", "", 0, nil
			case cmd == sshVerifyNetDiagCmd:
				return "ipt_drop=0/12 def_dev=br0", "", 0, nil
			case strings.Contains(cmd, "WANCIP"):
				return `<Row><DM name="WANCName" val="Bridge"/></Row>`, "", 0, nil
			case strings.Contains(cmd, "WANCPPP"):
				return `<Row><DM name="WANCName" val="PPPoE"/></Row>`, "", 0, nil
			}
			return "", "", 0, nil
		}
		diag := diagnoseSSHWithCommand(context.Background(), tr, errors.New("i/o timeout"), "ios", nil, liteVerifyDiagCmd)
		if strings.Contains(diag, "mode=bridge") || (fail == "" && !strings.Contains(diag, "mode=router")) || (fail != "" && !dead) {
			t.Fatal(diag)
		}
	}
}
