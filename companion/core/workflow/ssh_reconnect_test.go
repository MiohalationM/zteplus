package workflow

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/telnet"
)

func TestStopDropbearBodyCompactAndValidPOSIXShell(t *testing.T) {
	body := stopDropbearBody()
	if len(body) >= 500 {
		t.Fatalf("stopDropbearBody too long (%d bytes >= 500); keep comfortably below embedded telnetd line limits", len(body))
	}
	if strings.Contains(body, "'") {
		t.Fatalf("stopDropbearBody must not contain single quotes so sh -c '...' stays safe: %s", body)
	}
	for _, want := range []string{"/var/run/dropbear.pid", `grep -Eq "(^|/)dropbear$"`, "killall dropbear", "killall -9 dropbear"} {
		if !strings.Contains(body, want) {
			t.Fatalf("stopDropbearBody missing %q: %s", want, body)
		}
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		for _, script := range []string{body, stopDropbearCmd(true)} {
			if out, err := exec.Command(sh, "-n", "-c", script).CombinedOutput(); err != nil {
				t.Fatalf("sh -n failed for %q: %v\n%s", script, err, out)
			}
		}
	}
}

type dropOnStartTransport struct {
	*fakeShell
	failOnce atomic.Bool
	closed   atomic.Bool
}

func (d *dropOnStartTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, SSH32Dir+"/start.sh") && d.failOnce.CompareAndSwap(true, false) {
		return "", "", 1, errors.New("telnet: write failed: write tcp 192.168.5.2:50308->192.168.5.1:23: write: software caused connection abort")
	}
	return d.fakeShell.Run(ctx, cmd)
}

func (d *dropOnStartTransport) Close() error {
	d.closed.Store(true)
	return nil
}

func TestSetupSSHReconnectsTelnetOnStartScriptAbort(t *testing.T) {
	env := newTestEnv(t)
	tree := writeSSH32Fixture(t, t.TempDir())
	env.sshOpen = false
	env.telnetOK = true
	env.shell.telnetCfg["TS_Enable"] = "1"
	env.shell.telnetCfg["Lan_Enable"] = "1"
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == TelnetPort
	}

	var telnetDials atomic.Int32
	firstTr := &dropOnStartTransport{fakeShell: env.shell}
	firstTr.failOnce.Store(true)

	env.deps.OpenTelnet = func(_ context.Context, req Request) (Transport, error) {
		if req.TelnetPassword == "" {
			return nil, errors.New("missing telnet password")
		}
		n := telnetDials.Add(1)
		if n == 1 {
			return firstTr, nil
		}
		return env.shell, nil
	}
	env.deps.OpenSSH = func(_ context.Context, req Request) (Transport, error) {
		if env.shell.wroteCommand(SSH32Dir + "/start.sh") {
			return env.shell, nil
		}
		return nil, errors.New("ssh not started yet")
	}

	req := env.req()
	req.TelnetPassword = "known-open-telnet-pw"
	res, err := SetupSSH(context.Background(), req, env.deps,
		SetupSSHOptions{DropbearPath: tree, LockUpgrade: true}, env.emit())
	if err != nil {
		t.Fatalf("SetupSSH should have recovered via Telnet reconnect, got: %v", err)
	}
	if !res.Verified {
		t.Fatal("expected SSH verified after Telnet reconnect")
	}
	if got := telnetDials.Load(); got != 2 {
		t.Fatalf("telnet dial count = %d, want 2 (initial + 1 reconnect)", got)
	}
	if !firstTr.closed.Load() {
		t.Fatal("aborted first Telnet transport was not closed before reconnect")
	}
	if env.web.rebootWaited != 0 {
		t.Fatalf("reconnect must not reboot router, WaitForReboot calls = %d", env.web.rebootWaited)
	}
}

func TestDiagnoseSSHVerifyFailure(t *testing.T) {
	// Include both 16-character token markers and the Telnet shell wrapper.
	for name, cmd := range map[string]string{
		"sshVerifyDiagCmd":        sshVerifyDiagCmd,
		"sshVerifyNetDiagCmd":     sshVerifyNetDiagCmd,
		"postRebootFlashReadyCmd": postRebootFlashReadyCmd,
	} {
		if n := len(cmd) + 97; n > 480 {
			t.Fatalf("framed %s too long (%d bytes > 480)", name, n)
		}
		if sh, err := exec.LookPath("sh"); err == nil {
			if out, err := exec.Command(sh, "-n", "-c", cmd).CombinedOutput(); err != nil {
				t.Fatalf("sh -n failed for %s: %v\n%s", name, err, out)
			}
		}
	}

	t.Run("listening_22_with_timeout_desktop_vs_mobile_and_iptables_bridge", func(t *testing.T) {
		sh := newFakeShell()
		sh.commands[sshVerifyDiagCmd] = fakeResult{
			stdout: "alive=yes pid=900 br0=192.168.5.1 listen=192.168.5.1:22,127.0.0.1:22, log=dropbear: start requested on 192.168.5.1:22;\n",
		}
		sh.commands[sshVerifyNetDiagCmd] = fakeResult{
			stdout: "ipt_drop=4/19 def_dev=br0\n",
		}
		sh.commands["sendcmd 1 DB p WANCIP 2>/dev/null"] = fakeResult{
			stdout: `<Row No="0"><DM name="WANCName" val="Bridge"/><DM name="ConnType" val="IP_Bridged"/></Row>`,
		}
		timeoutErr := errors.New("sshclient: cannot connect to 192.168.5.1:22: dial tcp 192.168.5.1:22: i/o timeout")

		// Desktop must NOT mention mobile dual-channel acceleration ("手机双网加速"),
		// and must include iptables drop counts and bridge mode.
		var deskEvents []Event
		desk := diagnoseSSHVerifyFailureForOS(context.Background(), sh, timeoutErr, "windows", func(ev Event) {
			deskEvents = append(deskEvents, ev)
		})
		if !strings.Contains(desk, "路由器端 :22 已监听") || !strings.Contains(desk, "ipt_drop=4/19") || !strings.Contains(desk, "mode=bridge(") || !strings.Contains(desk, "丢包 4") {
			t.Fatalf("unexpected desktop diag suffix: %q", desk)
		}
		if strings.Contains(desk, "手机双网加速") || strings.Contains(desk, "改用电脑端") {
			t.Fatalf("desktop diag must not claim mobile dual-channel: %q", desk)
		}
		if len(deskEvents) != 1 || deskEvents[0].Title != "路由器端 :22 已监听，但本机连接超时" || strings.Contains(deskEvents[0].Detail, "手机双网加速") {
			t.Fatalf("unexpected desktop emitted events: %+v", deskEvents)
		}

		// Android keeps mobile dual-channel hint alongside iptables & bridge diagnostics.
		android := diagnoseSSHVerifyFailureForOS(context.Background(), sh, timeoutErr, "android", nil)
		if !strings.Contains(android, "手机双网加速") || !strings.Contains(android, "ipt_drop=4/19") {
			t.Fatalf("unexpected android diag suffix: %q", android)
		}

		// iOS uses iOS-specific Local Network hint without Android dual-channel wording.
		ios := diagnoseSSHVerifyFailureForOS(context.Background(), sh, timeoutErr, "ios", nil)
		if !strings.Contains(ios, "本地网络权限") || strings.Contains(ios, "手机双网加速") {
			t.Fatalf("unexpected ios diag suffix: %q", ios)
		}
	})

	for _, listen := range []string{"127.0.0.1:22,", "[::1]:22,::1:22,", "192.168.5.1:2222,"} {
		sh := newFakeShell()
		sh.commands[sshVerifyDiagCmd] = fakeResult{stdout: "alive=yes listen=" + listen + " log=bind 0.0.0.0:22 failed"}
		got := diagnoseSSHVerifyFailure(context.Background(), sh, errors.New("i/o timeout"), nil)
		if !strings.Contains(got, "Dropbear 未监听 :22") {
			t.Fatalf("misclassified %q: %s", listen, got)
		}
	}
	for _, listen := range []string{"0.0.0.0:22", ":::22", "*:22", "127.0.0.1:22,192.168.5.1:22"} {
		if !sshListeningOnLAN("alive=yes listen=" + listen + " log=none") {
			t.Errorf("missed listener %q", listen)
		}
	}

	t.Run("not_listening_reports_dropbear_down", func(t *testing.T) {
		sh := newFakeShell()
		sh.commands[sshVerifyDiagCmd] = fakeResult{
			stdout: "alive=no pid=none br0=192.168.5.1 listen=none log=dropbear: failed to bind;\n",
		}
		got := diagnoseSSHVerifyFailure(context.Background(), sh, errors.New("connection refused"), nil)
		if !strings.Contains(got, "Dropbear 未监听 :22") || !strings.Contains(got, "failed to bind") {
			t.Fatalf("unexpected diag suffix: %q", got)
		}
	})

	t.Run("unrecognized_empty_output_returns_empty", func(t *testing.T) {
		sh := newFakeShell()
		if got := diagnoseSSHVerifyFailure(context.Background(), sh, errors.New("i/o timeout"), nil); got != "" {
			t.Fatalf("expected empty suffix on unrecognized output, got %q", got)
		}
	})
}

type closeSpyTransport struct {
	*pwFakeTransport
	closed bool
}

func (c *closeSpyTransport) Close() error {
	c.closed = true
	return nil
}

func TestWaitForPostRebootFlashReady(t *testing.T) {
	t.Run("retries_ro_until_rw_and_fails_if_permanently_ro", func(t *testing.T) {
		tr := newPWFakeTransport()
		calls := 0
		tr.onRun = func(cmd string) (string, string, int, error) {
			if cmd == postRebootFlashReadyCmd {
				calls++
				if calls < 3 {
					return "/status ro,relatime\nREADY\n", "", 0, nil
				}
				return "/status rw,relatime\nREADY\n", "", 0, nil
			}
			return "", "", 0, nil
		}
		deps := Deps{Sleep: func(context.Context, time.Duration) error { return nil }}
		got, err := waitForPostRebootFlashReady(context.Background(), tr, Request{}, deps, nil)
		if err != nil || got != tr || calls != 3 {
			t.Fatalf("got tr=%v calls=%d err=%v, want same transport after 3 attempts", got, calls, err)
		}

		permRO := newPWFakeTransport()
		permRO.onRun = func(cmd string) (string, string, int, error) {
			return "/Plugin ro,sync\nREADY\n", "", 0, nil
		}
		if _, err := waitForPostRebootFlashReady(context.Background(), permRO, Request{}, deps, nil); err == nil || !strings.Contains(err.Error(), "只读挂载") {
			t.Fatalf("expected read-only mount rejection, got %v", err)
		}
	})

	t.Run("reconnects_telnet_after_sync_timeout", func(t *testing.T) {
		first := &closeSpyTransport{pwFakeTransport: newPWFakeTransport()}
		first.onRun = func(cmd string) (string, string, int, error) {
			return "", "", 1, fmt.Errorf("%w after 20s", telnet.ErrTimeout)
		}
		second := newPWFakeTransport()
		second.onRun = func(cmd string) (string, string, int, error) {
			return "/Plugin rw,relatime\nREADY\n", "", 0, nil
		}
		dials := 0
		deps := Deps{
			OpenTelnet: func(context.Context, Request) (Transport, error) {
				dials++
				return second, nil
			},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		got, err := waitForPostRebootFlashReady(context.Background(), first, Request{}, deps, nil)
		if err != nil || got != second || dials != 1 || !first.closed {
			t.Fatalf("expected closed first + reconnect to second: got=%v dials=%d firstClosed=%v err=%v", got, dials, first.closed, err)
		}
	})
}
