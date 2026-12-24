package workflow

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
