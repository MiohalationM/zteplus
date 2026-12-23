package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"zteplus-companion/core/sshclient"
)

type rescueShell struct {
	t                                                 *testing.T
	marker, offline, closed, refused, timeout, reopen bool
	markerWrites, ctlPOST, ctlGET                     int
	free                                              int
}

func (s *rescueShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	s.t.Helper()
	for _, denied := range []string{"rm ", "kill", "reboot", "init.sh", "plugins.json", "authorized_keys", "sendcmd", "telnet", "config.bin"} {
		if strings.Contains(cmd, denied) {
			s.t.Fatalf("unexpected rescue command %q", cmd)
		}
	}
	switch {
	case strings.Contains(cmd, "/proc/capability/boardtype"):
		return "SR7100", "", 0, nil
	case strings.Contains(cmd, ".zteplus-maintenance"), strings.Contains(cmd, "/proc/self/stat"):
		return "", "", 0, nil
	case cmd == strings.ReplaceAll(markerProbe, ".plugins-disabled", ".direct"):
		return "absent", "", 0, nil
	case cmd == markerProbe:
		if s.marker {
			return "present\n", "", 0, nil
		}
		return "absent\n", "", 0, nil
	case strings.Contains(cmd, "ctl plugins"):
		if _, ok := ctx.Deadline(); !ok {
			s.t.Fatal("ctl request lacks deadline")
		}
		if !strings.Contains(cmd, runtimeDir+"/bin/zteplus") || !strings.Contains(cmd, QDUUZteplusELF) {
			s.t.Fatal("missing full installation layout")
		}
		if s.offline {
			return "", "private", 46, nil
		}
		if s.timeout {
			return "", "private", 1, context.DeadlineExceeded
		}
		if s.refused {
			return `{"error":"private"}`, "private", 1, nil
		}
		switch {
		case strings.Contains(cmd, "ctl plugins disable-all\n"):
			s.ctlPOST++
			s.marker = true
		case strings.Contains(cmd, "ctl plugins recover\n"):
			s.ctlPOST++
			s.marker = false
		case strings.Contains(cmd, "ctl plugins\n"):
			s.ctlGET++
			if s.reopen {
				s.marker = false
			}
		default:
			s.t.Fatal("unexpected ctl invocation")
		}
		return fmt.Sprintf(`{"disabled":%t,"ready":%t,"plugins":{"installed":2,"running":0},"reason":"private"}`, s.marker, !s.marker), "", 0, nil
	case strings.HasPrefix(cmd, "df -k "):
		return fmt.Sprintf("/dev/mtd 4096 512 %d 20%% /Plugin\n", s.free), "", 0, nil
	case cmd == createMarker:
		s.markerWrites++
		s.marker = true
		return "", "", 0, nil
	}
	s.t.Fatalf("unexpected request %q", cmd)
	return "", "", 1, nil
}

func (s *rescueShell) Close() error { s.closed = true; return nil }
func (s *rescueShell) UploadBytes(context.Context, string, []byte, uint32) error {
	s.t.Fatal("unexpected upload")
	return nil
}
func (s *rescueShell) DownloadBytes(context.Context, string) ([]byte, error) {
	s.t.Fatal("reading raw settings")
	return nil, nil
}

func (s *rescueShell) execute(action PluginAction) (*PluginRescueResult, error) {
	s.t.Helper()
	deps := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return s, nil }}
	result, err := RescuePlugins(context.Background(), Request{Host: "router.test"}, deps, action, func(e Event) {
		if strings.Contains(e.Title+e.Detail, "private") {
			s.t.Fatal("raw response in progress event")
		}
	})
	blob, _ := json.Marshal(result)
	if strings.Contains(string(blob), "private") || err != nil && strings.Contains(err.Error(), "private") {
		s.t.Fatal("untrusted detail exposed")
	}
	if !s.closed {
		s.t.Fatal("SSH connection leak")
	}
	return result, err
}

func TestPluginRescueLive(t *testing.T) {
	for _, action := range []PluginAction{PluginStatus, PluginDisableAll, PluginRecover} {
		t.Run(string(action), func(t *testing.T) {
			sh := &rescueShell{t: t, marker: action == PluginRecover}
			got, err := sh.execute(action)
			if err != nil {
				t.Fatal(err)
			}
			wantPOST := 1
			if action == PluginStatus {
				wantPOST = 0
			}
			if sh.markerWrites != 0 || sh.ctlPOST != wantPOST || sh.ctlGET != 1 || !got.Online || got.Partial || got.Running == nil || *got.Running != 0 || got.Disabled == nil || *got.Disabled != (action == PluginDisableAll) || got.Marker != *got.Disabled {
				t.Fatalf("unverified result %+v", got)
			}
		})
	}
}

func TestPluginRescueOfflineLatch(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		sh := &rescueShell{t: t, offline: !timeout, timeout: timeout, free: 2564}
		got, err := sh.execute(PluginStatus)
		if err != nil || got.Marker || !got.Partial || sh.markerWrites != 0 {
			t.Fatal("read-only probe changed marker")
		}
		for i := 0; i < 2; i++ {
			got, err = sh.execute(PluginDisableAll)
			if timeout {
				if err == nil || sh.markerWrites != 0 {
					t.Fatal("replayed timed out mutation")
				}
				continue
			}
			if err != nil || !got.Partial || !got.Marker || got.Online || got.Disabled != nil || got.Running != nil || sh.markerWrites != 1 {
				t.Fatalf("offline stop claimed too much %+v %v", got, err)
			}
		}
		if timeout {
			continue
		}
		if _, err := sh.execute(PluginRecover); !errors.Is(err, errCtlOffline) || !sh.marker || sh.markerWrites != 1 {
			t.Fatal("offline recovery bypassed the daemon")
		}
	}
}

func TestPluginRescueFailsClosed(t *testing.T) {
	low := &rescueShell{t: t, offline: true, free: 2563}
	if _, err := low.execute(PluginDisableAll); !errors.Is(err, ErrFlashFloor) || low.markerWrites != 0 {
		t.Fatal("flash reserve not enforced")
	}
	refused := &rescueShell{t: t, refused: true, free: 5000}
	if _, err := refused.execute(PluginDisableAll); !errors.Is(err, errCtlRejected) || refused.markerWrites != 0 {
		t.Fatal("control rejection bypassed")
	}
	interrupted := &rescueShell{t: t, reopen: true}
	if _, err := interrupted.execute(PluginDisableAll); !errors.Is(err, errCtlRejected) {
		t.Fatal("lost latch accepted")
	}
	bad := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { t.Fatal("attempted SSH"); return nil, nil }}
	for _, req := range []Request{{Host: "router.test", ProfileID: "unknown"}, {}} {
		if _, err := RescuePlugins(context.Background(), req, bad, PluginDisableAll, nil); err == nil {
			t.Fatal("invalid request")
		}
	}
	if _, err := RescuePlugins(context.Background(), Request{Host: "router.test"}, bad, "recover;echo", nil); err == nil {
		t.Fatal("arbitrary action")
	}
	keys := Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return nil, sshclient.ErrHostKeyChanged }}
	if _, err := RescuePlugins(context.Background(), Request{Host: "router.test"}, keys, PluginDisableAll, nil); !errors.Is(err, sshclient.ErrHostKeyChanged) {
		t.Fatal("lost host key warning")
	}
}

// Exercise the fixed script in a synthetic tree, never the device paths.
// Stub sync so the test has no effect outside this temporary directory.
func TestPluginMarkerScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires POSIX sh")
	}
	temp := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(temp, "Plugin/zteplus/config"), 0700))
	config := filepath.Join(temp, "Plugin/zteplus/config/config.json")
	marker := config + ".plugins-disabled"
	must(os.WriteFile(config, []byte("{}"), 0600))
	run := func(command string) (string, error) {
		t.Helper()
		text := "sync() { :; }\n" + strings.ReplaceAll(command, PluginRoot, "./Plugin")
		cmd := exec.Command(shell, "-c", text)
		cmd.Dir = temp
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	if state, err := run(markerProbe); err != nil || state != "absent" {
		t.Fatal("incorrect initial state")
	}
	_, err = run(createMarker)
	must(err)
	if state, err := run(markerProbe); err != nil || state != "present" {
		t.Fatal("missing marker")
	}
	if info, err := os.Stat(marker); err != nil || info.Mode() != 0600 {
		t.Fatal("insecure marker permissions")
	}
	must(os.WriteFile(marker, []byte("existing"), 0600))
	_, err = run(createMarker)
	must(err)
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "existing" {
		t.Fatal("marker overwritten")
	}
	must(os.Rename(marker, marker+".saved"))
	must(os.Symlink(config, marker))
	if _, err := run(createMarker); err == nil {
		t.Fatal("linked marker accepted")
	}
	if raw, err := os.ReadFile(config); err != nil || string(raw) != "{}" {
		t.Fatal("config modified")
	}
}

func TestPluginRepairHandsOffOTADirectLatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires POSIX sh")
	}
	for _, phase := range []string{"direct", "both", "normal", "invalid", "interrupted"} {
		dir := t.TempDir()
		file := func(suffix string) string { return filepath.Join(dir, "config.json"+suffix) }
		write := func(suffix string) {
			if err := os.WriteFile(file(suffix), []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		write(".installing")
		if phase != "normal" {
			write(".direct")
		}
		if phase == "both" {
			write(".plugins-disabled")
		}
		if phase == "invalid" {
			if err := os.Symlink(file(".installing"), file(".plugins-disabled")); err != nil {
				t.Fatal(err)
			}
		}
		tr := scriptedRescue{run: func(command string) (string, int) {
			cmd := "sync(){ :; }\n"
			if phase == "interrupted" {
				cmd = "n=0; sync(){ n=$((n+1)); [ $n -ne 2 ]; }\n"
			}
			command = strings.ReplaceAll(command, ConfigPath, "./config.json")
			if strings.Contains(command, "/Plugin") {
				t.Fatal("unexpected target")
			}
			c := exec.Command(shell, "-c", cmd+command)
			c.Dir = dir
			if e := c.Run(); e != nil {
				return "", 1
			}
			return "", 0
		}}
		err := finishInstall(context.Background(), tr, true)
		exists := func(s string) bool { _, e := os.Lstat(file(s)); return e == nil }
		failed := phase == "invalid" || phase == "interrupted"
		if (err != nil) != failed || exists(".installing") != failed || exists(".plugins-disabled") != (phase != "normal") || exists(".direct") != (phase == "invalid") {
			t.Fatalf("bad repair handoff %s: %v", phase, err)
		}
	}
}

func TestDirectProbeWithoutReadlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires POSIX sh")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "1/stat"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("fixture", filepath.Join(dir, "1/exe")); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"clean", "plugin", "unreadable", "partial", "paused"} {
		// Exercise the BusyBox fallback without reading the local process table
		// or calling a real system firewall utility.
		stubs := `PATH=
ls(){ printf 'exe -> %s\n' /usr/bin/fixture; }
iptables(){ :; }
ip6tables(){ :; }
`
		switch phase {
		case "plugin":
			stubs += "ls(){ printf 'exe -> %s\\n' /var/run/zteplus/rpkg-v1/fixture; }\n"
		case "unreadable":
			stubs += "ls(){ return 1; }; wc(){ echo 1; }\n"
			if err := os.WriteFile(filepath.Join(dir, "1/cmdline"), []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		case "partial":
			stubs += "ip6tables(){ return 1; }\n"
		case "paused":
			stubs += "iptables(){ echo ZTEPLUS_PAUSED; }\n"
		}
		probe := strings.ReplaceAll(strings.ReplaceAll(directProbe, "/proc/self/stat", "./1/stat"), "/proc/", "./")
		c := exec.Command(shell, "-c", stubs+probe)
		c.Dir = dir
		if e := c.Run(); (e == nil) != (phase == "clean") {
			t.Fatal("unexpected result", phase, e)
		}
	}
}
