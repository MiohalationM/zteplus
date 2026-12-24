package workflow

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type scriptedRescue struct {
	Transport
	t   *testing.T
	run func(string) (string, int)
}

func (s scriptedRescue) Run(ctx context.Context, cmd string) (string, string, int, error) {
	v, code := s.run(cmd)
	return v, "private-error", code, nil
}
func (s scriptedRescue) Close() error { return nil }

func TestSelectedPluginRescue(t *testing.T) {
	for _, lite := range []bool{false, true} {
		for _, action := range []PluginAction{PluginStop, PluginDelete, PluginRevoke, PluginRollback} {
			id := strings.Repeat("a", 32)
			if lite {
				id = "sample"
			}
			etag := strings.Repeat("b", 32)
			it := RescueItem{ID: id, ETag: etag, Version: "2", Running: true, Autostart: true, Authorized: true, Previous: "1", CanRollback: true}
			if lite {
				it.PreviousID = "former"
			}
			peer := RescueItem{ID: strings.Repeat("c", 32), ETag: etag, Version: "3", Running: true}
			count := 0
			tr := scriptedRescue{t: t, run: func(cmd string) (string, int) {
				count++
				if !strings.Contains(cmd, "ctl plugins") || strings.Contains(cmd, "/tmp/zteplus-lite/") != lite {
					t.Fatalf("invalid command %s", cmd)
				}
				if count == 2 && !strings.Contains(cmd, " "+string(action)+" "+id+" "+etag) {
					t.Fatal("missing id or stale state guard")
				}
				if count != 2 && !(strings.Contains(cmd, "ctl plugins\n") || strings.HasSuffix(cmd, "ctl plugins inventory")) {
					t.Fatal("missing status probe")
				}
				if count == 2 {
					it.ETag = strings.Repeat("e", 32)
					it.Running, it.Autostart = false, false
					it.Authorized = action == PluginStop
					if action == PluginRollback {
						it.Version = "1"
						if lite {
							it.ID = "former"
						}
					}
				}
				msg := map[string]any{"ready": true, "disabled": false, "extra": "private-text"}
				if lite {
					if action != PluginDelete || count == 1 {
						msg["item"] = it
					}
				} else {
					msg["plugins"] = map[string]int{"running": 1}
					items := []RescueItem{peer}
					if action != PluginDelete || count == 1 {
						items = append(items, it)
					}
					msg["items"] = items
				}
				b, _ := json.Marshal(msg)
				return string(b), 0
			}}
			result, _, err := rescueOne(context.Background(), tr, lite, action, id, etag)
			if err != nil || count != 3 || !lite && !result.find(peer.ID).Running {
				t.Fatalf("lite %t %s %d: %v", lite, action, count, err)
			}
			if action == PluginDelete && result.find(id) != nil {
				t.Fatal("delete did not stick")
			}
		}
	}
}

func TestRescueStopVerificationAndUnknownScope(t *testing.T) {
	for _, lite := range []bool{false, true} {
		for _, failure := range []string{"", "rules", "timeout"} {
			if lite && failure == "timeout" {
				continue
			}
			attempts := 0
			direct, disabled := false, false
			profile := "be5100"
			if lite {
				profile = "e2631"
			}
			stopped, verified, locked := false, false, false
			tr := scriptedRescue{t: t, run: func(cmd string) (string, int) {
				if strings.Contains(cmd, "/zteplus-lite/stop.sh") || strings.Contains(cmd, "dropbear") || strings.Contains(cmd, "ssh32") || strings.Contains(cmd, "slot.json") {
					t.Fatal("out of scope")
				}
				switch {
				case strings.Contains(cmd, "/proc/capability/boardtype"):
					if lite {
						return "E1630", 0
					}
					return "SR7100", 0
				case strings.Contains(cmd, "mkdir /tmp/.zteplus-maintenance"):
					locked = true
				case strings.Contains(cmd, "rmdir /tmp/.zteplus-maintenance"):
					locked = false
				case cmd == markerCommand(markerProbe, lite):
					if disabled {
						return "present", 0
					}
					return "absent", 0
				case cmd == markerCommand(strings.ReplaceAll(markerProbe, ".plugins-disabled", ".direct"), lite):
					if direct {
						return "present", 0
					}
					return "absent", 0
				case strings.Contains(cmd, "/stop.sh"):
					if !locked {
						t.Fatal("no lock")
					}
					stopped = true
				case strings.Contains(cmd, "/proc/self/stat") && !strings.Contains(cmd, "check_rules"):
					if !stopped {
						t.Fatal("missing stop")
					}
					verified = true
					if failure == "timeout" && strings.HasPrefix(cmd, "test -r /proc/self/stat") {
						attempts++
						return "", 1
					}
				case strings.Contains(cmd, "check_rules"):
					if failure == "rules" {
						return "", 1
					}
				case strings.HasPrefix(cmd, "df -k "):
					return "/dev/mtd 4096 512 3590 20% /Plugin", 0
				case strings.Contains(cmd, "set -C"):
					if !verified {
						t.Fatal("mutation without verified stop")
					}
					if strings.Contains(cmd, "config.json.direct") {
						direct = true
					} else {
						disabled = true
					}
				case strings.Contains(cmd, "grep -q -F '.direct'"), strings.Contains(cmd, "zteplus-watchdog-cleanup.sh"), strings.Contains(cmd, "iptables"):
				default:
					t.Fatalf("unexpected command %s", cmd)
				}
				return "", 0
			}}
			got, err := RescuePlugins(context.Background(), Request{ProfileID: profile, Host: "router.test"}, Deps{OpenSSH: func(context.Context, Request) (Transport, error) { return tr, nil }}, PluginDirect, nil)
			if err != nil || locked || !verified || !direct || !disabled || got.Partial != (failure != "") {
				t.Fatalf("%t %s %+v %v", lite, failure, got, err)
			}
			if failure == "timeout" && (attempts != 25 || !strings.Contains(got.Summary, "进程停止未确认") || !strings.Contains(got.Summary, "已确认接管规则清零") || !strings.Contains(got.Summary, "已保留下次启动")) {
				t.Fatal(attempts, got.Summary)
			}
		}
	}
}

func TestRescueCannotActOnStaleOrUntrustedSelection(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, tc := range []struct {
		action         PluginAction
		selected, etag string
		probe          bool
	}{
		{PluginDelete, id + ";bad", id, false},
		{PluginRollback, id, id + " ", false},
		{PluginDelete, id, strings.Repeat("c", 32), true},
		{PluginRollback, id, id, true},
		{PluginAction("install"), id, id, false},
	} {
		probes := 0
		tr := scriptedRescue{run: func(cmd string) (string, int) {
			if !strings.Contains(cmd, "ctl plugins\n") {
				t.Fatal("unexpected mutation")
			}
			probes++
			return `{"disabled":false,"ready":true,"plugins":{"running":0},"items":[{"id":"` + id + `","etag":"` + id + `","version":"1","autostart":false,"authorized":false,"trial":false,"running":false}]}`, 0
		}}
		var err error
		if tc.probe {
			_, _, err = rescueOne(context.Background(), tr, false, tc.action, tc.selected, tc.etag)
		} else {
			_, err = rescueControl(context.Background(), tr, false, tc.action, tc.selected, tc.etag)
		}
		if err == nil || tc.probe != (probes == 1) {
			t.Fatalf("invalid target accepted: %s", tc.action)
		}
	}
}

func TestRestartRequiresBothLatchesAndCompletedInstall(t *testing.T) {
	for _, lite := range []bool{false, true} {
		profile := "be5100"
		if lite {
			profile = "e2631"
		}
		p, err := resolveProfile(profile)
		if err != nil {
			t.Fatal(err)
		}
		for _, phase := range []string{"direct-missing", "marker-missing", "pending", "ok"} {
			launches := 0
			tr := scriptedRescue{run: func(cmd string) (string, int) {
				switch {
				case cmd == markerCommand(strings.ReplaceAll(markerProbe, ".plugins-disabled", ".direct"), lite):
					if phase == "direct-missing" {
						return "absent", 0
					}
					return "present", 0
				case cmd == markerCommand(markerProbe, lite):
					return "present", 0
				case strings.Contains(cmd, "/proc/self/stat") && !strings.Contains(cmd, "check_rules"):
					return "", 0
				case strings.Contains(cmd, "rm -f "):
					if strings.Contains(cmd, ".plugins-disabled && sync") || strings.Contains(cmd, "/zteplus-lite/start.sh") ||
						!strings.Contains(cmd, "config.json.direct && sync") || !strings.Contains(cmd, "exit 4") {
						t.Fatal("unsafe restart")
					}
					if phase == "pending" {
						return "", 4
					}
					launches++
					return "", 0
				case strings.Contains(cmd, "ctl plugins"):
					return `{"disabled":true,"ready":false,"plugins":{"running":0},"items":[]}`, 0
				}
				t.Fatal("unexpected rescue operation")
				return "", 1
			}}
			result, err := rescueDirect(context.Background(), tr, p, PluginRestart, phase != "marker-missing")
			if phase == "ok" {
				if err != nil || launches != 1 || !result.Online || !result.Marker || *result.Running != 0 {
					t.Fatal("failed valid restart")
				}
			} else if err == nil || launches != 0 {
				t.Fatal("restarted without guards")
			}
		}
	}
}

func TestRescueScriptPluginProbes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires POSIX sh")
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		for name, script := range map[string]string{"directProbe": directProbe, "liteStoppedCheck": liteStoppedCheck} {
			cmd := exec.Command(bash, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("bash -n %s: %v\n%s", name, err, out)
			}
		}
	}
	if !strings.Contains(directProbe, `^/[^[:space:]]*/rpkg-v1/`) || !strings.Contains(liteStoppedCheck, `*/rpkg-v1/*`) || !strings.Contains(liteStoppedCheck, `/*/rpkg-v1/*`) {
		t.Fatal("missing rpkg-v1 script probe guards")
	}

	makeProc := func(t *testing.T, cmdline string) string {
		t.Helper()
		dir := t.TempDir()
		procDir := filepath.Join(dir, "1")
		if err := os.MkdirAll(procDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procDir, "stat"), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procDir, "cmdline"), []byte(cmdline), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/bin/sh", filepath.Join(procDir, "exe")); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	for _, tc := range []struct {
		name    string
		exe     string
		cmdline string
		wantRC  int
	}{
		{name: "clean-sh", exe: "/bin/sh", cmdline: "/bin/sh\x00-c\x00sleep 10\x00", wantRC: 0},
		{name: "self-probe", exe: "/bin/sh", cmdline: "/bin/sh\x00-c\x00" + directProbe + "\x00", wantRC: 0},
		{name: "full-script-plugin", exe: "/bin/sh", cmdline: "/bin/sh\x00/Plugin/zteplus/rpkg-v1/sample-svc/pkg/bin/run.sh\x00", wantRC: 2},
		{name: "lite-script-plugin", exe: "/bin/sh", cmdline: "/bin/sh\x00/status/zteplus-lite/rpkg-v1/pkg/bin/run.sh\x00", wantRC: 2},
		{name: "busybox-script-plugin", exe: "/bin/busybox", cmdline: "sh\x00/Plugin/zteplus/rpkg-v1/pkg/bin/run.sh\x00", wantRC: 2},
	} {
		t.Run("directProbe/"+tc.name, func(t *testing.T) {
			dir := makeProc(t, tc.cmdline)
			stubs := "readlink(){ printf '%s\\n' '" + tc.exe + "'; }\niptables(){ :; }\nip6tables(){ :; }\n"
			probe := strings.ReplaceAll(strings.ReplaceAll(directProbe, "/proc/self/stat", "./1/stat"), "/proc/", "./")
			c := exec.Command(shell, "-c", stubs+probe)
			c.Dir = dir
			err := c.Run()
			gotRC := 0
			if err != nil {
				exitErr, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatal(err)
				}
				gotRC = exitErr.ExitCode()
			}
			if gotRC != tc.wantRC {
				t.Fatalf("got rc=%d, want %d", gotRC, tc.wantRC)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		exe     string
		cmdline string
		wantOK  bool
	}{
		{name: "clean-sh", exe: "/bin/sh", cmdline: "/bin/sh\x00-c\x00sleep 10\x00", wantOK: true},
		{name: "self-probe", exe: "/bin/sh", cmdline: "/bin/sh\x00-c\x00" + liteStoppedCheck + "\x00", wantOK: true},
		{name: "exe-tmp-rpkg", exe: "/tmp/zteplus-lite/rpkg-v1/pkg/bin/main", cmdline: "main\x00", wantOK: false},
		{name: "exe-status-rpkg", exe: "/status/zteplus-lite/rpkg-v1/pkg/bin/main", cmdline: "main\x00", wantOK: false},
		{name: "script-status-rpkg", exe: "/bin/sh", cmdline: "/bin/sh\x00/status/zteplus-lite/rpkg-v1/pkg/bin/run.sh\x00", wantOK: false},
		{name: "script-supervise", exe: "/bin/sh", cmdline: "/bin/sh\x00/tmp/zteplus-lite/supervise.sh\x00", wantOK: false},
	} {
		t.Run("liteStoppedCheck/"+tc.name, func(t *testing.T) {
			dir := makeProc(t, tc.cmdline)
			stubs := "readlink(){ printf '%s\\n' '" + tc.exe + "'; }\n"
			probe := strings.ReplaceAll(strings.ReplaceAll(liteStoppedCheck, "/proc/self/cmdline", "./1/cmdline"), "/proc/", "./")
			c := exec.Command(shell, "-c", stubs+probe)
			c.Dir = dir
			err := c.Run()
			if (err == nil) != tc.wantOK {
				t.Fatalf("got err=%v, wantOK=%v", err, tc.wantOK)
			}
		})
	}

	// Simulate BusyBox v1.17.2 without readlink and without grep -x: PATH holds
	// only ls, tr, and sed; /proc/<pid>/exe is resolved via `ls -l` symlinks.
	minBin := t.TempDir()
	for _, tool := range []string{"ls", "tr", "sed"} {
		src, lookErr := exec.LookPath(tool)
		if lookErr != nil {
			t.Skipf("requires %s in PATH: %v", tool, lookErr)
		}
		if err := os.Symlink(src, filepath.Join(minBin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		exe     string
		cmdline string
		wantOK  bool
	}{
		{name: "clean-sh", exe: "/bin/sh", cmdline: "/bin/sh\x00-c\x00sleep 10\x00", wantOK: true},
		{name: "self-probe", exe: "/bin/sh", cmdline: "/bin/sh\x00-c\x00" + liteStoppedCheck + "\x00", wantOK: true},
		{name: "exe-lite", exe: "/tmp/zteplus-lite/bin/zteplus-lite", cmdline: "zteplus-lite\x00", wantOK: false},
		{name: "exe-status-rpkg", exe: "/status/zteplus-lite/rpkg-v1/pkg/bin/main", cmdline: "main\x00", wantOK: false},
		{name: "script-status-rpkg", exe: "/bin/sh", cmdline: "/bin/sh\x00/status/zteplus-lite/rpkg-v1/pkg/bin/run.sh\x00", wantOK: false},
		{name: "script-supervise", exe: "/bin/sh", cmdline: "/bin/sh\x00/tmp/zteplus-lite/supervise.sh\x00", wantOK: false},
	} {
		t.Run("liteStoppedCheck/no-readlink-no-grep/"+tc.name, func(t *testing.T) {
			dir := makeProc(t, tc.cmdline)
			_ = os.Remove(filepath.Join(dir, "1", "exe"))
			if err := os.Symlink(tc.exe, filepath.Join(dir, "1", "exe")); err != nil {
				t.Fatal(err)
			}
			probe := strings.ReplaceAll(strings.ReplaceAll(liteStoppedCheck, "/proc/self/cmdline", "./1/cmdline"), "/proc/", "./")
			c := exec.Command(shell, "-c", probe)
			c.Dir = dir
			c.Env = []string{"PATH=" + minBin}
			err := c.Run()
			if (err == nil) != tc.wantOK {
				t.Fatalf("no-readlink/no-grep got err=%v, wantOK=%v", err, tc.wantOK)
			}
		})
	}
}

func TestLiteStoppedCheckWithoutReadlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires POSIX sh")
	}

	tools := t.TempDir()
	for _, name := range []string{"tr", "sed", "grep"} {
		tool, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("requires %s", name)
		}
		if err := os.Symlink(tool, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name    string
		cmdline string
		wantOK  bool
	}{
		{name: "clean", cmdline: "/bin/sh\x00-c\x00sleep 10\x00", wantOK: true},
		{name: "daemon", cmdline: "/tmp/zteplus-lite/bin/zteplus-lite\x00", wantOK: false},
		{name: "supervisor", cmdline: "/bin/sh\x00/tmp/zteplus-lite/supervise.sh\x00", wantOK: false},
		{name: "plugin", cmdline: "/bin/sh\x00/tmp/zteplus-lite/rpkg-v1/pkg/bin/run.sh\x00", wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			procDir := filepath.Join(dir, "1")
			if err := os.MkdirAll(procDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(procDir, "cmdline"), []byte(tc.cmdline), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/bin/sh", filepath.Join(procDir, "exe")); err != nil {
				t.Fatal(err)
			}

			probe := strings.ReplaceAll(strings.ReplaceAll(liteStoppedCheck, "/proc/self/cmdline", "./1/cmdline"), "/proc/", "./")
			c := exec.Command(shell, "-c", probe)
			c.Dir = dir
			// Only the scanner's required applets are on PATH: readlink is absent.
			c.Env = []string{"PATH=" + tools}
			err := c.Run()
			if (err == nil) != tc.wantOK {
				t.Fatalf("got err=%v, wantOK=%v", err, tc.wantOK)
			}
		})
	}
}
