package workflow

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"zteplus-companion/core/ztecfg"
)

var liteResidualFiles = []string{LiteDir + "/rpkg-v1/slot.json", LiteDir + "/rpkg-v1/fixture.cfg", LiteConfigPath + ".plugins-disabled", LiteConfigPath + ".direct", litePendingPath, LiteDir + "/.previous/config.json", LiteRunDir + "/rpkg-v1/fixture/main", LiteRunDir + "/.ctl/plugins"}

func TestLiteJournalInterrupted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX shell")
	}
	for _, phase := range []string{"stage", "candidate", "rollback", "confirmed"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			script := func(command string) {
				t.Helper()
				command = strings.ReplaceAll(command, LiteDir, ".")
				command = strings.ReplaceAll(command, "sync", ":") // never flush the test machine
				c := exec.Command("/bin/sh", "-c", command)
				c.Dir = dir
				if out, e := c.CombinedOutput(); e != nil {
					t.Fatalf("journal command: %s %v", out, e)
				}
			}
			write := func(name, value string) {
				t.Helper()
				if e := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if err := os.Mkdir(filepath.Join(dir, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			write("bin/zteplus-lite.xz", "original")
			write("config.json", "settings")
			write("config.json.direct", "1")
			write("config.json.plugins-disabled", "1")
			script(liteStageCmd("bin/zteplus-lite.xz install-record.json"))
			if _, e := os.Stat(filepath.Join(dir, "config.json.pending")); e != nil {
				t.Fatal(e)
			}
			if phase != "stage" {
				write("bin/zteplus-lite.xz", "new")
				write("install-record.json", "record")
				script(liteRetireDirectCmd)
			}
			if phase == "rollback" {
				script("mv -f .previous/bin/zteplus-lite.xz bin/zteplus-lite.xz")
			}
			expected := "original"
			if phase == "confirmed" {
				script(liteCommitCmd)
				expected = "new"
			} else {
				script(liteUndoCmd)
				if _, e := os.Stat(filepath.Join(dir, "install-record.json")); !os.IsNotExist(e) {
					t.Fatal("uncommitted record remains")
				}
			}
			if _, e := os.Stat(filepath.Join(dir, "config.json.pending")); !os.IsNotExist(e) {
				t.Fatal("pending remains")
			}
			if _, e := os.Stat(filepath.Join(dir, "config.json.direct")); os.IsNotExist(e) != (phase == "confirmed") {
				t.Fatal("direct marker retired before commit")
			}
			if _, e := os.Stat(filepath.Join(dir, "config.json.plugins-disabled")); e != nil {
				t.Fatal("plugin grant could revive")
			}
			for file, value := range map[string]string{"bin/zteplus-lite.xz": expected, "config.json": "settings"} {
				if b, e := os.ReadFile(filepath.Join(dir, file)); e != nil || string(b) != value {
					t.Fatal(file, e)
				}
			}
		})
	}
}

func TestLiteStopUnconfirmedNeverUninstalls(t *testing.T) {
	s := &rollbackSimShell{liteFakeShell: newLiteFakeShell(6 * 1024), failCmdSub: liteStoppedCheck}
	for _, p := range liteResidualFiles {
		s.files[p] = []byte("fixture")
	}
	p, _ := ztecfg.ProfileByID("e2631")
	res, _, e := runLiteRestoreCore(context.Background(), s, Request{WorkDir: t.TempDir()}, Deps{}, RestoreOptions{Tier: RestoreStandard}, p, false, nil, nil)
	if e == nil || !res.Partial || !res.SSHKept {
		t.Fatalf("unsafe result %v %v", res, e)
	}
	for _, p := range liteResidualFiles {
		if len(s.files[p]) == 0 {
			t.Fatal("changed files despite missing stop", p)
		}
	}
}

func TestLitePendingRestoresOnceWithoutInstalling(t *testing.T) {
	s := newLiteFakeShell(5 * 1024)
	s.files[LiteBinaryXZ] = []byte("original")
	if _, _, _, e := s.Run(context.Background(), liteStageCmd("bin/zteplus-lite.xz")); e != nil {
		t.Fatal(e)
	}
	s.files[LiteBinaryXZ] = []byte("candidate")
	if checkLitePending(context.Background(), s) == nil || string(s.files[LiteBinaryXZ]) != "original" {
		t.Fatal("interrupted transaction must stop after undo")
	}
	if e := checkLitePending(context.Background(), s); e != nil {
		t.Fatal(e)
	}
}

func TestLiteMasterBootGates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX shell")
	}
	for _, marker := range []string{"direct", "pending", "plugins-disabled", ""} {
		dir := t.TempDir()
		for _, part := range []string{"ssh", "bin"} {
			if err := os.Mkdir(filepath.Join(dir, part), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, part, "start.sh"), []byte("echo "+part+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if marker != "" {
			if err := os.WriteFile(filepath.Join(dir, "config.json."+marker), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(liteMasterStartScript, LiteDir, "."))
		cmd.Dir = dir
		b, e := cmd.CombinedOutput()
		want := "ssh\n"
		if marker == "" || marker == "plugins-disabled" {
			want += "bin\n"
		}
		if e != nil || string(b) != want {
			t.Fatalf("marker %q: got %q %v", marker, b, e)
		}
	}
}
