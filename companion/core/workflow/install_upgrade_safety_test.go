package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

// Simulate an interrupted earlier install that left user rules but no config.
// Auto mode can regenerate a missing config without replacing the rule file.
func TestAutoInstallKeepsExistingRulesWithoutConfig(t *testing.T) {
	t.Run("full", func(t *testing.T) {
		env := newTestEnv(t)
		daemon, _ := installFixtures(t)
		rules := []byte("example.test\n")
		env.shell.files[RulesDir+"/ads.txt"] = rules
		env.shell.onRun = func(cmd string) {
			if strings.Contains(cmd, AppDir+"/start.sh") {
				env.openPorts[ConsolePort] = true
			}
		}
		res, err := InstallZTEPlus(context.Background(), env.req(), env.deps,
			InstallOptions{ZteplusXZPath: daemon, ConfigMode: "auto"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.ConfigPreserved || len(env.shell.files[ConfigPath]) == 0 {
			t.Fatal("expected a fresh config")
		}
		if env.shell.uploadedIndex(RulesDir+"/ads.txt") >= 0 || !bytes.Equal(env.shell.files[RulesDir+"/ads.txt"], rules) {
			t.Fatal("auto install overwrote existing rules")
		}
	})

	t.Run("lite", func(t *testing.T) {
		sh := newLiteFakeShell(5 * 1024)
		rules, err := gzipBytes([]byte("example.test\n"))
		if err != nil {
			t.Fatal(err)
		}
		sh.files[LiteAdsGZPath] = rules
		profile, _ := ztecfg.ProfileByID("e2631")
		daemon := filepath.Join(t.TempDir(), "zteplus-lite-arm5.xz")
		xz := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36}
		if err := os.WriteFile(daemon, xz, 0o600); err != nil {
			t.Fatal(err)
		}
		deps := Deps{
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		}
		res, err := installZTEPlusLite(context.Background(), Request{Host: "router.test", ProfileID: profile.ID, WorkDir: t.TempDir()},
			deps, InstallOptions{ZteplusXZPath: daemon, ConfigMode: "auto"}, profile, &BackupResult{Dir: t.TempDir()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.ConfigPreserved || len(sh.files[LiteConfigPath]) == 0 || !bytes.Equal(sh.files[LiteAdsGZPath], rules) {
			t.Fatal("Lite must create a fresh config and retain existing rules")
		}
		want := liteInstallFlashPeak(int64(len(xz)), int64(len(sh.files[LiteCAGZPath])), 0)
		if res.BudgetBytes != want {
			t.Fatalf("preserved rules were charged again: peak %d, want %d", res.BudgetBytes, want)
		}
	})
}

// Execute the actual transactional scripts in a temporary directory, making
// hard links unavailable. df is simulated and never probes the local disk.
func TestInstallCopyFallbackPeak(t *testing.T) {
	if _, err := exec.LookPath("/bin/sh"); err != nil {
		t.Skip("requires a POSIX shell")
	}
	for _, tc := range []struct {
		name, available string
		binary, wantOK  bool
	}{
		{"staged binary plus old backup exceeds floor", "2561", true, false},
		{"staged binary already in df", "2562", true, true},
		{"future upload and backup exceed floor", "2563", false, false},
		{"future upload and backup fit", "2564", false, true},
		{"unknown filesystem usage", "unknown", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "current")
			old, next := bytes.Repeat([]byte("1"), 2048), bytes.Repeat([]byte("2"), 2048)
			if err := os.WriteFile(p, old, 0o600); err != nil {
				t.Fatal(err)
			}
			sh := newFakeShell()
			var err error
			if tc.binary {
				_, err = uploadStagedBinary(context.Background(), sh, p, p+".sha256", "current", next, AssetDigest(next), "abcd")
				for _, path := range []string{p + ".new", p + ".sha256.new"} {
					if e := os.WriteFile(path, next, 0o600); e != nil {
						t.Fatal(e)
					}
				}
			} else {
				_, err = uploadTransactionalFile(context.Background(), sh, p, next, 0o600, "abcd")
			}
			if err != nil {
				t.Fatal(err)
			}
			script := fmt.Sprintf("ln() { return 1; }; sync() { :; }; df() { echo 'fs 8192 0 %s 50%% .'; }; ", tc.available)
			script += sh.seen[len(sh.seen)-1]
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.wantOK {
				t.Fatalf("backup error %v, output %s", err, out)
			}
			backup, err := os.ReadFile(p + ".install-bak-abcd")
			if tc.wantOK && (err != nil || !bytes.Equal(old, backup)) {
				t.Fatal("rollback copy missing")
			}
			if !tc.wantOK {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unexpected fallback copy")
				}
				if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, old) {
					t.Fatal("old data lost on refusal")
				}
			}
		})
	}
}

type directUpgradeTransport struct {
	*sr7011FakeShell
	backupIssue string
	afterWrite  int64
}

func (tr *directUpgradeTransport) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "echo \"$ep $es $em\"") {
		switch tr.backupIssue {
		case "failed":
			return "", "hard link unavailable", 1, nil
		case "incomplete":
			return "1 1\n", "", 0, nil
		}
	}
	if tr.afterWrite > 0 && strings.Contains(cmd, "mv -f "+shellQuote(QDUUZteplusELF+".new")) {
		tr.pluginFreeBytes = tr.afterWrite
	}
	return tr.sr7011FakeShell.Run(ctx, cmd)
}

func TestDirectELFUpgradeKeepsPreviousGeneration(t *testing.T) {
	const pending = 512 * 1024
	for _, tc := range []struct {
		name, backupIssue string
		free, afterWrite  int64
	}{
		{"must not reclaim active ELF", "", 10 * MiB, 0},
		{"new ELF fits but pending assets do not", "", 11 * MiB, 0},
		{"hard link failure", "failed", 16 * MiB, 0},
		{"unknown backup state", "incomplete", 16 * MiB, 0},
		{"unexpected JFFS2 usage leaves too little for assets", "", 16 * MiB, FlashFloorBytes + pending - 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			tr := &directUpgradeTransport{newSR7011FakeShell(), tc.backupIssue, tc.afterWrite}
			tr.pluginFreeBytes = tc.free
			tr.decompressedSize[QDUUStageDir+"/"+ZteplusXZ] = 12 * MiB
			old := bytes.Repeat([]byte{1}, 3*MiB)
			tr.files[QDUUZteplusELF] = old
			tr.files[QDUUZteplusSHA] = []byte("old digest")
			pf := &installPreflightState{daemon: []byte("new archive")}
			_, swaps, err := installDirectFlashELFs(ctx, tr, pf, pending, "a1b2c3d4", nil)
			if err == nil || tc.backupIssue == "" && !errors.Is(err, ErrFlashFloor) {
				t.Fatalf("unsafe upgrade: got %v", err)
			}
			if tc.afterWrite == 0 && (len(swaps) != 0 || strings.Contains(strings.Join(tr.cmds, "\n"), " > "+shellQuote(QDUUZteplusELF+".new"))) {
				t.Fatal("started replacing old files without a verified rollback or space for all pending files")
			}
			rollbackSwappedBinaries(ctx, tr, swaps)
			if !bytes.Equal(tr.files[QDUUZteplusELF], old) || string(tr.files[QDUUZteplusSHA]) != "old digest" {
				t.Fatal("lost the old executable or digest")
			}
		})
	}
}
