package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProcMountsHasDevtmpfs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "devtmpfs_mounted_over_dev",
			raw: "mtdblock9 / jffs2 ro,relatime 0 0\n" +
				"devtmpfs /dev devtmpfs rw,relatime,size=200000k,nr_inodes=50000,mode=755 0 0\n" +
				"devpts /dev/pts devpts rw,relatime,mode=600 0 0\n",
			want: true,
		},
		{
			name: "devtmpfs_only_elsewhere",
			raw: "mtdblock9 / jffs2 ro,relatime 0 0\n" +
				"devtmpfs /var/run/.zteplus-devtmp devtmpfs rw 0 0\n",
			want: false,
		},
		{
			name: "tmpfs_stacked_over_devtmpfs",
			raw: "devtmpfs /dev devtmpfs rw 0 0\n" +
				"tmpfs /dev tmpfs rw 0 0\n",
			want: false,
		},
		{
			name: "empty",
			raw:  "",
			want: false,
		},
	}
	for _, tc := range cases {
		if got := procMountsHasDevtmpfs(tc.raw, "/dev"); got != tc.want {
			t.Errorf("%s: procMountsHasDevtmpfs = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSyncMissingDevNodes(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "orig-dev")
	dst := filepath.Join(root, "live-dev")
	if err := os.MkdirAll(filepath.Join(src, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "pts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "shm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dst, "net"), 0o755); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(src, "boardcfg"), "chr-134-0")
	mustWrite(filepath.Join(src, "switch_dev"), "chr-104-0")
	mustWrite(filepath.Join(src, "ptmx"), "factory-ptmx")
	mustWrite(filepath.Join(src, "pts", "0"), "skip-pts")
	mustWrite(filepath.Join(src, "net", "tun"), "factory-tun")
	mustWrite(filepath.Join(src, "net", "zte_dev"), "chr-99-0")
	if err := os.Symlink("boardcfg", filepath.Join(src, "boardcfg_alias")); err != nil {
		t.Fatal(err)
	}
	// Deep directory exceeding maxDepth=2.
	if err := os.MkdirAll(filepath.Join(src, "a", "b", "c", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(filepath.Join(src, "a", "b", "c", "d", "too_deep"), "deep")

	// Existing devtmpfs entries that must NOT be overwritten.
	mustWrite(filepath.Join(dst, "ptmx"), "devtmpfs-ptmx")
	mustWrite(filepath.Join(dst, "net", "tun"), "devtmpfs-tun")
	if err := os.Symlink("/nonexistent", filepath.Join(dst, "shm")); err != nil {
		t.Fatal(err)
	}

	fakeSpecial := func(srcPath, dstPath string, _ os.FileInfo) error {
		b, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		return os.WriteFile(dstPath, b, 0o644)
	}

	res := syncMissingDevNodes(src, dst, 2, 1024, fakeSpecial)
	if res.Errors != 0 {
		t.Fatalf("unexpected sync errors: %+v", res)
	}
	if res.RestoredNodes != 3 {
		t.Errorf("RestoredNodes = %d, want 3 (boardcfg, switch_dev, net/zte_dev)", res.RestoredNodes)
	}
	if res.RestoredLinks != 1 {
		t.Errorf("RestoredLinks = %d, want 1 (boardcfg_alias)", res.RestoredLinks)
	}

	// Existing devtmpfs nodes remain untouched.
	if got, _ := os.ReadFile(filepath.Join(dst, "ptmx")); string(got) != "devtmpfs-ptmx" {
		t.Errorf("ptmx overwritten: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "net", "tun")); string(got) != "devtmpfs-tun" {
		t.Errorf("net/tun overwritten: %q", string(got))
	}
	// Dangling symlink in dst was not overwritten or traversed.
	if target, err := os.Readlink(filepath.Join(dst, "shm")); err != nil || target != "/nonexistent" {
		t.Errorf("dst/shm symlink clobbered: target=%q err=%v", target, err)
	}
	// pts skipped.
	if _, err := os.Lstat(filepath.Join(dst, "pts")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pts should not be created, got err=%v", err)
	}
	// Deep path past maxDepth skipped.
	if _, err := os.Lstat(filepath.Join(dst, "a", "b", "c", "d", "too_deep")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("too_deep should be bounded by maxDepth, got err=%v", err)
	}
}

func TestPatchLegacySSHDevtmpfsScript(t *testing.T) {
	legacyBE5100 := `#!/bin/sh
# ZTE CSP (BE5100 / BE7200 Pro+) SSH bootstrap
BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
PIDFILE=/var/run/dropbear.pid
{
    echo "[$(date)] ssh-boot: begin"

    if [ ! -d /dev/pts ]; then
        mount -t devtmpfs devtmpfs /dev 2>/dev/null
        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null
        mount -t devpts devpts /dev/pts 2>/dev/null
        echo "devpts: ptmx=$(ls /dev/pts 2>/dev/null | wc -l) entries"
    fi

    echo "done dropbear"
} >>"$LOG" 2>&1
`

	legacySR7011 := `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
{
    if [ ! -d /dev/pts ]; then
        mount -t devtmpfs devtmpfs /dev 2>/dev/null
        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null
        mount -t devpts devpts /dev/pts 2>/dev/null
        echo "devpts: entries=$(ls /dev/pts 2>/dev/null | wc -l)"
    fi
    "$BASE/dropbear" -s
} >>"$LOG" 2>&1
`

	alwaysEnough := func(string) (int64, error) { return 8 << 20, nil }

	for name, src := range map[string]string{"be5100": legacyBE5100, "sr7011": legacySR7011} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "start.sh")
			if err := os.WriteFile(p, []byte(src), 0o755); err != nil {
				t.Fatal(err)
			}
			patched, err := PatchLegacySSHDevtmpfsScript(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || !patched {
				t.Fatalf("first patch = (%v, %v), want (true, nil)", patched, err)
			}
			gotBytes, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			got := string(gotBytes)
			if !strings.Contains(got, "sync_dev_nodes()") || !strings.Contains(got, `mount -t devtmpfs devtmpfs "$DEVTMP"`) {
				t.Fatalf("patched script missing sync_dev_nodes pre-population:\n%s", got)
			}
			if !strings.Contains(got, `mount -o bind / "$ORIGROOT"`) {
				t.Fatalf("patched script missing bind-mount fallback:\n%s", got)
			}
			// Verify POSIX shell syntax of patched output.
			cmd := exec.Command("/bin/sh", "-n")
			cmd.Stdin = strings.NewReader(got)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("patched %s failed /bin/sh -n: %v\n%s\nscript:\n%s", name, err, string(out), got)
			}
			// Second run must be a clean idempotent no-op.
			patched2, err := PatchLegacySSHDevtmpfsScript(p, defaultDevHealFloorBytes, alwaysEnough)
			if err != nil || patched2 {
				t.Fatalf("second patch = (%v, %v), want (false, nil)", patched2, err)
			}
		})
	}

	t.Run("rejects_insufficient_flash_headroom", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "start.sh")
		if err := os.WriteFile(p, []byte(legacyBE5100), 0o755); err != nil {
			t.Fatal(err)
		}
		lowSpace := func(string) (int64, error) { return defaultDevHealFloorBytes - 1, nil }
		patched, err := PatchLegacySSHDevtmpfsScript(p, defaultDevHealFloorBytes, lowSpace)
		if err == nil || patched {
			t.Fatalf("expected headroom error, got patched=%v err=%v", patched, err)
		}
		// Original content must remain untouched.
		got, _ := os.ReadFile(p)
		if string(got) != legacyBE5100 {
			t.Fatal("script was modified despite insufficient flash headroom")
		}
	})

	t.Run("ignores_symlink_and_custom_script", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.sh")
		link := filepath.Join(dir, "start.sh")
		if err := os.WriteFile(realFile, []byte(legacyBE5100), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		patched, err := PatchLegacySSHDevtmpfsScript(link, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("symlink should be ignored: patched=%v err=%v", patched, err)
		}

		custom := filepath.Join(dir, "custom.sh")
		if err := os.WriteFile(custom, []byte("#!/bin/sh\necho custom\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = PatchLegacySSHDevtmpfsScript(custom, defaultDevHealFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("custom script should be untouched: patched=%v err=%v", patched, err)
		}
	})
}
