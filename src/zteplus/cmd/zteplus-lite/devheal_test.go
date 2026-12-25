package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var busybox1172BannedAppletREs = []*regexp.Regexp{
	regexp.MustCompile(`(^|[\s;&|("'])head([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])tail([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])base64([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])sha256sum([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])stat([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])mktemp([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])setsid([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])nohup([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])timeout([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])readlink([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])realpath([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])pkill([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])pgrep([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])sort([\s;&|)"']|$)`),
	regexp.MustCompile(`(^|[\s;&|("'])nc([\s;&|)"']|$)`),
	regexp.MustCompile(`grep(\s+-[A-Za-z]+)*\s+-[A-Za-z]*x[A-Za-z]*([\s;&|)"']|$)`),
}

// Exact pre-fix legacy ZTEPlus-Tool liteSSHStartScript fixture (pre-9d98a43).
const legacyLiteSSHStartFixture = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
BASE=/status/zteplus-lite/ssh
RUN=/tmp/zteplus-lite/bin
LOG=/var/log/zteplus-lite-ssh.log
PIDFILE=/var/run/dropbear-lite.pid

[ -d /var/log ] || mkdir -p /var/log
mkdir -p "$RUN"

rotate_log() {
    _target="$1"
    if [ -f "$_target" ]; then
        _lsz=$(wc -c < "$_target" 2>/dev/null)
        set -- $_lsz
        case "$1" in
            ''|*[!0-9]*) ;;
            *) [ "$1" -gt 65536 ] && mv -f "$_target" "$_target.1" ;;
        esac
    fi
}
rotate_log "$LOG"

md5_of() {
    line=$(md5sum "$1" 2>/dev/null) || return 1
    set -- $line
    [ -n "$1" ] && printf '%s' "$1"
}

is_lite_dropbear_pid() {
    p="$1"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    case "$arg0" in
        /tmp/zteplus-lite/bin/dropbear|*/dropbear|dropbear) return 0 ;;
    esac
    return 1
}

running() {
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        is_lite_dropbear_pid "$pid" && return 0
    fi
    for pid in $(pgrep -f '[/]tmp/zteplus-lite/bin/dropbear' 2>/dev/null); do
        is_lite_dropbear_pid "$pid" && return 0
    done
    return 1
}

{
    echo "[$(date)] lite-ssh: begin"
    WANT_MD5=$(md5_of "$BASE/dropbear.xz")
    CUR_MD5=""
    [ -r "$RUN/.dropbear.md5" ] && CUR_MD5=$(cat "$RUN/.dropbear.md5" 2>/dev/null)
    if [ ! -x "$RUN/dropbear" ] || [ -z "$WANT_MD5" ] || [ "$CUR_MD5" != "$WANT_MD5" ]; then
        xzcat "$BASE/dropbear.xz" > "$RUN/dropbear.tmp" && \
            chmod 0755 "$RUN/dropbear.tmp" && \
            mv -f "$RUN/dropbear.tmp" "$RUN/dropbear" || exit 1
        [ -n "$WANT_MD5" ] && printf '%s\n' "$WANT_MD5" > "$RUN/.dropbear.md5"
    fi
    [ -e "$RUN/dropbearkey" ] || ln -sf dropbear "$RUN/dropbearkey"

    if [ ! -d /dev/pts ]; then
        mount -t devtmpfs devtmpfs /dev 2>/dev/null
        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null
        mount -t devpts devpts /dev/pts 2>/dev/null
    fi

    chmod 700 "$BASE" 2>/dev/null
    chmod 600 "$BASE/authorized_keys" 2>/dev/null
    if [ ! -s "$BASE/host_ed25519" ]; then
        "$RUN/dropbearkey" -t ed25519 -f "$BASE/host_ed25519" >>"$LOG" 2>&1
    fi
    chmod 600 "$BASE/host_ed25519" 2>/dev/null

    if running; then
        echo "dropbear: already running"
    else
        WAIT=0
        LANIP=""
        while [ "$WAIT" -lt 60 ]; do
            LANIP=$(ifconfig br0 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p')
            [ -n "$LANIP" ] || LANIP=$(ifconfig br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p')
            [ -n "$LANIP" ] && break
            WAIT=$((WAIT + 1))
            sleep 1
        done
        [ -n "$LANIP" ] || LANIP=192.168.5.1
        rm -f "$PIDFILE"
        HOME=/root setsid /bin/sh -c 'echo "$$" > "$1"; shift; exec "$@"' _ "$PIDFILE" "$RUN/dropbear" \
            -r "$BASE/host_ed25519" \
            -D "$BASE" \
            -p "$LANIP:22" -p 127.0.0.1:22 \
            -P "$PIDFILE" \
            -s </dev/null >/dev/null 2>&1 &
        echo "dropbear: start requested on $LANIP:22 (pid $!)"
    fi
} >>"$LOG" 2>&1
`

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
			name: "devtmpfs_stacked_over_tmpfs",
			raw: "tmpfs /dev tmpfs rw 0 0\n" +
				"devtmpfs /dev devtmpfs rw 0 0\n",
			want: true,
		},
		{
			name: "escaped_space_does_not_match_dev",
			raw:  `devtmpfs /dev\040old devtmpfs rw 0 0` + "\n",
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
	if err := os.MkdirAll(filepath.Join(src, "subonly"), 0o755); err != nil {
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
	mustWrite(filepath.Join(src, "subonly", "chip0"), "chr-77-0")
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
	if res.RestoredNodes != 4 {
		t.Errorf("RestoredNodes = %d, want 4 (boardcfg, switch_dev, net/zte_dev, subonly/chip0)", res.RestoredNodes)
	}
	if res.RestoredLinks != 1 {
		t.Errorf("RestoredLinks = %d, want 1 (boardcfg_alias)", res.RestoredLinks)
	}
	if res.RestoredDirs < 1 {
		t.Errorf("RestoredDirs = %d, want >= 1 (subonly and a/b/c)", res.RestoredDirs)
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

	// Enforce maxEntries cap.
	dstCap := filepath.Join(root, "capped-dev")
	if err := os.MkdirAll(dstCap, 0o755); err != nil {
		t.Fatal(err)
	}
	resCap := syncMissingDevNodes(src, dstCap, 3, 2, fakeSpecial)
	totalRestored := resCap.RestoredNodes + resCap.RestoredDirs + resCap.RestoredLinks
	if totalRestored > 2 {
		t.Errorf("maxEntries=2 violated: restored=%d (%+v)", totalRestored, resCap)
	}
}

func TestPatchLegacyLiteSSHScript(t *testing.T) {
	alwaysEnough := func(string) (int64, error) { return 8 << 20, nil }

	t.Run("patches_exact_legacy_fixture_and_is_idempotent", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "start.sh")
		if err := os.WriteFile(p, []byte(legacyLiteSSHStartFixture), 0o700); err != nil {
			t.Fatal(err)
		}

		patched, err := patchLegacyLiteSSHScript(p, FlashFloorBytes, alwaysEnough)
		if err != nil || !patched {
			t.Fatalf("first patch = (%v, %v), want (true, nil)", patched, err)
		}

		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Errorf("patched file mode = %#o, want 0755", info.Mode().Perm())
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
		if !strings.Contains(got, "/dev/boardcfg") || !strings.Contains(got, "/dev/switch_dev") {
			t.Fatalf("patched script missing sentinel checks:\n%s", got)
		}
		if !strings.Contains(got, `/lxc/lxclower/bin/busybox md5sum`) {
			t.Fatalf("patched script missing /lxc/lxclower/bin/busybox md5sum fallback:\n%s", got)
		}

		// Verify full POSIX shell syntax.
		cmd := exec.Command("/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(got)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("patched script failed /bin/sh -n: %v\n%s\nscript:\n%s", err, string(out), got)
		}

		// Verify zero BusyBox v1.17.2 banned applets and zero `local` in injected block.
		start := strings.Index(got, "    sync_dev_nodes() (")
		endMarker := `rmdir "$ORIGROOT" 2>/dev/null`
		end := strings.Index(got, endMarker)
		if start < 0 || end < start {
			t.Fatalf("cannot locate injected devtmpfs block markers:\n%s", got)
		}
		snippet := got[start : end+len(endMarker)]
		if strings.Contains(snippet, "local ") {
			t.Errorf("injected block uses non-POSIX 'local' keyword:\n%s", snippet)
		}
		for _, re := range busybox1172BannedAppletREs {
			if loc := re.FindString(snippet); loc != "" {
				t.Errorf("injected block uses BusyBox v1.17.2 banned applet %q:\n%s", strings.TrimSpace(loc), snippet)
			}
		}

		// Verify no leftover temp files remain in dir.
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "start.sh" {
			t.Errorf("unexpected leftover files in %s: %v", dir, entries)
		}

		// Second run must be a clean idempotent no-op.
		patched2, err := patchLegacyLiteSSHScript(p, FlashFloorBytes, alwaysEnough)
		if err != nil || patched2 {
			t.Fatalf("second patch = (%v, %v), want (false, nil)", patched2, err)
		}
	})

	t.Run("rejects_insufficient_flash_headroom", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "start.sh")
		if err := os.WriteFile(p, []byte(legacyLiteSSHStartFixture), 0o755); err != nil {
			t.Fatal(err)
		}
		lowSpace := func(string) (int64, error) { return FlashFloorBytes - 1, nil }
		patched, err := patchLegacyLiteSSHScript(p, FlashFloorBytes, lowSpace)
		if err == nil || patched {
			t.Fatalf("expected headroom error, got patched=%v err=%v", patched, err)
		}
		got, _ := os.ReadFile(p)
		if string(got) != legacyLiteSSHStartFixture {
			t.Fatal("script was modified despite insufficient flash headroom")
		}

		// Also reject when free >= floor but free - patchedLen < floor.
		borderlineSpace := func(string) (int64, error) { return FlashFloorBytes + 128, nil }
		patched, err = patchLegacyLiteSSHScript(p, FlashFloorBytes, borderlineSpace)
		if err == nil || patched {
			t.Fatalf("expected borderline headroom error, got patched=%v err=%v", patched, err)
		}
		got, _ = os.ReadFile(p)
		if string(got) != legacyLiteSSHStartFixture {
			t.Fatal("script was modified despite borderline flash headroom")
		}
	})

	t.Run("ignores_symlink_custom_duplicate_oversized_and_missing", func(t *testing.T) {
		dir := t.TempDir()

		// Missing file.
		patched, err := patchLegacyLiteSSHScript(filepath.Join(dir, "missing.sh"), FlashFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("missing file should be ignored: patched=%v err=%v", patched, err)
		}

		// Symlink.
		realFile := filepath.Join(dir, "real.sh")
		link := filepath.Join(dir, "start.sh")
		if err := os.WriteFile(realFile, []byte(legacyLiteSSHStartFixture), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		patched, err = patchLegacyLiteSSHScript(link, FlashFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("symlink should be ignored: patched=%v err=%v", patched, err)
		}
		realBytes, _ := os.ReadFile(realFile)
		if string(realBytes) != legacyLiteSSHStartFixture {
			t.Fatal("symlink target was modified")
		}

		// Custom script.
		custom := filepath.Join(dir, "custom.sh")
		customBody := "#!/bin/sh\nBASE=/status/zteplus-lite/ssh\n# dropbear\necho custom\n"
		if err := os.WriteFile(custom, []byte(customBody), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = patchLegacyLiteSSHScript(custom, FlashFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("custom script should be untouched: patched=%v err=%v", patched, err)
		}

		// Full-edition BASE=/Plugin/ssh32 must not match Lite patcher.
		fullStyle := strings.Replace(legacyLiteSSHStartFixture, "BASE=/status/zteplus-lite/ssh", "BASE=/Plugin/ssh32", 1)
		fullPath := filepath.Join(dir, "full.sh")
		if err := os.WriteFile(fullPath, []byte(fullStyle), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = patchLegacyLiteSSHScript(fullPath, FlashFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("full-edition script should be untouched: patched=%v err=%v", patched, err)
		}

		// Duplicate legacy 5-line block must not match.
		legacyBlock := strings.Join([]string{
			"    if [ ! -d /dev/pts ]; then",
			"        mount -t devtmpfs devtmpfs /dev 2>/dev/null",
			"        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null",
			"        mount -t devpts devpts /dev/pts 2>/dev/null",
			"    fi",
		}, "\n")
		dupBody := strings.Replace(legacyLiteSSHStartFixture, legacyBlock, legacyBlock+"\n"+legacyBlock, 1)
		dupPath := filepath.Join(dir, "dup.sh")
		if err := os.WriteFile(dupPath, []byte(dupBody), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = patchLegacyLiteSSHScript(dupPath, FlashFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("duplicate block script should be untouched: patched=%v err=%v", patched, err)
		}

		// Oversized script (> 64 KiB).
		bigPath := filepath.Join(dir, "big.sh")
		bigBody := legacyLiteSSHStartFixture + strings.Repeat("# pad\n", 12000)
		if err := os.WriteFile(bigPath, []byte(bigBody), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err = patchLegacyLiteSSHScript(bigPath, FlashFloorBytes, alwaysEnough)
		if err != nil || patched {
			t.Fatalf("oversized script should be untouched: patched=%v err=%v", patched, err)
		}
	})

	t.Run("sr6110_arm64_md5_fallback_and_modern_script_noop", func(t *testing.T) {
		dir := t.TempDir()

		// Legacy script that already carries /lxc/lxclower/bin/busybox md5sum fallback
		// still gets devtmpfs patched while preserving its md5_of helper cleanly.
		withFallback := strings.Replace(
			legacyLiteSSHStartFixture,
			`    line=$(md5sum "$1" 2>/dev/null) || return 1`,
			`    line=$(md5sum "$1" 2>/dev/null) || { [ -x /lxc/lxclower/bin/busybox ] && line=$(/lxc/lxclower/bin/busybox md5sum "$1" 2>/dev/null); } || return 1`,
			1,
		)
		p := filepath.Join(dir, "start.sh")
		if err := os.WriteFile(p, []byte(withFallback), 0o755); err != nil {
			t.Fatal(err)
		}
		patched, err := patchLegacyLiteSSHScript(p, FlashFloorBytes, alwaysEnough)
		if err != nil || !patched {
			t.Fatalf("legacy script with md5 fallback patch = (%v, %v), want (true, nil)", patched, err)
		}
		gotBytes, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		got := string(gotBytes)
		if count := strings.Count(got, "/lxc/lxclower/bin/busybox md5sum"); count != 1 {
			t.Fatalf("expected single busybox md5sum fallback, got %d:\n%s", count, got)
		}
		cmd := exec.Command("/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(got)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("patched SR6110 script failed /bin/sh -n: %v\n%s", err, string(out))
		}

		// Execute the upgraded md5_of helper with empty PATH to verify clean failure exit 1.
		runMD5 := exec.Command("/bin/sh", "-c",
			`PATH=; md5_of() { line=$(md5sum "$1" 2>/dev/null) || { [ -x /lxc/lxclower/bin/busybox ] && line=$(/lxc/lxclower/bin/busybox md5sum "$1" 2>/dev/null); } || return 1; set -- $line; [ -n "$1" ] && printf '%s' "$1"; }; md5_of /dev/null`)
		if err := runMD5.Run(); err == nil {
			t.Fatal("expected md5_of with empty PATH and missing busybox to return non-zero")
		}

		// Already-modern script (containing sync_dev_nodes) must be a zero-write no-op.
		patched2, err := patchLegacyLiteSSHScript(p, FlashFloorBytes, alwaysEnough)
		if err != nil || patched2 {
			t.Fatalf("modern SR6110 script should be untouched: patched=%v err=%v", patched2, err)
		}
	})
}

func TestDevHealSR6110Linux54MountsAndSentinels(t *testing.T) {
	mounts := strings.Join([]string{
		"/dev/root / squashfs ro,relatime 0 0",
		"devtmpfs /dev devtmpfs rw,relatime,size=97784k,nr_inodes=24446,mode=755 0 0",
		"proc /proc proc rw,relatime 0 0",
		"sysfs /sys sysfs rw,relatime 0 0",
		"devpts /dev/pts devpts rw,relatime,mode=600,ptmxmode=000 0 0",
		"/dev/mtdblock12 /status jffs2 rw,relatime 0 0",
	}, "\n") + "\n"
	if !procMountsHasDevtmpfs(mounts, "/dev") {
		t.Fatal("expected SR6110 Linux 5.4 /proc/mounts to detect devtmpfs on /dev")
	}

	root := t.TempDir()
	origDev := filepath.Join(root, "orig-dev")
	liveDev := filepath.Join(root, "live-dev")
	if err := os.MkdirAll(origDev, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(liveDev, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"boardcfg", "switch_dev", "console"} {
		if err := os.WriteFile(filepath.Join(origDev, node), []byte("chr:"+node), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(liveDev, "console"), []byte("devtmpfs:console"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeCreate := func(srcPath, dstPath string, _ os.FileInfo) error {
		b, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		return os.WriteFile(dstPath, b, 0o644)
	}
	res := syncMissingDevNodes(origDev, liveDev, maxDevSyncDepth, maxDevSyncEntries, fakeCreate)
	if res.Errors != 0 || res.RestoredNodes != 2 {
		t.Fatalf("SR6110 syncMissingDevNodes = %+v, want RestoredNodes=2 Errors=0", res)
	}
	for _, node := range []string{"boardcfg", "switch_dev"} {
		if got, err := os.ReadFile(filepath.Join(liveDev, node)); err != nil || string(got) != "chr:"+node {
			t.Fatalf("expected restored /dev/%s, got %q err=%v", node, string(got), err)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(liveDev, "console")); string(got) != "devtmpfs:console" {
		t.Fatalf("existing devtmpfs /dev/console overwritten: %q", string(got))
	}
}
