package app

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"zteplus/internal/hwprofile"
	"zteplus/internal/util"
)

func initScriptPath(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"../../scripts/init.sh", "scripts/init.sh"} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	t.Fatal("scripts/init.sh not found")
	return ""
}

func TestInitScriptSyntaxAndUnixNewlines(t *testing.T) {
	script := initScriptPath(t)
	raw, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("\r")) {
		t.Fatal("init.sh must use LF line endings")
	}
	if !bytes.Contains(raw, []byte(`[ "$elapsed" -lt 60 ]`)) {
		t.Fatal("init.sh early-crash rollback window must be 60s to eliminate 30-35s dead zone")
	}
	if bytes.Contains(raw, []byte(`[ "$elapsed" -lt 30 ]`)) {
		t.Fatal("init.sh still contains stale 30s early-crash rollback window")
	}
	if !bytes.Contains(raw, []byte("taskset -p 0xff")) {
		t.Fatal("init.sh must reset pluginmgr CPU0 affinity via taskset -p 0xff")
	}
	if runtime.GOOS != "windows" {
		for _, shell := range []string{"sh", "bash"} {
			if path, err := exec.LookPath(shell); err == nil {
				out, err := exec.Command(path, "-n", script).CombinedOutput()
				if err != nil {
					t.Fatalf("%s -n failed: %v: %s", shell, err, out)
				}
			}
		}
	}
}

type initTestEnv struct {
	root, pkgDir, runDir, appDir, busybox string
}

func setupInitEnv(t *testing.T) initTestEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rollback test requires sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	root := t.TempDir()
	env := initTestEnv{
		root: root, pkgDir: filepath.Join(root, "pkg"),
		runDir: filepath.Join(root, "run"), appDir: filepath.Join(root, "app"),
	}
	env.busybox = filepath.Join(root, "busybox")
	for _, d := range []string{filepath.Join(env.pkgDir, "bin"), env.appDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bb := `#!/bin/sh
cmd=$1
shift
case "$cmd" in
  xzcat)
    file=$1
    if tail -c +9 "$file" | head -c 6 | grep -q '^FAILXZ'; then
      exit 1
    fi
    tail -c +9 "$file"
    ;;
  mountpoint) exit 0 ;;
  mount) exit 0 ;;
  taskset) exit 0 ;;
  *) exec "$cmd" "$@" ;;
esac
`
	if err := os.WriteFile(env.busybox, []byte(bb), 0o755); err != nil {
		t.Fatal(err)
	}
	return env
}

func fakeXZPayload(payload []byte) []byte {
	return append([]byte("FAKEXZ01"), payload...)
}

func writeFakePackage(t *testing.T, env initTestEnv, xz, sha []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz"), xz, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz.sha256"), sha, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFakeBackup(t *testing.T, env initTestEnv, xz, sha []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz.prev"), xz, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz.prev.sha256"), sha, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writePendingState(t *testing.T, env initTestEnv, previousSHA, targetSHA string) {
	t.Helper()
	state := fmt.Sprintf(`{
  "pending": true,
  "previous_sha256": %q,
  "previous_version": "0.4.0",
  "target_sha256": %q,
  "target_version": "0.5.0",
  "applied_at": "2026-12-15T00:00:00Z",
  "boot_attempts": 0,
  "confirmed_at": "",
  "last_rollback_reason": ""
}`, previousSHA, targetSHA)
	if err := os.WriteFile(filepath.Join(env.pkgDir, "bin", "update-state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runInitScript(t *testing.T, env initTestEnv) ([]byte, error) {
	t.Helper()
	script := initScriptPath(t)
	cmd := exec.Command("sh", script)
	cmd.Env = append(os.Environ(),
		"ZTEPLUS_BUSYBOX="+env.busybox,
		"ZTEPLUS_APP_DIR="+env.appDir,
		"ZTEPLUS_PKG_DIR="+env.pkgDir,
		"ZTEPLUS_RUN_DIR="+env.runDir,
		"ZTEPLUS_CONFIG="+filepath.Join(env.pkgDir, "config", "config.json"),
	)
	return cmd.CombinedOutput()
}

func daemonScript(version, markerPath string, exitCode int, extra string) []byte {
	return []byte(fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "zteplus %s"
  exit 0
fi
%s
echo "%s" >> "%s"
exit %d
`, version, extra, version, markerPath, exitCode))
}

func checkRolledBackState(t *testing.T, env initTestEnv, wantReason string) {
	t.Helper()
	binDir := filepath.Join(env.pkgDir, "bin")
	raw, err := os.ReadFile(filepath.Join(binDir, "update-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("state JSON invalid after rollback: %v\n%s", err, raw)
	}
	if state["pending"] != false {
		t.Fatalf("pending not cleared: %v", state)
	}
	if reason, _ := state["last_rollback_reason"].(string); !strings.Contains(reason, wantReason) {
		t.Fatalf("rollback reason=%q want contains %q", reason, wantReason)
	}
	if state["previous_sha256"] == nil || state["previous_version"] != "0.4.0" {
		t.Fatalf("previous metadata lost: %v", state)
	}
}

func TestInitScriptRollbackOnExtractionFailure(t *testing.T) {
	env := setupInitEnv(t)
	oldMarker := filepath.Join(env.root, "old-ran")
	oldPayload := daemonScript("old", oldMarker, 0, "")
	oldPkg := fakeXZPayload(oldPayload)
	oldSHA := util.SHA256Hex(oldPkg)
	writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

	newPkg := fakeXZPayload([]byte("FAILXZ broken archive"))
	newSHA := util.SHA256Hex(newPkg)
	writeFakePackage(t, env, newPkg, []byte(newSHA+"  zteplus.xz\n"))
	writePendingState(t, env, oldSHA, newSHA)

	logOut, err := runInitScript(t, env)
	if err != nil {
		t.Fatalf("init.sh failed: %v\n%s", err, logOut)
	}
	if got, _ := os.ReadFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz")); !bytes.Equal(got, oldPkg) {
		t.Fatal("package was not restored from .prev after extraction failure")
	}
	if got, _ := os.ReadFile(oldMarker); !strings.Contains(string(got), "old") {
		t.Fatalf("old daemon did not run: %q out=%s", got, logOut)
	}
	checkRolledBackState(t, env, "startup verification failed")
	logRaw, _ := os.ReadFile(filepath.Join(env.runDir, "logs", "init.log"))
	if !strings.Contains(string(logRaw), "startup rollback") {
		t.Fatalf("rollback log missing:\n%s", logRaw)
	}
}

func TestInitScriptRollbackOnEarlyExit(t *testing.T) {
	env := setupInitEnv(t)
	oldMarker := filepath.Join(env.root, "old-ran")
	oldPayload := daemonScript("old", oldMarker, 0, "")
	oldPkg := fakeXZPayload(oldPayload)
	oldSHA := util.SHA256Hex(oldPkg)
	writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

	newMarker := filepath.Join(env.root, "new-attempted")
	newPayload := daemonScript("new", newMarker, 7, "")
	newPkg := fakeXZPayload(newPayload)
	newSHA := util.SHA256Hex(newPkg)
	writeFakePackage(t, env, newPkg, []byte(newSHA+"  zteplus.xz\n"))
	writePendingState(t, env, oldSHA, newSHA)

	logOut, err := runInitScript(t, env)
	if err != nil {
		t.Fatalf("init.sh failed: %v\n%s", err, logOut)
	}
	if got, _ := os.ReadFile(newMarker); !strings.Contains(string(got), "new") {
		t.Fatalf("new daemon was not attempted: %q out=%s", got, logOut)
	}
	if got, _ := os.ReadFile(oldMarker); !strings.Contains(string(got), "old") {
		t.Fatalf("old daemon did not run after rollback: %q out=%s", got, logOut)
	}
	if got, _ := os.ReadFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz")); !bytes.Equal(got, oldPkg) {
		t.Fatal("package was not restored from .prev after early exit")
	}
	checkRolledBackState(t, env, "early exit")
	logRaw, _ := os.ReadFile(filepath.Join(env.runDir, "logs", "init.log"))
	if !strings.Contains(string(logRaw), "rolling back to .prev") {
		t.Fatalf("rollback log missing:\n%s", logRaw)
	}
}

func TestInitScriptRollbackOnLiveRelaunchEarlyExit(t *testing.T) {
	env := setupInitEnv(t)
	oldMarker := filepath.Join(env.root, "old-live-ran")
	oldPayload := daemonScript("old", oldMarker, 0, "")
	oldPkg := fakeXZPayload(oldPayload)
	oldSHA := util.SHA256Hex(oldPkg)

	// Simulate a daemon that started cleanly (not pending), then applied a live
	// self-update (writing .prev + pending update-state.json + .relaunch-uptime)
	// and crashed immediately after syscall.Exec with rc=9.
	statePath := filepath.Join(env.pkgDir, "bin", "update-state.json")
	relaunchPath := filepath.Join(env.runDir, "bin", ".relaunch-uptime")
	liveUpgradeScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "zteplus live"
  exit 0
fi
printf '{\n  "pending": true,\n  "previous_sha256": "%s",\n  "previous_version": "0.4.0",\n  "target_sha256": "%s",\n  "boot_attempts": 1,\n  "last_rollback_reason": ""\n}\n' > "%s"
if [ -r /proc/uptime ]; then
  awk '{print int($1)}' /proc/uptime > "%s"
else
  date +%%s > "%s"
fi
exit 9
`, oldSHA, strings.Repeat("b", 64), statePath, relaunchPath, relaunchPath)
	livePkg := fakeXZPayload([]byte(liveUpgradeScript))
	liveSHA := util.SHA256Hex(livePkg)
	writeFakePackage(t, env, livePkg, []byte(liveSHA+"  zteplus.xz\n"))
	writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

	logOut, err := runInitScript(t, env)
	if err != nil {
		t.Fatalf("init.sh failed on live relaunch rollback: %v\n%s", err, logOut)
	}
	if got, _ := os.ReadFile(oldMarker); !strings.Contains(string(got), "old") {
		t.Fatalf("old daemon did not run after live relaunch rollback: %q out=%s", got, logOut)
	}
	if got, _ := os.ReadFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz")); !bytes.Equal(got, oldPkg) {
		t.Fatal("package was not restored from .prev after live relaunch early exit")
	}
	checkRolledBackState(t, env, "early exit rc=9")
}

func TestInitScriptRollbackWindow60sEliminates30To35sDeadZone(t *testing.T) {
	// 1. Crash at elapsed=40s (inside 60s window, past old 30s dead zone) MUST roll back.
	t.Run("crash_at_40s_rolls_back", func(t *testing.T) {
		env := setupInitEnv(t)
		oldMarker := filepath.Join(env.root, "old-40s-ran")
		oldPkg := fakeXZPayload(daemonScript("old", oldMarker, 0, ""))
		oldSHA := util.SHA256Hex(oldPkg)
		writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

		relaunchPath := filepath.Join(env.runDir, "bin", ".relaunch-uptime")
		// Simulate a relaunch that started 40s earlier and exited non-zero (rc=5).
		newExtra := fmt.Sprintf(`if [ -r /proc/uptime ]; then
  awk '{print int($1) - 40}' /proc/uptime > "%s"
else
  echo $(( $(date +%%s) - 40 )) > "%s"
fi`, relaunchPath, relaunchPath)
		newMarker := filepath.Join(env.root, "new-40s-attempted")
		newPkg := fakeXZPayload(daemonScript("new", newMarker, 5, newExtra))
		newSHA := util.SHA256Hex(newPkg)
		writeFakePackage(t, env, newPkg, []byte(newSHA+"  zteplus.xz\n"))
		writePendingState(t, env, oldSHA, newSHA)

		logOut, err := runInitScript(t, env)
		if err != nil {
			t.Fatalf("init.sh failed on 40s early-crash rollback: %v\n%s", err, logOut)
		}
		if got, _ := os.ReadFile(oldMarker); !strings.Contains(string(got), "old") {
			t.Fatalf("old daemon did not run after 40s rollback: %q out=%s", got, logOut)
		}
		if got, _ := os.ReadFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz")); !bytes.Equal(got, oldPkg) {
			t.Fatal("package was not restored from .prev after 40s crash")
		}
		checkRolledBackState(t, env, "early exit rc=5")
	})

	// 2. Crash at elapsed=65s (outside 60s window) does NOT trigger early-crash rollback.
	t.Run("crash_at_65s_no_rollback", func(t *testing.T) {
		env := setupInitEnv(t)
		oldMarker := filepath.Join(env.root, "old-65s-ran")
		oldPkg := fakeXZPayload(daemonScript("old", oldMarker, 0, ""))
		oldSHA := util.SHA256Hex(oldPkg)
		writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

		relaunchPath := filepath.Join(env.runDir, "bin", ".relaunch-uptime")
		newExtra := fmt.Sprintf(`if [ -r /proc/uptime ]; then
  awk '{print int($1) - 65}' /proc/uptime > "%s"
else
  echo $(( $(date +%%s) - 65 )) > "%s"
fi`, relaunchPath, relaunchPath)
		newMarker := filepath.Join(env.root, "new-65s-attempted")
		newPkg := fakeXZPayload(daemonScript("new", newMarker, 5, newExtra))
		newSHA := util.SHA256Hex(newPkg)
		writeFakePackage(t, env, newPkg, []byte(newSHA+"  zteplus.xz\n"))
		writePendingState(t, env, oldSHA, newSHA)

		_, err := runInitScript(t, env)
		if err == nil {
			t.Fatal("expected init.sh to exit non-zero when crash occurs after 60s window")
		}
		if _, statErr := os.Stat(oldMarker); !os.IsNotExist(statErr) {
			t.Fatal("old daemon unexpectedly ran for crash outside 60s window")
		}
	})
}

func TestInitScriptRollbackAfterLongUptimePromotionFailure(t *testing.T) {
	setupLongUptimeEnv := func(t *testing.T) initTestEnv {
		t.Helper()
		env := setupInitEnv(t)
		uptimeCalls := filepath.Join(env.root, "uptime-calls")
		// Wrap busybox so the first uptime_sec read returns 1000 and subsequent
		// reads return 1600, simulating an old daemon that ran for 600s (10m)
		// before attempting an online binary switch.
		bb := fmt.Sprintf(`#!/bin/sh
cmd=$1
shift
next_uptime() {
  n=$(cat "%s" 2>/dev/null || echo 0)
  n=$((n + 1))
  echo "$n" > "%s"
  if [ "$n" -eq 1 ]; then
    echo 1000
  else
    echo 1600
  fi
}
case "$cmd" in
  xzcat)
    file=$1
    if tail -c +9 "$file" | head -c 6 | grep -q '^FAILXZ'; then
      exit 1
    fi
    tail -c +9 "$file"
    ;;
  mountpoint) exit 0 ;;
  mount) exit 0 ;;
  taskset) exit 0 ;;
  awk)
    if [ "${2:-}" = "/proc/uptime" ]; then
      next_uptime
      exit 0
    fi
    exec awk "$@"
    ;;
  date)
    if [ "${1:-}" = "+%%s" ]; then
      next_uptime
      exit 0
    fi
    exec date "$@"
    ;;
  *) exec "$cmd" "$@" ;;
esac
`, uptimeCalls, uptimeCalls)
		if err := os.WriteFile(env.busybox, []byte(bb), 0o755); err != nil {
			t.Fatal(err)
		}
		return env
	}

	t.Run("relaunch_uptime_written_before_promote_failure_triggers_rollback", func(t *testing.T) {
		env := setupLongUptimeEnv(t)
		oldMarker := filepath.Join(env.root, "old-long-uptime-ran")
		oldPkg := fakeXZPayload(daemonScript("old", oldMarker, 0, ""))
		oldSHA := util.SHA256Hex(oldPkg)
		writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

		// Old daemon starts cleanly (not pending), runs 600s, stages an online
		// self-update (pending=true), writes .relaunch-uptime=1600 BEFORE
		// promoteNextBinary fails, and exits non-zero (rc=1).
		statePath := filepath.Join(env.pkgDir, "bin", "update-state.json")
		relaunchPath := filepath.Join(env.runDir, "bin", ".relaunch-uptime")
		liveScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "zteplus long-uptime"
  exit 0
fi
printf '{\n  "pending": true,\n  "previous_sha256": "%s",\n  "previous_version": "0.4.0",\n  "target_sha256": "%s",\n  "boot_attempts": 0,\n  "last_rollback_reason": ""\n}\n' > "%s"
echo 1600 > "%s"
exit 1
`, oldSHA, strings.Repeat("c", 64), statePath, relaunchPath)
		livePkg := fakeXZPayload([]byte(liveScript))
		liveSHA := util.SHA256Hex(livePkg)
		writeFakePackage(t, env, livePkg, []byte(liveSHA+"  zteplus.xz\n"))

		logOut, err := runInitScript(t, env)
		if err != nil {
			t.Fatalf("init.sh failed to roll back after long-uptime promotion failure: %v\n%s", err, logOut)
		}
		if got, _ := os.ReadFile(oldMarker); !strings.Contains(string(got), "old") {
			t.Fatalf("old daemon did not start after rollback: %q out=%s", got, logOut)
		}
		if got, _ := os.ReadFile(filepath.Join(env.pkgDir, "bin", "zteplus.xz")); !bytes.Equal(got, oldPkg) {
			t.Fatal("zteplus.xz was not restored from .prev")
		}
		checkRolledBackState(t, env, "early exit rc=1")
	})

	t.Run("missing_relaunch_uptime_after_600s_skips_rollback", func(t *testing.T) {
		env := setupLongUptimeEnv(t)
		oldMarker := filepath.Join(env.root, "old-should-not-run")
		oldPkg := fakeXZPayload(daemonScript("old", oldMarker, 0, ""))
		oldSHA := util.SHA256Hex(oldPkg)
		writeFakeBackup(t, env, oldPkg, []byte(oldSHA+"  zteplus.xz.prev\n"))

		statePath := filepath.Join(env.pkgDir, "bin", "update-state.json")
		liveScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "zteplus long-uptime-no-stamp"
  exit 0
fi
printf '{\n  "pending": true,\n  "previous_sha256": "%s",\n  "previous_version": "0.4.0",\n  "target_sha256": "%s",\n  "boot_attempts": 0,\n  "last_rollback_reason": ""\n}\n' > "%s"
exit 1
`, oldSHA, strings.Repeat("d", 64), statePath)
		livePkg := fakeXZPayload([]byte(liveScript))
		liveSHA := util.SHA256Hex(livePkg)
		writeFakePackage(t, env, livePkg, []byte(liveSHA+"  zteplus.xz\n"))

		if _, err := runInitScript(t, env); err == nil {
			t.Fatal("expected init.sh to exit non-zero when 600s elapsed without .relaunch-uptime")
		}
		if _, statErr := os.Stat(oldMarker); !os.IsNotExist(statErr) {
			t.Fatal("old daemon unexpectedly ran without .relaunch-uptime")
		}
	})
}

func md5HexBytes(b []byte) string {
	s := md5.Sum(b)
	return hex.EncodeToString(s[:])
}

func setupBusyboxV1172Env(t *testing.T) initTestEnv {
	t.Helper()
	env := setupInitEnv(t)
	// Simulate BusyBox v1.17.2 (no head, tail, sha256sum, mountpoint, taskset;
	// provides md5sum, sed, awk, grep, df, ls, mv, rm, cp, ln, mkdir, date).
	bb := `#!/bin/sh
cmd=$1
shift
case "$cmd" in
  head|tail|sha256sum|mountpoint|taskset|xzcat)
    echo "$cmd: applet not found" >&2
    exit 127
    ;;
  mount) exit 0 ;;
  md5sum)
    if command -v md5sum >/dev/null 2>&1; then
      exec md5sum "$@"
    fi
    # macOS fallback for offline tests (BusyBox md5sum prints "<hex>  <file>").
    for f in "$@"; do
      h=$(md5 -q "$f") || exit 1
      printf '%s  %s\n' "$h" "$f"
    done
    ;;
  grep)
    # Force /proc/mounts check to succeed for test runDir without mounting.
    if [ "${2:-}" = "/proc/mounts" ]; then
      exit 0
    fi
    exec grep "$@"
    ;;
  *) exec "$cmd" "$@" ;;
esac
`
	if err := os.WriteFile(env.busybox, []byte(bb), 0o755); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestInitScriptDirectELFWithBusyboxV1172(t *testing.T) {
	env := setupBusyboxV1172Env(t)
	marker := filepath.Join(env.root, "direct-ran")
	daemonELF := daemonScript("direct-v1", marker, 0, "")
	daemonPath := filepath.Join(env.pkgDir, "bin", "zteplus")
	if err := os.WriteFile(daemonPath, daemonELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemonPath+".md5", []byte(md5HexBytes(daemonELF)+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	logOut, err := runInitScript(t, env)
	if err != nil {
		t.Fatalf("init.sh failed under BusyBox v1.17.2 Direct-ELF mode: %v\n%s", err, logOut)
	}
	if got, _ := os.ReadFile(marker); !strings.Contains(string(got), "direct-v1") {
		t.Fatalf("direct daemon did not run: %q out=%s", got, logOut)
	}
	if _, err := os.Stat(filepath.Join(env.runDir, "bin", "zteplus")); !os.IsNotExist(err) {
		t.Fatal("Direct-ELF mode must not copy daemon into tmpfs")
	}
	logRaw, _ := os.ReadFile(filepath.Join(env.runDir, "logs", "init.log"))
	if !strings.Contains(string(logRaw), "md5 ok:") || !strings.Contains(string(logRaw), "direct-ELF ready") {
		t.Fatalf("expected md5 ok and direct-ELF ready logs:\n%s", logRaw)
	}

	// Missing .md5 sidecar must fail closed when sha256sum is unavailable.
	if err := os.Remove(daemonPath + ".md5"); err != nil {
		t.Fatal(err)
	}
	if _, err := runInitScript(t, env); err == nil {
		t.Fatal("expected init.sh to fail closed when sha256sum is absent and .md5 is missing")
	}
}

func TestInitScriptDirectELFPendingRollbackWithBusyboxV1172(t *testing.T) {
	env := setupBusyboxV1172Env(t)
	oldMarker := filepath.Join(env.root, "direct-old-ran")
	oldELF := daemonScript("old-direct", oldMarker, 0, "")
	oldMD5 := md5HexBytes(oldELF)
	oldSHA := util.SHA256Hex(oldELF)

	newMarker := filepath.Join(env.root, "direct-new-ran")
	newELF := daemonScript("new-direct", newMarker, 7, "")
	newMD5 := md5HexBytes(newELF)
	newSHA := util.SHA256Hex(newELF)

	binDir := filepath.Join(env.pkgDir, "bin")
	if err := os.WriteFile(filepath.Join(binDir, "zteplus"), newELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "zteplus.md5"), []byte(newMD5+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "zteplus.sha256"), []byte(newSHA+"  zteplus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "zteplus.prev"), oldELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "zteplus.prev.md5"), []byte(oldMD5+"  zteplus.prev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "zteplus.prev.sha256"), []byte(oldSHA+"  zteplus.prev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePendingState(t, env, oldSHA, newSHA)

	logOut, err := runInitScript(t, env)
	if err != nil {
		t.Fatalf("init.sh failed on Direct-ELF BusyBox v1.17.2 rollback: %v\n%s", err, logOut)
	}
	if got, _ := os.ReadFile(newMarker); !strings.Contains(string(got), "new-direct") {
		t.Fatalf("new direct daemon was not attempted: %q", got)
	}
	if got, _ := os.ReadFile(oldMarker); !strings.Contains(string(got), "old-direct") {
		t.Fatalf("old direct daemon did not run after rollback: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "zteplus")); !bytes.Equal(got, oldELF) {
		t.Fatal("Direct-ELF binary was not restored from .prev")
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "zteplus.md5")); !strings.HasPrefix(string(got), oldMD5) {
		t.Fatalf("Direct-ELF .md5 sidecar not restored: %q", got)
	}
	checkRolledBackState(t, env, "early exit")
}

func TestWatchdogCleanupNoHeadOrTail(t *testing.T) {
	script := filepath.Join(filepath.Dir(initScriptPath(t)), "zteplus-watchdog-cleanup.sh")
	raw, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("\r")) {
		t.Fatal("zteplus-watchdog-cleanup.sh must use LF line endings")
	}
	if bytes.Contains(raw, []byte("$BB head")) || bytes.Contains(raw, []byte("$BB tail")) {
		t.Fatal("zteplus-watchdog-cleanup.sh must not invoke head or tail applets (missing on BusyBox v1.17.2)")
	}
	if bytes.Contains(raw, []byte("grep -Fx")) || bytes.Contains(raw, []byte("grep -x")) {
		t.Fatal("zteplus-watchdog-cleanup.sh must not use grep -Fx / grep -x (unsupported on BusyBox v1.17.2)")
	}
	if !bytes.Contains(raw, []byte(`$BB awk -v target="-A FORWARD $spec" '$0 == target { print; exit }'`)) {
		t.Fatal("zteplus-watchdog-cleanup.sh must use POSIX awk exact match for SideStore FORWARD cleanup")
	}
	if runtime.GOOS != "windows" {
		if path, err := exec.LookPath("sh"); err == nil {
			if out, err := exec.Command(path, "-n", script).CombinedOutput(); err != nil {
				t.Fatalf("sh -n watchdog cleanup failed: %v: %s", err, out)
			}
		}
	}
}

// TestInitScriptTmpfsSizeMatchesHWProfileTier verifies P1·08: scripts/init.sh
// uses the exact same RAM tier thresholds as hwprofile.ClassifyTier and falls
// back to /proc/meminfo when boardtype is readable but lacks valid totalram.
func TestInitScriptTmpfsSizeMatchesHWProfileTier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test requires sh")
	}
	script := initScriptPath(t)
	env := setupInitEnv(t)

	expectedTmpfs := func(tier hwprofile.Tier) string {
		switch tier {
		case hwprofile.TierCompact:
			return "32m"
		case hwprofile.TierPro, hwprofile.TierUltra:
			return "128m"
		default:
			return "96m"
		}
	}

	cases := []struct {
		name      string
		boardtype string
		meminfoKB int64
		ramMB     int
	}{
		{"compact_boardtype_256mb", "totalram: 256MB\n", 450000, 256},
		{"compact_boundary_320mb", "totalram: 320 MiB\n", 450000, 320},
		{"standard_512mb", "totalram: 512MB\n", 450000, 512},
		{"pro_768mb_gib_fallback_no_totalram", "board: SR7310\ncpu: quad\n", 786432, 0},
		{"pro_boardtype_1gb", "totalram: 1GB\n", 900000, 1024},
		{"ultra_boardtype_2gb", "totalram: 2GiB\n", 1800000, 2048},
		{"boardtype_invalid_totalram_falls_back_to_meminfo_compact", "totalram: unknown\n", 262144, 0},
		{"boardtype_missing_totalram_falls_back_to_meminfo_standard", "model: SR7100\n", 430080, 0},
		{"boardtype_zero_totalram_falls_back_to_meminfo_pro", "totalram: 0\n", 655360, 0},
		{"boardtype_kib_units", "totalram: 262144KB\n", 500000, 256},
		{"both_missing_defaults_standard", "", 0, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			btPath := filepath.Join(env.root, tc.name+".boardtype")
			miPath := filepath.Join(env.root, tc.name+".meminfo")
			if tc.boardtype != "" {
				if err := os.WriteFile(btPath, []byte(tc.boardtype), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.meminfoKB > 0 {
				content := fmt.Sprintf("MemTotal:       %d kB\nMemFree:        100000 kB\n", tc.meminfoKB)
				if err := os.WriteFile(miPath, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", script)
			cmd.Env = append(os.Environ(),
				"ZTEPLUS_BUSYBOX="+env.busybox,
				"ZTEPLUS_APP_DIR="+env.appDir,
				"ZTEPLUS_PKG_DIR="+env.pkgDir,
				"ZTEPLUS_RUN_DIR="+env.runDir,
				"ZTEPLUS_BOARDTYPE_FILE="+btPath,
				"ZTEPLUS_MEMINFO_FILE="+miPath,
				"ZTEPLUS_PRINT_TMPFS_SIZE=1",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("init.sh failed: %v: %s", err, out)
			}
			got := strings.TrimSpace(string(out))
			wantTier := hwprofile.ClassifyTier(tc.ramMB, uint64(tc.meminfoKB)*1024)
			want := expectedTmpfs(wantTier)
			if got != want {
				t.Fatalf("tmpfs=%q want %q (tier=%s, ramMB=%d, meminfoKB=%d)", got, want, wantTier, tc.ramMB, tc.meminfoKB)
			}
		})
	}
}

// Exercise only the read-only verifier, using shell functions as backends.
func TestCleanupResidualScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires sh")
	}
	src, err := os.ReadFile(filepath.Join(filepath.Dir(initScriptPath(t)), "zteplus-watchdog-cleanup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, part, ok := strings.Cut(string(src), "verify_table() {")
	if !ok {
		t.Fatal("missing verifier")
	}
	part, _, ok = strings.Cut(part, "if iptables -S \"$SEC_CHAIN\"")
	if !ok {
		t.Fatal("unexpected verifier")
	}
	for _, tc := range []struct {
		line    string
		wantErr bool
	}{
		{"-A FORWARD -j ZTEPLUS_PAUSED", true}, {"-N ZTEPLUS_DNS6_GUARD", true},
		{"-A INPUT -j ZTEPLUS_PAUSED_OTHER", false}, {"-N ZTEPLUS_SEC_GUARD", false},
		{"unreadable", true},
	} {
		setup := `
BB=bb
bb(){ [ "$1" = awk ] || exit 1; shift; awk "$@"; }
log(){ :; }
iptables(){ [ "$1" = "-t" ] || echo "-N ZTEPLUS_SEC_GUARD"; }
ip6tables(){ [ "$LINE" != "unreadable" ] || return 1; echo "$LINE"; }
rc=0
verify_table() {`
		cmd := exec.Command(sh, "-c", setup+part+"\nexit \"$rc\"")
		cmd.Env = append(os.Environ(), "LINE="+tc.line)
		if out, err := cmd.CombinedOutput(); (err != nil) != tc.wantErr {
			t.Fatal(tc.line, err, string(out))
		}
	}
}

func TestInstallGuardsAndRollbackFloor(t *testing.T) {
	for _, suffix := range []string{".installing", ".direct"} {
		t.Run(suffix, func(t *testing.T) {
			env := setupInitEnv(t)
			dir := filepath.Join(env.pkgDir, "config")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "config.json"+suffix), []byte("hold"), 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := runInitScript(t, env); err != nil || len(out) != 0 {
				t.Fatal("boot gate failed", err, string(out))
			}
			if _, err := os.Stat(env.runDir); !os.IsNotExist(err) {
				t.Fatal("launcher touched runtime")
			}
		})
	}
	t.Run("low space", func(t *testing.T) {
		env := setupInitEnv(t)
		script, err := os.ReadFile(env.busybox)
		if err != nil {
			t.Fatal(err)
		}
		fake := strings.Replace(string(script), `case "$cmd" in`, `case "$cmd" in
  df) echo "fixture 8192 5632 2560 69% /Plugin"; exit 0 ;;`, 1)
		if err := os.WriteFile(env.busybox, []byte(fake), 0755); err != nil {
			t.Fatal(err)
		}
		old := fakeXZPayload(daemonScript("old", filepath.Join(env.root, "old-ran"), 0, ""))
		candidate := fakeXZPayload([]byte("FAILXZ truncated"))
		a, b := util.SHA256Hex(old), util.SHA256Hex(candidate)
		writeFakeBackup(t, env, old, []byte(a+"  zteplus.xz.prev\n"))
		writeFakePackage(t, env, candidate, []byte(b+"  zteplus.xz\n"))
		writePendingState(t, env, a, b)
		if out, err := runInitScript(t, env); err == nil || !strings.Contains(string(out), "cannot restore .prev") {
			t.Fatal("missing space refusal", err, string(out))
		}
		for name, want := range map[string][]byte{"zteplus.xz": candidate, "zteplus.xz.prev": old} {
			if got, err := os.ReadFile(filepath.Join(env.pkgDir, "bin", name)); err != nil || !bytes.Equal(got, want) {
				t.Fatal("modified", name)
			}
		}
	})
}
