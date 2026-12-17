package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
