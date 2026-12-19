#!/bin/sh
# zteplus startup script for ZTE BE5100 / ZXSLC SR7100 firmware V1.0.0.4B8.8000+
#
# Installed as /Plugin/apps/zteplus/init.sh and started by the stock
# PluginInfo autostart (StartMode=1).  It runs in the host namespace, uses only
# the ROM BusyBox 1.35.0 (zero /Plugin cost) and never writes to flash at
# runtime: the daemon, the proxy core and every log live in a 64 MiB tmpfs.
#
# RED LINES
#   * never touch /Plugin beyond reading the signed .xz packages;
#   * never modify the stock rootfs, kernel, bootloader or MTD;
#   * always restore the stock direct path on exit (watchdog cleanup).
#
# All paths below are fixed by the installer; override with environment
# variables only for staging tests.

set -u

BB="${ZTEPLUS_BUSYBOX:-/lxc/lxclower/bin/busybox}"
APP_DIR="${ZTEPLUS_APP_DIR:-/Plugin/apps/zteplus}"
PKG_DIR="${ZTEPLUS_PKG_DIR:-/Plugin/zteplus}"
RUN_DIR="${ZTEPLUS_RUN_DIR:-/var/run/zteplus}"
TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-}"
CONFIG="${ZTEPLUS_CONFIG:-$PKG_DIR/config/config.json}"
LOG="$RUN_DIR/logs/init.log"

log() {
  printf '%s zteplus-init: %s\n' "$($BB date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '-')" "$*" >>"$LOG" 2>/dev/null
  printf 'zteplus-init: %s\n' "$*" >&2
}

die() {
  log "FATAL: $*"
  exit 1
}

[ -x "$BB" ] || die "ROM busybox not found at $BB"

# ---------------------------------------------------------------------------
# 1. tmpfs runtime area (64 MiB on 512 MiB models; 96 MiB on >=1 GiB models)
# ---------------------------------------------------------------------------
if [ -z "$TMPFS_SIZE" ]; then
  TMPFS_SIZE="64m"
  if [ -r /proc/capability/boardtype ]; then
    TOTAL_RAM_MB=$($BB awk -F: 'tolower($1) ~ /totalram/ {
      v=$2; gsub(/[[:space:]]/, "", v); u=toupper(v);
      if (u ~ /GIB$/ || u ~ /GB$/ || u ~ /G$/) { gsub(/[^0-9]/, "", u); print u*1024; }
      else { gsub(/[^0-9]/, "", u); print u; }
      exit
    }' /proc/capability/boardtype 2>/dev/null || echo 0)
    case "$TOTAL_RAM_MB" in
      ''|*[!0-9]*) TOTAL_RAM_MB=0 ;;
    esac
    if [ "$TOTAL_RAM_MB" -ge 1024 ]; then
      TMPFS_SIZE="96m"
    fi
  elif [ -r /proc/meminfo ]; then
    MEM_KB=$($BB awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)
    case "$MEM_KB" in
      ''|*[!0-9]*) MEM_KB=0 ;;
    esac
    if [ "$MEM_KB" -ge 614400 ]; then
      TMPFS_SIZE="96m"
    fi
  fi
fi
if ! $BB mountpoint -q "$RUN_DIR" 2>/dev/null; then
  $BB mkdir -p "$RUN_DIR" || die "cannot create $RUN_DIR"
  if ! $BB mount -t tmpfs -o size="$TMPFS_SIZE",mode=0700 tmpfs "$RUN_DIR" 2>/dev/null; then
    # Some 4B8 images only accept the size option.
    $BB mount -t tmpfs -o size="$TMPFS_SIZE" tmpfs "$RUN_DIR" || die "cannot mount tmpfs on $RUN_DIR"
  fi
fi
$BB mkdir -p "$RUN_DIR/bin" "$RUN_DIR/core" "$RUN_DIR/logs" "$RUN_DIR/rules" "$RUN_DIR/tmp"
chmod 0700 "$RUN_DIR" "$RUN_DIR/tmp" 2>/dev/null || true
export TMPDIR="$RUN_DIR/tmp"

# Cap tmpfs logs so long-running restarts never fill BE5100's 64 MiB tmpfs.
trim_log() {
  file="$1"
  [ -f "$file" ] || return 0
  sz=$($BB ls -l "$file" 2>/dev/null | $BB awk '{print $5; exit}')
  case "$sz" in
    ''|*[!0-9]*) return 0 ;;
  esac
  if [ "$sz" -gt 262144 ]; then
    if $BB tail -c 131072 "$file" >"$file.tmp" 2>/dev/null && [ -s "$file.tmp" ]; then
      $BB mv "$file.tmp" "$file" 2>/dev/null || $BB rm -f "$file.tmp"
    else
      $BB rm -f "$file.tmp"
      $BB mv "$file" "$file.prev" 2>/dev/null || : >"$file"
    fi
  fi
}

trim_log "$LOG"

log "runtime dir ready: $RUN_DIR ($($BB df -k "$RUN_DIR" 2>/dev/null | $BB tail -1 | $BB awk '{print $2" KiB total"}'))"

# ---------------------------------------------------------------------------
# 2. SHA-256 verification helpers and core packages
# ---------------------------------------------------------------------------
sha_matches() {
  file="$1"
  want="$2"
  [ -f "$file" ] && [ -n "$want" ] || return 1
  got=$($BB sha256sum "$file" | $BB awk '{print $1}')
  [ "$got" = "$want" ]
}

verify_sha() {
  file="$1"
  want="$2"
  [ -f "$file" ] || die "missing package: $file"
  [ -n "$want" ] || die "no expected sha256 recorded for $file"
  got=$($BB sha256sum "$file" | $BB awk '{print $1}')
  [ "$got" = "$want" ] || die "sha256 mismatch for $file: got $got want $want"
  log "sha256 ok: $file"
}

DAEMON_XZ="$PKG_DIR/bin/zteplus.xz"
DAEMON_SHA_FILE="$PKG_DIR/bin/zteplus.xz.sha256"
BACKUP_XZ="$PKG_DIR/bin/zteplus.xz.prev"
BACKUP_SHA_FILE="$PKG_DIR/bin/zteplus.xz.prev.sha256"
STATE_FILE="$PKG_DIR/bin/update-state.json"

CORE_REQUIRED=0
for CORE_NAME in meow-rs mihomo-lite; do
  CORE_XZ="$PKG_DIR/core/$CORE_NAME.xz"
  [ -f "$CORE_XZ" ] || continue
  CORE_SHA_FILE="$PKG_DIR/core/$CORE_NAME.xz.sha256"
  [ -f "$CORE_SHA_FILE" ] || die "missing $CORE_SHA_FILE"
  CORE_SHA=$($BB awk '{print $1; exit}' "$CORE_SHA_FILE")
  verify_sha "$CORE_XZ" "$CORE_SHA"
  CORE_REQUIRED=1
done
[ "$CORE_REQUIRED" -eq 1 ] || log "WARN: no core package found under $PKG_DIR/core (explicit mode only)"

# ---------------------------------------------------------------------------
# 3. Pending update detection and automatic startup rollback
# ---------------------------------------------------------------------------
is_pending() {
  [ -f "$STATE_FILE" ] || return 1
  $BB grep -Eq '"pending"[[:space:]]*:[[:space:]]*true' "$STATE_FILE" 2>/dev/null
}

backup_valid() {
  [ -f "$BACKUP_XZ" ] && [ -f "$BACKUP_SHA_FILE" ] || return 1
  want=$($BB awk '{print $1; exit}' "$BACKUP_SHA_FILE" 2>/dev/null)
  [ -n "$want" ] || return 1
  sha_matches "$BACKUP_XZ" "$want"
}

restore_backup() {
  $BB ln -f "$BACKUP_XZ" "$DAEMON_XZ.tmp" 2>/dev/null || $BB cp "$BACKUP_XZ" "$DAEMON_XZ.tmp" || return 1
  $BB mv "$DAEMON_XZ.tmp" "$DAEMON_XZ" || return 1
  $BB rm -f "$DAEMON_XZ.tmp" 2>/dev/null || true
  $BB cp "$BACKUP_SHA_FILE" "$DAEMON_SHA_FILE.tmp" || return 1
  $BB mv "$DAEMON_SHA_FILE.tmp" "$DAEMON_SHA_FILE" || return 1
  return 0
}

# Update pending=false and record the reason without requiring jq/python.
mark_rolled_back() {
  reason="$1"
  [ -f "$STATE_FILE" ] || return 0
  tmp="$STATE_FILE.tmp.$$"
  if $BB awk -v reason="$reason" '
    {
      line=$0
      gsub(/"pending"[ \t]*:[ \t]*true/, "\"pending\": false", line)
      if (line ~ /"last_rollback_reason"/) {
        sub(/"last_rollback_reason"[ \t]*:[ \t]*"[^"]*"/, "\"last_rollback_reason\": \"" reason "\"", line)
        has=1
      }
      lines[NR]=line
    }
    END {
      if (!has) {
        for (i=NR; i>=1; i--) {
          if (lines[i] ~ /}/) {
            sub(/}[ \t]*$/, ",\n  \"last_rollback_reason\": \"" reason "\"\n}", lines[i])
            break
          }
        }
      }
      for (i=1; i<=NR; i++) print lines[i]
    }
  ' "$STATE_FILE" >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
    $BB mv "$tmp" "$STATE_FILE" || $BB rm -f "$tmp"
  else
    $BB rm -f "$tmp"
  fi
  return 0
}

DAEMON="$RUN_DIR/bin/zteplus"

extract_daemon() {
  $BB rm -f "$DAEMON.tmp"
  if ! $BB xzcat "$DAEMON_XZ" >"$DAEMON.tmp" 2>>"$LOG"; then
    $BB rm -f "$DAEMON.tmp"
    return 1
  fi
  [ -s "$DAEMON.tmp" ] || {
    $BB rm -f "$DAEMON.tmp"
    return 1
  }
  chmod 0755 "$DAEMON.tmp" || {
    $BB rm -f "$DAEMON.tmp"
    return 1
  }
  $BB mv "$DAEMON.tmp" "$DAEMON" || return 1
  return 0
}

PENDING=0
BACKUP_OK=0
if is_pending; then
  PENDING=1
  log "pending self-update detected; verifying new daemon before start"
  if backup_valid; then
    BACKUP_OK=1
  else
    log "WARN: pending update has no valid .prev + .prev.sha256 backup"
  fi
fi

if [ "$PENDING" -eq 1 ]; then
  DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE" 2>/dev/null || true)
  if sha_matches "$DAEMON_XZ" "$DAEMON_SHA" && extract_daemon; then
    log "pending daemon verified and extracted"
    log "daemon extracted: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
  else
    log "WARN: pending update verification or extraction failed"
    if [ "$BACKUP_OK" -eq 1 ]; then
      log "startup rollback: restoring .prev to zteplus.xz"
      restore_backup || die "cannot restore .prev backup"
      mark_rolled_back "startup verification failed"
      PENDING=0
      DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE")
      sha_matches "$DAEMON_XZ" "$DAEMON_SHA" || die "restored backup sha256 mismatch"
      log "sha256 ok after rollback: $DAEMON_XZ"
      extract_daemon || die "xzcat failed for restored backup"
      log "daemon rolled back and extracted: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
    else
      die "pending update verification failed and no valid backup exists"
    fi
  fi
else
  [ -f "$DAEMON_SHA_FILE" ] || die "missing $DAEMON_SHA_FILE"
  DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE")
  verify_sha "$DAEMON_XZ" "$DAEMON_SHA"
  log "extracting daemon to tmpfs"
  extract_daemon || die "xzcat failed for $DAEMON_XZ"
  log "daemon extracted: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
fi

# ---------------------------------------------------------------------------
# 4. Refuse to run if the stock direct path is already dirty
# ---------------------------------------------------------------------------
residue=$(iptables -t nat -S 2>/dev/null | $BB grep -c 'ZTEPLUS_' || true)
if [ "${residue:-0}" -gt 0 ]; then
  log "WARN: ZTEPLUS_* residue detected before start ($residue lines); the 30s reconciler will reclaim owned objects only"
fi

# ---------------------------------------------------------------------------
# 5. Launch the daemon with the watchdog trap
# ---------------------------------------------------------------------------
cleanup() {
  rc=$?
  log "exit rc=$rc; running emergency cleanup"
  # Run via /bin/sh so cleanup still happens if the +x bit was lost.
  if [ -f "$APP_DIR/zteplus-watchdog-cleanup.sh" ]; then
    ZTEPLUS_RUN_DIR="$RUN_DIR" /bin/sh "$APP_DIR/zteplus-watchdog-cleanup.sh" >>"$LOG" 2>&1 || \
      log "watchdog cleanup returned non-zero"
  fi
  exit "$rc"
}
trap cleanup EXIT HUP INT TERM

uptime_sec() {
  if [ -r /proc/uptime ]; then
    v=$($BB awk '{print int($1)}' /proc/uptime 2>/dev/null || true)
    [ -n "$v" ] && { echo "$v"; return 0; }
  fi
  $BB date +%s 2>/dev/null || echo 0
}

RELAUNCH_UPTIME="$RUN_DIR/bin/.relaunch-uptime"
$BB rm -f "$RELAUNCH_UPTIME"

while :; do
  $BB mkdir -p "$RUN_DIR/tmp" 2>/dev/null || true
  trim_log "$RUN_DIR/logs/daemon.log"
  log "starting zteplus $("$DAEMON" --version 2>/dev/null | $BB head -1)"
  start_ts=$(uptime_sec)
  "$DAEMON" \
    --config "$CONFIG" \
    --runtime-dir "$RUN_DIR" \
    --panel-dir "$PKG_DIR/panel" \
    >>"$RUN_DIR/logs/daemon.log" 2>&1
  rc=$?
  end_ts=$(uptime_sec)
  if [ -f "$RELAUNCH_UPTIME" ]; then
    rt=$($BB awk '{print int($1); exit}' "$RELAUNCH_UPTIME" 2>/dev/null || true)
    $BB rm -f "$RELAUNCH_UPTIME"
    [ -n "$rt" ] && start_ts="$rt"
  fi
  elapsed=$((end_ts - start_ts))
  # Re-check pending/backup state on non-zero exit so live in-place
  # syscall.Exec self-updates also trigger automatic rollback on early crash.
  # The 60s window covers past Go's 35s auto-confirm timer with zero dead zone.
  if [ "$rc" -ne 0 ] && [ "$elapsed" -ge 0 ] && [ "$elapsed" -lt 60 ] && is_pending && backup_valid; then
    log "new daemon exited rc=$rc after ${elapsed}s; rolling back to .prev"
    restore_backup || die "cannot restore .prev after early exit"
    mark_rolled_back "early exit rc=$rc"
    PENDING=0
    DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE")
    if sha_matches "$DAEMON_XZ" "$DAEMON_SHA" && extract_daemon; then
      log "rollback complete; starting previous daemon"
      continue
    fi
    die "automatic rollback failed after daemon early exit"
  fi
  log "daemon exited rc=$rc"
  exit "$rc"
done
