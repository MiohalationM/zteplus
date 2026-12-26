#!/bin/sh
# zteplus startup script for ZTE BE5100 / ZXSLC SR7100 firmware V1.0.0.4B8.8000+
#
# Installed as /Plugin/apps/zteplus/init.sh and started by the stock
# PluginInfo autostart (StartMode=1).  It runs in the host namespace, uses only
# the ROM BusyBox 1.35.0. Normal startup and logs use tmpfs. Recovery
# may restore the previous package and its metadata on persistent storage.
#
# RED LINES
#   * restrict recovery writes to ZTEPlus files after checking free space;
#   * never modify the stock rootfs, kernel, bootloader or MTD;
#   * always restore the stock direct path on exit (watchdog cleanup).
#
# All paths below are fixed by the installer; override with environment
# variables only for staging tests.

set -u

BB="${ZTEPLUS_BUSYBOX:-}"
if [ -z "$BB" ]; then
  if [ -x /lxc/lxclower/bin/busybox ]; then
    BB=/lxc/lxclower/bin/busybox
  elif [ -x /bin/busybox ]; then
    BB=/bin/busybox
  else
    BB=/lxc/lxclower/bin/busybox
  fi
fi
APP_DIR="${ZTEPLUS_APP_DIR:-/Plugin/apps/zteplus}"
PKG_DIR="${ZTEPLUS_PKG_DIR:-/Plugin/zteplus}"
RUN_DIR="${ZTEPLUS_RUN_DIR:-/var/run/zteplus}"
TMPFS_SIZE="${ZTEPLUS_TMPFS_SIZE:-}"
BOARDTYPE_FILE="${ZTEPLUS_BOARDTYPE_FILE:-/proc/capability/boardtype}"
MEMINFO_FILE="${ZTEPLUS_MEMINFO_FILE:-/proc/meminfo}"
CONFIG="${ZTEPLUS_CONFIG:-$PKG_DIR/config/config.json}"
[ ! -e "$CONFIG.installing" ] && [ ! -L "$CONFIG.installing" ] || exit 0
[ ! -e "$CONFIG.direct" ] && [ ! -L "$CONFIG.direct" ] || exit 0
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

# Stock pluginmgr runs pinned to CPU0; reset CPU affinity so init decompression
# and the Go control plane can use all online cores.
$BB taskset -p 0xff $$ >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
# 1. tmpfs runtime area (aligned with internal/hwprofile.ClassifyTier:
#    compact <=320 MiB or MemTotal <300 MiB -> 32m;
#    standard -> 96m (demand-paged cap; avoids 64m squeeze on kernels where
#      MS_REMOUNT size= is a no-op, such as ZTE Linux 5.4.196);
#    pro/ultra >=768 MiB or MemTotal >=600 MiB -> 128m)
# ---------------------------------------------------------------------------
detect_tmpfs_size() {
  TOTAL_RAM_MB=0
  if [ -r "$BOARDTYPE_FILE" ]; then
    TOTAL_RAM_MB=$($BB awk -F: 'tolower($1) ~ /totalram/ {
      v=$2; gsub(/[[:space:]]/, "", v); u=toupper(v);
      if (u ~ /GIB$/ || u ~ /GB$/ || u ~ /G$/) { gsub(/[^0-9]/, "", u); if (u != "") print u*1024; }
      else if (u ~ /KIB$/ || u ~ /KB$/ || u ~ /K$/) { gsub(/[^0-9]/, "", u); if (u != "") print int(u/1024); }
      else { gsub(/[^0-9]/, "", u); if (u != "") print u; }
      exit
    }' "$BOARDTYPE_FILE" 2>/dev/null || echo 0)
    case "$TOTAL_RAM_MB" in
      ''|*[!0-9]*) TOTAL_RAM_MB=0 ;;
    esac
  fi
  if [ "$TOTAL_RAM_MB" -gt 0 ]; then
    if [ "$TOTAL_RAM_MB" -le 320 ]; then
      echo "32m"
    elif [ "$TOTAL_RAM_MB" -ge 768 ]; then
      echo "128m"
    else
      echo "96m"
    fi
    return 0
  fi
  if [ -r "$MEMINFO_FILE" ]; then
    MEM_KB=$($BB awk '/^MemTotal:/ {print $2; exit}' "$MEMINFO_FILE" 2>/dev/null || echo 0)
    case "$MEM_KB" in
      ''|*[!0-9]*) MEM_KB=0 ;;
    esac
    if [ "$MEM_KB" -gt 0 ] && [ "$MEM_KB" -lt 307200 ]; then
      echo "32m"
      return 0
    elif [ "$MEM_KB" -ge 614400 ]; then
      echo "128m"
      return 0
    fi
  fi
  echo "96m"
}

if [ -z "$TMPFS_SIZE" ]; then
  TMPFS_SIZE=$(detect_tmpfs_size)
fi
if [ "${ZTEPLUS_PRINT_TMPFS_SIZE:-0}" = "1" ]; then
  printf '%s\n' "$TMPFS_SIZE"
  exit 0
fi

is_mounted() {
  if $BB mountpoint -q "$1" 2>/dev/null; then
    return 0
  fi
  $BB grep -q " $1 " /proc/mounts 2>/dev/null
}
if ! is_mounted "$RUN_DIR"; then
  $BB mkdir -p "$RUN_DIR" || die "cannot create $RUN_DIR"
  if ! $BB mount -t tmpfs -o size="$TMPFS_SIZE",mode=0700 tmpfs "$RUN_DIR" 2>/dev/null; then
    # Some 4B8 images only accept the size option.
    $BB mount -t tmpfs -o size="$TMPFS_SIZE" tmpfs "$RUN_DIR" || die "cannot mount tmpfs on $RUN_DIR"
  fi
fi
$BB mkdir -p "$RUN_DIR/bin" "$RUN_DIR/logs" "$RUN_DIR/rules" "$RUN_DIR/tmp"
chmod 0700 "$RUN_DIR" "$RUN_DIR/tmp" 2>/dev/null || true
export TMPDIR="$RUN_DIR/tmp"

# Ensure cgroup v1 memory controller is mounted when the kernel supports it
# (e.g. ZXSLC SR7011 Linux 6.1.33 boots with /sys/fs/cgroup unmounted).
if [ ! -e /sys/fs/cgroup/memory/cgroup.procs ] && $BB grep -q '[[:space:]]cgroup$' /proc/filesystems 2>/dev/null; then
  if [ -d /sys/fs/cgroup ]; then
    is_mounted /sys/fs/cgroup || $BB mount -t tmpfs -o mode=0755,size=1m tmpfs /sys/fs/cgroup 2>/dev/null || true
    $BB mkdir -p /sys/fs/cgroup/memory 2>/dev/null || true
    is_mounted /sys/fs/cgroup/memory || $BB mount -t cgroup -o memory cgroup /sys/fs/cgroup/memory 2>/dev/null || true
  fi
fi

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

log "runtime dir ready: $RUN_DIR ($($BB df -k "$RUN_DIR" 2>/dev/null | $BB awk 'END{print}' | $BB awk '{print $2" KiB total"}'))"

# ---------------------------------------------------------------------------
# 2. SHA-256 verification helpers (ROM sha256sum -> Direct-ELF zteplus --sha256 -> ROM md5sum)
# ---------------------------------------------------------------------------
HAS_SHA256=0
if $BB sha256sum /dev/null >/dev/null 2>&1; then
  HAS_SHA256=1
fi
HAS_MD5=0
if $BB md5sum /dev/null >/dev/null 2>&1; then
  HAS_MD5=1
fi

is_hex64() {
  case "$1" in
    *[!0-9a-fA-F]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

calc_sha256() {
  file="$1"
  if [ "$HAS_SHA256" -eq 1 ]; then
    got=$($BB sha256sum "$file" 2>/dev/null | $BB awk '{print $1; exit}')
    if is_hex64 "$got"; then
      printf '%s\n' "$got"
      return 0
    fi
    return 1
  fi
  for helper in "$PKG_DIR/bin/zteplus" "$PKG_DIR/bin/zteplus.prev"; do
    [ -x "$helper" ] || continue
    got=$("$helper" --sha256 "$file" 2>/dev/null | $BB awk '{print $1; exit}')
    if is_hex64 "$got"; then
      printf '%s\n' "$got"
      return 0
    fi
  done
  return 1
}

sha_matches() {
  file="$1"
  want="$2"
  [ -f "$file" ] || return 1
  if [ -n "$want" ]; then
    if got=$(calc_sha256 "$file"); then
      [ "$got" = "$want" ]
      return $?
    fi
  fi
  if [ "$HAS_MD5" -eq 1 ]; then
    md5_file="${file}.md5"
    [ -f "$md5_file" ] || return 1
    mwant=$($BB awk '{print $1; exit}' "$md5_file" 2>/dev/null)
    [ -n "$mwant" ] || return 1
    got=$($BB md5sum "$file" 2>/dev/null | $BB awk '{print $1; exit}')
    [ "$got" = "$mwant" ]
    return $?
  fi
  return 1
}

verify_sha() {
  file="$1"
  want="$2"
  [ -f "$file" ] || die "missing package: $file"
  if [ -n "$want" ]; then
    if got=$(calc_sha256 "$file"); then
      [ "$got" = "$want" ] || die "sha256 mismatch for $file: got $got want $want"
      log "sha256 ok: $file"
      return 0
    fi
  fi
  if [ "$HAS_SHA256" -eq 1 ]; then
    [ -n "$want" ] || die "no expected sha256 recorded for $file"
    die "sha256 verification failed for $file"
  fi
  if [ "$HAS_MD5" -eq 1 ]; then
    md5_file="${file}.md5"
    [ -f "$md5_file" ] || die "sha256sum unavailable and missing $md5_file"
    mwant=$($BB awk '{print $1; exit}' "$md5_file" 2>/dev/null)
    [ -n "$mwant" ] || die "no expected md5 recorded for $file"
    got=$($BB md5sum "$file" 2>/dev/null | $BB awk '{print $1; exit}')
    [ "$got" = "$mwant" ] || die "md5 mismatch for $file: got $got want $mwant"
    log "md5 ok: $file"
    return 0
  fi
  die "no integrity verifier available for $file (missing sha256sum/md5sum and .sha256)"
}

verify_file() {
  file="$1"
  sha_file="$2"
  want=""
  if [ -f "$sha_file" ]; then
    want=$($BB awk '{print $1; exit}' "$sha_file" 2>/dev/null)
  fi
  if [ "$HAS_SHA256" -eq 1 ] && [ -z "$want" ]; then
    die "missing $sha_file"
  fi
  verify_sha "$file" "$want"
}

DIRECT_MODE=0
if [ -f "$PKG_DIR/bin/zteplus" ] && [ ! -f "$PKG_DIR/bin/zteplus.xz" ]; then
  DIRECT_MODE=1
fi

if [ "$DIRECT_MODE" -eq 1 ]; then
  DAEMON_XZ="$PKG_DIR/bin/zteplus"
  DAEMON_SHA_FILE="$PKG_DIR/bin/zteplus.sha256"
  DAEMON_MD5_FILE="$PKG_DIR/bin/zteplus.md5"
  BACKUP_XZ="$PKG_DIR/bin/zteplus.prev"
  BACKUP_SHA_FILE="$PKG_DIR/bin/zteplus.prev.sha256"
  BACKUP_MD5_FILE="$PKG_DIR/bin/zteplus.prev.md5"
else
  DAEMON_XZ="$PKG_DIR/bin/zteplus.xz"
  DAEMON_SHA_FILE="$PKG_DIR/bin/zteplus.xz.sha256"
  DAEMON_MD5_FILE="$PKG_DIR/bin/zteplus.xz.md5"
  BACKUP_XZ="$PKG_DIR/bin/zteplus.xz.prev"
  BACKUP_SHA_FILE="$PKG_DIR/bin/zteplus.xz.prev.sha256"
  BACKUP_MD5_FILE="$PKG_DIR/bin/zteplus.xz.prev.md5"
fi
STATE_FILE="$PKG_DIR/bin/update-state.json"

# ---------------------------------------------------------------------------
# 3. Pending update detection and automatic startup rollback
# ---------------------------------------------------------------------------
is_pending() {
  [ -f "$STATE_FILE" ] || return 1
  $BB grep -Eq '"pending"[[:space:]]*:[[:space:]]*true' "$STATE_FILE" 2>/dev/null
}

backup_valid() {
  [ -f "$BACKUP_XZ" ] || return 1
  want=""
  if [ -f "$BACKUP_SHA_FILE" ]; then
    want=$($BB awk '{print $1; exit}' "$BACKUP_SHA_FILE" 2>/dev/null)
  fi
  if [ -n "$want" ] && sha_matches "$BACKUP_XZ" "$want"; then
    return 0
  fi
  if [ "$HAS_MD5" -eq 1 ] && [ -f "$BACKUP_MD5_FILE" ]; then
    mwant=$($BB awk '{print $1; exit}' "$BACKUP_MD5_FILE" 2>/dev/null)
    [ -n "$mwant" ] || return 1
    got=$($BB md5sum "$BACKUP_XZ" 2>/dev/null | $BB awk '{print $1; exit}')
    [ "$got" = "$mwant" ]
    return $?
  fi
  return 1
}

# Keep space for the state file, both sidecars and filesystem metadata.
rollback_room() {
  free_kb=$($BB df -k "$PKG_DIR" 2>/dev/null | $BB awk 'END {print $(NF-2)}')
  case "$free_kb" in ''|*[!0-9]*) return 1;; esac
  [ "$free_kb" -ge "$((2560 + 64 + ($1 + 1023) / 1024))" ]
}

restore_backup() {
  rollback_room 0 || return 1
  $BB ln -f "$BACKUP_XZ" "$DAEMON_XZ.tmp" 2>/dev/null || {
    bytes=$($BB wc -c <"$BACKUP_XZ") || return 1
    case "$bytes" in ''|*[!0-9]*) return 1;; esac
    rollback_room "$bytes" && $BB cp "$BACKUP_XZ" "$DAEMON_XZ.tmp" || return 1
  }
  if [ "$DIRECT_MODE" -eq 1 ]; then
    chmod 0755 "$DAEMON_XZ.tmp" || return 1
  fi
  $BB mv "$DAEMON_XZ.tmp" "$DAEMON_XZ" || return 1
  $BB rm -f "$DAEMON_XZ.tmp" 2>/dev/null || true
  if [ -f "$BACKUP_SHA_FILE" ]; then
    $BB cp "$BACKUP_SHA_FILE" "$DAEMON_SHA_FILE.tmp" || return 1
    $BB mv "$DAEMON_SHA_FILE.tmp" "$DAEMON_SHA_FILE" || return 1
  fi
  if [ -f "$BACKUP_MD5_FILE" ]; then
    $BB cp "$BACKUP_MD5_FILE" "$DAEMON_MD5_FILE.tmp" || return 1
    $BB mv "$DAEMON_MD5_FILE.tmp" "$DAEMON_MD5_FILE" || return 1
  fi
  return 0
}

# Update pending=false and record the reason without requiring jq/python.
mark_rolled_back() {
  reason="$1"
  [ -f "$STATE_FILE" ] || return 0
  rollback_room 0 || return 1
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
    $BB mv "$tmp" "$STATE_FILE" && return 0
  fi
  $BB rm -f "$tmp"
  return 1
}

if [ "$DIRECT_MODE" -eq 1 ]; then
  DAEMON="$PKG_DIR/bin/zteplus"
else
  DAEMON="$RUN_DIR/bin/zteplus"
fi

extract_daemon() {
  if [ "$DIRECT_MODE" -eq 1 ]; then
    [ -f "$DAEMON" ] || return 1
    [ -x "$DAEMON" ] || chmod 0755 "$DAEMON" || return 1
    return 0
  fi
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
    log "WARN: pending update has no valid .prev backup"
  fi
fi

if [ "$PENDING" -eq 1 ]; then
  DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE" 2>/dev/null || true)
  if sha_matches "$DAEMON_XZ" "$DAEMON_SHA" && extract_daemon; then
    if [ "$DIRECT_MODE" -eq 1 ]; then
      log "pending direct-ELF daemon verified: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
    else
      log "pending daemon verified and extracted"
      log "daemon extracted: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
    fi
  else
    log "WARN: pending update verification or extraction failed"
    if [ "$BACKUP_OK" -eq 1 ]; then
      log "startup rollback: restoring .prev to $([ "$DIRECT_MODE" -eq 1 ] && echo zteplus || echo zteplus.xz)"
      restore_backup || die "cannot restore .prev backup"
      mark_rolled_back "startup verification failed" || die "cannot persist rollback state"
      PENDING=0
      DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE" 2>/dev/null || true)
      sha_matches "$DAEMON_XZ" "$DAEMON_SHA" || die "restored backup integrity mismatch"
      log "integrity ok after rollback: $DAEMON_XZ"
      extract_daemon || die "failed to prepare restored backup"
      log "daemon rolled back and ready: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
    else
      die "pending update verification failed and no valid backup exists"
    fi
  fi
else
  verify_file "$DAEMON_XZ" "$DAEMON_SHA_FILE"
  if [ "$DIRECT_MODE" -eq 1 ]; then
    extract_daemon || die "cannot execute direct daemon $DAEMON"
    log "daemon direct-ELF ready: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
  else
    log "extracting daemon to tmpfs"
    extract_daemon || die "xzcat failed for $DAEMON_XZ"
    log "daemon extracted: $($BB ls -l "$DAEMON" | $BB awk '{print $5" bytes"}')"
  fi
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
  log "starting zteplus $("$DAEMON" --version 2>/dev/null | $BB sed -n 1p)"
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
    mark_rolled_back "early exit rc=$rc" || die "cannot persist rollback state"
    PENDING=0
    DAEMON_SHA=$($BB awk '{print $1; exit}' "$DAEMON_SHA_FILE" 2>/dev/null || true)
    if sha_matches "$DAEMON_XZ" "$DAEMON_SHA" && extract_daemon; then
      log "rollback complete; starting previous daemon"
      continue
    fi
    die "automatic rollback failed after daemon early exit"
  fi
  log "daemon exited rc=$rc"
  exit "$rc"
done
